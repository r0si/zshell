package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

// batchResponseFailures decodes the per-agent failure list from a raw batch
// response body (the success envelope's data object).
func batchResponseFailures(t *testing.T, raw []byte) []batchFailure {
	t.Helper()
	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Failures []batchFailure `json:"failures"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode batch response: %v (body=%s)", err, raw)
	}
	return envelope.Data.Failures
}

// postBatch invokes the batch handler with an admin operator context and
// returns the recorder.
func postBatch(t *testing.T, s *Server, operator string, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal batch body: %v", err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/agents/batch", strings.NewReader(string(raw)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_role", db.RoleAdmin)
	c.Set("user", operator)
	s.handleBatchCommand(c)
	return w
}

// TestBatchCommandWritesPerTaskCreationAudit pins the parity fix: every task
// created by a bulk command carries its own task_create audit row with the
// operator and args digest, exactly like a single-task creation; the aggregate
// batch_command row remains as the batch-level summary.
func TestBatchCommandWritesPerTaskCreationAudit(t *testing.T) {
	s, _ := batchTestServer(t)
	// A real operator row so the audit writer can attribute the caller's
	// tenant; an unknown named user is dropped as an attribution failure.
	if err := s.db.Create(&db.User{Username: "alice", Role: db.RoleAdmin, IsActive: true}).Error; err != nil {
		t.Fatalf("seed operator: %v", err)
	}
	seedImplantForBatch(t, s, "batch-agent")
	seedImplantForBatch(t, s, "batch-agent-2")

	w := postBatch(t, s, "alice", map[string]interface{}{
		"agent_ids": []string{"batch-agent", "batch-agent-2"},
		"task_type": "shell",
		"command":   "whoami /all",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d; body=%s", w.Code, w.Body.String())
	}
	var created []db.Task
	if err := s.db.Where("agent_id IN ?", []string{"batch-agent", "batch-agent-2"}).Find(&created).Error; err != nil {
		t.Fatalf("load created tasks: %v", err)
	}
	if len(created) != 2 {
		t.Fatalf("created tasks = %d, want 2", len(created))
	}

	var audits []db.AuditLog
	if err := s.db.Where("action = ?", "task_create").Order("id").Find(&audits).Error; err != nil {
		t.Fatalf("load task_create audits: %v", err)
	}
	if len(audits) != len(created) {
		t.Fatalf("task_create rows = %d, want one per created task (%d)", len(audits), len(created))
	}
	for i, a := range audits {
		if a.Resource != "task" || a.User != "alice" {
			t.Fatalf("audit %d attribution resource=%q user=%q", i, a.Resource, a.User)
		}
		if !strings.Contains(a.Details, "task_id=") || !strings.Contains(a.Details, "created_by=alice") || !strings.Contains(a.Details, "args=") {
			t.Fatalf("audit %d details missing correlation fields: %q", i, a.Details)
		}
		if strings.Contains(a.Details, "whoami") {
			t.Fatalf("raw command leaked into task_create audit: %q", a.Details)
		}
	}
	var batchRows int64
	s.db.Model(&db.AuditLog{}).Where("action = ?", "batch_command").Count(&batchRows)
	if batchRows != 1 {
		t.Fatalf("batch_command rows = %d, want 1", batchRows)
	}
}

// TestBatchCommandReportsPerAgentFailureReasons proves the response now names
// each skipped agent and why: a task type unsupported by one agent does not
// silence the other, and the failed entry carries a specific reason rather
// than a bare count.
func TestBatchCommandReportsPerAgentFailureReasons(t *testing.T) {
	s, _ := batchTestServer(t)
	if err := s.db.Create(&db.Implant{ID: "capable", TaskTypes: "shell"}).Error; err != nil {
		t.Fatalf("seed capable agent: %v", err)
	}
	if err := s.db.Create(&db.Implant{ID: "shell-less", TaskTypes: "ls"}).Error; err != nil {
		t.Fatalf("seed limited agent: %v", err)
	}
	w := postBatch(t, s, "alice", map[string]interface{}{
		"agent_ids": []string{"capable", "shell-less"},
		"task_type": "shell",
		"command":   "whoami",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d; body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Data struct {
			TasksCreated int `json:"tasks_created"`
			Failed       int `json:"failed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, w.Body.String())
	}
	if resp.Data.TasksCreated != 1 || resp.Data.Failed != 1 {
		t.Fatalf("tasks_created=%d failed=%d, want 1/1 (body=%s)", resp.Data.TasksCreated, resp.Data.Failed, w.Body.String())
	}
	failures := batchResponseFailures(t, w.Body.Bytes())
	if len(failures) != 1 || failures[0].AgentID != "shell-less" {
		t.Fatalf("failures = %+v, want one for shell-less", failures)
	}
	if !strings.Contains(failures[0].Reason, "does not support task type shell") {
		t.Fatalf("failure reason = %q, want the unsupported-task-type message", failures[0].Reason)
	}
}

// TestBatchCommandRejectsMissingAgentWithReason proves an unknown or
// out-of-scope agent is reported individually with a reason rather than
// counted silently in an arithmetic remainder.
func TestBatchCommandRejectsMissingAgentWithReason(t *testing.T) {
	s, _ := batchTestServer(t)
	seedImplantForBatch(t, s, "batch-agent")

	w := postBatch(t, s, "alice", map[string]interface{}{
		"agent_ids": []string{"batch-agent", "ghost-agent"},
		"task_type": "shell",
		"command":   "whoami",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d; body=%s", w.Code, w.Body.String())
	}
	failures := batchResponseFailures(t, w.Body.Bytes())
	if len(failures) != 1 || failures[0].AgentID != "ghost-agent" {
		t.Fatalf("failures = %+v, want one for ghost-agent", failures)
	}
	if !strings.Contains(failures[0].Reason, "not found") {
		t.Fatalf("missing-agent reason = %q", failures[0].Reason)
	}
}

// TestBatchValidationReasonSanitizesInternalErrors proves the reason helper
// passes operator-facing validation/policy messages through, strips internal
// database details to the generic wording, and caps the length.
func TestBatchValidationReasonSanitizesInternalErrors(t *testing.T) {
	if got := batchValidationReason(fmt.Errorf("UNIQUE constraint failed: tasks.id")); strings.Contains(got, "UNIQUE") || strings.Contains(got, "tasks.id") {
		t.Fatalf("internal error leaked into failure reason: %q", got)
	}
	if got := batchValidationReason(&taskRequestError{msg: "unknown task type: bogus"}); got != "unknown task type: bogus" {
		t.Fatalf("operator-facing reason mangled: %q", got)
	}
	if got := batchValidationReason(fmt.Errorf("RoE: target 10.0.0.5 is outside the allowed CIDRs")); !strings.HasPrefix(got, "RoE: ") {
		t.Fatalf("RoE reason mangled: %q", got)
	}
	long := batchValidationReason(fmt.Errorf("RoE: %s", strings.Repeat("x", 500)))
	if len(long) > maxBatchFailureReason+len("...") {
		t.Fatalf("reason length %d exceeds cap %d", len(long), maxBatchFailureReason)
	}
	if got := batchValidationReason(nil); got != "" {
		t.Fatalf("nil error reason = %q, want empty", got)
	}
}

// TestBulkResultHistoryCarriesDetails proves the in-memory history row keeps
// the operator attribution the response carries.
func TestBulkResultHistoryCarriesDetails(t *testing.T) {
	s, _ := batchTestServer(t)
	seedImplantForBatch(t, s, "batch-agent")

	w := postBatch(t, s, "alice", map[string]interface{}{
		"agent_ids": []string{"batch-agent"},
		"task_type": "shell",
		"command":   "whoami",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("batch status %d; body=%s", w.Code, w.Body.String())
	}
	s.bulkHistoryMu.Lock()
	hist := append([]BulkResult(nil), s.bulkHistory...)
	s.bulkHistoryMu.Unlock()
	if len(hist) != 1 {
		t.Fatalf("bulk history len = %d, want 1", len(hist))
	}
	if hist[0].Created != 1 || hist[0].Operator != "alice" || hist[0].Timestamp.IsZero() {
		t.Fatalf("bulk history row = %+v", hist[0])
	}
}

// TestBatchCommandRequiresOperator guards the authorization gate: a plain
// user (no operator permission) cannot dispatch bulk commands.
func TestBatchCommandRequiresOperator(t *testing.T) {
	s, _ := batchTestServer(t)
	raw := `{"agent_ids":["a"],"task_type":"shell","command":"whoami"}`
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/agents/batch", strings.NewReader(raw))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_role", db.RoleUser)
	s.handleBatchCommand(c)
	if w.Code == http.StatusOK {
		t.Fatalf("non-operator batch unexpectedly succeeded: %s", w.Body.String())
	}
}

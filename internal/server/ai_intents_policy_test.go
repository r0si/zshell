package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

func intentCtx(id string, uid uint, role string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/ai/intents/x/approve", nil)
	c.Set("user", "ai-user")
	c.Set("user_role", role)
	c.Set("user_id", uid)
	c.Params = gin.Params{{Key: "id", Value: id}}
	return c, w
}

func seedAIIntent(t *testing.T, s *Server, tenant uint, status, tool, args, requiredPerm string) db.AIExecutionIntent {
	t.Helper()
	intent := db.AIExecutionIntent{
		ID: uuid.NewString(), TenantID: tenant, OwnerID: 1, Owner: "ai-user",
		SessionID: 1, RunID: "run-1",
		ToolName: tool, Arguments: args, RequiredPerm: requiredPerm,
		Status: status, Risk: "high", CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := s.db.Create(&intent).Error; err != nil {
		t.Fatalf("seed intent: %v", err)
	}
	return intent
}

// TestAIIntentApproveTenantAndPermissionGates pins the two gates on the
// approval path: an intent from another tenant is invisible, and a required
// permission the caller lacks is refused.
func TestAIIntentApproveTenantAndPermissionGates(t *testing.T) {
	s := setupToolExecServer(t)
	if err := s.db.AutoMigrate(&db.AIChatSession{}, &db.AIChatMessage{}); err != nil {
		t.Fatal(err)
	}
	// The AI principal is resolved from the user row, so seed real users.
	me := seedAIUser(t, s, "ai-user", 1)

	foreign := seedAIIntent(t, s, 2, "pending", "list_agents", `{}`, "")
	needsOps := seedAIIntent(t, s, 1, "pending", "execute_command", `{"agent_id":"a-win","command":"whoami"}`, db.PermAgentsWrite)

	// Another tenant's intent: 404, and it stays pending.
	c, w := intentCtx(foreign.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentApprove(c)
	if w.Code != http.StatusNotFound {
		t.Fatalf("foreign intent = %d %s", w.Code, w.Body.String())
	}
	var reloaded db.AIExecutionIntent
	if err := s.db.Where("id = ?", foreign.ID).First(&reloaded).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Status != "pending" {
		t.Fatalf("foreign intent status = %q, want it untouched", reloaded.Status)
	}

	// Already decided intents are a conflict, not a re-execution.
	decided := seedAIIntent(t, s, 1, "executed", "list_agents", `{}`, "")
	c, w = intentCtx(decided.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentApprove(c)
	if w.Code != http.StatusConflict {
		t.Fatalf("decided intent = %d %s", w.Code, w.Body.String())
	}

	// A required permission the caller does not hold is refused. The seeded
	// admin role holds agents.write, so drop the role to a plain user whose
	// custom permission set is empty.
	if err := s.db.Model(&db.User{}).Where("id = ?", me.ID).Update("role", "guest").Error; err != nil {
		t.Fatal(err)
	}
	c, w = intentCtx(needsOps.ID, me.ID, "guest")
	s.handleAIIntentApprove(c)
	if w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
		t.Fatalf("permission gate = %d %s", w.Code, w.Body.String())
	}
	reloaded = db.AIExecutionIntent{}
	if err := s.db.Where("id = ?", needsOps.ID).First(&reloaded).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Status != "pending" {
		t.Fatalf("permission-denied intent status = %q", reloaded.Status)
	}
}

// TestAIIntentRejectMarksRejected covers the reject path and its state guard.
func TestAIIntentRejectMarksRejected(t *testing.T) {
	s := setupToolExecServer(t)
	me := seedAIUser(t, s, "ai-user", 1)
	// Reject carries no tools.permission requirement of its own.
	intent := seedAIIntent(t, s, 1, "pending", "list_agents", `{}`, "")

	c, w := intentCtx(intent.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentReject(c)
	if w.Code != http.StatusOK {
		t.Fatalf("reject = %d %s", w.Code, w.Body.String())
	}
	var reloaded db.AIExecutionIntent
	if err := s.db.Where("id = ?", intent.ID).First(&reloaded).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Status == "pending" || reloaded.Status == "executing" {
		t.Fatalf("rejected intent status = %q", reloaded.Status)
	}
	if reloaded.DecidedBy != "ai-user" {
		t.Fatalf("decided_by = %q", reloaded.DecidedBy)
	}

	// Re-rejecting a decided intent is a conflict.
	c, w = intentCtx(intent.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentReject(c)
	if w.Code != http.StatusConflict {
		t.Fatalf("second reject = %d %s", w.Code, w.Body.String())
	}
}

// TestAIIntentsListScopesToTenant covers the pending list.
func TestAIIntentsListScopesToTenant(t *testing.T) {
	s := setupToolExecServer(t)
	me := seedAIUser(t, s, "ai-user", 1)
	mine := seedAIIntent(t, s, 1, "pending", "list_agents", `{}`, "")
	seedAIIntent(t, s, 2, "pending", "list_agents", `{}`, "")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/ai/intents", nil)
	c.Set("user", "ai-user")
	c.Set("user_role", db.RoleAdmin)
	c.Set("user_id", me.ID)
	s.handleAIIntentsList(c)
	if w.Code != http.StatusOK {
		t.Fatalf("list = %d %s", w.Code, w.Body.String())
	}
	var intents []db.AIExecutionIntent
	unmarshalData(t, w.Body.Bytes(), &intents)
	if len(intents) != 1 || intents[0].ID != mine.ID {
		t.Fatalf("intents = %+v, want only the caller's tenant", intents)
	}
}

func TestAIIntentApproveQueuesNonSensitiveTaskWhenAllowExecuteFalse(t *testing.T) {
	s := setupToolExecServer(t)
	if err := s.db.AutoMigrate(&db.AIChatSession{}, &db.AIChatMessage{}); err != nil {
		t.Fatal(err)
	}
	s.cfg.AI.AllowExecute = false
	s.cfg.Security.RequireApproval = false
	me := seedAIUser(t, s, "ai-user", 1)
	if err := s.db.Create(&db.Implant{ID: "a-win", TenantID: 1, Hostname: "WIN-01", Status: "online"}).Error; err != nil {
		t.Fatal(err)
	}
	intent := seedAIIntent(t, s, 1, "pending", "execute_command", `{"agent_id":"a-win","command":"whoami","wait_for_result":false}`, db.PermTasksWrite)

	c, w := intentCtx(intent.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentApprove(c)
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		ToolName  string `json:"tool_name"`
		SessionID uint   `json:"session_id"`
		TaskID    uint   `json:"task_id"`
	}
	unmarshalData(t, w.Body.Bytes(), &resp)
	if resp.Status != "executed" || resp.ToolName != "execute_command" || resp.SessionID != 1 || resp.TaskID == 0 {
		t.Fatalf("unexpected approve response: %+v (%s)", resp, w.Body.String())
	}

	var task db.Task
	if err := s.db.First(&task, resp.TaskID).Error; err != nil {
		t.Fatalf("queued task missing: %v", err)
	}
	if task.Status != "pending" {
		t.Fatalf("approved non-sensitive task status = %q, want pending", task.Status)
	}

	var msgs []db.AIChatMessage
	if err := s.db.Where("session_id = ? AND role = ?", 1, "tool").Find(&msgs).Error; err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].ToolName != "execute_command" || !strings.Contains(msgs[0].Content, `"status":"executed"`) {
		t.Fatalf("expected persisted tool message, got %+v", msgs)
	}
}

func TestAIIntentApproveStillEnforcesSensitiveAndTwoManRule(t *testing.T) {
	s := setupToolExecServer(t)
	if err := s.db.AutoMigrate(&db.AIChatSession{}, &db.AIChatMessage{}); err != nil {
		t.Fatal(err)
	}
	s.cfg.AI.AllowExecute = false
	me := seedAIUser(t, s, "ai-user", 1)
	if err := s.db.Create(&db.Implant{ID: "a-guard", TenantID: 1, Hostname: "WIN-GUARD", Status: "online"}).Error; err != nil {
		t.Fatal(err)
	}

	// 1. Sensitive command stays pending_approval even after AI intent approval.
	sens := seedAIIntent(t, s, 1, "pending", "execute_command", `{"agent_id":"a-guard","command":"mimikatz sekurlsa logonpasswords","wait_for_result":false}`, db.PermTasksWrite)
	c, w := intentCtx(sens.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentApprove(c)
	if w.Code != http.StatusOK {
		t.Fatalf("approve sensitive = %d %s", w.Code, w.Body.String())
	}
	var sensTask db.Task
	if err := s.db.Where("agent_id = ?", "a-guard").Order("id DESC").First(&sensTask).Error; err != nil {
		t.Fatal(err)
	}
	if sensTask.Status != TaskStatusPendingApproval {
		t.Fatalf("sensitive command bypassed approval gate: status=%q", sensTask.Status)
	}

	// 2. Server-wide RequireApproval two-man rule still wins over ApprovedIntent
	// for approval-flagged task types (e.g. wallet_collect in dangerousTaskTypes).
	s.cfg.Security.RequireApproval = true
	twoMan := seedAIIntent(t, s, 1, "pending", "queue_collection", `{"agent_id":"a-guard","action":"wallet_collect"}`, db.PermTasksWrite)
	c, w = intentCtx(twoMan.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentApprove(c)
	if w.Code != http.StatusOK {
		t.Fatalf("approve under two-man rule = %d %s", w.Code, w.Body.String())
	}
	var gatedTask db.Task
	if err := s.db.Where("agent_id = ?", "a-guard").Order("id DESC").First(&gatedTask).Error; err != nil {
		t.Fatal(err)
	}
	if gatedTask.Status != TaskStatusPendingApproval {
		t.Fatalf("two-man RequireApproval bypassed: status=%q", gatedTask.Status)
	}
}

func TestAIIntentRejectPersistsToolMessageAndInjectsContext(t *testing.T) {
	s := setupToolExecServer(t)
	if err := s.db.AutoMigrate(&db.AIChatSession{}, &db.AIChatMessage{}); err != nil {
		t.Fatal(err)
	}
	me := seedAIUser(t, s, "ai-user", 1)
	intent := seedAIIntent(t, s, 1, "pending", "execute_command", `{"agent_id":"a-win","command":"whoami"}`, "")
	intent.OwnerID = me.ID
	if err := s.db.Save(&intent).Error; err != nil {
		t.Fatal(err)
	}

	c, w := intentCtx(intent.ID, me.ID, db.RoleAdmin)
	s.handleAIIntentReject(c)
	if w.Code != http.StatusOK {
		t.Fatalf("reject = %d %s", w.Code, w.Body.String())
	}

	var msgs []db.AIChatMessage
	if err := s.db.Where("session_id = ? AND role = ?", 1, "tool").Find(&msgs).Error; err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || !strings.Contains(msgs[0].Content, `"status":"rejected"`) {
		t.Fatalf("expected persisted rejection tool message, got %+v", msgs)
	}

	owner := aiPrincipal{UserID: me.ID, Username: "ai-user", TenantID: 1, Role: db.RoleAdmin}
	snap := s.buildRecentIntentsSnapshotFor(owner, 1)
	if !strings.Contains(snap, "[rejected] execute_command") {
		t.Fatalf("expected rejected intent in session prompt context, got:\n%s", snap)
	}
	// Cross-tenant isolation: another tenant/owner must see empty string.
	other := aiPrincipal{UserID: me.ID, Username: "other", TenantID: 2, Role: db.RoleAdmin}
	if leaked := s.buildRecentIntentsSnapshotFor(other, 1); leaked != "" {
		t.Fatalf("cross-tenant intent context leaked: %q", leaked)
	}
}

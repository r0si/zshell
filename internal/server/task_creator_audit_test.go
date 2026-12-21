package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/r0si/zshell/internal/db"
)

// TestIssueAgentTaskAttributesCreatorAndAuditsOnce pins the shared creation
// path: handlers that never call dispatchTask (toolkit quick actions, lateral
// execute, reruns, kill, ...) must still persist the authenticated operator as
// CreatedBy and leave exactly one task_create audit row.
func TestIssueAgentTaskAttributesCreatorAndAuditsOnce(t *testing.T) {
	s := mustTenantServer(t)
	seedTenantAgent(t, s, "attr-agent", 1)

	c, _ := tenantScopedAdminContext(s, t, "attr-op", 1)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)

	task := s.issueAgentTask(c, "attr-agent", TaskSpec{Type: "shell", Command: "whoami", Shell: "cmd.exe"})
	if task == nil {
		t.Fatal("issueAgentTask refused a valid task")
	}
	if task.CreatedBy != "attr-op" {
		t.Fatalf("in-memory CreatedBy = %q, want attr-op", task.CreatedBy)
	}

	var stored db.Task
	if err := s.db.First(&stored, task.ID).Error; err != nil {
		t.Fatalf("reload task: %v", err)
	}
	if stored.CreatedBy != "attr-op" {
		t.Fatalf("stored CreatedBy = %q, want attr-op", stored.CreatedBy)
	}

	countTaskCreateAudits := func() int64 {
		var n int64
		if err := s.db.Model(&db.AuditLog{}).
			Where("action = ? AND agent_id = ?", "task_create", "attr-agent").Count(&n).Error; err != nil {
			t.Fatalf("count audits: %v", err)
		}
		return n
	}
	if got := countTaskCreateAudits(); got != 1 {
		t.Fatalf("task_create audits after issueAgentTask = %d, want 1", got)
	}
	var row db.AuditLog
	if err := s.db.Where("action = ? AND agent_id = ?", "task_create", "attr-agent").First(&row).Error; err != nil {
		t.Fatalf("load audit row: %v", err)
	}
	if row.User != "attr-op" || !strings.Contains(row.Details, "created_by=attr-op") {
		t.Fatalf("audit attribution = user %q details %q, want attr-op", row.User, row.Details)
	}

	// dispatchTask is still called by older paths; it must not add a second row,
	// and it must not change the creator already stamped at creation.
	s.dispatchTask(c, task, "whoami", "whoami")
	if got := countTaskCreateAudits(); got != 1 {
		t.Fatalf("task_create audits after dispatchTask = %d, want 1", got)
	}
	if task.CreatedBy != "attr-op" {
		t.Fatalf("creator changed by dispatchTask: %q", task.CreatedBy)
	}
}

// TestDangerousTaskCreatorCannotSelfApprove proves the two-man rule now holds
// for tasks created through issueAgentTask: CreatedBy is stamped before the
// pending_approval row escapes to the caller, so the creator is refused and a
// second operator can approve it.
func TestDangerousTaskCreatorCannotSelfApprove(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Security.RequireApproval = true
	seedTenantAgent(t, s, "two-man-agent", 1)

	creator, _ := tenantScopedAdminContext(s, t, "creator-op", 1)
	creator.Request = httptest.NewRequest(http.MethodPost, "/", nil)

	task := s.issueAgentTask(creator, "two-man-agent", TaskSpec{Type: "kill", Command: "exit"})
	if task == nil {
		t.Fatal("issueAgentTask refused a valid kill task")
	}
	if task.Status != TaskStatusPendingApproval {
		t.Fatalf("kill task status = %q, want pending_approval", task.Status)
	}
	if task.CreatedBy != "creator-op" {
		t.Fatalf("kill task CreatedBy = %q, want creator-op", task.CreatedBy)
	}

	approveAs := func(user string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		c.Set("user", user)
		c.Set("user_role", db.RoleAdmin)
		c.Params = gin.Params{{Key: "taskId", Value: strconv.FormatUint(uint64(task.ID), 10)}}
		s.handleApproveTask(c)
		return w.Code
	}

	if code := approveAs("creator-op"); code != http.StatusForbidden {
		t.Fatalf("creator self-approval status = %d, want 403", code)
	}

	if code := approveAs("approver-op"); code != http.StatusOK {
		t.Fatalf("second operator approval status = %d, want 200", code)
	}
	var stored db.Task
	if err := s.db.First(&stored, task.ID).Error; err != nil {
		t.Fatalf("reload approved task: %v", err)
	}
	if stored.Status != "pending" || stored.ApprovedBy != "approver-op" {
		t.Fatalf("approved task = status %q approved_by %q", stored.Status, stored.ApprovedBy)
	}

	var audits int64
	if err := s.db.Model(&db.AuditLog{}).
		Where("action = ? AND agent_id = ?", "task_create", "two-man-agent").Count(&audits).Error; err != nil {
		t.Fatalf("count audits: %v", err)
	}
	if audits != 1 {
		t.Fatalf("task_create audits = %d, want 1", audits)
	}
}

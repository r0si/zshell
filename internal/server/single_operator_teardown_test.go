package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
)

// The desktop single-operator console (-local-loopback-noauth) has no login
// and attributes every request to the same local operator row, so a second
// operator cannot exist. Keeping the two-man gate there left kill/uninstall
// tasks stranded in pending_approval until their window expired.
func TestLocalSingleOperatorQueuesDangerousTasksWithoutApproval(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = &config.Config{}
	s.cfg.Security.RequireApproval = true
	s.noAccountAuth = true
	seedAgent(t, s, "local-op-agent")
	agent := db.Implant{ID: "local-op-agent"}

	for _, tt := range []struct{ taskType, command string }{
		{"kill", "exit"},
		{"uninstall", ""},
	} {
		task, err := s.createTask(agent.ID, tt.taskType, tt.command, "", "", "", 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt.taskType, err)
		}
		if task.Status != "pending" {
			t.Fatalf("local mode %s status = %q, want pending (no second operator exists)", tt.taskType, task.Status)
		}
		preflight := s.evaluatePreflight(agent, tt.taskType, tt.command, "", "", "", "", time.Now())
		if preflight.RequiresApproval {
			t.Fatalf("local mode preflight %s still requires a second operator", tt.taskType)
		}
		var approvalCheck *preflightCheck
		for i := range preflight.Checks {
			if preflight.Checks[i].Name == "approval" {
				approvalCheck = &preflight.Checks[i]
			}
		}
		if approvalCheck == nil || !approvalCheck.OK || approvalCheck.Outcome != "pass" {
			t.Fatalf("local mode preflight %s approval check = %+v", tt.taskType, approvalCheck)
		}
	}
}

// The waiver is scoped to local no-account mode: a normal headless server
// with a logged-in operator keeps the configured two-man rule.
func TestRemoteOperatorStillGetsTwoManApprovalGate(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = &config.Config{}
	s.cfg.Security.RequireApproval = true
	s.noAccountAuth = false
	seedAgent(t, s, "remote-op-agent")
	agent := db.Implant{ID: "remote-op-agent"}

	task, err := s.createTask(agent.ID, "uninstall", "", "", "", "", 0, 0)
	if err != nil {
		t.Fatalf("createTask: %v", err)
	}
	if task.Status != TaskStatusPendingApproval {
		t.Fatalf("headless mode uninstall status = %q, want pending_approval", task.Status)
	}
	preflight := s.evaluatePreflight(agent, "uninstall", "", "", "", "", "", time.Now())
	if !preflight.RequiresApproval {
		t.Fatal("headless mode preflight no longer reports the two-man requirement")
	}
	if claimed := s.fetchPendingTasks(agent.ID); len(claimed) != 0 {
		t.Fatalf("pending_approval task must not be claimable, got %d", len(claimed))
	}
}

// Kill responses used to claim "Kill command sent. Agent will exit on next
// beacon." even when the task only entered pending_approval. The status is
// now part of the response so the desktop console can report it honestly.
func TestKillAgentReportsApprovalStateHonestly(t *testing.T) {
	s := mustTenantServer(t)
	seedMissingAPIAdmin(t, s)
	seedTenantAgent(t, s, "kill-me", 1)
	s.cfg.Security.RequireApproval = true

	type killResp struct {
		TaskID  uint   `json:"task_id"`
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	kill := func() killResp {
		c, w := missingAPICtx(http.MethodPost, "/api/agents/kill-me/kill", "",
			gin.Params{{Key: "id", Value: "kill-me"}})
		s.handleKillAgent(c)
		if w.Code != http.StatusOK {
			t.Fatalf("kill status = %d body=%s", w.Code, w.Body.String())
		}
		var out struct {
			Data killResp `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode kill response: %v body=%s", err, w.Body.String())
		}
		return out.Data
	}

	// Headless two-man mode: report pending_approval and keep the task dormant.
	first := kill()
	if first.Status != TaskStatusPendingApproval {
		t.Fatalf("response status = %q, want pending_approval", first.Status)
	}
	if first.Message == "Kill command sent. Agent will exit on next beacon." {
		t.Fatal("pending kill was reported as already sent to the agent")
	}
	var stored db.Task
	if err := s.db.First(&stored, first.TaskID).Error; err != nil {
		t.Fatalf("reload kill task: %v", err)
	}
	if stored.Status != TaskStatusPendingApproval {
		t.Fatalf("stored kill status = %q, want pending_approval", stored.Status)
	}
	if stored.CreatedBy != "admin" {
		t.Fatalf("kill task creator = %q, want admin (so the creator cannot self-approve)", stored.CreatedBy)
	}

	// Local single-operator desktop mode: the kill task is immediately pending.
	s.noAccountAuth = true
	second := kill()
	if second.Status != "pending" {
		t.Fatalf("local-mode response status = %q, want pending", second.Status)
	}
	if second.Message == "Kill command is waiting for a second operator's approval." {
		t.Fatal("local-mode pending kill was reported as waiting for approval")
	}
	var localStored db.Task
	if err := s.db.First(&localStored, second.TaskID).Error; err != nil {
		t.Fatalf("reload local kill task: %v", err)
	}
	if localStored.Status != "pending" {
		t.Fatalf("local-mode stored kill status = %q, want pending", localStored.Status)
	}
}

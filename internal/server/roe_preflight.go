package server

// roe_preflight.go — read-only task preflight ("dry run").
//
// createTask enforces a chain of gates before a task is persisted: argument
// validation, RoE target checks, adaptive OPSEC, agent capability, the fleet
// kill-switch, engagement windows and deadlines, and two-man approval. When
// one of them blocks a task the operator previously learned only after the
// failure (and only the first failure). Preflight runs the same checks against
// an agent and a proposed task, with NO side effects:
//
//   - no task row, no audit row, no pending-counter increment, no broadcast
//   - the response lists every check in execution order with pass/fail and a
//     machine-readable rule id, plus the extracted RoE targets and whether
//     the task would need a second operator to approve it.

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

// preflightCheck is one gate result. Name is stable snake_case; Rule refines
// the failure reason when the check has sub-cases (RoE, adaptive OPSEC).
type preflightCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Outcome string `json:"outcome"` // pass, blocked, skipped, pending_approval
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message,omitempty"`
}

// handlePreflightTask evaluates a proposed task without dispatching it.
func (s *Server) handlePreflightTask(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	var req struct {
		AgentID        string `json:"agent_id"`
		TaskType       string `json:"task_type"`
		Type           string `json:"type"`
		Command        string `json:"command"`
		Shell          string `json:"shell"`
		Path           string `json:"path"`
		Data           string `json:"data"`
		ExpectedSHA256 string `json:"expected_sha256"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	agentID := strings.TrimSpace(req.AgentID)
	taskType := strings.TrimSpace(req.TaskType)
	if taskType == "" {
		taskType = strings.TrimSpace(req.Type)
	}
	if agentID == "" || taskType == "" {
		respondError(c, http.StatusBadRequest, "agent_id and task_type are required")
		return
	}
	agent, ok := s.getAgentOrFail(c, agentID)
	if !ok {
		return
	}
	result := s.evaluatePreflight(agent, taskType, req.Command, req.Shell, req.Path, req.Data, req.ExpectedSHA256, time.Now())
	respond(c, result)
}

// evaluatePreflight is the side-effect-free mirror of createTask's gate order.
// It must never write to the database, audit chain, websocket bus or pending
// counters: it is called on every preview and on operator UI hover/pre-check.
func (s *Server) evaluatePreflight(agent db.Implant, taskType, command, shell, path, data, expectedSHA string, now time.Time) preflightResult {
	res := preflightResult{
		AgentID:      agent.ID,
		TaskType:     taskType,
		EvaluatedAt:  now.UTC().Format(time.RFC3339),
		Dispatchable: true,
	}
	add := func(check preflightCheck) {
		res.Checks = append(res.Checks, check)
		if !check.OK {
			if res.Dispatchable {
				res.Dispatchable = false
				res.BlockedBy = check.Name
				if check.Message != "" {
					res.BlockedBy = check.Name + ": " + check.Message
				}
			}
		}
	}

	// 1. Argument validation (known type, required parameters, command length).
	if err := validateTaskArguments(taskType, command, shell, path, data, expectedSHA); err != nil {
		add(preflightCheck{Name: "arguments", Outcome: "blocked", Message: err.Error()})
	} else {
		add(preflightCheck{Name: "arguments", OK: true, Outcome: "pass"})
	}

	info, hasInfo := getTaskTypeInfo(taskType)

	// 2. Rules of Engagement: full structured verdict, all violations.
	roe := evaluateRoE(s.roeConfig(), agent, taskType, command, data, path)
	res.Roe = roe
	if len(roe.Violations) > 0 {
		add(preflightCheck{Name: "roe", Outcome: "blocked", Rule: roe.RuleID, Message: roe.Message})
	} else if !roe.Enabled {
		add(preflightCheck{Name: "roe", OK: true, Outcome: "skipped", Message: "RoE gate is disabled in server config"})
	} else if roe.Always {
		add(preflightCheck{Name: "roe", OK: true, Outcome: "skipped", Message: "task type is always allowed under RoE"})
	} else {
		add(preflightCheck{Name: "roe", OK: true, Outcome: "pass"})
	}

	// 3. Transport-specific server config.
	if taskType == "lportfwd_start" && !s.lportFwdAllowed() {
		add(preflightCheck{Name: "server_policy", Outcome: "blocked", Rule: "lportfwd_disabled", Message: "lportfwd is disabled by server configuration (server.lportfwd_enabled)"})
	} else {
		add(preflightCheck{Name: "server_policy", OK: true, Outcome: "pass"})
	}

	// 4. Adaptive OPSEC (critical-threat host blocks high-risk actions).
	if s.opsecAdaptive != nil && s.opsecAdaptive.ShouldBlockAction(agent.ID, taskType) {
		add(preflightCheck{Name: "adaptive_opsec", Outcome: "blocked", Rule: "critical_threat_host",
			Message: fmt.Sprintf("blocked by adaptive opsec: %s is not allowed on a critical-threat host", taskType)})
	} else {
		add(preflightCheck{Name: "adaptive_opsec", OK: true, Outcome: "pass"})
	}

	// 5. Agent capability advertisement.
	emergency := emergencyDispatchTask(taskType)
	if emergency {
		add(preflightCheck{Name: "agent_capability", OK: true, Outcome: "skipped", Message: "emergency task types bypass capability and window gates"})
	} else if !agentSupportsTaskType(agent, taskType) {
		add(preflightCheck{Name: "agent_capability", Outcome: "blocked", Rule: "task_type_not_advertised", Message: fmt.Sprintf("agent does not support task type %s", taskType)})
	} else {
		add(preflightCheck{Name: "agent_capability", OK: true, Outcome: "pass"})
	}

	// 6. Fleet kill-switch.
	armed, _ := s.killSwitchState()
	if armed && !emergency {
		add(preflightCheck{Name: "kill_switch", Outcome: "blocked", Rule: "fleet_kill_switch_armed", Message: "fleet kill-switch is armed; only abort, kill and uninstall tasks may be dispatched"})
	} else {
		add(preflightCheck{Name: "kill_switch", OK: true, Outcome: "pass"})
	}

	// 7. Engagement window and implant deadline. Emergency types return before
	// this gate in createTask, so they skip it here too (but a lookup error for
	// a non-emergency task is a blocking failure, matching dispatch).
	if emergency {
		add(preflightCheck{Name: "engagement_window", OK: true, Outcome: "skipped", Message: "emergency task types bypass the engagement window"})
	} else {
		engagement, err := s.dispatchEngagementOn(agent, s.db)
		switch {
		case err != nil:
			add(preflightCheck{Name: "engagement_window", Outcome: "blocked", Rule: "engagement_lookup_failed", Message: sanitizeError(err, "engagement lookup")})
		case s.engagementNotStarted(agent, engagement, now):
			add(preflightCheck{Name: "engagement_window", Outcome: "blocked", Rule: "engagement_not_started",
				Message: fmt.Sprintf("agent not in scope yet: the engagement for this implant starts at %s", engagement.StartsAt.UTC().Format(time.RFC3339))})
		default:
			if deadline := effectiveDeadlineFor(agent, engagement); deadline != nil && now.After(*deadline) {
				add(preflightCheck{Name: "engagement_window", Outcome: "blocked", Rule: "agent_expired",
					Message: fmt.Sprintf("agent expired: the engagement deadline for this implant passed at %s", deadline.UTC().Format(time.RFC3339))})
			} else if deadline != nil {
				add(preflightCheck{Name: "engagement_window", OK: true, Outcome: "pass", Message: "authorized until " + deadline.UTC().Format(time.RFC3339)})
			} else {
				add(preflightCheck{Name: "engagement_window", OK: true, Outcome: "pass"})
			}
		}
	}

	// 8. Approval requirements (informational: not a block, but it changes the
	// task's initial status and may require a second operator).
	requireApproval := s.approvalGateEnabled()
	needsApproval := requireApproval && hasInfo && info.RequiresApproval
	if needsApproval {
		res.RequiresApproval = true
		add(preflightCheck{Name: "approval", OK: true, Outcome: "pending_approval",
			Rule: "two_man_rule", Message: "task would wait in pending_approval for a second operator"})
	} else {
		msg := "no second operator required"
		if s.noAccountAuth {
			msg = "local single-operator mode: no second operator is available, so the approval gate is off"
		} else if hasInfo && info.RequiresApproval && !requireApproval {
			msg = "this task type normally requires two-man approval, but security.require_approval is disabled"
		}
		add(preflightCheck{Name: "approval", OK: true, Outcome: "pass", Message: msg})
	}

	// 9. Current per-agent pending backlog against the ceiling (an estimate:
	// createTask uses the in-memory counter, which this read-only preview
	// refuses to mutate or reconcile).
	s.agentPendingTasksMu.Lock()
	pending := s.agentPendingTasks[agent.ID]
	s.agentPendingTasksMu.Unlock()
	if pending >= MaxPendingTasksPerAgent {
		add(preflightCheck{Name: "pending_capacity", Outcome: "blocked", Rule: "agent_task_capacity",
			Message: fmt.Sprintf("agent %s has %d pending tasks (limit %d)", agent.ID, pending, MaxPendingTasksPerAgent)})
	} else {
		add(preflightCheck{Name: "pending_capacity", OK: true, Outcome: "pass", Message: fmt.Sprintf("%d of %d pending slots used", pending, MaxPendingTasksPerAgent)})
	}
	return res
}

// preflightResult is the JSON payload returned by handlePreflightTask.
type preflightResult struct {
	AgentID          string           `json:"agent_id"`
	TaskType         string           `json:"task_type"`
	Dispatchable     bool             `json:"dispatchable"`
	BlockedBy        string           `json:"blocked_by,omitempty"`
	RequiresApproval bool             `json:"requires_approval"`
	EvaluatedAt      string           `json:"evaluated_at"`
	Checks           []preflightCheck `json:"checks"`
	Roe              roeVerdict       `json:"roe"`
}

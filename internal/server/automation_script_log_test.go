package server

import (
	"strings"
	"testing"
)

// TestAutomationScriptFailureIsLogged pins that retired script actions return
// an explicit error rather than silently succeeding, and that malformed
// create_task / set_sleep actions return actionable errors.
func TestAutomationScriptFailureIsLoggedAndReturned(t *testing.T) {
	s := mustTenantServer(t)
	run := func(action RuleAction, evt Event) error {
		t.Helper()
		return s.executeAction(AutomationRule{ID: "test"}, action, evt)
	}

	err := run(RuleAction{Type: ActionRunScript, Params: []byte(`{"code":"throw new Error('boom')"}`)},
		Event{Type: EventImplantCheckin, AgentID: "a-1", TenantID: 1})
	if err == nil || !strings.Contains(err.Error(), "scripting engine is not enabled") {
		t.Fatalf("disabled script action error = %v", err)
	}

	err = run(RuleAction{Type: ActionCreateTask, Params: []byte(`{"type":"shell","command":"whoami"}`)},
		Event{Type: EventImplantCheckin, TenantID: 1})
	if err == nil || !strings.Contains(err.Error(), "create_task") {
		t.Fatalf("targetless create_task error = %v", err)
	}
	err = run(RuleAction{Type: ActionSetSleep, Params: []byte(`{"agent_id":"a-1","interval":0}`)},
		Event{Type: EventImplantCheckin, AgentID: "a-1", TenantID: 1})
	if err == nil || !strings.Contains(err.Error(), "set_sleep") {
		t.Fatalf("invalid set_sleep error = %v", err)
	}
}

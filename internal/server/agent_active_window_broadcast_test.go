package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/db"
)

// activeWindowFrames filters the agent_data_update frames for one agent that
// carry a foreground window title, in delivery order.
func activeWindowFrames(frames []map[string]interface{}, agentID string) []string {
	var titles []string
	for _, f := range frames {
		if f["type"] != "agent_data_update" || f["agent_id"] != agentID {
			continue
		}
		data, _ := f["data"].(map[string]interface{})
		if v, ok := data["active_window"].(string); ok {
			titles = append(titles, v)
		}
	}
	return titles
}

// TestSteadyStateBeaconBroadcastsForegroundWindowOnlyWhenItChanges pins the
// live list contract: a regular check-in that reports a new foreground window
// pushes exactly that column to operators of the same tenant. The rest of a
// steady-state check-in stays quiet, an unchanged title sends nothing, and an
// empty title (no foreground window) still replaces a previously reported one.
func TestSteadyStateBeaconBroadcastsForegroundWindowOnlyWhenItChanges(t *testing.T) {
	s := mustTenantServer(t)
	if s.ctx == nil {
		s.ctx = context.Background()
	}
	if s.agentPendingTasks == nil {
		s.agentPendingTasks = make(map[string]int)
	}
	if err := s.db.Create(&db.Implant{
		ID: "aw-live", TenantID: 1, Hostname: "h", Status: "online",
		ActiveWindow: "Zshell Console 2.7.1", LastSeen: time.Now(),
	}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	client := newBroadcastCapture(t, s, 1)

	checkin := func(title string) {
		t.Helper()
		agent, _ := s.processAgentRegistration(beaconRequest{
			UUID: "aw-live",
			Info: map[string]string{"hostname": "h", "active_window": title},
		}, "127.0.0.1", time.Now())
		if agent.ID != "aw-live" {
			t.Fatalf("check-in was refused: %+v", agent)
		}
	}

	// First report of a new title -> exactly one agent_data_update frame.
	checkin("Quarterly Report - Word")
	if got := activeWindowFrames(drainFrames(client), "aw-live"); len(got) != 1 || got[0] != "Quarterly Report - Word" {
		t.Fatalf("title change frames = %v, want [Quarterly Report - Word]", got)
	}
	var stored db.Implant
	if err := s.db.First(&stored, "id = ?", "aw-live").Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.ActiveWindow != "Quarterly Report - Word" {
		t.Fatalf("stored active_window = %q", stored.ActiveWindow)
	}

	// Same title again -> nothing is broadcast on a steady-state check-in.
	checkin("Quarterly Report - Word")
	if got := activeWindowFrames(drainFrames(client), "aw-live"); len(got) != 0 {
		t.Fatalf("unchanged title still broadcast: %v", got)
	}

	// An empty title (desktop / secure screen) clears the stored column.
	checkin("")
	if got := activeWindowFrames(drainFrames(client), "aw-live"); len(got) != 1 || got[0] != "" {
		t.Fatalf("cleared title frames = %v, want [\"\"]", got)
	}
}

// TestAgentOnlineFrameCarriesForegroundWindow pins that the presence frame
// carries the foreground window too, so a client that only merges presence
// frames does not keep an empty window cell for an already-online agent.
func TestAgentOnlineFrameCarriesForegroundWindow(t *testing.T) {
	s, chans := tenantFanoutServer(t)
	s.broadcastAgentOnline(db.Implant{ID: "ws-a1", Hostname: "HOST", ActiveWindow: "Outlook - Inbox"}, true)

	select {
	case raw := <-chans["t1"]:
		var frame map[string]interface{}
		if err := json.Unmarshal(raw, &frame); err != nil {
			t.Fatalf("decode frame: %v", err)
		}
		if frame["type"] != "agent_online" {
			t.Fatalf("type = %v", frame["type"])
		}
		if frame["active_window"] != "Outlook - Inbox" {
			t.Fatalf("active_window = %v, want Outlook - Inbox", frame["active_window"])
		}
	default:
		t.Fatal("tenant client received no agent_online frame")
	}
	if n := drain(chans["t2"]); n != 0 {
		t.Fatalf("other tenant received %d frames", n)
	}
}

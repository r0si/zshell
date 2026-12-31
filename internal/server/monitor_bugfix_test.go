package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

// TestAgentStatusCountsOnlyTheCallersTenant pins the tenant scope of the fleet
// status counters. Every other fleet query in the monitor package is scoped, and
// this one answered with the GLOBAL totals: a tenant operator saw how many agents
// the other tenants run, and their own dashboard showed counts that could not be
// reconciled with the agent list right below it.
func TestAgentStatusCountsOnlyTheCallersTenant(t *testing.T) {
	s := mustTenantServer(t)
	seedTenantAgent(t, s, "as-mine-1", 1)
	seedTenantAgent(t, s, "as-mine-2", 1)
	seedTenantAgent(t, s, "as-theirs-1", 2)
	seedTenantAgent(t, s, "as-theirs-2", 2)
	seedTenantAgent(t, s, "as-theirs-3", 2)

	c, w := tenantScopedAdminContext(s, t, "as-op", 1)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	s.handleGetAgentStatus(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	var stats struct {
		Total   int64 `json:"total"`
		Online  int64 `json:"online"`
		Stale   int64 `json:"stale"`
		Offline int64 `json:"offline"`
	}
	unmarshalData(t, w.Body.Bytes(), &stats)
	if stats.Total != 2 {
		t.Fatalf("total = %d, want 2 (the caller's own tenant only)", stats.Total)
	}
	if stats.Online+stats.Stale+stats.Offline != stats.Total {
		t.Fatalf("buckets %+v do not add up to total %d", stats, stats.Total)
	}
}

// TestScreenMonitorStopDropsCachedFrame: a stopped stream must release its cached
// full frame. The entry is a whole base64 JPEG per agent and the pre-existing
// reclamation only ran on lazy expiry or the daily sweep, so an operator who
// started and stopped streams across a fleet kept every final frame in memory.
func TestScreenMonitorStopDropsCachedFrame(t *testing.T) {
	gin.SetMode(gin.TestMode)
	database := newContractDB(t)
	srv := newTestFileServer(t, database)
	agent := seedImplant(t, database)

	w, c := newFormContext(http.MethodPost, "/", nil)
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	srv.handleStartScreenMonitor(c)
	assertStatus(t, w, http.StatusOK)

	srv.screenFrameMu.Lock()
	if srv.screenFrames == nil {
		srv.screenFrames = make(map[string]cachedScreenFrame)
	}
	srv.screenFrames[strings.ToLower(agent.ID)] = cachedScreenFrame{
		data: "Zm9v", mime: "image/png", capturedAt: time.Now(),
	}
	srv.screenFrameMu.Unlock()

	w, c = newFormContext(http.MethodPost, "/", nil)
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	srv.handleStopScreenMonitor(c)
	assertStatus(t, w, http.StatusOK)

	if _, ok := srv.latestScreenFrame(agent.ID); ok {
		t.Fatal("a stopped stream kept its cached frame")
	}
}

// TestScreenMonitorErrorDropsCachedFrame: the failure path releases the slot, so
// it has to release the frame too -- otherwise a crashing agent's last picture
// stays in memory until the daily sweep.
func TestScreenMonitorErrorDropsCachedFrame(t *testing.T) {
	s := mustTenantServer(t)
	s.screenMonitorMu.Lock()
	s.ensureScreenMonitorMapsLocked()
	s.screenMonitorImplants["err-agent"] = time.Now()
	s.screenMonitorMu.Unlock()
	s.screenFrameMu.Lock()
	if s.screenFrames == nil {
		s.screenFrames = make(map[string]cachedScreenFrame)
	}
	s.screenFrames["err-agent"] = cachedScreenFrame{data: "Zm9v", mime: "image/png", capturedAt: time.Now()}
	s.screenFrameMu.Unlock()

	s.BroadcastScreenMonitorError("err-agent", "capture failed")

	if s.IsScreenMonitoring("err-agent") {
		t.Fatal("the failed stream still holds its slot")
	}
	if _, ok := s.latestScreenFrame("err-agent"); ok {
		t.Fatal("the failed stream kept its cached frame")
	}
}

// TestReapedStreamsReleaseTheirFrames: the start handler reaps dead streams to
// free slots, and the frames of those dead streams must go with them. The sweep
// therefore reports the keys it dropped; this pins the pairing the handler uses.
func TestReapedStreamsReleaseTheirFrames(t *testing.T) {
	s := mustTenantServer(t)
	seedTenantAgent(t, s, "reap-live", 1)

	s.screenMonitorMu.Lock()
	s.ensureScreenMonitorMapsLocked()
	s.screenMonitorImplants["reap-dead"] = time.Now().Add(-2 * screenMonitorStaleAfter)
	s.screenMonitorMu.Unlock()
	s.screenFrameMu.Lock()
	if s.screenFrames == nil {
		s.screenFrames = make(map[string]cachedScreenFrame)
	}
	s.screenFrames["reap-dead"] = cachedScreenFrame{data: "Zm9v", mime: "image/png", capturedAt: time.Now()}
	s.screenFrameMu.Unlock()

	// Reaping runs inside the start handler, before the slot limit check.
	s.screenMonitorMu.Lock()
	dropped, keys := s.sweepScreenMonitorsLocked(time.Now())
	s.screenMonitorMu.Unlock()
	for _, key := range keys {
		s.dropCachedScreenFrame(key)
	}
	if dropped != 1 {
		t.Fatalf("dropped %d dead streams, want 1", dropped)
	}
	if _, ok := s.latestScreenFrame("reap-dead"); ok {
		t.Fatal("a reaped stream kept its cached frame")
	}
}

// TestResolvedAlertIsTerminal pins the alert lifecycle. Acknowledging a resolved
// alert used to answer 200 with the row still resolved, so the operator saw
// "Resolved" after clicking Acknowledge; and the reverse order silently moved a
// closed incident back into the open queue. Repeating the current state stays a
// successful no-op so a double click is not an error.
func TestResolvedAlertIsTerminal(t *testing.T) {
	s := mustTenantServer(t)
	rule := seedAlertRule(t, s, 1, "offline", "agent_offline", true)
	alert := seedAlert(t, s, 1, rule.ID, "critical", "term-a", "host-a")

	c, w := alertCtxFor(s, t, "al-op", "admin", 1, alert.ID)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	s.handleResolveAlert(c)
	if w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body.String())
	}

	// Acknowledging a resolved alert is refused instead of lying.
	c, w = alertCtxFor(s, t, "al-op", "admin", 1, alert.ID)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	s.handleAcknowledgeAlert(c)
	if w.Code != http.StatusConflict {
		t.Fatalf("acknowledge a resolved alert: status = %d, want 409 (%s)", w.Code, w.Body.String())
	}
	var stored db.Alert
	if err := s.db.First(&stored, "id = ?", alert.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Status != "resolved" {
		t.Fatalf("status = %q, want it to stay resolved", stored.Status)
	}

	// Repeating the current state succeeds quietly.
	c, w = alertCtxFor(s, t, "al-op", "admin", 1, alert.ID)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	s.handleResolveAlert(c)
	if w.Code != http.StatusOK {
		t.Fatalf("resolving twice: status = %d, want 200", w.Code)
	}
}

// TestUpdateAlertRuleIsPartialSafe pins the update contract: the endpoint used to
// bind plain values, so a PUT carrying only a name zeroed the threshold (every
// rule then fires on any value above 0) and set enabled to false (silently
// disarming it). The create path already used pointers for the same reason.
func TestUpdateAlertRuleIsPartialSafe(t *testing.T) {
	s := mustTenantServer(t)
	rule := db.AlertRule{TenantID: 1, Name: "cpu", Type: "cpu_high", Threshold: 85, Enabled: true}
	if err := s.db.Create(&rule).Error; err != nil {
		t.Fatalf("seed rule: %v", err)
	}

	c, w := tenantScopedAdminContext(s, t, "ar-op", 1)
	c.Params = gin.Params{{Key: "id", Value: strconv.FormatUint(uint64(rule.ID), 10)}}
	c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"cpu renamed"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	s.handleUpdateAlertRule(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}

	var stored db.AlertRule
	if err := s.db.First(&stored, "id = ?", rule.ID).Error; err != nil {
		t.Fatalf("reload rule: %v", err)
	}
	if stored.Name != "cpu renamed" {
		t.Fatalf("name = %q, want the requested rename", stored.Name)
	}
	if stored.Threshold != 85 {
		t.Fatalf("threshold = %v, want the untouched 85", stored.Threshold)
	}
	if !stored.Enabled {
		t.Fatal("a partial update disarmed the rule")
	}

	// An explicit threshold/enabled still applies.
	c, w = tenantScopedAdminContext(s, t, "ar-op", 1)
	c.Params = gin.Params{{Key: "id", Value: strconv.FormatUint(uint64(rule.ID), 10)}}
	c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"threshold":95,"enabled":false}`))
	c.Request.Header.Set("Content-Type", "application/json")
	s.handleUpdateAlertRule(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	if err := s.db.First(&stored, "id = ?", rule.ID).Error; err != nil {
		t.Fatalf("reload rule: %v", err)
	}
	if stored.Threshold != 95 || stored.Enabled {
		t.Fatalf("rule = %+v, want threshold 95 and disabled", stored)
	}
}

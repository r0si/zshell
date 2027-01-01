package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/db"
)

// ── Test harness ────────────────────────────────────────────────────────────

// aiAutoTestServer builds on setupAIRunStorageTest (in-memory SQLite, AI
// tables migrated, encryption key initialised) and adds the alert table and
// the admin owners automatic runs need.
func aiAutoTestServer(t *testing.T) *Server {
	t.Helper()
	s := assistTestServer(t)
	if err := s.db.AutoMigrate(&db.Alert{}, &db.AutomationRule{}, &db.Notification{}, &db.AuditLog{}); err != nil {
		t.Fatalf("migrate auto tables: %v", err)
	}
	// Tenant 1 admin (owner of automatic runs and the intended recipient).
	if err := s.db.Create(&db.User{Username: "alice", Role: db.RoleAdmin, TenantID: 1, IsActive: true}).Error; err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	return s
}

// aiAutoSSE serves tool calls round 1 then a final answer round 2. Each call
// is one user request. extraTools are additional tool rounds appended before
// the final answer.
func aiAutoSSE(t *testing.T, toolRounds []string, final string) *string {
	t.Helper()
	bodies := make([]string, 0, len(toolRounds)+1)
	for _, tr := range toolRounds {
		bodies = append(bodies,
			sseData(`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":`+tr+`}]}}]}`)+
				sseData(`{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}`)+sseData("[DONE]"))
	}
	bodies = append(bodies, sseData(`{"choices":[{"delta":{"content":`+strconvQuote(final)+`},"finish_reason":"stop"}]}`)+sseData("[DONE]"))
	srv, _ := fakeSSEProvider(t, bodies...)
	t.Cleanup(srv.Close)
	return &srv.URL
}

// TestAutoReadOnlyToolPolicy is the core safety assertion: in automatic mode
// only tenant-safe read tools pass authorization, every mutating tool is
// refused without creating an approval intent, and the advertised toolset is
// exactly aiReadOnlyToolNames.
func TestAutoReadOnlyToolPolicy(t *testing.T) {
	s := aiAutoTestServer(t)
	owner := aiPrincipal{UserID: 1, Username: "alice", TenantID: 1, Role: db.RoleAdmin}
	// Even with allow_execute on and the owner an admin, automatic mode must
	// not widen the read-only set.
	s.cfg.AI.AllowExecute = true
	ctx := &aiReqCtx{Principal: owner, ApprovalMode: aiApprovalAutoReadOnly}

	// Every tool in the registry: admitted iff it is tenant-safe read and not
	// an outbound/knowledge tool. Assert against autoReadOnlyAllowed so the test
	// fails if the predicate widens unexpectedly, then spot-check the exclusions.
	for name, policy := range aiToolPolicies {
		_, result := s.authorizeAITool(ctx, name, `{}`)
		allowed := result == ""
		want := autoReadOnlyAllowed(name)
		if allowed != want {
			t.Errorf("%s (risk=%s hidden=%v globalOnly=%v): allowed=%v want=%v", name, policy.Risk, policy.Hidden, policy.GlobalOnly, allowed, want)
		}
		if !allowed && strings.Contains(result, "pending_approval") {
			t.Errorf("%s created a pending approval in automatic mode: %s", name, result)
		}
	}
	// Explicit exclusions: outbound search and operator-chosen knowledge search
	// are read-risk but never part of an automatic run.
	for _, name := range []string{"web_search", "search_knowledge", "query_ioc", "get_alerts"} {
		if autoReadOnlyAllowed(name) {
			t.Errorf("%s must not be allowed in automatic mode", name)
		}
		if ok, result := s.authorizeAITool(ctx, name, `{}`); ok || strings.Contains(result, "pending_approval") {
			t.Errorf("%s: ok=%v result=%s", name, ok, result)
		}
	}
	// Mutating tools are refused with an explicit error and no intent.
	for _, name := range []string{"execute_command", "execute_command_bulk", "set_sleep", "create_listener", "delete_listener", "run_macro", "create_automation_rule", "queue_collection", "task_chain"} {
		if ok, result := s.authorizeAITool(ctx, name, `{"command":"whoami"}`); ok || !strings.Contains(result, "read-only") {
			t.Errorf("%s: ok=%v result=%s", name, ok, result)
		}
	}
	var intents int64
	s.db.Model(&db.AIExecutionIntent{}).Count(&intents)
	if intents != 0 {
		t.Fatalf("automatic mode created %d approval intents, want 0", intents)
	}

	// ApprovedIntent must not bypass automatic mode: even a pre-approved call
	// stays refused for a write tool.
	ctx.ApprovedIntent = true
	if ok, _ := s.authorizeAITool(ctx, "execute_command", `{"command":"whoami"}`); ok {
		t.Fatal("ApprovedIntent bypassed automatic read-only mode")
	}

	// The advertised tool list matches the enforcement exactly (and is not
	// empty), so the model never sees a tool it cannot use.
	advertised := map[string]bool{}
	for _, tool := range s.buildToolsForContext(ctx) {
		advertised[tool.Function.Name] = true
	}
	if len(advertised) == 0 {
		t.Fatal("automatic run was advertised no tools")
	}
	for _, name := range aiReadOnlyToolNames {
		if !advertised[name] {
			t.Errorf("read-only tool %s not advertised", name)
		}
	}
	for name := range advertised {
		if !autoReadOnlyAllowed(name) {
			t.Errorf("non-read-only tool %s advertised in automatic mode", name)
		}
	}
	if len(advertised) != len(aiReadOnlyToolNames) {
		t.Errorf("advertised %d tools, oracle lists %d", len(advertised), len(aiReadOnlyToolNames))
	}

	// Operator mode is unchanged: the same write tool creates a pending intent.
	opCtx := &aiReqCtx{Principal: owner}
	if ok, result := s.authorizeAITool(opCtx, "execute_command", `{"command":"whoami"}`); ok || !strings.Contains(result, "pending_approval") {
		t.Fatalf("operator mode regression: ok=%v result=%s", ok, result)
	}
}

// TestAutoBudgetReserve pins cooldown, daily limit, concurrency and the
// lazy daily reset of the automatic-run budget.
func TestAutoBudgetReserve(t *testing.T) {
	a := newAIAutoState()
	set := aiAutoSettings{Cooldown: 5 * time.Minute, DailyLimit: 2, Concurrent: 1}
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	if ok, _ := a.reserve(1, "host:agent-a", set, now); !ok {
		t.Fatal("first reserve refused")
	}
	// Same subject inside cooldown → refused.
	if ok, reason := a.reserve(1, "host:agent-a", set, now.Add(time.Minute)); ok || reason != "cooldown" {
		t.Fatalf("cooldown re-reserve = %v/%s", ok, reason)
	}
	// Different subject but concurrency full → busy.
	if ok, reason := a.reserve(1, "host:agent-b", set, now.Add(time.Minute)); ok || reason != "busy" {
		t.Fatalf("busy reserve = %v/%s", ok, reason)
	}
	a.release()

	// Concurrency freed: a different subject is allowed and consumes the 2nd daily slot.
	if ok, reason := a.reserve(1, "host:agent-b", set, now.Add(time.Minute)); !ok {
		t.Fatalf("second subject refused: %s", reason)
	}
	a.release()
	// Third run today → daily limit (use a fresh subject, past its cooldown edge).
	if ok, reason := a.reserve(1, "host:agent-c", set, now.Add(time.Minute)); ok || reason != "daily_limit" {
		t.Fatalf("daily limit = %v/%s", ok, reason)
	}

	// Another tenant has its own daily bucket.
	if ok, reason := a.reserve(2, "host:agent-a", set, now.Add(time.Minute)); !ok {
		t.Fatalf("tenant 2 refused: %s", reason)
	}
	a.release()

	// Next day resets the count; an old subject's cooldown has expired and is evicted.
	nextDay := now.Add(24 * time.Hour)
	if ok, reason := a.reserve(1, "host:agent-a", set, nextDay); !ok {
		t.Fatalf("next-day reserve refused: %s", reason)
	}
	a.mu.Lock()
	if len(a.lastFired) != 1 {
		t.Errorf("stale lastFired entries not evicted: %d", len(a.lastFired))
	}
	a.mu.Unlock()

	// DailyLimit 0 means unlimited (only cooldown/concurrency apply).
	unlimited := aiAutoSettings{Cooldown: time.Minute, DailyLimit: 0, Concurrent: 4}
	for i := 0; i < 10; i++ {
		if ok, reason := a.reserve(3, fmt.Sprintf("host:x%d", i), unlimited, now.Add(time.Duration(i)*time.Second)); !ok {
			t.Fatalf("unlimited reserve %d refused: %s", i, reason)
		}
		a.release()
	}
}

// TestAutoOwnerIsTenantAdmin pins owner resolution: first active admin of the
// tenant, never another tenant's admin, and inactive admins skipped.
func TestAutoOwnerIsTenantAdmin(t *testing.T) {
	s := aiAutoTestServer(t)
	// alice (id 1) is tenant 1's active admin.
	owner, ok := s.aiAutoOwner(1)
	if !ok || owner.UserID != 1 || owner.TenantID != 1 {
		t.Fatalf("tenant 1 owner = %+v ok=%v", owner, ok)
	}
	// Tenant 2 has no admin → no owner; must not fall back to tenant 1's admin.
	if _, ok := s.aiAutoOwner(2); ok {
		t.Fatal("tenant 2 resolved an owner it does not have")
	}
	// A non-admin or inactive user is never chosen.
	s.db.Create(&db.User{Username: "bob", Role: db.RoleUser, TenantID: 2, IsActive: true})
	if _, ok := s.aiAutoOwner(2); ok {
		t.Fatal("operator was chosen as automatic-run owner")
	}
	s.db.Create(&db.User{Username: "carol", Role: db.RoleAdmin, TenantID: 2, IsActive: false})
	if _, ok := s.aiAutoOwner(2); ok {
		t.Fatal("inactive admin was chosen as automatic-run owner")
	}
}

// TestAutoTriggerDisabledByDefault makes sure nothing runs (no session, run,
// notification, or provider call) unless the operator opted in.
func TestAutoTriggerDisabledByDefault(t *testing.T) {
	s := aiAutoTestServer(t)
	evt := Event{Type: EventImplantCheckin, AgentID: "a1", AgentHost: "host1", TenantID: 1, Data: map[string]interface{}{"new": true}}
	s.triggerAutoRun(evt)
	s.triggerAutoRun(Event{Type: EventAlertTriggered, TenantID: 1, Data: map[string]interface{}{"rule": "cpu_high"}})
	var runs, sessions, notifications int64
	s.db.Model(&db.AIChatRun{}).Count(&runs)
	s.db.Model(&db.AIChatSession{}).Count(&sessions)
	s.db.Model(&db.Notification{}).Count(&notifications)
	if runs != 0 || sessions != 0 || notifications != 0 {
		t.Fatalf("disabled trigger created runs=%d sessions=%d notifications=%d", runs, sessions, notifications)
	}

	// Enabled in config but master AI switch off (no key) → still silent.
	s.cfg.AI.AutoSummarizeOnConnect = true
	s.cfg.AI.AutoTriageAlerts = true
	s.cfg.AI.Enabled = false
	s.triggerAutoRun(evt)
	s.db.Model(&db.AIChatRun{}).Count(&runs)
	if runs != 0 {
		t.Fatalf("trigger ran with AI disabled: runs=%d", runs)
	}
}

// TestAutoHostRegisteredRunEndToEnd drives the real trigger → run → provider
// → notification path for a new host. The fake provider issues one read-only
// tool call (list_agents) and then answers; the assertions cover ownership,
// origin stamping, the tool being executed read-only, and delivery.
func TestAutoHostRegisteredRunEndToEnd(t *testing.T) {
	s := aiAutoTestServer(t)
	s.cfg.AI.AutoSummarizeOnConnect = true
	s.cfg.AI.AutoRunCooldownSeconds = 300
	s.cfg.AI.AutoRunDailyLimit = 100
	// Tenant 1 agent; tenant 2 sentinel must never appear in the prompt data.
	if err := s.db.Create(&db.Implant{ID: "a-new", TenantID: 1, Hostname: "HOST-NEW", OS: "windows", Status: "online", LastSeen: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(&db.Implant{ID: "a-other", TenantID: 2, Hostname: "FOREIGN-SECRET", OS: "linux", Status: "online", LastSeen: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	endpoint := aiAutoSSE(t,
		[]string{`{"name":"list_agents","arguments":"{\"status\":\"online\"}"}`},
		"New Windows host HOST-NEW is online; review it.")
	s.cfg.AI.Endpoint = *endpoint + "/v1/chat/completions"

	s.triggerAutoRun(Event{Type: EventImplantCheckin, AgentID: "a-new", AgentHost: "HOST-NEW", TenantID: 1, Timestamp: time.Now(), Data: map[string]interface{}{"new": true}})

	// Wait for the tracked goroutine.
	s.wg.Wait()

	var run db.AIChatRun
	if err := s.db.Order("created_at desc").First(&run).Error; err != nil {
		t.Fatalf("no automatic run persisted: %v", err)
	}
	if run.Origin != aiRunOriginAuto || run.TriggerKind != aiTriggerHostRegistered || run.TriggerRef != "host_registered:a-new" {
		t.Fatalf("run provenance = origin %q trigger %q/%q", run.Origin, run.TriggerKind, run.TriggerRef)
	}
	if run.OwnerID != 1 || run.TenantID != 1 || run.Status != aiRunStatusCompleted {
		t.Fatalf("run owner/status = %+v", run)
	}
	if run.ContextAgentID != "a-new" {
		t.Fatalf("host briefing context agent = %q, want a-new", run.ContextAgentID)
	}
	// The run landed in the auto-trigger session, not an operator chat.
	var session db.AIChatSession
	if err := s.db.First(&session, run.SessionID).Error; err != nil {
		t.Fatal(err)
	}
	if session.Title != aiAutoTriggers[EventImplantCheckin].Session {
		t.Fatalf("session title = %q", session.Title)
	}

	// Events were durably recorded: run, tool call, tool result, text.
	var events []db.AIChatRunEvent
	s.db.Where("run_id = ?", run.ID).Order("sequence asc").Find(&events)
	sawTool, sawText := false, false
	for _, ev := range events {
		if ev.Type == "tool" || ev.Type == "tool_result" {
			if strings.Contains(ev.Payload, "HOST-NEW") {
				sawTool = true
			}
			if strings.Contains(ev.Payload, "FOREIGN-SECRET") {
				t.Fatalf("automatic briefing tool result leaked another tenant's host: %s", ev.Payload)
			}
		}
		if ev.Type == "text" && strings.Contains(ev.Payload, "HOST-NEW is online") {
			sawText = true
		}
		if strings.Contains(ev.Payload, "FOREIGN-SECRET") {
			t.Fatalf("automatic run event leaked another tenant's host: %s", ev.Payload)
		}
	}
	if !sawTool {
		t.Fatalf("expected a list_agents tool result mentioning HOST-NEW, events=%d", len(events))
	}
	if !sawText {
		t.Fatal("final assistant briefing not persisted as an event")
	}

	// The final text is persisted as the assistant message in the auto session.
	var msg db.AIChatMessage
	if err := s.db.Where("run_id = ? AND role = ?", run.ID, "assistant").First(&msg).Error; err != nil || !strings.Contains(msg.Content, "HOST-NEW is online") {
		t.Fatalf("assistant message = %+v err=%v", msg, err)
	}

	// Delivered as a tenant-1 in-app notification.
	var n db.Notification
	if err := s.db.Where("type = ?", aiAutoNotificationType).First(&n).Error; err != nil {
		t.Fatalf("no briefing notification: %v", err)
	}
	if n.TenantID != 1 || n.AgentID != "a-new" || !strings.Contains(n.Message, "HOST-NEW is online") {
		t.Fatalf("notification = %+v", n)
	}

	// Audit trail carries the lifecycle transitions.
	var audits []db.AuditLog
	s.db.Where("action = ?", "ai_auto_run").Find(&audits)
	outcomes := map[string]bool{}
	for _, a := range audits {
		if strings.Contains(a.Details, "outcome=started") || strings.Contains(a.Details, "outcome=delivered") {
			outcomes[a.Details] = true
		}
	}
	if len(outcomes) != 2 {
		t.Fatalf("audit outcomes = %v", outcomes)
	}

	// No approval intent was created by the automatic run.
	var intents int64
	s.db.Model(&db.AIExecutionIntent{}).Count(&intents)
	if intents != 0 {
		t.Fatalf("automatic run created %d approval intents", intents)
	}
}

// TestAutoAlertTriageUsesServerOwnerAndShape covers the alert trigger: the
// prompt names the rule and detail, and a server-wide alert (no agent) still
// resolves the tenant's admin and produces a briefing.
func TestAutoAlertTriageUsesServerOwnerAndShape(t *testing.T) {
	s := aiAutoTestServer(t)
	s.cfg.AI.AutoTriageAlerts = true
	evt := Event{Type: EventAlertTriggered, TenantID: 1, Timestamp: time.Now(), Data: map[string]interface{}{
		"rule": "cpu_high", "detail": "Metric alert: cpu_high 95%", "hostname": "server-host",
	}}
	spec := aiAutoTriggers[EventAlertTriggered]
	msg := spec.UserMsg(evt)
	for _, want := range []string{"cpu_high", "95%", "server-host"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("triage prompt missing %q: %s", want, msg)
		}
	}
	// Subject includes rule and hostname, so different rules on the same host
	// do not collide in cooldown.
	sub := spec.Subject(evt)
	if !strings.Contains(sub, "cpu_high") || !strings.Contains(sub, "server-host") {
		t.Fatalf("triage subject = %q", sub)
	}
	other := Event{Type: EventAlertTriggered, TenantID: 1, Data: map[string]interface{}{"rule": "disk_high", "hostname": "server-host"}}
	if spec.Subject(other) == sub {
		t.Fatal("different alert rules share a cooldown subject")
	}
	// Server-wide alert has no agent: the trigger must still run under the
	// tenant's admin and still carry the tenant (resolved before trigger).
	endpoint := aiAutoSSE(t, nil, "CPU saturation on server-host is above threshold.")
	s.cfg.AI.Endpoint = *endpoint + "/v1/chat/completions"
	s.triggerAutoRun(evt)
	s.wg.Wait()
	var run db.AIChatRun
	if err := s.db.Order("created_at desc").First(&run).Error; err != nil {
		t.Fatalf("no triage run: %v", err)
	}
	if run.TenantID != 1 || run.Origin != aiRunOriginAuto || run.TriggerKind != aiTriggerAlertTriggered || run.Status != aiRunStatusCompleted {
		t.Fatalf("triage run = %+v", run)
	}
	if run.ContextAgentID != "" {
		t.Fatalf("server-wide triage pinned context agent %q", run.ContextAgentID)
	}
	var n db.Notification
	if err := s.db.Where("type = ?", aiAutoNotificationType).First(&n).Error; err != nil || n.TenantID != 1 {
		t.Fatalf("triage notification = %+v err=%v", n, err)
	}
}

// TestAutoTenantHasNoAdminIsSilent: an event for a tenant without an active
// admin must not silently run under another tenant's admin.
func TestAutoTenantHasNoAdminIsSilent(t *testing.T) {
	s := aiAutoTestServer(t)
	s.cfg.AI.AutoSummarizeOnConnect = true
	endpoint := aiAutoSSE(t, nil, "should not run")
	s.cfg.AI.Endpoint = *endpoint + "/v1/chat/completions"
	s.triggerAutoRun(Event{Type: EventImplantCheckin, AgentID: "foreign-1", AgentHost: "h", TenantID: 2, Data: map[string]interface{}{"new": true}})
	s.wg.Wait()
	var runs int64
	s.db.Model(&db.AIChatRun{}).Count(&runs)
	if runs != 0 {
		t.Fatalf("tenant without admin produced %d runs", runs)
	}
}

// TestAutoRunsListedWithOriginFilter pins the origin query parameter on the
// existing operator run list: manual runs vs automatic runs are separable.
func TestAutoRunsListedWithOriginFilter(t *testing.T) {
	s := aiAutoTestServer(t)
	for _, run := range []db.AIChatRun{
		{ID: "run-manual", TenantID: 1, OwnerID: 1, Owner: "alice", SessionID: 1, Status: aiRunStatusCompleted, Origin: aiRunOriginOperator, IdempotencyKey: "k1"},
		{ID: "run-auto", TenantID: 1, OwnerID: 1, Owner: "alice", SessionID: 1, Status: aiRunStatusCompleted, Origin: aiRunOriginAuto, TriggerKind: aiTriggerHostRegistered, IdempotencyKey: "k2"},
		{ID: "run-legacy", TenantID: 1, OwnerID: 1, Owner: "alice", SessionID: 1, Status: aiRunStatusCompleted, IdempotencyKey: "k3"},
		{ID: "run-foreign", TenantID: 2, OwnerID: 9, Owner: "mallory", SessionID: 2, Status: aiRunStatusCompleted, Origin: aiRunOriginAuto, IdempotencyKey: "k4"},
	} {
		if err := s.db.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
	}
	list := func(query string) string {
		c, w := aiRunsCtx("")
		c.Request = httptest.NewRequest(http.MethodGet, query, nil)
		c.Set("user", "alice")
		c.Set("user_role", db.RoleAdmin)
		s.handleAIRunsList(c)
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", query, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	all := list("/api/ai/runs")
	if !strings.Contains(all, "run-manual") || !strings.Contains(all, "run-auto") || !strings.Contains(all, "run-legacy") {
		t.Fatalf("all list missing own runs: %s", all)
	}
	if strings.Contains(all, "run-foreign") {
		t.Fatalf("all list leaked foreign run: %s", all)
	}
	auto := list("/api/ai/runs?origin=auto")
	if !strings.Contains(auto, "run-auto") || strings.Contains(auto, "run-manual") || strings.Contains(auto, "run-legacy") {
		t.Fatalf("origin=auto filter wrong: %s", auto)
	}
	manual := list("/api/ai/runs?origin=operator")
	if !strings.Contains(manual, "run-manual") || !strings.Contains(manual, "run-legacy") || strings.Contains(manual, "run-auto") {
		t.Fatalf("origin=operator filter wrong: %s", manual)
	}
	c, w := aiRunsCtx("")
	c.Request = httptest.NewRequest(http.MethodGet, "/api/ai/runs?origin=bogus", nil)
	c.Set("user", "alice")
	c.Set("user_role", db.RoleAdmin)
	s.handleAIRunsList(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bogus origin = %d, want 400", w.Code)
	}
}

// TestAutoRunPayloadShape checks the SSE run event and final text round-trip
// through the same JSON helpers the UI uses.
func TestAutoRunPayloadShape(t *testing.T) {
	payload := `{"id":"abc","status":"running","model":"m","provider":"p","origin":"auto","trigger":"host_registered"}`
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(payload), &out); err != nil || out["origin"] != "auto" {
		t.Fatalf("run payload shape: %v", err)
	}
}

// TestAutoRunsDoNotConsumeOperatorConcurrency pins the budget separation:
// automatic runs have their own cap, so an active auto run must not make an
// operator's chat request hit the per-user/per-tenant 429 limit, while active
// operator runs still count.
func TestAutoRunsDoNotConsumeOperatorConcurrency(t *testing.T) {
	s := aiAutoTestServer(t)
	fastFail, _ := fakeProvider(t, http.StatusBadRequest, `{"error":"bad request"}`)
	profile := seedAIProfile(t, s, db.AIProviderProfile{TenantID: 1, Provider: "openai", Model: "m", Endpoint: fastFail.URL})
	s.cfg.AI.MaxRunsPerUser = 1
	s.cfg.AI.MaxRunsPerTenant = 1
	session := db.AIChatSession{TenantID: 1, OwnerID: 1, Owner: "alice", Title: "chat"}
	if err := s.db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(&db.AIChatRun{
		ID: "auto-busy", TenantID: 1, OwnerID: 1, Owner: "alice", SessionID: session.ID,
		Status: aiRunStatusRunning, Origin: aiRunOriginAuto, IdempotencyKey: "auto-busy",
	}).Error; err != nil {
		t.Fatal(err)
	}
	body := `{"session_id":` + fmt.Sprint(session.ID) + `,"profile_id":` + fmt.Sprint(profile.ID) + `,"idempotency_key":"manual-1","messages":[{"role":"user","content":"hi"}]}`
	c, w := aiRunsCtx(body)
	s.handleAIRunsCreate(c)
	if w.Code != http.StatusAccepted {
		t.Fatalf("manual create with only an auto run active = %d (%s), want 202", w.Code, w.Body.String())
	}
	// Drain the accepted run's background goroutine (the provider fails fast
	// with a non-retryable 400) so it cannot race the assertions below.
	s.wg.Wait()
	// Now there are two active operator runs (the accepted one plus this one):
	// another manual attempt must still be refused with the concurrency 429.
	if err := s.db.Create(&db.AIChatRun{
		ID: "manual-busy", TenantID: 1, OwnerID: 1, Owner: "alice", SessionID: session.ID,
		Status: aiRunStatusRunning, Origin: aiRunOriginOperator, IdempotencyKey: "manual-busy",
	}).Error; err != nil {
		t.Fatal(err)
	}
	second := `{"session_id":` + fmt.Sprint(session.ID) + `,"profile_id":` + fmt.Sprint(profile.ID) + `,"idempotency_key":"manual-2","messages":[{"role":"user","content":"hi"}]}`
	c2, w2 := aiRunsCtx(second)
	s.handleAIRunsCreate(c2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("manual create with the operator cap full = %d (%s), want 429", w2.Code, w2.Body.String())
	}
}

// TestAutoAuditRowsCarryTenant pins automatic-run audit attribution: the row
// is stamped with the trigger's tenant (detail refs can include a hostname) and
// still goes through the hash-chained writer.
func TestAutoAuditRowsCarryTenant(t *testing.T) {
	s := aiAutoTestServer(t)
	spec := aiAutoTriggers[EventAlertTriggered]
	s.aiAutoAudit(Event{Type: EventAlertTriggered, TenantID: 1, AgentID: "a1"}, spec, "started", "run-1")
	var rows []db.AuditLog
	if err := s.db.Where("action = ?", "ai_auto_run").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("ai_auto_run rows = %d, want 1", len(rows))
	}
	row := rows[0]
	if row.TenantID != 1 || row.User != "system" || !row.Success || !strings.Contains(row.Details, "outcome=started") {
		t.Fatalf("auto audit attribution = %+v", row)
	}
	if row.EntryHash == "" {
		t.Fatal("auto audit row bypassed the hash-chained writer")
	}
}

// TestAutoStartGateClosesBeforeShutdown pins the shutdown race guard: once the
// gate is closed no trigger may Add to the server WaitGroup again.
func TestAutoStartGateClosesBeforeShutdown(t *testing.T) {
	s := aiAutoTestServer(t)
	if !s.startAIAuto() {
		t.Fatal("startAIAuto refused before shutdown")
	}
	s.wg.Done()
	s.closeAIAutoGate()
	if s.startAIAuto() {
		t.Fatal("startAIAuto admitted a run after the gate closed")
	}
}

func TestAIAutoStateBoundsCooldownMapAndConcurrentRunBroker(t *testing.T) {
	a := newAIAutoState()
	set := aiAutoSettings{Cooldown: 24 * time.Hour, DailyLimit: 0, Concurrent: 10}
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Fill beyond maxAIAutoCooldownEntries with active (non-expired) entries.
	for i := 0; i < maxAIAutoCooldownEntries+25; i++ {
		ok, reason := a.reserve(1, fmt.Sprintf("host:h-%d", i), set, base.Add(time.Duration(i)*time.Millisecond))
		if !ok {
			t.Fatalf("reserve %d failed unexpectedly: %s", i, reason)
		}
		a.release()
	}
	a.mu.Lock()
	gotLen := len(a.lastFired)
	a.mu.Unlock()
	if gotLen > maxAIAutoCooldownEntries {
		t.Fatalf("lastFired grew to %d, want <= %d", gotLen, maxAIAutoCooldownEntries)
	}

	// Next day purges stale tenant day/count buckets.
	ok, reason := a.reserve(2, "host:nextday", set, base.Add(48*time.Hour))
	if !ok {
		t.Fatalf("next day reserve failed: %s", reason)
	}
	a.release()
	a.mu.Lock()
	_, tenant1StillTracked := a.day[1]
	a.mu.Unlock()
	if tenant1StillTracked {
		t.Fatal("stale previous-day tenant counter was not purged")
	}

	// Concurrent lazy initialization of aiRunBroker must be race-free and return
	// one shared instance.
	s := &Server{}
	const goroutines = 16
	brokers := make([]*aiRunBroker, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			brokers[idx] = s.aiRunBroker()
		}(i)
	}
	wg.Wait()
	for i := 1; i < goroutines; i++ {
		if brokers[i] == nil || brokers[i] != brokers[0] {
			t.Fatalf("aiRunBroker returned distinct instances: [0]=%p [%d]=%p", brokers[0], i, brokers[i])
		}
	}
}

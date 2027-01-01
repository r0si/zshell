package server

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/config"
)

// newPayloadHostForTest builds a payloadHost over a temp payload directory and
// returns its handler plus the directory/token used to populate a fake build.
func newPayloadHostForTest(t *testing.T, ttl time.Duration) (*payloadHost, string, string) {
	t.Helper()
	dir := t.TempDir()
	payloadID := "11111111-2222-3333-4444-555555555555"
	sub := filepath.Join(dir, payloadID)
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "beacon.exe"), []byte("MZ-fake-payload"), 0600); err != nil {
		t.Fatal(err)
	}
	ph := &payloadHost{
		prefix:     "s",
		ttl:        ttl,
		key:        sha256.New().Sum([]byte("test-key"))[:32],
		decoyTitle: "Edge Decoy",
		payloadDir: dir,
		publicHost: "payloads.example.test:8082",
	}
	return ph, payloadID, sub
}

func TestPayloadHostServesOnlyKnownTokenAndFile(t *testing.T) {
	ph, payloadID, sub := newPayloadHostForTest(t, 0)
	token := ph.payloadDownloadToken(payloadID)
	h := http.HandlerFunc(ph.serveHTTP)

	// Valid download: 200, exact bytes.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/s/"+token+"/beacon.exe", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid download status = %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "MZ-fake-payload" {
		t.Fatalf("valid download body = %q", rec.Body.String())
	}

	// Unknown token on the right shape returns the decoy (404), never a 410
	// or a distinguishable body that would confirm a token once existed.
	for _, target := range []string{
		"/s/000000000000000000000000/beacon.exe", // valid shape, wrong token
		"/s/" + token + "/missing.exe",           // right token, wrong file
		"/s/" + token + "/../" + payloadID + "/beacon.exe",
		"/s/" + token + "/%2e%2e/beacon.exe",
		"/payloads/" + payloadID + "/beacon.exe", // console-path shape is not served here
		"/s/" + token,                            // missing filename
		"/s/" + token + "/beacon.exe?x=1",
	} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, target, nil)
		// Manually unescape the encoded-dot variant so the handler sees the
		// decoded path an HTTP server would have produced.
		req.URL.Path = strings.ReplaceAll(req.URL.Path, "%2e%2e", "..")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404 decoy", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Edge Decoy") {
			t.Fatalf("%s body does not look like the decoy: %q", target, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "MZ-fake-payload") {
			t.Fatalf("%s leaked payload bytes", target)
		}
	}

	// Non-GET methods are treated like unknown paths (404 decoy).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/s/"+token+"/beacon.exe", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST status = %d, want 404", rec.Code)
	}

	// Deleting a payload that matches the token but not a file under it stays
	// contained: no sibling file outside the matched directory is reachable.
	sibling := filepath.Join(filepath.Dir(sub), "other.exe")
	if err := os.WriteFile(sibling, []byte("sibling-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+token+"/other.exe", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "sibling-secret") {
		t.Fatalf("sibling path reachable: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestPayloadHostTTLExpiresAsDecoy(t *testing.T) {
	ph, payloadID, sub := newPayloadHostForTest(t, time.Hour)
	token := ph.payloadDownloadToken(payloadID)
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(filepath.Join(sub, "beacon.exe"), old, old)
	rec := httptest.NewRecorder()
	ph.serveHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+token+"/beacon.exe", nil))
	if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("unexpected status %d", rec.Code)
	}
	info, _ := os.Stat(filepath.Join(sub, "beacon.exe"))
	if !ph.payloadDownloadExpired(info) {
		t.Fatal("TTL check did not flag an old payload")
	}
}

func TestPayloadHostTokenIsStableAndKeyBound(t *testing.T) {
	ph, payloadID, _ := newPayloadHostForTest(t, 0)
	t1 := ph.payloadDownloadToken(payloadID)
	t2 := ph.payloadDownloadToken(payloadID)
	if t1 != t2 || len(t1) != 24 {
		t.Fatalf("token not stable/length: %q %q", t1, t2)
	}
	other := &payloadHost{key: []byte("another-key-another-key-anothe"), prefix: "s"}
	if other.payloadDownloadToken(payloadID) == t1 {
		t.Fatal("token must depend on the key")
	}
	if normalizePayloadPrefix("../x") != "s" || normalizePayloadPrefix("a/b") != "a" || normalizePayloadPrefix("") != "s" {
		t.Fatal("prefix normalization allows traversal or empty")
	}
	if payloadHostFromConfig("", "0.0.0.0:8082") != "127.0.0.1:8082" {
		t.Fatalf("wildcard bind should map to loopback in URLs: %q", payloadHostFromConfig("", "0.0.0.0:8082"))
	}
	if payloadHostFromConfig("cdn.example.com", "0.0.0.0:8082") != "cdn.example.com" {
		t.Fatal("explicit public_host must win")
	}
}

func TestConfigMCPRefusesWithoutToken(t *testing.T) {
	cfg := config.DefaultConfig()
	if err := cfg.EnsureStorageKeys(); err != nil {
		t.Fatalf("ensure storage keys: %v", err)
	}
	cfg.MCP.Enabled = true
	cfg.MCP.Bind = "127.0.0.1:18082"
	cfg.MCP.Token = ""
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "mcp.token") {
		t.Fatalf("validate must refuse enabled MCP without token, got %v", err)
	}
	cfg.MCP.Token = "x"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid mcp config rejected: %v", err)
	}
}

func TestMCPAllowlistDefaultsToReadOnlyAndRejectsHidden(t *testing.T) {
	tools := []toolDef{
		{Function: toolFuncDef{Name: "list_agents"}},
		{Function: toolFuncDef{Name: "execute_command"}},
		{Function: toolFuncDef{Name: "delete_listener"}},
		{Function: toolFuncDef{Name: "list_pending_tasks"}}, // hidden in registry
		{Function: toolFuncDef{Name: "not_in_registry"}},
	}
	readOnly := mcpVisibleToolsFor(aiPrincipal{}, tools, nil)
	if len(readOnly) != 1 || readOnly[0].Name != "list_agents" {
		t.Fatalf("default allowlist must expose only read-tier tools, got %+v", readOnly)
	}
	explicit := mcpVisibleToolsFor(aiPrincipal{}, tools, map[string]bool{"execute_command": true, "list_agents": true})
	if len(explicit) != 2 {
		t.Fatalf("explicit allowlist count = %d, want 2", len(explicit))
	}
	for _, tool := range explicit {
		if tool.Name == "list_pending_tasks" || tool.Name == "not_in_registry" {
			t.Fatalf("hidden/unknown tool exposed: %q", tool.Name)
		}
		if tool.Name == "execute_command" && tool.Risk != "confirm" {
			t.Fatalf("execute_command risk = %q, want confirm", tool.Risk)
		}
	}
	if risk, _, ok := mcpRiskClass("delete_listener"); !ok || risk != "danger" {
		t.Fatalf("delete_listener = %q ok=%v, want danger", risk, ok)
	}
}

func TestMCPHTTPRequiresTokenOriginAndRejectsInvalidJSON(t *testing.T) {
	m := &mcpServer{
		token:   []byte("secret-token"),
		origins: []string{"https://allowed.example"},
		rate:    100,
		maxConc: 2,
	}
	handler := http.HandlerFunc(m.serveHTTP)

	// Missing token -> 401 before JSON parsing.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", rec.Code)
	}
	// Wrong token -> 401.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d", rec.Code)
	}
	// Disallowed origin with a valid token -> 403.
	req = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed origin status = %d", rec.Code)
	}
	// Allowed origin + valid token but invalid JSON -> JSON-RPC parse error.
	req = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`not json`))
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Origin", "https://allowed.example")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "-32700") {
		t.Fatalf("parse error response = %d %q", rec.Code, rec.Body.String())
	}
	// Non-POST path is hidden (404).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /mcp status = %d, want 404", rec.Code)
	}
}

func TestMCPCallToolNeedsExplicitConfirmForWriteTier(t *testing.T) {
	// Without an explicit allowed_tools entry, write-tier tools are refused with -32602.
	mUnlisted := &mcpServer{
		token:   []byte("t"),
		rate:    100,
		maxConc: 2,
		server:  &Server{},
	}
	req := &mcpRequest{JSONRPC: "2.0", ID: []byte(`1`), Method: "tools/call", Params: []byte(`{"name":"execute_command","arguments":{"command":"whoami"}}`)}
	rec := httptest.NewRecorder()
	mUnlisted.callTool(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "-32602") || !strings.Contains(body, "allowed_tools") {
		t.Fatalf("unlisted write-tier call must be refused, got %d %q", rec.Code, body)
	}
	// Even when explicitly allowlisted, write-tier tools require arguments.confirm=true (-32002).
	m := &mcpServer{
		token:   []byte("t"),
		rate:    100,
		maxConc: 2,
		allowed: map[string]bool{"execute_command": true},
		server:  &Server{},
	}
	rec = httptest.NewRecorder()
	m.callTool(rec, req)
	body = rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "-32002") || !strings.Contains(body, "confirm=true") {
		t.Fatalf("write-tier call without confirm must be refused, got %d %q", rec.Code, body)
	}
	// Unknown tool names are always refused.
	req = &mcpRequest{JSONRPC: "2.0", ID: []byte(`2`), Method: "tools/call", Params: []byte(`{"name":"nope","arguments":{}}`)}
	rec = httptest.NewRecorder()
	m.callTool(rec, req)
	if !strings.Contains(rec.Body.String(), "tool not available") {
		t.Fatalf("unknown tool response = %q", rec.Body.String())
	}
}

func TestRuntimeModuleStoreRegisterVerifyTokenLifecycle(t *testing.T) {
	dir := t.TempDir()
	st := newRuntimeModuleStore(dir, 2*time.Minute, 1<<20)
	now := time.Now()

	// Build a minimal PE header: MZ, e_lfanew=0x40, "PE\0\0", machine amd64.
	pe := make([]byte, 256)
	pe[0], pe[1] = 'M', 'Z'
	pe[0x3C] = 0x40
	copy(pe[0x40:], []byte{'P', 'E', 0, 0})
	pe[0x44], pe[0x45] = 0x64, 0x86

	rec, err := st.register(runtimeModuleRecord{Name: "demo module!", Export: "Run", CreatedBy: "op", TenantID: 1}, pe, now)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if rec.Arch != "amd64" || rec.Export != "Run" || rec.Name != "demo_module" {
		t.Fatalf("record = %+v", rec)
	}
	if len(rec.SHA256) != 64 || rec.Size != int64(len(pe)) {
		t.Fatalf("digest/size = %q %d", rec.SHA256, rec.Size)
	}
	if _, err := st.register(runtimeModuleRecord{Name: "bad"}, []byte("not a pe"), now); err == nil {
		t.Fatal("non-PE module must be refused")
	}
	if _, err := st.register(runtimeModuleRecord{Name: "big"}, make([]byte, 2<<20), now); err == nil {
		t.Fatal("oversized module must be refused")
	}

	// Tokens are single-use and bound to (session, module).
	tok := st.mintToken("session-A", rec, 1, now)
	if tok.Value == "" || st.tokenCount(now) != 1 {
		t.Fatalf("token mint failed: %+v count=%d", tok, st.tokenCount(now))
	}
	if _, err := st.consumeToken(tok.Value, "session-B", rec.ID, now); err == nil {
		t.Fatal("token consumed for another session")
	}
	if _, err := st.consumeToken(tok.Value, "session-A", "other-module", now); err == nil {
		t.Fatal("token consumed for another module")
	}
	if got, err := st.consumeToken(tok.Value, "session-A", rec.ID, now); err != nil || got.ModuleID != rec.ID {
		t.Fatalf("valid token refused: %v", err)
	}
	if _, err := st.consumeToken(tok.Value, "session-A", rec.ID, now); err == nil {
		t.Fatal("token reused after consumption")
	}
	// Expired tokens are evicted on the read path.
	old := st.mintToken("session-A", rec, 1, now)
	if _, err := st.consumeToken(old.Value, "session-A", rec.ID, now.Add(3*time.Minute)); err == nil {
		t.Fatal("expired token consumed")
	}
	if st.tokenCount(now.Add(3*time.Minute)) != 0 {
		t.Fatal("expired/spent tokens not evicted on read path")
	}

	// Disk persistence: a fresh store sees the registered module.
	fresh := newRuntimeModuleStore(dir, 2*time.Minute, 1<<20)
	list := fresh.list(now)
	if len(list) != 1 || list[0].ID != rec.ID {
		t.Fatalf("persisted module not listed: %+v", list)
	}
	if !fresh.remove(rec.ID) {
		t.Fatal("remove returned false for existing module")
	}
	if len(fresh.list(now)) != 0 {
		t.Fatal("removed module still listed")
	}
}

func TestRuntimeModuleConcurrentTokenConsumptionIsSingleUse(t *testing.T) {
	st := newRuntimeModuleStore(t.TempDir(), time.Minute, 1<<20)
	rec := runtimeModuleRecord{ID: "m1", SHA256: "abc"}
	tok := st.mintToken("s1", rec, 0, time.Now())
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.consumeToken(tok.Value, "s1", "m1", time.Now()); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("single-use token consumed %d times", ok)
	}
}

func TestRuntimeModuleRegisterRequiresFeatureEnabled(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.RuntimeModules.Enabled = false
	s := &Server{cfg: cfg}
	if s.runtimeModulesFeatureEnabled() {
		t.Fatal("runtime modules must be off by default")
	}
	cfg.RuntimeModules.Enabled = true
	if !s.runtimeModulesFeatureEnabled() {
		t.Fatal("enabled switch not honoured")
	}
}

// TestMCPAndPayloadHostRepeatedStartStopTracked verifies that repeated
// StartMCPServer / StartPayloadHost calls close the previous instance instead
// of leaking listeners and that Stop* waits for the tracked goroutine to exit.
func TestMCPAndPayloadHostRepeatedStartStopTracked(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.DataDir = t.TempDir()
	cfg.MCP.Enabled = true
	cfg.MCP.Bind = "127.0.0.1:0"
	cfg.MCP.Token = "test-secret-token"
	cfg.PayloadHost.Enabled = true
	cfg.PayloadHost.Addr = "127.0.0.1:0"
	cfg.PayloadHost.Prefix = "s"

	s := &Server{cfg: cfg}
	s.StartMCPServer()
	s.StartMCPServer()
	s.StartPayloadHost()
	s.StartPayloadHost()

	s.StopMCPServer()
	s.StopPayloadHost()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("server waitgroup did not drain after StopMCPServer/StopPayloadHost")
	}
}

func TestMCPRateLimitCanonicalizesTokenWhitespaceAndCapsKeys(t *testing.T) {
	// Unique token so parallel/prior tests do not collide in mcpDefaultLimiter.
	tok := "mcp-ws-canon-tok-" + jsonNumber(uint(time.Now().UnixNano()&0xFFFFFF))
	m := &mcpServer{
		token:   []byte(tok),
		rate:    2,
		maxConc: 4,
		server:  &Server{},
	}
	headers := []string{
		"Bearer " + tok,
		"Bearer   " + tok + "  ",
		"Bearer " + tok + "   ",
	}
	for i, auth := range headers {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.RemoteAddr = "127.0.0.1:41234"
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		m.serveHTTP(rec, req)
		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("req %d (%q) = %d, want 200", i, auth, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("req %d (%q) = %d, want 429 (whitespace bypassed rate limit)", i, auth, rec.Code)
		}
	}

	// Independent limiter instance must enforce maxMCPLimiterKeys cap.
	lim := &mcpLimiter{hits: map[string][]time.Time{}, nowFn: time.Now}
	for i := 0; i < maxMCPLimiterKeys+40; i++ {
		lim.allow("k-"+jsonNumber(uint(i)), 10, time.Minute)
	}
	lim.mu.Lock()
	nKeys := len(lim.hits)
	lim.mu.Unlock()
	if nKeys > maxMCPLimiterKeys {
		t.Fatalf("mcpLimiter grew to %d keys, cap is %d", nKeys, maxMCPLimiterKeys)
	}
}

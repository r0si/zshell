package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
)

func TestHandleOperatorWS_RequiresAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	database := newContractDB(t)
	s := &Server{db: database}
	s.operatorSessions = &operatorSessionTracker{sessions: make(map[uint]*WSOperatorSession)}

	doRequest := func(cookies ...*http.Cookie) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request, _ = http.NewRequest(http.MethodGet, "/ws/operator", nil)
		for _, ck := range cookies {
			c.Request.AddCookie(ck)
		}
		s.handleOperatorWS(c)
		return w
	}

	t.Run("no cookie rejects", func(t *testing.T) {
		w := doRequest()
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("no cookie: got %d, want 401", w.Code)
		}
	})

	t.Run("invalid cookie rejects", func(t *testing.T) {
		w := doRequest(&http.Cookie{Name: "zshell_session", Value: "not-a-real-token"})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("invalid token: got %d, want 401", w.Code)
		}
	})
}

func TestHandleOperatorWS_AcceptsValidSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-opws-32chars!!"
	if err := middleware.InitJWTSecret(cfg, ""); err != nil {
		t.Fatalf("InitJWTSecret: %v", err)
	}
	database := newContractDB(t)
	s := &Server{db: database, cfg: cfg}
	s.operatorSessions = &operatorSessionTracker{sessions: make(map[uint]*WSOperatorSession)}

	user := db.User{
		Username: "op-ws-user",
		Role:     "admin",
		IsActive: true,
	}
	if err := database.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	token, err := middleware.GenerateToken(user, false, 24)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := s.createSession(token, user.ID, "127.0.0.1", "test", "", 86400); err != nil {
		t.Fatalf("create session: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest(http.MethodGet, "/ws/operator", nil)
	c.Request.AddCookie(&http.Cookie{Name: "zshell_session", Value: token})
	s.handleOperatorWS(c)

	// The handler authenticates first, then attempts the WebSocket upgrade.
	// In a test recorder the upgrade fails (no real socket) — but a 401/403
	// would indicate the auth guard rejected a valid session.
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("valid session rejected: got %d; body=%s", w.Code, w.Body.String())
	}
}

// TestBroadcastOperatorEvent_DeliversToLegacyHub verifies the operator event
// fan-out reaches the legacy /ws hub (buffered channel clients), which is what
// the browser dashboard actually connects to.
// TestBroadcastTaskUpdate_StreamsLargeShellOutput verifies that a large
// completed shell result is emitted as ordered task_output frames (with a
// trailing done:true) BEFORE the task_update status frame, and that small
// results skip streaming entirely.
func TestBroadcastTaskUpdate_StreamsLargeShellOutput(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{
		db:        newContractDB(t),
		ctx:       context.Background(),
		wsClients: make(map[*websocket.Conn]*wsClientConn),
		wsMutex:   sync.RWMutex{},
	}

	client := &wsClientConn{
		conn:         &websocket.Conn{},
		session:      UserSession{Username: "legacy-client"},
		canViewTasks: true,
		ch:           make(chan []byte, 64),
		done:         make(chan struct{}),
	}
	s.wsMutex.Lock()
	s.wsClients[client.conn] = client
	s.wsMutex.Unlock()

	read := func() map[string]interface{} {
		select {
		case msg := <-client.ch:
			var got map[string]interface{}
			if err := json.Unmarshal(msg, &got); err != nil {
				t.Fatalf("invalid frame json %q: %v", msg, err)
			}
			return got
		case <-time.After(2 * time.Second):
			t.Fatal("frame never reached legacy hub")
			return nil
		}
	}

	big := strings.Repeat("line-of-output-0123456789\n", 3000) // ~90KB
	s.broadcastTaskUpdate("agent-1", db.Task{
		ID:     42,
		Type:   "shell",
		Status: "completed",
		Result: big,
	})

	var rebuilt strings.Builder
	frameCount := 0
	for {
		frame := read()
		if frame["type"] != "task_output" {
			t.Fatalf("expected task_output frame, got %v", frame["type"])
		}
		frameCount++
		rebuilt.WriteString(frame["chunk"].(string))
		if done, _ := frame["done"].(bool); done {
			break
		}
	}
	if rebuilt.String() != big {
		t.Fatalf("reassembled output differs from source (frames=%d, bytes=%d vs %d)", frameCount, rebuilt.Len(), len(big))
	}
	// Disabled: frame ordering is deterministic here, but asserting it keeps
	// the test honest about the stream-before-status contract.
	update := read()
	if update["type"] != "task_update" {
		t.Fatalf("expected trailing task_update, got %v", update["type"])
	}
	if update["status"] != "completed" {
		t.Fatalf("task_update status = %v, want completed", update["status"])
	}
	if update["result_complete"] != false {
		t.Fatalf("large task result_complete = %v, want false", update["result_complete"])
	}
	if _, ok := update["result"]; ok {
		t.Fatal("large streamed task_update must not include a truncated result")
	}

	// Small results must not stream frames.
	s.broadcastTaskUpdate("agent-1", db.Task{
		ID:     43,
		Type:   "shell",
		Status: "completed",
		Result: "small output",
	})
	frameCount = 0
	for {
		frame := read()
		if frame["type"] == "task_output" {
			frameCount++
			continue
		}
		if frame["type"] == "task_update" && frame["result"] == "small output" {
			if frame["result_complete"] != true {
				t.Fatalf("small task result_complete = %v, want true", frame["result_complete"])
			}
			break
		}
	}
	if frameCount != 0 {
		t.Fatalf("small result streamed %d task_output frames, want 0", frameCount)
	}
}

// Browser history is plain-text collection output that the Qt console renders
// directly. It must be delivered in full (chunked above the threshold) instead
// of the 200-byte preview reserved for binary/other task results.
func TestBroadcastTaskUpdate_StreamsBrowserHistoryInFull(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{
		db:        newContractDB(t),
		ctx:       context.Background(),
		wsClients: make(map[*websocket.Conn]*wsClientConn),
		wsMutex:   sync.RWMutex{},
	}
	client := &wsClientConn{
		conn:         &websocket.Conn{},
		session:      UserSession{Username: "legacy-client"},
		canViewTasks: true,
		ch:           make(chan []byte, 64),
		done:         make(chan struct{}),
	}
	s.wsMutex.Lock()
	s.wsClients[client.conn] = client
	s.wsMutex.Unlock()
	read := func() map[string]interface{} {
		select {
		case msg := <-client.ch:
			var got map[string]interface{}
			if err := json.Unmarshal(msg, &got); err != nil {
				t.Fatalf("invalid frame json %q: %v", msg, err)
			}
			return got
		case <-time.After(2 * time.Second):
			t.Fatal("frame never reached legacy hub")
			return nil
		}
	}

	history := "=== browser history (URLs/titles only, capped) ===\n" +
		strings.Repeat("2026-12-22T09:00:00Z\t1\thttps://example.test/page\tExample\n", 200)
	if len(history) <= TaskOutputStreamThreshold || len(history) > MaxResultSize {
		t.Fatalf("fixture size %d is outside the history budget", len(history))
	}
	s.broadcastTaskUpdate("agent-1", db.Task{
		ID:     77,
		Type:   "browser_history",
		Status: "completed",
		Result: history,
	})
	var rebuilt strings.Builder
	for {
		frame := read()
		if frame["type"] != "task_output" {
			t.Fatalf("expected task_output frame, got %v (%v)", frame["type"], frame["result"])
		}
		rebuilt.WriteString(frame["chunk"].(string))
		if done, _ := frame["done"].(bool); done {
			break
		}
	}
	if rebuilt.String() != history {
		t.Fatalf("reassembled history differs (%d vs %d bytes)", rebuilt.Len(), len(history))
	}
	update := read()
	if update["type"] != "task_update" || update["status"] != "completed" {
		t.Fatalf("trailing update = %v", update)
	}
	if update["result_complete"] != false {
		t.Fatalf("streamed history result_complete = %v, want false", update["result_complete"])
	}
	if _, ok := update["result"]; ok {
		t.Fatal("streamed history task_update must not attach a 200-byte preview")
	}

	// A small history result fits in one frame and is marked complete so the
	// console renders it directly.
	small := "=== Chrome (C:/x/History) ===\n2026-12-22T09:00:00Z\t1\thttps://example.test/\tExample\n# rows=1\n"
	s.broadcastTaskUpdate("agent-1", db.Task{ID: 78, Type: "browser_history", Status: "completed", Result: small})
	update = read()
	if update["type"] != "task_update" || update["result"] != small || update["result_complete"] != true {
		t.Fatalf("small history update = %v", update)
	}

	// Other non-shell formats keep the bounded preview contract.
	long := strings.Repeat("Q", 500)
	s.broadcastTaskUpdate("agent-1", db.Task{ID: 79, Type: "qq_contacts", Status: "completed", Result: long})
	update = read()
	if update["type"] != "task_update" || update["result_complete"] != false {
		t.Fatalf("qq_contacts update = %v", update)
	}
	if got := update["result"].(string); len(got) > 203 || !strings.HasSuffix(got, "...") {
		t.Fatalf("qq_contacts preview = %q (len %d), want bounded 200-byte preview", got[:min(len(got), 30)], len(got))
	}
}

func TestBroadcastOperatorEvent_DeliversToLegacyHub(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{
		db:        newContractDB(t),
		ctx:       context.Background(),
		wsClients: make(map[*websocket.Conn]*wsClientConn),
		wsMutex:   sync.RWMutex{},
	}

	client := &wsClientConn{
		conn:    &websocket.Conn{},
		session: UserSession{Username: "legacy-client"},
		ch:      make(chan []byte, 8),
		done:    make(chan struct{}),
	}
	s.wsMutex.Lock()
	s.wsClients[client.conn] = client
	s.wsMutex.Unlock()

	s.broadcastOperatorEvent(map[string]interface{}{"type": "test_event", "value": 42})

	select {
	case msg := <-client.ch:
		var got struct {
			Type  string `json:"type"`
			Value int    `json:"value"`
		}
		if err := json.Unmarshal(msg, &got); err != nil {
			t.Fatalf("invalid event json %q: %v", msg, err)
		}
		if got.Type != "test_event" || got.Value != 42 {
			t.Fatalf("unexpected event payload: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("operator event never reached legacy hub")
	}
}

// TestOperatorWS_SyncSnapshotOnConnect verifies that a fresh /ws/operator
// connection immediately receives a {"type":"sync"} snapshot carrying the
// current build job list, so reconnects converge without polling.
func TestOperatorWS_SyncSnapshotOnConnect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-opws-sync-32chars!"
	if err := middleware.InitJWTSecret(cfg, ""); err != nil {
		t.Fatalf("InitJWTSecret: %v", err)
	}
	database := newContractDB(t)
	s := &Server{
		db:               database,
		cfg:              cfg,
		ctx:              context.Background(),
		buildJobs:        make(map[string]*BuildJob),
		wsClients:        make(map[*websocket.Conn]*wsClientConn),
		wsMutex:          sync.RWMutex{},
		wsUpgrader:       websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }},
		operatorSessions: &operatorSessionTracker{sessions: make(map[uint]*WSOperatorSession)},
	}

	user := db.User{Username: "op-ws-sync", Role: "admin", TenantID: 1, IsActive: true}
	if err := database.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	token, err := middleware.GenerateToken(user, false, 24)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	s.buildJobs["sync-own"] = &BuildJob{ID: "sync-own", TenantID: 1, Filename: "own.exe"}
	s.buildJobs["sync-foreign"] = &BuildJob{ID: "sync-foreign", TenantID: 2, Filename: "foreign.exe"}
	s.buildJobs["sync-legacy"] = &BuildJob{ID: "sync-legacy", TenantID: 0, Filename: "legacy.exe"}
	if err := s.createSession(token, user.ID, "127.0.0.1", "test", "", 86400); err != nil {
		t.Fatalf("create session: %v", err)
	}

	router := gin.New()
	router.GET("/ws/operator", s.handleOperatorWS)
	ts := httptest.NewServer(router)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/operator"
	header := http.Header{}
	header.Add("Cookie", "zshell_session="+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("dial /ws/operator: %v", err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, data, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read sync snapshot: %v", err)
	}
	var msg struct {
		Type   string `json:"type"`
		Builds []struct {
			ID string `json:"id"`
		} `json:"builds"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("invalid sync json %q: %v", data, err)
	}
	if msg.Type != "sync" {
		t.Fatalf("first frame type = %q, want sync", msg.Type)
	}
	if msg.Builds == nil {
		t.Fatalf("sync snapshot missing builds list")
	}
	if len(msg.Builds) != 1 || msg.Builds[0].ID != "sync-own" {
		t.Fatalf("sync snapshot leaked another tenant: %+v", msg.Builds)
	}
}

// TestHandleWebSocket_PingPong verifies the application-level heartbeat:
// a {"type":"ping"} message must be answered with {"type":"pong"} routed
// through the writer goroutine (never written directly from the reader,
// which would race the writer goroutine on the same connection).
func TestHandleWebSocket_PingPong(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-wsping-32chars!!"
	if err := middleware.InitJWTSecret(cfg, ""); err != nil {
		t.Fatalf("InitJWTSecret: %v", err)
	}
	database := newContractDB(t)
	s := &Server{
		db:               database,
		cfg:              cfg,
		ctx:              context.Background(),
		buildJobs:        make(map[string]*BuildJob),
		wsClients:        make(map[*websocket.Conn]*wsClientConn),
		wsMutex:          sync.RWMutex{},
		wsUpgrader:       websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }},
		operatorSessions: &operatorSessionTracker{sessions: make(map[uint]*WSOperatorSession)},
	}

	user := db.User{Username: "ping-pong-user", Role: "admin", TenantID: 1, IsActive: true}
	if err := database.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	token, err := middleware.GenerateToken(user, false, 24)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	s.buildJobs["legacy-sync-own"] = &BuildJob{ID: "legacy-sync-own", TenantID: 1, Filename: "own.exe"}
	s.buildJobs["legacy-sync-foreign"] = &BuildJob{ID: "legacy-sync-foreign", TenantID: 2, Filename: "foreign.exe"}
	s.buildJobs["legacy-sync-unscoped"] = &BuildJob{ID: "legacy-sync-unscoped", TenantID: 0, Filename: "legacy.exe"}
	if err := s.createSession(token, user.ID, "127.0.0.1", "test", "", 86400); err != nil {
		t.Fatalf("create session: %v", err)
	}

	router := gin.New()
	router.GET("/ws", s.handleWebSocket)
	ts := httptest.NewServer(router)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	header := http.Header{}
	header.Add("Cookie", "zshell_session="+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("dial /ws: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	// The connection may deliver broadcast frames (e.g. user_online) ahead
	// of the pong; drain until we see the heartbeat reply.
	sawSync := false
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read pong: %v", err)
		}
		var msg struct {
			Type   string `json:"type"`
			Builds []struct {
				ID string `json:"id"`
			} `json:"builds"`
		}
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("invalid message json %q: %v", data, err)
		}
		if msg.Type == "sync" {
			sawSync = true
			if len(msg.Builds) != 1 || msg.Builds[0].ID != "legacy-sync-own" {
				t.Fatalf("legacy sync snapshot leaked another tenant: %+v", msg.Builds)
			}
		}
		if msg.Type == "pong" {
			if !sawSync {
				t.Fatal("legacy socket did not receive its tenant-scoped sync snapshot")
			}
			return
		}
	}
}

// TestOperatorSessionTrackerAddReservedCountsOnce verifies that promoting a
// reserved upgrade slot into an active session does not double-count against
// MaxOperatorWSConns.
func TestOperatorSessionTrackerAddReservedCountsOnce(t *testing.T) {
	tr := &operatorSessionTracker{sessions: make(map[uint]*WSOperatorSession)}
	if !tr.reserve() {
		t.Fatal("reserve() failed on empty tracker")
	}
	if got := tr.TotalCount(); got != 1 {
		t.Fatalf("TotalCount after reserve = %d, want 1", got)
	}
	s := &WSOperatorSession{UserID: 7, Username: "alice", send: make(chan []byte, 1), done: make(chan struct{})}
	tr.addReserved(s)
	if got := tr.TotalCount(); got != 1 {
		t.Fatalf("TotalCount after addReserved = %d, want 1 (must not double-count)", got)
	}
	tr.remove(s.UserID, s)
	if got := tr.TotalCount(); got != 0 {
		t.Fatalf("TotalCount after remove = %d, want 0", got)
	}
}

// TestWebSocketShutdownClosesActiveOperatorAndLegacyConns proves cancelling
// s.ctx closes both /ws and /ws/operator sockets so Shutdown() drains s.wg
// promptly instead of stalling until the read deadline expires.
func TestWebSocketShutdownClosesActiveOperatorAndLegacyConns(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-wsshutdown-32ch!"
	if err := middleware.InitJWTSecret(cfg, ""); err != nil {
		t.Fatalf("InitJWTSecret: %v", err)
	}
	database := newContractDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		db:               database,
		cfg:              cfg,
		ctx:              ctx,
		buildJobs:        make(map[string]*BuildJob),
		wsClients:        make(map[*websocket.Conn]*wsClientConn),
		wsUpgrader:       websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }},
		operatorSessions: &operatorSessionTracker{sessions: make(map[uint]*WSOperatorSession)},
	}

	user := db.User{Username: "ws-shutdown-user", Role: "admin", TenantID: 1, IsActive: true}
	if err := database.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	token, err := middleware.GenerateToken(user, false, 24)
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	if err := s.createSession(token, user.ID, "127.0.0.1", "test", "", 86400); err != nil {
		t.Fatalf("create session: %v", err)
	}

	router := gin.New()
	router.GET("/ws", s.handleWebSocket)
	router.GET("/ws/operator", s.handleOperatorWS)
	ts := httptest.NewServer(router)
	defer ts.Close()

	header := http.Header{}
	header.Add("Cookie", "zshell_session="+token)
	baseWS := "ws" + strings.TrimPrefix(ts.URL, "http")

	legacyConn, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws", header)
	if err != nil {
		t.Fatalf("dial /ws: %v", err)
	}
	defer legacyConn.Close()

	opConn, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws/operator", header)
	if err != nil {
		t.Fatalf("dial /ws/operator: %v", err)
	}
	defer opConn.Close()

	// Wait until operator sync frame confirms the handler promoted the session.
	opConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := opConn.ReadMessage(); err != nil {
		t.Fatalf("read operator sync: %v", err)
	}
	if got := s.operatorSessions.TotalCount(); got != 1 {
		t.Fatalf("operator TotalCount while connected = %d, want 1", got)
	}

	cancel()

	wgDone := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(3 * time.Second):
		t.Fatal("s.wg.Wait() timed out after context cancel; active WS goroutines did not exit")
	}
}

func TestWSClientTrySendConcurrentCloseAndUTF8Truncation(t *testing.T) {
	// 1. Concurrent trySend + closeDone must never panic or trigger -race.
	client := &wsClientConn{
		ch:   make(chan []byte, 4),
		done: make(chan struct{}),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_, _ = client.trySend([]byte(`{"type":"ping"}`))
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client.closeDone()
		}()
	}
	wg.Wait()
	if sent, closed := client.trySend([]byte(`{"type":"late"}`)); sent || !closed {
		t.Fatalf("trySend after closeDone = (%v, %v), want (false, true)", sent, closed)
	}

	// 2. suppressAgentStatusEvent caps agentStatusCooldown growth under storms.
	s := &Server{
		db:                  newContractDB(t),
		wsClients:           make(map[*websocket.Conn]*wsClientConn),
		agentStatusCooldown: make(map[string]time.Time),
	}
	for i := 0; i < maxAgentStatusCooldownCap+20; i++ {
		if !s.suppressAgentStatusEvent(fmt.Sprintf("agent-%d", i)) {
			t.Fatalf("first event for agent-%d unexpectedly suppressed", i)
		}
	}
	s.agentStatusCooldownMu.Lock()
	gotCap := len(s.agentStatusCooldown)
	s.agentStatusCooldownMu.Unlock()
	if gotCap > maxAgentStatusCooldownCap {
		t.Fatalf("agentStatusCooldown grew to %d, want <= %d", gotCap, maxAgentStatusCooldownCap)
	}

	// 3. truncateString preserves valid UTF-8 on multi-byte boundaries.
	zh := strings.Repeat("中文", 20) // 120 bytes (each rune is 3 bytes)
	for _, limit := range []int{1, 2, 4, 5, 7, 10} {
		out := truncateString(zh, limit)
		if !utf8.ValidString(out) {
			t.Fatalf("truncateString(zh, %d) produced invalid UTF-8: %q", limit, out)
		}
	}

	// 4. broadcastTaskOutputFrames preserves valid UTF-8 on long single-line CJK output.
	if err := s.db.Create(&db.Implant{ID: "ag-utf8", TenantID: 0, Hostname: "HOST-ZH"}).Error; err != nil {
		t.Fatalf("seed implant: %v", err)
	}
	rx := &wsClientConn{tenantID: 0, canViewTasks: true, ch: make(chan []byte, 16), done: make(chan struct{})}
	s.wsClients[&websocket.Conn{}] = rx
	longCJK := strings.Repeat("测", TaskOutputFrameSize) // 3 * TaskOutputFrameSize bytes, no newlines
	s.broadcastTaskOutputFrames("ag-utf8", db.Task{ID: 77, Type: "shell", Result: longCJK})

	var reassembled strings.Builder
	frames := 0
	for len(rx.ch) > 0 {
		raw := <-rx.ch
		var frame struct {
			Chunk string `json:"chunk"`
			Done  bool   `json:"done"`
		}
		if err := json.Unmarshal(raw, &frame); err != nil {
			t.Fatalf("unmarshal frame %d: %v", frames, err)
		}
		if !utf8.ValidString(frame.Chunk) {
			t.Fatalf("frame %d chunk is not valid UTF-8", frames)
		}
		reassembled.WriteString(frame.Chunk)
		frames++
	}
	if frames < 2 || reassembled.String() != longCJK {
		t.Fatalf("reassembled CJK frames=%d len=%d want=%d", frames, reassembled.Len(), len(longCJK))
	}
}

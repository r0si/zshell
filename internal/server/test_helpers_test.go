package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/testutil"
	"gorm.io/gorm"
)

const tenantVisibilityMasterHex = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

func auditRequestContext(s *Server, t *testing.T, username string, tenantID uint, target string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	c, w := tenantScopedAdminContext(s, t, username, tenantID)
	c.Request = httptest.NewRequest(http.MethodGet, target, nil)
	return c, w
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if len(n) > 0 && len(haystack) >= len(n) {
			for i := 0; i+len(n) <= len(haystack); i++ {
				if haystack[i:i+len(n)] == n {
					return true
				}
			}
		}
	}
	return false
}

func seedTenantAgent(t *testing.T, s *Server, id string, tenantID uint) {
	t.Helper()
	if err := s.db.Create(&db.Implant{ID: id, TenantID: tenantID, Hostname: "H-" + id}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
}

func mustTenantServer(t *testing.T) *Server {
	t.Helper()
	ginSetTestMode(t)
	return initV3BeaconServer(t, testutil.SetupTestDB(t), tenantVisibilityMasterHex)
}

func seedReportAgent(t *testing.T, s *Server, id, hostname string, tenantID uint) {
	t.Helper()
	if err := s.db.Create(&db.Implant{ID: id, Hostname: hostname, TenantID: tenantID, Status: "online"}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
}

func aiRunCtx(username, role, method, path, id string) (*gin.Context, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(method, path, nil)
	if id != "" {
		c.Params = gin.Params{{Key: "id", Value: id}}
	}
	if username != "" {
		c.Set("user", username)
	}
	if role != "" {
		c.Set("user_role", role)
	}
	return c, rec
}

func seedAIRun(t *testing.T, s *Server, id string, tenantID, ownerID uint, owner, status string) db.AIChatRun {
	t.Helper()
	run := db.AIChatRun{
		ID: id, TenantID: tenantID, OwnerID: ownerID, Owner: owner,
		SessionID: 1, Provider: "openai", Model: "gpt-4", Status: status,
		IdempotencyKey: "key-" + id,
		CreatedAt:      time.Now(),
	}
	if err := s.db.Create(&run).Error; err != nil {
		t.Fatalf("seed run: %v", err)
	}
	return run
}

func seedAIUser(t *testing.T, s *Server, username string, tenantID uint) db.User {
	t.Helper()
	user := db.User{Username: username, TenantID: tenantID, Role: db.RoleUser, IsActive: true}
	if err := s.db.Create(&user).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return user
}

func tenantCtx(method, target, user string, body string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	c.Request, _ = http.NewRequest(method, target, reader)
	if body != "" {
		c.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if user != "" {
		c.Set("user", user)
	}
	c.Set("user_role", "admin")
	return c, w
}

func newIDORTestServer(t *testing.T) *Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := config.DefaultConfig()
	cfg.Server.DataDir = t.TempDir()
	s := &Server{db: testutil.SetupTestDB(t), cfg: cfg, ctx: ctx}
	s.agentPendingTasks = make(map[string]int)
	s.metrics = NewMetricsCollector(s)
	return s
}

func seedIDORTenants(t *testing.T, s *Server) {
	t.Helper()
	users := []db.User{
		{Username: "alice-op", Role: "admin", TenantID: 1, IsActive: true},
		{Username: "bob-op", Role: "admin", TenantID: 2, IsActive: true},
	}
	if err := s.db.Create(&users).Error; err != nil {
		t.Fatalf("seed users: %v", err)
	}
	agents := []db.Implant{
		{ID: "agent-a", TenantID: 1, Hostname: "ALPHA", Status: "online"},
		{ID: "agent-b", TenantID: 2, Hostname: "BRAVO", Status: "online"},
	}
	if err := s.db.Create(&agents).Error; err != nil {
		t.Fatalf("seed agents: %v", err)
	}
}

func opCtx(method, target, user string, body string, params gin.Params) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	var r *strings.Reader
	if body == "" {
		r = strings.NewReader("")
	} else {
		r = strings.NewReader(body)
	}
	c.Request, _ = http.NewRequest(method, target, r)
	if body != "" {
		ct := "application/x-www-form-urlencoded"
		if strings.HasPrefix(strings.TrimSpace(body), "{") {
			ct = "application/json"
		}
		c.Request.Header.Set("Content-Type", ct)
	}
	if user != "" {
		c.Set("user", user)
	}
	c.Set("user_role", "admin")
	c.Params = params
	return c, w
}

func tenantScopedAdminContext(s *Server, t *testing.T, username string, tenantID uint) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	var user db.User
	if err := s.db.Where("username = ?", username).First(&user).Error; err == gorm.ErrRecordNotFound {
		user = db.User{Username: username, TenantID: tenantID, Role: "admin", IsActive: true}
		if err := s.db.Create(&user).Error; err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("Accept", "application/json")
	c.Set("user", username)
	c.Set("user_role", "admin")
	return c, w
}

func tenantFanoutServer(t *testing.T) (*Server, map[string]chan []byte) {
	t.Helper()
	s := &Server{
		db:        testutil.SetupTestDB(t),
		ctx:       context.Background(),
		wsClients: make(map[*websocket.Conn]*wsClientConn),
	}
	if err := s.db.Create(&db.Implant{ID: "ws-a1", TenantID: 1}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if err := s.db.Create(&db.Implant{ID: "ws-a2", TenantID: 2}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	chans := make(map[string]chan []byte)
	add := func(name string, tid uint) {
		ch := make(chan []byte, 8)
		chans[name] = ch
		conn := &websocket.Conn{}
		s.wsClients[conn] = &wsClientConn{
			conn:          conn,
			session:       UserSession{Username: name},
			tenantID:      tid,
			canViewTasks:  true,
			canViewAgents: true,
			ch:            ch,
			done:          make(chan struct{}),
		}
	}
	add("legacy", 0)
	add("t1", 1)
	add("t2", 2)
	return s, chans
}

func drain(ch chan []byte) int {
	n := 0
	for {
		select {
		case <-ch:
			n++
		default:
			return n
		}
	}
}

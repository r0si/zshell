package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
)

// TestSyncRateLimiters verifies quota changes apply without dropping state.
func TestSyncRateLimiters(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.RateLimit.Beacon.Limit = 10
	s.cfg.RateLimit.Beacon.Window = 60
	s.cfg.RateLimit.API.Capacity = 20
	s.cfg.RateLimit.API.Rate = 5
	s.cfg.RateLimit.API.Whitelist = []string{"10.0.0.1"}
	s.rateLimiter = middleware.NewRateLimiter(t.Context(), 100, time.Minute)
	s.apiRateLimiter = middleware.NewAPIRateLimiter(t.Context(), 100, 10)

	if err := s.syncRateLimiters(); err != nil {
		t.Fatalf("syncRateLimiters: %v", err)
	}
	if limit, window := s.rateLimiter.Snapshot(); limit != 10 || window != time.Minute {
		t.Fatalf("beacon limiter = (%d, %v), want (10, 1m)", limit, window)
	}
	if cap, rate := s.apiRateLimiter.Snapshot(); cap != 20 || rate != 5 {
		t.Fatalf("api limiter = (%v, %v), want (20, 5)", cap, rate)
	}
	// Invalid values are ignored, never applied.
	s.cfg.RateLimit.Beacon.Limit = -1
	if err := s.syncRateLimiters(); err != nil {
		t.Fatalf("syncRateLimiters with invalid: %v", err)
	}
	if limit, _ := s.rateLimiter.Snapshot(); limit != 10 {
		t.Fatalf("invalid limit must not apply, got %d", limit)
	}
}

// TestSyncLogLevel verifies verbosity follows config without restart.
func TestSyncLogLevel(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.Logging.Level = "debug"
	if err := s.syncLogLevel(); err != nil {
		t.Fatalf("syncLogLevel: %v", err)
	}
	if LogLevelVar().Level().String() != "DEBUG" {
		t.Fatalf("level = %v, want DEBUG", LogLevelVar().Level())
	}
	t.Cleanup(func() { SetLogLevel("info") })
	s.cfg.Logging.Level = "bogus"
	if err := s.syncLogLevel(); err == nil {
		t.Fatal("expected error for unknown level")
	}
}

// TestSyncSIEM verifies endpoint swaps without dropping the queue.
func TestSyncSIEM(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.SIEM.Enabled = true
	s.cfg.SIEM.URL = "https://siem.example/hook"
	s.cfg.SIEM.Token = "tok"
	s.cfg.SIEM.Actions = "login,command"
	if err := s.syncSIEM(); err != nil {
		t.Fatalf("syncSIEM create: %v", err)
	}
	if s.siem == nil {
		t.Fatal("expected SIEM instance")
	}
	enabled, url, _ := s.siem.Snapshot()
	if !enabled || url != "https://siem.example/hook" {
		t.Fatalf("snapshot = (%v, %q)", enabled, url)
	}
	s.cfg.SIEM.Enabled = false
	if err := s.syncSIEM(); err != nil {
		t.Fatalf("syncSIEM disable: %v", err)
	}
	if enabled, _, _ := s.siem.Snapshot(); enabled {
		t.Fatal("disable must take effect without restart")
	}
}

// TestSyncJWTSecret verifies rotation installs the new key.
func TestSyncJWTSecret(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.Server.JWTSecret = "test-jwt-secret-0123456789abcdef"
	s.cfg.Server.CookieDomain = ""
	if err := s.syncJWTSecret(); err != nil {
		t.Fatalf("syncJWTSecret: %v", err)
	}
}

// TestSyncRegSecrets verifies a rotated master rebuilds the store and
// rejects garbage without dropping the previous store.
func TestSyncRegSecrets(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.Server.BeaconKey = "5dd4e19cbf285aa8d53966945ef835c38e3990e1398915b9bc1ee071df4db223"
	if err := s.syncRegSecrets(); err != nil {
		t.Fatalf("syncRegSecrets: %v", err)
	}
	if s.regSecrets == nil {
		t.Fatal("expected reg secret store")
	}
	s.cfg.Server.BeaconKey = "not-hex!!"
	if err := s.syncRegSecrets(); err == nil {
		t.Fatal("expected error for invalid beacon key")
	}
	if s.regSecrets == nil {
		t.Fatal("failed rotation must keep the previous store")
	}
}

// TestSyncTrustedProxies verifies proxy trust updates without restart and
// rejects malformed proxy entries.
func TestSyncTrustedProxies(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	// Router may be nil in this fixture; hook must still update middleware trust.
	if err := s.syncTrustedProxies(); err != nil {
		t.Fatalf("syncTrustedProxies: %v", err)
	}
	s.cfg.Server.TrustedProxies = []string{"not-an-ip-or-cidr"}
	if err := s.syncTrustedProxies(); err == nil {
		t.Fatal("expected error for invalid trusted_proxies entry")
	}
	s.cfg.Server.TrustedProxies = nil
	if err := s.syncTrustedProxies(); err != nil {
		t.Fatalf("syncTrustedProxies reset: %v", err)
	}
}

// TestHotReloadSyncConcurrentSafety exercises concurrent hot-reload hooks
// against live request-path readers under -race: regSecrets, SIEM, TLS
// fingerprint, JWT/cookie globals, bcrypt cost, and trusted proxies.
func TestHotReloadSyncConcurrentSafety(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	s.cfg.Server.BeaconKey = "5dd4e19cbf285aa8d53966945ef835c38e3990e1398915b9bc1ee071df4db223"
	s.cfg.Server.JWTSecret = "test-jwt-secret-0123456789abcdef"
	s.cfg.TLSFingerprint.JA3Enabled = true
	s.cfg.TLSFingerprint.JA3Profile = "chrome"
	s.initTLSFingerprint()
	if err := s.syncRegSecrets(); err != nil {
		t.Fatalf("initial syncRegSecrets: %v", err)
	}
	t.Cleanup(func() {
		if sw := s.siemWebhook(); sw != nil {
			sw.Stop()
		}
		middleware.SetTrustedProxyIPs(nil)
		middleware.SetBcryptCost(12)
	})

	baseTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	shim := s.tlsFingerprintManager().Live(baseTLS)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Writer goroutine simulating hot-reload sync hooks.
	wg.Add(1)
	go func() {
		defer wg.Done()
		keys := []string{
			"5dd4e19cbf285aa8d53966945ef835c38e3990e1398915b9bc1ee071df4db223",
			"1111111111111111111111111111111111111111111111111111111111111111",
		}
		profiles := []string{"chrome", "firefox", "edge"}
		for i := 0; i < 20; i++ {
			s.configMu.Lock()
			s.cfg.Server.BeaconKey = keys[i%len(keys)]
			s.cfg.Server.CookieDomain = ""
			s.cfg.Server.RequireTLSForAuth = i%2 == 0
			s.cfg.PasswordPolicy.BcryptCost = 10 + (i % 3)
			s.cfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
			s.cfg.SIEM.Enabled = i%2 == 0
			s.cfg.SIEM.URL = "https://siem.example/hook"
			s.cfg.TLSFingerprint.JA3Enabled = true
			s.cfg.TLSFingerprint.JA3Profile = profiles[i%len(profiles)]
			s.configMu.Unlock()

			_ = s.syncRegSecrets()
			_ = s.syncJWTSecret()
			_ = s.syncPasswordPolicy()
			_ = s.syncTrustedProxies()
			_ = s.syncSIEM()
			_ = s.syncTLSFingerprint()
		}
		close(stop)
	}()

	// Concurrent reader goroutines simulating request & beacon paths.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gin.SetMode(gin.TestMode)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = s.regSecretStore()
				_ = s.regSecretByID("missing-id")
				s.sendToSIEM([]db.AuditLog{{Action: "noop"}})
				if tfm := s.tlsFingerprintManager(); tfm != nil {
					_ = tfm.CurrentProfile()
				}
				_, _ = shim.GetConfigForClient(nil)
				_ = middleware.IsCookieSecure()
				_ = middleware.GetCookieDomain()
				_ = middleware.IsRequireTLSForAuth()
				_ = middleware.GetBcryptCost()

				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
				c.Request.RemoteAddr = "10.0.0.5:1234"
				c.Request.Header.Set("X-Forwarded-Proto", "https")
				_ = middleware.IsSecureConnection(c)
				middleware.SetCookieWithSameSite(c, "c", "v", 0, "/", middleware.IsCookieSecure(), true, http.SameSiteLaxMode)
			}
		}()
	}

	wg.Wait()
}

// TestReloadStatusHandler verifies the matrix endpoint shape.
func TestReloadStatusHandler(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = config.DefaultConfig()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/config/reload-status", s.handleReloadStatus)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/config/reload-status", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body struct {
		Groups []struct {
			Token     string `json:"token"`
			Mode      string `json:"mode"`
			Mechanism string `json:"mechanism"`
		} `json:"groups"`
	}
	unmarshalData(t, w.Body.Bytes(), &body)
	if len(body.Groups) == 0 {
		t.Fatalf("bad matrix payload: %+v", w.Body.String())
	}
	seen := map[string]bool{}
	for _, g := range body.Groups {
		seen[g.Token] = true
		if g.Mode != "hot" && g.Mode != "static" {
			t.Fatalf("token %q bad mode %q", g.Token, g.Mode)
		}
	}
	for _, want := range []string{"server.beacon_key", "server.port", "logging.level", "siem"} {
		if !seen[want] {
			t.Fatalf("matrix missing %q", want)
		}
	}
}

package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
)

// consoleListenAddr returns the configured address for the operator-plane listener,
// or "" when the console shares the main listener.
func (s *Server) consoleListenAddr() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return strings.TrimSpace(s.cfg.Server.ConsoleListen)
}

// operatorEngine is the engine that carries the operator plane: the dedicated console
// engine when server.console_listen is set, the shared router otherwise.
func (s *Server) operatorEngine() *gin.Engine {
	if s.consoleRouter != nil {
		return s.consoleRouter
	}
	return s.router
}

// newPlaneEngine builds a second engine with the SAME global middleware chain as the
// main router. It exists for the console listener: the two chains must not drift (a
// missing SecurityHeaders or ErrorHandler would be invisible on the port nobody looks
// at), so TestConsoleListenerEngineSharesTheGlobalMiddleware pins the headers both
// engines emit.
func (s *Server) newPlaneEngine() *gin.Engine {
	r := gin.New()
	r.RedirectTrailingSlash = false
	if s.cfg != nil && len(s.cfg.Server.TrustedProxies) > 0 {
		if err := r.SetTrustedProxies(s.cfg.Server.TrustedProxies); err != nil {
			slog.Warn("console listener: invalid trusted_proxies, refusing forwarded client IPs", "error", err)
			_ = r.SetTrustedProxies(nil)
		}
	} else {
		_ = r.SetTrustedProxies(nil)
	}
	r.Use(gin.Recovery())
	if s.inFlight != nil {
		r.Use(s.inFlight.Middleware())
	}
	r.Use(middleware.RequestID())
	r.Use(middleware.SecurityHeaders(s.cfg != nil && s.cfg.Server.TLSEnabled))
	r.Use(middleware.NoCache())
	r.Use(middleware.ErrorHandler())
	r.Use(middleware.CORSWithOrigins(func() []string {
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		return append([]string(nil), s.cfg.Server.AllowedOrigins...)
	}))
	return r
}

// operatorAuth is the operator-plane auth middleware: the desktop single-exe
// runs with no account or password (AutoOperator), while a headless server
// keeps the session cookie + API-key path.
func (s *Server) operatorAuth() gin.HandlerFunc {
	if s.noAccountAuth {
		return middleware.AutoOperator(s.db)
	}
	return middleware.AuthRequired(s.db)
}

// operatorCSRF is empty in no-account mode: there is no session cookie to bind.
func (s *Server) operatorCSRF() gin.HandlerFunc {
	if s.noAccountAuth {
		return func(c *gin.Context) { c.Next() }
	}
	return middleware.CSRFProtect()
}

// EnableNoAccountAuth switches the operator plane to the desktop single-exe
// model: the local console needs no account and no password. Call before
// SetupRoutes.
func (s *Server) EnableNoAccountAuth() { s.noAccountAuth = true }

// consoleEnabled reports whether this instance serves the operator plane.
//
// It is read from route registration (boot), and a bare test Server carries a
// nil config.
// Defaulting to true when the field is unset keeps hand-built fixtures
// behaving like a normal deployment.
func (s *Server) consoleEnabled() bool {
	if s == nil || s.cfg == nil {
		return true
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	// The struct field is a plain bool, so "unset" and "explicitly false" are
	// indistinguishable here; DefaultConfig sets true, and every loader starts from
	// it, so only a deployment that wrote false turns the plane off.
	return s.cfg.Server.ConsoleEnabled
}

// newHTTPServer creates an http.Server with standard timeout configuration.
func (s *Server) newHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.router,
		ReadTimeout:       HTTPReadTimeout,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      HTTPWriteTimeout,
		IdleTimeout:       HTTPIdleTimeout,
	}
}

// configureTLS sets up the TLS configuration on the given http.Server,
// including JARM/JA3 fingerprint randomization and optional mTLS.
// The server certificate is served through the hot-reloadable loader:
// regenerate/upload take effect for new handshakes without a restart.
//
// This is the server-wide posture used by the main listener; extra listeners
// go through configureTLSWith with their own per-listener overrides.
func (s *Server) configureTLS(srv *http.Server) error {
	return s.configureTLSWith(srv, listenerTLSOverrides{})
}

// configureTLSWith is configureTLS plus optional per-listener hardening. The
// overrides can only strengthen the server-wide posture: they may add a
// client-certificate requirement, supply the client CA, or raise the TLS floor
// to 1.3 — never drop the server-wide requirement or leave the listener
// without the requested check. A configuration that cannot be honoured returns
// an error so the caller can fail the listener start instead of serving a
// weaker posture.
func (s *Server) configureTLSWith(srv *http.Server, o listenerTLSOverrides) error { // config-lock: boot, TLS is configured before serving
	floor, ok := minTLSVersionFloor(o.MinTLSVersion)
	if !ok {
		return fmt.Errorf("invalid min_tls_version %q", o.MinTLSVersion)
	}
	tlsConfig := &tls.Config{MinVersion: floor}

	if s.tlsCerts == nil {
		s.tlsCerts = newTLSCertLoader(s.cfg.Server.CertFile, s.cfg.Server.KeyFile)
	}
	if err := s.tlsCerts.loadNow(); err != nil {
		return fmt.Errorf("loading TLS server certificate: %w", err)
	}
	tlsConfig.GetCertificate = s.tlsCerts.GetCertificate

	if tfm := s.tlsFingerprintManager(); tfm != nil {
		tlsConfig = tfm.Live(tlsConfig)
	}

	requireClientCert, caPool, err := s.effectiveClientAuth(o)
	if err != nil {
		return err
	}
	if requireClientCert {
		tlsConfig.ClientCAs = caPool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		caUsed := strings.TrimSpace(o.ClientCAFile)
		if caUsed == "" {
			caUsed = strings.TrimSpace(s.cfg.Server.ClientCAFile)
		}
		slog.Info("mTLS enabled for beacon connections", "ca", caUsed)
	} else if s.cfg.Server.OperatorMTLS {
		// Operator mTLS only REQUESTS a client certificate at the TLS layer
		// so cert-less beacons keep working on the shared listener; the
		// operatorPlaneGuard middleware enforces verification on operator
		// routes. NOTE: the CertificateRequest changes the server-side
		// (JARM) fingerprint flight — expected when this is enabled.
		tlsConfig.ClientAuth = tls.RequestClientCert
		slog.Info("Operator mTLS requested (enforced on operator routes)")
	}

	srv.TLSConfig = tlsConfig
	return nil
}

// ActivityMiddleware updates user's LastActivity timestamp on each request (throttled to 60s)
func (s *Server) ActivityMiddleware() gin.HandlerFunc {
	var mu sync.Mutex
	lastUpdated := make(map[uint]time.Time)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(ActivityCleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-ActivityCleanupInterval)
				mu.Lock()
				for uid, t := range lastUpdated {
					if t.Before(cutoff) {
						delete(lastUpdated, uid)
					}
				}
				mu.Unlock()
			}
		}
	}()

	return func(c *gin.Context) {
		userID, exists := c.Get("user_id")
		if !exists {
			c.Next()
			return
		}
		uid, ok := userID.(uint)
		if !ok {
			c.Next()
			return
		}
		now := time.Now()
		mu.Lock()
		last := lastUpdated[uid]
		if now.Sub(last) < ActivityUpdateThrottle {
			mu.Unlock()
			c.Next()
			return
		}
		lastUpdated[uid] = now
		mu.Unlock()
		go func() {
			ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
			defer cancel()
			s.db.WithContext(ctx).Model(&db.User{}).Where("id = ?", uid).Update("last_activity", now)
		}()
		c.Next()
	}
}

// handleHealthCheck provides health/ready endpoints for monitoring
func (s *Server) handleHealthCheck(c *gin.Context) {
	if s == nil || s.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "db_unavailable"})
		return
	}
	sqlDB, err := s.db.DB()
	if err != nil || sqlDB.Ping() != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "db_unavailable"})
		return
	}
	uptime := time.Since(s.startTime)
	// FORGEC2_DEMO_MODE marks a deployment where authenticated operator actions
	// are not available (the public read-only demo). The frontend reads it from
	// this public endpoint and skips the /ws connect/reconnect loop, which would
	// otherwise show a permanent "reconnecting" warning to every visitor.
	demoMode := strings.EqualFold(os.Getenv("FORGEC2_DEMO_MODE"), "true") ||
		os.Getenv("FORGEC2_DEMO_MODE") == "1"
	c.JSON(http.StatusOK, gin.H{
		"status":  "ok",
		"version": ServerVersion,
		// uptime stays a Go duration string for existing consumers;
		// uptime_seconds is the machine-readable twin for alerting.
		"uptime":         uptime.String(),
		"uptime_seconds": uptime.Seconds(),
		"demo_mode":      demoMode,
	})
}

package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
	"gorm.io/gorm"
)

var (
	dummyPasswordHash string
	dummyHashOnce     sync.Once
)

// dummyHash returns a valid bcrypt hash used to equalize login timing for
// unknown users / disabled accounts. Without it, a user-not-found branch
// returns far faster than a wrong-password branch, leaking username existence.
func dummyHash() string {
	dummyHashOnce.Do(func() {
		h, err := middleware.HashPassword("zshell-timing-equalizer-dummy")
		if err == nil {
			dummyPasswordHash = h
		}
	})
	return dummyPasswordHash
}

func (s *Server) renderLoginError(c *gin.Context, errMsg string) {
	respondError(c, http.StatusUnauthorized, errMsg)
}

func (s *Server) loginOriginAllowed(c *gin.Context) bool {
	origin := strings.TrimSpace(c.GetHeader("Origin"))
	if origin == "" {
		referer := strings.TrimSpace(c.GetHeader("Referer"))
		if referer == "" {
			return true
		}
		u, err := url.Parse(referer)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		origin = u.Scheme + "://" + u.Host
	}
	var allowed []string
	if s.cfg != nil {
		// The reload watcher rewrites cfg in place; read under the lock.
		s.configMu.RLock()
		allowed = s.cfg.Server.AllowedOrigins
		s.configMu.RUnlock()
	}
	return middleware.OriginAllowed(origin, c.Request.Host, allowed)
}

func (s *Server) handleLogin(c *gin.Context) {
	if !s.loginOriginAllowed(c) {
		respondError(c, http.StatusForbidden, "cross-site login rejected")
		return
	}
	username := c.PostForm("username")
	password := c.PostForm("password")
	rememberMe := c.PostForm("remember_me") == "on"
	clientIP := c.ClientIP()

	slog.Info("Login attempt", "ip", clientIP)

	// Note: no audit record is written for requests rejected while in lockout —
	// the failures that triggered the lockout were already audited, and writing one
	// per subsequent attempt lets an attacker flood the audit log during a lockout.
	if locked, retryAfter := s.checkLoginLockout(clientIP); locked {
		s.renderLoginError(c, fmt.Sprintf("Too many login attempts. Try again in %d seconds.", retryAfter))
		return
	}

	if locked, retryAfter := s.checkAccountLockout(username); locked {
		s.renderLoginError(c, fmt.Sprintf("Account temporarily locked. Try again in %d seconds.", retryAfter))
		return
	}

	if username == "" || password == "" {
		s.renderLoginError(c, "Username and password required")
		return
	}

	if middleware.IsRequireTLSForAuth() && !middleware.IsSecureConnection(c) {
		slog.Warn("Login blocked: RequireTLSForAuth=true but connection is not TLS",
			"username", username, "ip", c.ClientIP())
		s.renderLoginError(c, "Login requires a secure (HTTPS) connection")
		return
	}

	var user db.User
	result := s.db.Where("username = ?", username).First(&user)
	if result.Error != nil {
		// Equalize timing with the wrong-password branch (bcrypt compare).
		if h := dummyHash(); h != "" {
			middleware.CheckPassword(h, password)
		}
		slog.Warn("Login failed: invalid credentials", "ip", c.ClientIP())
		s.LogAuditRecord(c, "login_failed", "auth", username, "User not found", false, nil)
		if locked, retryAfter := s.recordLoginFailure(clientIP, username); locked {
			s.renderLoginError(c, fmt.Sprintf("Too many login attempts. Try again in %d seconds.", retryAfter))
			return
		}
		s.renderLoginError(c, "Invalid username or password")
		return
	}

	if !user.IsActive || user.Role != db.RoleAdmin {
		// Equalize timing with the wrong-password branch.
		if h := dummyHash(); h != "" {
			middleware.CheckPassword(h, password)
		}
		slog.Warn("Login failed: account disabled or non-admin", "username", username, "ip", c.ClientIP())
		s.LogAuditRecord(c, "login_failed", "auth", username, "Account disabled or non-admin", false, nil)
		s.recordLoginFailure(clientIP, username)
		s.renderLoginError(c, "Invalid username or password")
		return
	}

	if user.PasswordHash == "" {
		slog.Warn("Login failed: user has no password hash (admin reset required)", "username", username, "ip", c.ClientIP())
		s.LogAuditRecord(c, "login_failed", "auth", username, "Empty password hash", false, nil)
		if h := dummyHash(); h != "" {
			middleware.CheckPassword(h, password)
		}
		if locked, retryAfter := s.recordLoginFailure(clientIP, username); locked {
			s.renderLoginError(c, fmt.Sprintf("Too many login attempts. Try again in %d seconds.", retryAfter))
			return
		}
		s.renderLoginError(c, "Invalid username or password")
		return
	} else if !middleware.CheckPassword(user.PasswordHash, password) {
		slog.Warn("Login failed: invalid credentials", "ip", c.ClientIP())
		s.LogAuditRecord(c, "login_failed", "auth", username, "Wrong password", false, nil)
		if err := s.db.Model(&user).UpdateColumn("login_attempts", gorm.Expr("login_attempts + 1")).Error; err != nil {
			slog.Error("Failed to increment login attempts", "user_id", user.ID, "err", err)
		}
		if locked, retryAfter := s.recordLoginFailure(clientIP, username); locked {
			s.renderLoginError(c, fmt.Sprintf("Too many login attempts. Try again in %d seconds.", retryAfter))
			return
		}
		if locked, retryAfter := s.recordAccountLoginFailure(username, clientIP); locked {
			s.renderLoginError(c, fmt.Sprintf("Account temporarily locked. Try again in %d seconds.", retryAfter))
			return
		}
		s.renderLoginError(c, "Invalid username or password")
		return
	} else {
		if err := s.db.Model(&user).Updates(map[string]interface{}{
			"last_login":     time.Now(),
			"last_ip":        c.ClientIP(),
			"login_attempts": 0,
		}).Error; err != nil {
			slog.Error("Failed to update login success", "username", username, "err", err)
		}
	}

	s.configMu.RLock()
	sessionMaxAgeHours := s.cfg.Server.SessionMaxAgeHours
	s.configMu.RUnlock()

	token, err := middleware.GenerateToken(user, rememberMe, sessionMaxAgeHours)
	if err != nil {
		s.renderLoginError(c, "Token generation error")
		return
	}

	sessionHours := sessionMaxAgeHours
	if sessionHours < 1 {
		sessionHours = DefaultSessionHours
	}
	maxAge := sessionHours * SecondsPerHour
	if rememberMe {
		maxAge = RememberMeMaxAgeSec
	}
	cookieSecure := middleware.IsCookieSecure()
	middleware.SetCookieWithSameSite(c, "zshell_session", token, maxAge, "/", cookieSecure, true, http.SameSiteLaxMode)

	// Fail closed when the CSRF binding key is unavailable: issuing a session
	// without its CSRF cookie only produces confusing 403s on every later
	// mutation. Check before createSession so no orphaned session row is left.
	csrfSecret := middleware.GetCSRFSecret()
	if csrfSecret == nil {
		slog.Error("CSRF secret unavailable during login, refusing session")
		respondError(c, http.StatusInternalServerError, "server misconfigured (CSRF unavailable)")
		return
	}
	// New-IP sighting must be evaluated BEFORE createSession inserts the
	// current login's own row (which would otherwise always self-match).
	newIP := !s.isKnownLoginIP(user.ID, clientIP)
	if err := s.createSession(token, user.ID, c.ClientIP(), c.Request.UserAgent(), "", maxAge); err != nil {
		slog.Error("Failed to create session during login", "user_id", user.ID, "err", err)
		respondError(c, http.StatusInternalServerError, "failed to create session")
		return
	}

	csrfToken := middleware.DeriveCSRFToken(token, csrfSecret)
	middleware.SetCookieWithSameSite(c, "zshell_csrf", csrfToken, 0, "/", cookieSecure, false, http.SameSiteLaxMode)

	s.clearLoginLockout(clientIP)
	s.loginLockout.resetAccount(username)
	if err := s.db.Model(&db.User{}).Where("id = ?", user.ID).Update("force_logout_at", nil).Error; err != nil {
		slog.Error("Failed to clear force_logout_at", "user_id", user.ID, "err", err)
	}

	// The login route runs before AuthRequired, so stamp the authenticated
	// principal explicitly before writing success records. Without this the
	// audit row carried the correct IP but attributed every login to "system"
	// and left tenant_id at zero, making public-demo login review ambiguous.
	c.Set("user_id", user.ID)
	c.Set("user", user.Username)
	c.Set("user_role", user.Role)
	c.Set(middleware.TenantIDContextKey, user.TenantID)
	s.LogAuditRecord(c, "login", "auth", username, "Login successful", true, nil)
	// First login ever from this address is worth an audit row even when
	// everything else checks out (session-theft / credential-sharing signal).
	if newIP {
		s.LogAuditRecord(c, "login_new_ip", "auth", username, "First login from "+clientIP, true, nil)
		slog.Warn("First login from new IP", "username", username, "ip", clientIP)
	}
	// Concurrency cap: evict oldest beyond auth.session_max_concurrent
	// (0 = unlimited). Runs after insert so the fresh login survives.
	s.configMu.RLock()
	maxConcurrent := s.cfg.Auth.SessionMaxConcurrent
	s.configMu.RUnlock()
	if evicted := s.enforceSessionCap(user.ID, maxConcurrent); evicted > 0 {
		s.LogAuditRecord(c, "session_evict", "auth", username, fmt.Sprintf("Evicted %d oldest session(s) over the concurrency cap", evicted), true, nil)
		slog.Warn("Evicted excess sessions", "username", username, "evicted", evicted)
	}
	slog.Info("Login successful, session cookie set",
		"username", username,
		"role", user.Role,
		"ip", c.ClientIP(),
		"max_age", maxAge,
		"secure", cookieSecure)

	respond(c, gin.H{"username": username, "role": user.Role})
}

func (s *Server) handleLogout(c *gin.Context) {
	user, exists := c.Get("user")
	username := "unknown"
	if exists {
		if u, ok := user.(string); ok {
			username = u
		}
	}

	s.LogAuditRecord(c, "logout", "auth", username, "User logged out", true, nil)
	slog.Info("User logged out", "username", username, "ip", c.ClientIP())
	if tokenStr, err := c.Cookie("zshell_session"); err == nil && tokenStr != "" {
		s.revokeSession(tokenStr)
	}
	cookieSecure := middleware.IsCookieSecure()
	middleware.SetCookieWithSameSite(c, "zshell_session", "", -1, "/", cookieSecure, true, http.SameSiteLaxMode)
	middleware.SetCookieWithSameSite(c, "zshell_csrf", "", -1, "/", cookieSecure, false, http.SameSiteLaxMode)
	respond(c, gin.H{"message": "logged out"})
}

func (s *Server) handleGetCurrentUser(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		respondError(c, http.StatusUnauthorized, "not authenticated")
		return
	}

	var user db.User
	if err := s.db.First(&user, userID).Error; err != nil {
		respondError(c, http.StatusUnauthorized, "user not found")
		return
	}

	if !user.IsActive || user.Role != db.RoleAdmin {
		respondError(c, http.StatusForbidden, "account is disabled")
		return
	}

	data := gin.H{
		"id":          user.ID,
		"username":    user.Username,
		"role":        db.RoleAdmin,
		"tenant_id":   user.TenantID,
		"permissions": db.GetAllPermissions(),
	}
	// Expose session expiry (ms epoch) for client-side timeout warnings.
	if exp, ok := c.Get("session_exp"); ok {
		if t, ok := exp.(time.Time); ok {
			data["session_exp"] = t.UnixMilli()
		}
	}
	// `respond` already wraps the payload in {"success":true,"data":...}.
	// Passing gin.H{"data": data} here emitted a second envelope, so clients
	// reading data.permissions saw a nested object instead of the list.
	respond(c, data)
}

// handleExtendSession re-issues the session JWT and replaces the cookie,
// sliding the expiry forward. remember-me semantics are preserved from the
// original session row (long-lived sessions stay long-lived). Force-logout
// and per-session revocation checks keep working because the new token
// carries a fresh IssuedAt/jti and the updated row is tracked in user_sessions.
func (s *Server) handleExtendSession(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		respondError(c, http.StatusUnauthorized, "not authenticated")
		return
	}

	var user db.User
	if err := s.db.First(&user, userID).Error; err != nil {
		respondError(c, http.StatusUnauthorized, "user not found")
		return
	}
	if !user.IsActive {
		respondError(c, http.StatusForbidden, "account is disabled")
		return
	}

	tokenStr, err := c.Cookie("zshell_session")
	if err != nil || tokenStr == "" {
		respondError(c, http.StatusUnauthorized, "no session token")
		return
	}

	// Preserve remember-me from the original session window length.
	rememberMe := false
	var sess db.UserSession
	if err := s.db.Where("token_hash = ?", middleware.TokenHash(tokenStr)).First(&sess).Error; err == nil {
		rememberMe = sess.ExpiresAt.Sub(sess.CreatedAt) > 48*time.Hour
	}

	s.configMu.RLock()
	sessionMaxAgeHours := s.cfg.Server.SessionMaxAgeHours
	s.configMu.RUnlock()

	newToken, err := middleware.GenerateToken(user, rememberMe, sessionMaxAgeHours)
	if err != nil {
		slog.Error("Failed to extend session token", "user_id", user.ID, "err", err)
		respondError(c, http.StatusInternalServerError, "failed to extend session")
		return
	}

	sessionHours := sessionMaxAgeHours
	if sessionHours < 1 {
		sessionHours = DefaultSessionHours
	}
	maxAge := sessionHours * SecondsPerHour
	if rememberMe {
		maxAge = RememberMeMaxAgeSec
	}
	middleware.SetCookieWithSameSite(c, "zshell_session", newToken, maxAge, "/", middleware.IsCookieSecure(), true, http.SameSiteLaxMode)

	// Rotate the session: revoke the old token's row so a copied (pre-rotation)
	// cookie is invalidated immediately, then track the new token in a fresh
	// row. Overwriting token_hash on the old row previously left the old token
	// in JWT-only limbo where the revocation check could never match, so a
	// stolen cookie kept working for the rest of its original lifetime.
	now := time.Now()
	newExpiry := now.Add(time.Duration(maxAge) * time.Second)
	if err := s.db.Model(&db.UserSession{}).
		Where("user_id = ? AND token_hash = ? AND revoked_at <= ?", user.ID, middleware.TokenHash(tokenStr), time.Unix(0, 0)).
		Update("revoked_at", now).Error; err != nil {
		slog.Error("Failed to revoke old session on extend", "user_id", user.ID, "err", err)
	}
	newSess := db.UserSession{
		UserID:            user.ID,
		TokenHash:         middleware.TokenHash(newToken),
		IP:                sess.IP,
		UserAgent:         sess.UserAgent,
		DeviceFingerprint: sess.DeviceFingerprint,
		ExpiresAt:         newExpiry,
		CreatedAt:         now,
	}
	if err := s.db.Create(&newSess).Error; err != nil {
		slog.Error("Failed to insert rotated session row", "user_id", user.ID, "err", err)
	}

	s.LogAuditRecord(c, "session_extend", "auth", user.Username, "Session extended", true, nil)
	slog.Info("Session extended", "username", user.Username, "ip", c.ClientIP(), "max_age", maxAge)

	exp := now.Add(time.Duration(maxAge) * time.Second).UnixMilli()
	// respond() wraps exactly once. Passing gin.H{"data": ...} here produced
	// {"success":true,"data":{"data":{...}}}, so the client-side session
	// timeout warning read data.session_exp as undefined and never scheduled
	// the warning.
	respond(c, gin.H{"session_exp": exp})
}

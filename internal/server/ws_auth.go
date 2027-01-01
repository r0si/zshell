package server

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
)

// loopbackPeer reports whether a request's direct peer is loopback. Only the
// loopback operator listener can skip the session cookie.
func loopbackPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// localOperatorClaims resolves the single local operator row used by the
// no-account console. Creates the row when a restored database has no admin.
func (s *Server) localOperatorClaims() (*middleware.Claims, bool) {
	var user db.User
	if err := s.db.Where("is_active = ? AND role = ?", true, db.RoleAdmin).Order("id asc").First(&user).Error; err != nil {
		user = db.User{Username: "operator", Role: db.RoleAdmin, IsActive: true}
		if createErr := s.db.Create(&user).Error; createErr != nil {
			return nil, false
		}
	}
	return &middleware.Claims{UserID: user.ID, Username: user.Username, Role: user.Role}, true
}

// wsAuthInterval is how often a live operator/notification WebSocket re-checks
// that its session is still valid (force-logout, disable, revoke). Without
// this, AuthRequired rejections on HTTP never reach an already-upgraded socket.
const wsAuthInterval = 30 * time.Second

// authenticateOperatorWS validates the zshell_session cookie for operator
// WebSocket endpoints with the same checks as AuthRequired: parseable token,
// live (non-revoked) session row, user still active, and force-logout not
// after token IssuedAt. On failure it writes the JSON error and returns false.
func (s *Server) authenticateOperatorWS(c *gin.Context) (*middleware.Claims, string, bool) {
	tokenStr, err := c.Cookie("zshell_session")
	if err != nil || tokenStr == "" {
		// No-account desktop console: the teamserver runs in the desktop
		// process and the operator plane is loopback-only, so the loopback
		// peer is the local operator. A headless deployment keeps requiring
		// the session cookie, even from loopback.
		if s.noAccountAuth && loopbackPeer(c.Request.RemoteAddr) {
			claims, ok := s.localOperatorClaims()
			if !ok {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "error": "operator unavailable"})
				return nil, "", false
			}
			return claims, "", true
		}
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "error": "no session token"})
		return nil, "", false
	}
	if tokenStr != "" {
		claims, err := middleware.ParseToken(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "error": "invalid token"})
			return nil, "", false
		}
		revoked, err := s.isSessionRevoked(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"success": false, "error": "auth_unavailable"})
			return nil, "", false
		}
		if revoked {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "error": "session_revoked"})
			return nil, "", false
		}
		if !s.wsSessionUserOK(claims) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "error": "session_expired"})
			return nil, "", false
		}
		return claims, tokenStr, true
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "error": "no session token"})
	return nil, "", false
}

// wsSessionUserOK re-loads the token's user and applies the AuthRequired
// account checks (IsActive + force-logout vs IssuedAt). A DB error fails
// closed so a wedged database cannot keep a disabled session alive.
func (s *Server) wsSessionUserOK(claims *middleware.Claims) bool {
	if claims == nil {
		return false
	}
	var user db.User
	if err := s.db.Where("id = ?", claims.UserID).First(&user).Error; err != nil {
		return false
	}
	if !user.IsActive {
		return false
	}
	if !user.ForceLogoutAt.IsZero() && claims.IssuedAt != nil &&
		user.ForceLogoutAt.After(claims.IssuedAt.Time) {
		return false
	}
	return true
}

// startWSAuthRecheck periodically re-validates a live operator WS session and
// closes the connection when the account is disabled, force-logged-out, the
// session row is revoked, or previously granted task/presence access is removed.
func (s *Server) startWSAuthRecheck(tokenStr string, claims *middleware.Claims, done <-chan struct{}, hadTaskAccess, hadPresenceAccess, hadAgentAccess bool, closeFn func()) {
	if claims == nil || closeFn == nil {
		return
	}
	if tokenStr == "" && !s.noAccountAuth {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("WS auth recheck goroutine panicked", "panic", r)
			}
		}()
		var ctxDone <-chan struct{}
		if s.ctx != nil {
			ctxDone = s.ctx.Done()
		}
		ticker := time.NewTicker(wsAuthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctxDone:
				return
			case <-done:
				return
			case <-ticker.C:
				if tokenStr == "" {
					// Local no-account socket: re-check the operator row only.
					if !s.wsSessionUserOK(claims) {
						closeFn()
						return
					}
					continue
				}
				if !s.wsSessionStillValid(tokenStr, claims, hadTaskAccess, hadPresenceAccess, hadAgentAccess) {
					closeFn()
					return
				}
			}
		}
	}()
}

// wsSessionStillValid is the periodic form of the connect-time auth checks.
// hadTaskAccess snapshots the authority present when the socket opened: a
// socket that never had task access stays useful for non-task events, while a
// socket that had it must disconnect promptly when that permission is revoked.
func (s *Server) wsSessionStillValid(tokenStr string, claims *middleware.Claims, hadTaskAccess, hadPresenceAccess, hadAgentAccess bool) bool {
	revoked, err := s.isSessionRevoked(tokenStr)
	if err != nil || revoked {
		return false
	}
	if !s.wsSessionUserOK(claims) {
		return false
	}
	if hadTaskAccess && !s.userCanViewTasks(claims.Username) {
		return false
	}
	if hadPresenceAccess && !s.userCanViewPresence(claims.Username) {
		return false
	}
	if hadAgentAccess && !s.userCanViewAgents(claims.Username) {
		return false
	}
	return true
}

package middleware

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

const minJWTSecretLen = 32

var jwtSecret atomic.Value

// prevJWTSecret holds the pre-rotation signing key so in-flight operator
// sessions survive a jwt_secret hot-reload. Entries expire after
// jwtGracePeriod; rotation timestamps come from rotation time, not config.
var prevJWTSecret atomic.Value // jwtGraceEntry | nil

type jwtGraceEntry struct {
	key     []byte
	expires time.Time
}

// jwtGracePeriod bounds how long pre-rotation tokens stay valid.
const jwtGracePeriod = 5 * time.Minute

// jwtSigningKeys returns the current key first, then the unexpired previous
// key (if any) for rotation grace.
func jwtSigningKeys() [][]byte {
	keys := [][]byte{}
	if cur, ok := jwtSecret.Load().([]byte); ok && len(cur) > 0 {
		keys = append(keys, cur)
	}
	if prev, ok := prevJWTSecret.Load().(jwtGraceEntry); ok && len(prev.key) > 0 && time.Now().Before(prev.expires) {
		keys = append(keys, prev.key)
	}
	return keys
}

// trustedProxyIPs holds the operator-configured proxy IPs/CIDRs whose
// X-Forwarded-* headers are trusted (set via SetTrustedProxyIPs).
var trustedProxyIPs atomic.Value // []netip.Prefix

// ValidateTrustedProxies checks that every non-empty entry in proxies is a
// valid IP address or CIDR prefix.
func ValidateTrustedProxies(proxies []string) error {
	for _, p := range proxies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, err := netip.ParseAddr(p); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(p); err == nil {
			continue
		}
		return fmt.Errorf("invalid trusted proxy %q", p)
	}
	return nil
}

// SetTrustedProxyIPs configures the reverse proxies whose X-Forwarded-Proto
// header IsSecureConnection may trust. An empty list disables header trust.
func SetTrustedProxyIPs(proxies []string) {
	prefixes := make([]netip.Prefix, 0, len(proxies))
	for _, p := range proxies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if addr, err := netip.ParseAddr(p); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		if pref, err := netip.ParsePrefix(p); err == nil {
			prefixes = append(prefixes, pref.Masked())
		}
	}
	trustedProxyIPs.Store(prefixes)
}

func peerAddr(c *gin.Context) netip.Addr {
	host, _, err := net.SplitHostPort(c.Request.RemoteAddr)
	if err != nil {
		host = c.Request.RemoteAddr
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return addr.Unmap()
	}
	return netip.Addr{}
}

func isTrustedPeer(c *gin.Context) bool {
	prefixes, _ := trustedProxyIPs.Load().([]netip.Prefix)
	if len(prefixes) == 0 {
		return false
	}
	addr := peerAddr(c)
	if !addr.IsValid() {
		return false
	}
	for _, pref := range prefixes {
		if pref.Contains(addr) {
			return true
		}
	}
	return false
}

// apiKeyRateLimiter provides simple per-IP rate limiting for API key auth.
type apiKeyRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*apiKeyLimitEntry
}

type apiKeyLimitEntry struct {
	attempts    int
	windowStart time.Time
}

const (
	apiKeyMaxAttempts = 10
	apiKeyWindowSec   = 60
	apiKeyLockoutSec  = 300
)

func (r *apiKeyRateLimiter) isLocked(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.entries[ip]
	if !ok {
		return false
	}
	if !entry.windowStart.IsZero() && time.Since(entry.windowStart) > time.Duration(apiKeyLockoutSec)*time.Second {
		delete(r.entries, ip)
		return false
	}
	return entry.attempts >= apiKeyMaxAttempts
}

func (r *apiKeyRateLimiter) recordFailure(ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.entries[ip]
	if !ok {
		if len(r.entries) >= 10000 {
			r.evictLocked()
		}
		entry = &apiKeyLimitEntry{windowStart: time.Now()}
		r.entries[ip] = entry
	}
	entry.attempts++
	entry.windowStart = time.Now()
}

// evictLocked frees space in the entries map at capacity: first drops entries
// past the lockout window, then evicts the oldest entry (by windowStart)
// instead of a random one so active IPs are not displaced.
func (r *apiKeyRateLimiter) evictLocked() {
	now := time.Now()
	for k, e := range r.entries {
		if now.Sub(e.windowStart) > time.Duration(apiKeyLockoutSec)*time.Second {
			delete(r.entries, k)
		}
	}
	if len(r.entries) < 10000 {
		return
	}
	var oldestK string
	var oldestT time.Time
	for k, e := range r.entries {
		if oldestK == "" || e.windowStart.Before(oldestT) {
			oldestK = k
			oldestT = e.windowStart
		}
	}
	if oldestK != "" {
		delete(r.entries, oldestK)
	}
}

var globalAPIKeyLimiter = &apiKeyRateLimiter{
	entries: make(map[string]*apiKeyLimitEntry),
}

// respondError sends a consistent {success: false, error: msg} envelope.
func respondError(c *gin.Context, status int, msg string) {
	c.JSON(status, gin.H{"success": false, "error": msg})
}

// CookieSecure controls the Secure flag on all cookies (set by InitJWTSecret from config).
// Production request paths should read via IsCookieSecure() so concurrent
// hot-reloads never race.
var CookieSecure bool

// CookieDomain controls the Domain attribute on all cookies (set by InitJWTSecret from config).
// Production request paths should read via GetCookieDomain().
var CookieDomain string

// RequireTLSForAuth when true, prevents session cookies from being issued
// unless the connection is TLS (X-Forwarded-Proto: https or direct TLS).
// Production request paths should read via IsRequireTLSForAuth().
var RequireTLSForAuth bool

var (
	authGlobalsMu        sync.Mutex
	cookieSecureVal      atomic.Bool
	requireTLSForAuthVal atomic.Bool
	cookieDomainVal      atomic.Value // string
	bcryptCostVal        atomic.Int32
)

// IsCookieSecure returns the active Secure flag for cookies safely across concurrent reloads.
func IsCookieSecure() bool {
	return cookieSecureVal.Load()
}

// GetCookieDomain returns the active cookie Domain attribute safely across concurrent reloads.
func GetCookieDomain() string {
	if v, ok := cookieDomainVal.Load().(string); ok {
		return v
	}
	return ""
}

// IsRequireTLSForAuth returns whether auth cookies require a TLS connection.
func IsRequireTLSForAuth() bool {
	return requireTLSForAuthVal.Load()
}

// GetBcryptCost returns the active bcrypt cost safely across concurrent reloads.
func GetBcryptCost() int {
	if c := int(bcryptCostVal.Load()); c >= 4 && c <= 31 {
		return c
	}
	return 12
}

const (
	JWTExpiry     = 24 * time.Hour
	JWTLongExpiry = 7 * 24 * time.Hour // "remember me"
	userCacheTTL  = 5 * time.Minute
)

type authCacheEntry struct {
	user      db.User
	expiresAt time.Time
}

// TenantIDContextKey carries the authenticated user's tenant from the auth middleware to
// the request handlers, so tenant scoping does not need its own users lookup on every
// request. The value is a uint; handlers treat a missing value as "look it up".
const TenantIDContextKey = "tenant_id"

// globalUserCache is shared by every AuthRequired instance (web UI, REST
// API, misc routes) so a single invalidation covers all of them. Entries
// are short-TTL replicas of the users table: disable/force-logout paths
// must call InvalidateUserCache, otherwise a disabled user keeps the cached
// record (and their sessions) until TTL expiry.
var (
	globalUserCacheMu sync.RWMutex
	globalUserCache   = make(map[uint]authCacheEntry)
)

// InvalidateUserCache drops a user's cached record so the next request
// re-reads the users table. Call it whenever a user's active state,
// role, or ForceLogoutAt changes (disable, force-logout, delete).
func InvalidateUserCache(userID uint) {
	globalUserCacheMu.Lock()
	delete(globalUserCache, userID)
	globalUserCacheMu.Unlock()
}

// Claims for JWT
type Claims struct {
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// InitJWTSecret initializes the JWT secret and cookie secure flag from config.
// If the secret is shorter than 32 characters, it auto-generates a secure random
// secret and logs a warning.
func InitJWTSecret(cfg *config.Config, configPath string) error {
	secret := cfg.Server.JWTSecret
	if secret == "" {
		slog.Warn("JWT secret is empty, auto-generating a secure random secret")
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("JWT secret is empty and cannot generate random secret: %w", err)
		}
		cfg.Server.JWTSecret = hex.EncodeToString(b)
		if configPath != "" {
			if err := cfg.Save(configPath); err != nil {
				slog.Error("Failed to save auto-generated JWT secret to config", "error", err)
			}
		}
		secret = cfg.Server.JWTSecret
	}
	if len(secret) < minJWTSecretLen {
		slog.Warn("JWT secret is too short, auto-generating a secure random secret",
			"length", len(secret), "min_required", minJWTSecretLen)
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("JWT secret is too short and cannot generate random secret: %w", err)
		}
		cfg.Server.JWTSecret = hex.EncodeToString(b)
		if configPath != "" {
			if err := cfg.Save(configPath); err != nil {
				slog.Error("Failed to save auto-generated JWT secret to config", "error", err)
			}
		}
		secret = cfg.Server.JWTSecret
	}
	jwtRotateSecret(secret)
	authGlobalsMu.Lock()
	CookieSecure = cfg.Server.TLSEnabled
	CookieDomain = cfg.Server.CookieDomain
	RequireTLSForAuth = cfg.Server.RequireTLSForAuth
	cookieSecureVal.Store(cfg.Server.TLSEnabled)
	cookieDomainVal.Store(cfg.Server.CookieDomain)
	requireTLSForAuthVal.Store(cfg.Server.RequireTLSForAuth)
	authGlobalsMu.Unlock()
	if !cfg.Server.TLSEnabled {
		if cfg.Server.RequireTLSForAuth {
			slog.Warn("Cookie Secure flag disabled but RequireTLSForAuth=true — session cookies will NOT be set on non-TLS connections")
		} else {
			slog.Warn("Cookie Secure flag is disabled (TLS not enabled) — session cookies will be sent over plain HTTP")
		}
	}
	return nil
}

// jwtRotateSecret installs a new signing key, keeping the previous one for
// jwtGracePeriod so hot-reload rotation does not kick every operator out.
// Idempotent for identical values (file watcher double-fires, restarts).
func jwtRotateSecret(secret string) {
	if cur, ok := jwtSecret.Load().([]byte); ok && string(cur) == secret {
		return
	}
	if cur, ok := jwtSecret.Load().([]byte); ok && len(cur) > 0 {
		prevJWTSecret.Store(jwtGraceEntry{key: cur, expires: time.Now().Add(jwtGracePeriod)})
	}
	jwtSecret.Store([]byte(secret))
}

// parseClaimsWithGrace parses HMAC claims trying the current key first,
// then the unexpired rotation-grace key, so hot-reload rotation does not
// kick operators out mid-session.
func parseClaimsWithGrace(tokenStr string, claims *Claims) (*jwt.Token, error) {
	keys := jwtSigningKeys()
	if len(keys) == 0 {
		return nil, fmt.Errorf("no JWT signing key configured")
	}
	var lastErr error
	for _, key := range keys {
		token, err := jwt.ParseWithClaims(tokenStr, claims, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return key, nil
		})
		if err == nil && token.Valid {
			return token, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("invalid token")
	}
	return nil, lastErr
}

// Gin's SetCookie does not support SameSite, so we use http.SetCookie directly.
func SetCookieWithSameSite(c *gin.Context, name, value string, maxAge int, path string, secure, httpOnly bool, sameSite http.SameSite) {
	domain := GetCookieDomain()
	// #nosec G124 -- secure/httpOnly/sameSite are caller-supplied; every caller passes the deployment-wide values.
	http.SetCookie(c.Writer, &http.Cookie{ // #nosec G124
		Name:     name,
		Value:    value,
		MaxAge:   maxAge,
		Path:     path,
		Domain:   domain,
		Secure:   secure,
		HttpOnly: httpOnly,
		SameSite: sameSite,
	})
}

// IsSecureConnection returns true if the request arrived over TLS, either
// directly or via a trusted reverse proxy that sets X-Forwarded-Proto: https.
// The X-Forwarded-Proto header is only honored when the direct peer is a
// configured trusted proxy; otherwise any client could spoof it on a plaintext
// connection.
func IsSecureConnection(c *gin.Context) bool {
	if c.Request.TLS != nil {
		return true
	}
	if !isTrustedPeer(c) {
		return false
	}
	return strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

func authFail(c *gin.Context, logMsg string, args ...any) {
	if len(args) > 0 {
		slog.Warn(logMsg, args...)
	} else {
		slog.Debug(logMsg)
	}
	respondError(c, http.StatusUnauthorized, "unauthorized")
	c.Abort()
}

// clearSessionCookie removes the zshell_session cookie (used on auth failures).
func clearSessionCookie(c *gin.Context) {
	SetCookieWithSameSite(c, "zshell_session", "", -1, "/", IsCookieSecure(), true, http.SameSiteLaxMode)
}

// AutoOperator is the single-exe desktop operator auth: the embedded teamserver
// has no account and no password for the local console. Loopback console
// requests are attributed to the single operator row. Non-loopback requests
// (a remote client, a misconfigured bind) fall back to the normal session/API-key
// auth so enabling one binary never exposes an unauthenticated remote operator API.
func AutoOperator(database *gorm.DB) gin.HandlerFunc {
	apiKeyAuth := AuthRequired(database)
	return func(c *gin.Context) {
		if !loopbackPeer(c.Request.RemoteAddr) {
			apiKeyAuth(c)
			return
		}
		if c.GetHeader("X-API-Key") != "" {
			apiKeyAuth(c)
			return
		}
		var user db.User
		if err := database.Where("is_active = ? AND role = ?", true, db.RoleAdmin).Order("id asc").First(&user).Error; err != nil {
			// No seeded admin (restored DB, manual purge): create the local
			// operator with an unusable password hash — login is never offered.
			user = db.User{Username: "operator", Role: db.RoleAdmin, IsActive: true}
			if createErr := database.Create(&user).Error; createErr != nil {
				respondError(c, http.StatusServiceUnavailable, "operator unavailable")
				c.Abort()
				return
			}
		}
		c.Set("user_id", user.ID)
		c.Set("user", user.Username)
		c.Set("user_role", user.Role)
		c.Set(TenantIDContextKey, user.TenantID)
		c.Next()
	}
}

// loopbackPeer reports whether the direct peer is loopback.
func loopbackPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// AuthRequired middleware for web UI - validates JWT + DB user active
func AuthRequired(database *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		// API key authentication (X-API-Key header)
		if apiKey := c.GetHeader("X-API-Key"); apiKey != "" {
			clientIP := c.ClientIP()
			if globalAPIKeyLimiter.isLocked(clientIP) {
				authFail(c, "Auth failed: API key rate limit exceeded", "path", c.Request.URL.Path, "ip", clientIP)
				return
			}
			h := sha256.Sum256([]byte(apiKey))
			hash := hex.EncodeToString(h[:])
			var ak db.APIKey
			if database.Where("key_hash = ? AND active = ?", hash, true).First(&ak).Error == nil {
				if ak.ExpiresAt.IsZero() || time.Now().Before(ak.ExpiresAt) {
					var user db.User
					if database.Where("id = ? AND is_active = ? AND role = ?", ak.UserID, true, db.RoleAdmin).First(&user).Error == nil {
						// Scoped keys are source-bound: a stolen key is only
						// useful from the owner's networks.
						if !db.KeyCIDRAllows(ak.AllowedCIDRs, clientIP) {
							authFail(c, "Auth failed: API key not allowed from this IP", "path", c.Request.URL.Path, "ip", clientIP)
							return
						}
						database.Model(&ak).Update("last_used", time.Now())
						c.Set("user_id", user.ID)
						c.Set("user", user.Username)
						c.Set("user_role", user.Role)
						// The tenant travels with the authenticated row so the server does
						// not have to re-SELECT users on every scoped request. The handler
						// side falls back to a lookup when this is absent.
						c.Set(TenantIDContextKey, user.TenantID)
						// nil = legacy full-access key; non-nil = capability
						// set enforced by RequireAdmin.
						c.Set("api_key_scopes", db.KeyScopeSet(ak.Scopes))
						c.Set("api_key_id", ak.ID)
						// API-key requests carry no session cookie; CSRFProtect
						// skips validation for them (the bearer header itself
						// is not attachable cross-origin).
						c.Set("auth_via_api_key", true)
						c.Next()
						return
					}
				}
			}
			globalAPIKeyLimiter.recordFailure(clientIP)
			authFail(c, "Auth failed: invalid API key", "path", c.Request.URL.Path, "ip", clientIP)
			return
		}

		tokenStr, err := c.Cookie("zshell_session")
		if err != nil {
			authFail(c, "Auth failed: no session token", "path", c.Request.URL.Path, "ip", c.ClientIP())
			return
		}
		if tokenStr == "" {
			authFail(c, "Auth failed: no session token", "path", c.Request.URL.Path, "ip", c.ClientIP())
			return
		}

		token, err := parseClaimsWithGrace(tokenStr, &Claims{})
		if err != nil || !token.Valid {
			clearSessionCookie(c)
			authFail(c, "Auth failed: invalid token", "path", c.Request.URL.Path, "ip", c.ClientIP(), "err", err)
			return
		}

		claims, ok := token.Claims.(*Claims)
		if !ok {
			clearSessionCookie(c)
			authFail(c, "Auth failed: invalid claims", "path", c.Request.URL.Path)
			return
		}

		// Verify user still exists and is active (with short TTL shared
		// cache — see InvalidateUserCache: admin disable/force-logout
		// paths evict the entry so the change takes effect immediately).
		var user db.User
		globalUserCacheMu.RLock()
		entry, cached := globalUserCache[claims.UserID]
		globalUserCacheMu.RUnlock()
		if cached && time.Now().Before(entry.expiresAt) {
			user = entry.user
		} else {
			if database.Where("id = ? AND is_active = ? AND role = ?", claims.UserID, true, db.RoleAdmin).First(&user).Error != nil {
				clearSessionCookie(c)
				authFail(c, "Auth failed: user not found, inactive, or not admin", "user_id", claims.UserID, "username", claims.Username)
				return
			}
			globalUserCacheMu.Lock()
			globalUserCache[claims.UserID] = authCacheEntry{user: user, expiresAt: time.Now().Add(userCacheTTL)}
			// Amortized sweep: drop expired entries once the cache grows
			// past a threshold so it cannot grow unbounded over long uptimes.
			if len(globalUserCache) > 2048 {
				now := time.Now()
				for id, e := range globalUserCache {
					if now.After(e.expiresAt) {
						delete(globalUserCache, id)
					}
				}
			}
			globalUserCacheMu.Unlock()
		}

		c.Set(TenantIDContextKey, user.TenantID)

		// Force-logout check: if user's ForceLogoutAt > token IssuedAt, session was invalidated
		if !user.ForceLogoutAt.IsZero() && claims.IssuedAt != nil {
			if user.ForceLogoutAt.After(claims.IssuedAt.Time) {
				clearSessionCookie(c)
				respondError(c, http.StatusUnauthorized, "session_expired")
				c.Abort()
				return
			}
		}

		// Per-session revocation check (fail closed: a DB error must not
		// resurrect logged-out sessions; 503 for both JSON and browser
		// clients to avoid a redirect loop when the DB is down).
		revoked, err := isSessionRevoked(database, tokenStr)
		if err != nil {
			respondError(c, http.StatusServiceUnavailable, "auth_unavailable")
			c.Abort()
			return
		}
		if revoked {
			clearSessionCookie(c)
			respondError(c, http.StatusUnauthorized, "session_revoked")
			c.Abort()
			return
		}
		// Set user info in context
		c.Set("user_id", user.ID)
		c.Set("user", user.Username)
		c.Set("user_role", user.Role)
		if claims.ExpiresAt != nil {
			c.Set("session_exp", claims.ExpiresAt.Time)
		}
		c.Next()
	}
}

// GenerateToken creates a JWT for the session
func GenerateToken(user db.User, rememberMe bool, sessionMaxAgeHours int) (string, error) {
	expiry := time.Duration(sessionMaxAgeHours) * time.Hour
	if expiry <= 0 || expiry > JWTLongExpiry {
		expiry = JWTExpiry
	}
	if rememberMe {
		expiry = JWTLongExpiry
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	claims := &Claims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        hex.EncodeToString(jti),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(expiry)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret.Load().([]byte))
}

// CheckPassword compares hash
func CheckPassword(hash, password string) bool {
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// BcryptCost is the bcrypt hash cost used for password hashing.
// Set via SetBcryptCost at startup from config; production readers use GetBcryptCost().
var BcryptCost = 12

// SetBcryptCost sets the bcrypt cost for password hashing (clamped to [4, 31]).
func SetBcryptCost(cost int) {
	if cost >= 4 && cost <= 31 {
		authGlobalsMu.Lock()
		BcryptCost = cost
		bcryptCostVal.Store(int32(cost))
		authGlobalsMu.Unlock()
	}
}

// HashPassword for storage
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), GetBcryptCost())
	return string(hash), err
}

// RequireRole returns middleware that restricts access to specified roles
// apiKeyScopes returns the capability set for API-key callers: nil means
// either a session caller or a legacy full-access key (unconstrained).
func apiKeyScopes(c *gin.Context) (map[string]bool, bool) {
	if !c.GetBool("auth_via_api_key") {
		return nil, false
	}
	if v, ok := c.Get("api_key_scopes"); ok {
		if set, ok := v.(map[string]bool); ok {
			return set, true
		}
	}
	return nil, true
}

// IsScopedAPIKey reports whether the request is authenticated by a scoped API
// key. Legacy full-access keys and session cookies return false.
func IsScopedAPIKey(c *gin.Context) bool {
	if c == nil {
		return false
	}
	set, isKey := apiKeyScopes(c)
	return isKey && set != nil
}

// RequireAdmin enforces single-admin authorization on every protected route.
// Only authenticated admin sessions (and full admin API keys) pass.
func RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		if set, isKey := apiKeyScopes(c); isKey && set != nil {
			respondError(c, http.StatusForbidden, "scoped API key denied")
			c.Abort()
			return
		}
		role, exists := c.Get("user_role")
		if !exists {
			respondError(c, http.StatusForbidden, "access denied")
			c.Abort()
			return
		}
		roleStr, ok := role.(string)
		if !ok || roleStr != db.RoleAdmin {
			respondError(c, http.StatusForbidden, "insufficient permissions")
			c.Abort()
			return
		}
		c.Next()
	}
}

// RequireRole is retained as a single-admin alias for RequireAdmin.
func RequireRole(_ ...string) gin.HandlerFunc {
	return RequireAdmin()
}

// RequireAllPermissions is retained as a single-admin alias for RequireAdmin.
func RequireAllPermissions(_ ...string) gin.HandlerFunc {
	return RequireAdmin()
}

// RequirePermission enforces single-admin authorization. Scoped API keys still
// require matching scopes and an admin owner; session callers must be admin.
func RequirePermission(permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if set, isKey := apiKeyScopes(c); isKey && set != nil {
			if c.GetString("user_role") != db.RoleAdmin {
				respondError(c, http.StatusForbidden, "insufficient permissions")
				c.Abort()
				return
			}
			for _, perm := range permissions {
				if set[perm] {
					c.Next()
					return
				}
			}
			respondError(c, http.StatusForbidden, "API key scope denied")
			c.Abort()
			return
		}
		role, exists := c.Get("user_role")
		if !exists {
			respondError(c, http.StatusForbidden, "access denied")
			c.Abort()
			return
		}
		roleStr, ok := role.(string)
		if !ok || roleStr != db.RoleAdmin {
			respondError(c, http.StatusForbidden, "insufficient permissions")
			c.Abort()
			return
		}
		c.Next()
	}
}

// HasPermission reports whether the current request is authorized (admin-only).
func HasPermission(c *gin.Context, permission string) bool {
	if c == nil {
		return false
	}
	if c.GetString("user_role") != db.RoleAdmin {
		return false
	}
	if set, isKey := apiKeyScopes(c); isKey && set != nil {
		return set[permission]
	}
	return true
}

// UserHasPermission resolves a username's CURRENT authority from the DB.
// In single-admin mode, only an active admin account is authorized.
func UserHasPermission(database *gorm.DB, username, _ string) (bool, error) {
	if database == nil || username == "" {
		return false, nil
	}
	var user db.User
	if err := database.Select("role, is_active").Where("username = ?", username).First(&user).Error; err != nil {
		return false, err
	}
	return user.IsActive && user.Role == db.RoleAdmin, nil
}

// ParseToken validates a JWT token string and returns the claims.
func ParseToken(tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := parseClaimsWithGrace(tokenStr, claims)
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}
	return claims, nil
}

func TokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// isSessionRevoked reports whether a session token was revoked. A database
// error is returned (never swallowed): callers must fail closed (503), so a
// wedged database cannot resurrect logged-out sessions.
func isSessionRevoked(database *gorm.DB, tokenStr string) (bool, error) {
	hash := TokenHash(tokenStr)
	var one int
	// LIMIT 1 point lookup on indexed token_hash: COUNT would scan all matches.
	if err := database.Table("user_sessions").
		Select("1").
		Where("token_hash = ? AND revoked_at > ?", hash, time.Unix(0, 0)).
		Limit(1).
		Find(&one).Error; err != nil {
		slog.Warn("Session revocation check failed", "err", err)
		return false, err
	}
	return one == 1, nil
}

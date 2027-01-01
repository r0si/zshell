package server

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
	"gorm.io/gorm"
)

func (s *Server) handleSettingsPage(c *gin.Context) {
	type settingsCounts struct {
		TotalAgents    int64
		OnlineAgents   int64
		PendingTasks   int64
		CompletedTasks int64
		FailedTasks    int64
		TotalAudits    int64
		TotalCreds     int64
		TotalTokens    int64
		TotalSocks     int64
		TotalListeners int64
	}

	// One read window: every s.cfg field this page renders is copied under
	// configMu.RLock, so the page shows a coherent snapshot and the beacon /
	// reloader paths that hold the write lock cannot tear a value mid-render.
	s.configMu.RLock()
	cfgSnap := struct {
		dbPath, jwtSecret, certFile                    string
		defaultInterval, defaultJitter                 int
		defaultSkipTLS                                 bool
		defaultUA, workingStart, workingEnd, workingTZ string
		beaconRandomization                            string
		maxRandomIntervalMs                            int
		serverPort                                     int
		serverHost                                     string
		tlsEnabled, tcpEnabled                         bool
		tcpAddr, logLevel                              string
		offlineThreshold, sessionMaxAge, cleanupRet    int
	}{
		dbPath:              s.cfg.Database.Path,
		jwtSecret:           s.cfg.Server.JWTSecret,
		certFile:            s.cfg.Server.CertFile,
		defaultInterval:     s.cfg.Implant.DefaultInterval,
		defaultJitter:       s.cfg.Implant.DefaultJitter,
		defaultSkipTLS:      s.cfg.Implant.DefaultSkipTLS,
		defaultUA:           s.cfg.Implant.DefaultUA,
		workingStart:        s.cfg.Implant.DefaultWorkingStart,
		workingEnd:          s.cfg.Implant.DefaultWorkingEnd,
		workingTZ:           s.cfg.Implant.DefaultWorkingTZ,
		beaconRandomization: s.cfg.Implant.BeaconRandomization,
		maxRandomIntervalMs: s.cfg.Implant.MaxRandomIntervalMs,
		serverPort:          s.cfg.Server.Port,
		serverHost:          s.cfg.Server.Host,
		tlsEnabled:          s.cfg.Server.TLSEnabled,
		tcpEnabled:          s.cfg.Server.TCPEnabled,
		tcpAddr:             s.cfg.Server.TCPAddr,
		logLevel:            s.cfg.Logging.Level,
		offlineThreshold:    s.cfg.Server.OfflineThreshold,
		sessionMaxAge:       s.cfg.Server.SessionMaxAgeHours,
		cleanupRet:          s.cfg.Server.CleanupRetentionDays,
	}
	s.configMu.RUnlock()

	var counts settingsCounts
	offlineCutoff := time.Now().Add(-s.offlineThreshold())
	s.db.Raw(`
		SELECT
			(SELECT COUNT(*) FROM implants WHERE deleted_at IS NULL) AS total_agents,
			(SELECT COUNT(*) FROM implants WHERE last_seen > ? AND deleted_at IS NULL) AS online_agents,
			(SELECT COUNT(*) FROM tasks WHERE status = 'pending') AS pending_tasks,
			(SELECT COUNT(*) FROM tasks WHERE status = 'completed') AS completed_tasks,
			(SELECT COUNT(*) FROM tasks WHERE status = 'failed') AS failed_tasks,
			(SELECT COUNT(*) FROM audit_logs) AS total_audits,
			(SELECT COUNT(*) FROM credential_entries) AS total_creds,
			(SELECT COUNT(*) FROM token_entries) AS total_tokens,
			(SELECT COUNT(*) FROM socks_sessions) AS total_socks,
			(SELECT COUNT(*) FROM listeners) AS total_listeners
	`, offlineCutoff).Scan(&counts)

	var dbSize int64
	if fi, err := os.Stat(cfgSnap.dbPath); err == nil {
		dbSize = fi.Size()
	}

	uptime := time.Since(s.startTime)
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	jwtMasked := ""
	if len(cfgSnap.jwtSecret) > 0 {
		jwtMasked = "****"
	}

	currentUser, _ := c.Get("user")
	currentRole, _ := c.Get("user_role")
	currentUserID, _ := c.Get("user_id")

	var totalUsers int64
	if err := s.db.Model(&db.User{}).Count(&totalUsers).Error; err != nil {
		slog.Error("Failed to count users", "err", err)
	}

	var profileUser db.User
	profileInfo := gin.H{}
	if currentUserID != nil {
		if uid, ok := currentUserID.(uint); ok {
			if err := s.db.First(&profileUser, uid).Error; err == nil {
				profileInfo = gin.H{
					"username":      profileUser.Username,
					"role":          profileUser.Role,
					"last_activity": profileUser.LastActivity,
					"last_login":    profileUser.LastLogin,
					"created_at":    profileUser.CreatedAt,
				}
			}
		}
	}

	stats := s.getNavStats(c)
	data := gin.H{
		"Title":               "Zshell - Settings",
		"ActiveNav":           "settings",
		"CurrentUsername":     currentUser,
		"CurrentUserRole":     currentRole,
		"CurrentUserId":       currentUserID,
		"ProfileInfo":         profileInfo,
		"TotalUsers":          totalUsers,
		"DefaultInterval":     cfgSnap.defaultInterval,
		"DefaultJitter":       cfgSnap.defaultJitter,
		"DefaultSkipTLS":      cfgSnap.defaultSkipTLS,
		"DefaultUA":           cfgSnap.defaultUA,
		"ServerPort":          cfgSnap.serverPort,
		"ServerHost":          cfgSnap.serverHost,
		"TLSEnabled":          cfgSnap.tlsEnabled,
		"TCPEnabled":          cfgSnap.tcpEnabled,
		"TCPAddr":             cfgSnap.tcpAddr,
		"LogLevel":            cfgSnap.logLevel,
		"ServerAddress":       fmt.Sprintf("%s:%d", cfgSnap.serverHost, cfgSnap.serverPort),
		"DatabasePath":        "***",
		"DatabaseSize":        dbSize,
		"DataDir":             "***",
		"JWTMasked":           jwtMasked,
		"TotalAgents":         counts.TotalAgents,
		"OnlineAgents":        counts.OnlineAgents,
		"PendingTasks":        counts.PendingTasks,
		"CompletedTasks":      counts.CompletedTasks,
		"FailedTasks":         counts.FailedTasks,
		"TotalAudits":         counts.TotalAudits,
		"TotalCredentials":    counts.TotalCreds,
		"TotalTokens":         counts.TotalTokens,
		"TotalSocks":          counts.TotalSocks,
		"TotalListeners":      counts.TotalListeners,
		"Uptime":              uptime,
		"GoVersion":           runtime.Version(),
		"Goroutines":          runtime.NumGoroutine(),
		"AllocMem":            int64(m.Alloc),
		"TotalAllocMem":       int64(m.TotalAlloc),
		"NumCPU":              runtime.NumCPU(),
		"GOOS":                runtime.GOOS,
		"GOARCH":              runtime.GOARCH,
		"OfflineThreshold":    cfgSnap.offlineThreshold,
		"SessionMaxAge":       cfgSnap.sessionMaxAge,
		"CleanupRetention":    cfgSnap.cleanupRet,
		"WorkingStart":        cfgSnap.workingStart,
		"WorkingEnd":          cfgSnap.workingEnd,
		"WorkingTZ":           cfgSnap.workingTZ,
		"BeaconRandomization": cfgSnap.beaconRandomization,
		"MaxRandomIntervalMs": cfgSnap.maxRandomIntervalMs,
	}
	for k, v := range stats {
		data[k] = v
	}

	certPath := cfgSnap.certFile
	if certPath == "" {
		certPath = "data/certs/server.crt"
	}
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if block, _ := pem.Decode(certPEM); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				data["CertSubject"] = cert.Subject.CommonName
				data["CertIssuer"] = cert.Issuer.CommonName
				data["CertExpiresAt"] = cert.NotAfter
				data["CertExpiresIn"] = int(time.Until(cert.NotAfter).Hours() / 24)
				data["CertDNSNames"] = cert.DNSNames
				data["CertSelfSigned"] = cert.Subject.CommonName == cert.Issuer.CommonName
			}
		}
	}

	s.renderPageOrJSON(c, data)
}

// validateAndSaveConfigLocked validates the running config before persisting
// it so an invalid value entered via the UI cannot be written to disk and
// break startup. The caller MUST hold s.configMu for writing: the mutation,
// the validation and the save then form one atomic window, and the file
// watcher's reload (which takes the same lock) can never observe a
// half-applied form of the operator's edit.
// maxSettingsBodyBytes bounds a settings body read. The malleable profile page
// submits a few KiB of headers; anything near this cap is not a settings form.
const maxSettingsBodyBytes = 1 << 20

// requestValues reads a settings submission regardless of its body shape.
//
// The console posts JSON while the original server-rendered settings page posted
// a form. The handlers only called c.PostForm, which reads NOTHING from a JSON
// body, so every console save silently applied nothing (or cleared the fields it
// assigned unconditionally) and still answered "saved": the password page always
// answered "Current password incorrect", the agent/server pages changed nothing,
// and the malleable page turned the profile OFF because
// `PostForm("enabled") == "true"` was false for an absent field.
//
// present reports whether the key was submitted at all, so an omitted field can
// keep its current value instead of being wiped by omission.
func requestValues(c *gin.Context) (values map[string]string, present map[string]bool) {
	values = map[string]string{}
	present = map[string]bool{}
	if c == nil || c.Request == nil {
		return values, present
	}
	if strings.Contains(c.ContentType(), "application/json") {
		body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxSettingsBodyBytes))
		if err != nil || len(body) == 0 {
			return values, present
		}
		var decoded map[string]interface{}
		if err := json.Unmarshal(body, &decoded); err != nil {
			return values, present
		}
		for k, v := range decoded {
			present[k] = true
			switch t := v.(type) {
			case string:
				values[k] = t
			case bool:
				values[k] = strconv.FormatBool(t)
			case float64:
				values[k] = strconv.FormatFloat(t, 'f', -1, 64)
			case nil:
				values[k] = ""
			}
		}
		return values, present
	}
	if err := c.Request.ParseForm(); err == nil {
		for k, vs := range c.Request.PostForm {
			if len(vs) > 0 {
				values[k] = vs[0]
				present[k] = true
			}
		}
	}
	return values, present
}

// settingsBool accepts every spelling a checkbox or a JSON boolean can produce.
func settingsBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "on", "yes":
		return true
	default:
		return false
	}
}

func (s *Server) validateAndSaveConfigLocked(c *gin.Context, action string) bool { // config-lock: caller holds the write lock
	if err := s.cfg.Validate(); err != nil {
		slog.Warn("Config validation failed before save", "action", action, "err", err)
		respondError(c, http.StatusBadRequest, "Config validation failed")
		return false
	}
	if err := s.cfg.Save(s.configPath); err != nil {
		slog.Error("Failed to save config", "action", action, "err", err)
		respondError(c, http.StatusInternalServerError, "Failed to save config")
		return false
	}
	// The file watcher applies the change asynchronously; audit the operator
	// intent now so saves are traceable even if reload rejects them.
	s.LogAuditRecord(c, action, "settings", "", "saved via console", true, nil)
	return true
}

func (s *Server) handleSaveAgentConfig(c *gin.Context) {
	values, present := requestValues(c)

	// Parse and range-check BEFORE mutating the live config: the old body ignored
	// a value it could not parse and still answered "saved successfully", so a
	// typo looked like a successful save.
	var (
		intInterval, intJitter int
		hasInterval, hasJitter bool
	)
	if present["interval"] {
		v, err := strconv.Atoi(strings.TrimSpace(values["interval"]))
		if err != nil || v < 0 {
			respondError(c, http.StatusBadRequest, "interval must be a non-negative integer")
			return
		}
		intInterval, hasInterval = v, true
	}
	if present["jitter"] {
		v, err := strconv.Atoi(strings.TrimSpace(values["jitter"]))
		if err != nil || v < 0 || v > 100 {
			respondError(c, http.StatusBadRequest, "jitter must be an integer between 0 and 100")
			return
		}
		intJitter, hasJitter = v, true
	}
	if present["user_agent"] && values["user_agent"] != "" {
		if len(values["user_agent"]) > 256 || !isPrintableASCII(values["user_agent"]) {
			respondError(c, http.StatusBadRequest, "Invalid user agent")
			return
		}
	}
	var capMs int
	hasCap := false
	if present["max_random_interval_ms"] && strings.TrimSpace(values["max_random_interval_ms"]) != "" {
		v, err := strconv.Atoi(strings.TrimSpace(values["max_random_interval_ms"]))
		if err != nil {
			respondError(c, http.StatusBadRequest, "max_random_interval_ms must be an integer")
			return
		}
		capMs, hasCap = clampMaxRandomIntervalMs(v), true
	}

	s.configMu.Lock()
	if hasInterval {
		s.cfg.Implant.DefaultInterval = intInterval
	}
	if hasJitter {
		s.cfg.Implant.DefaultJitter = intJitter
	}
	if present["user_agent"] && values["user_agent"] != "" {
		s.cfg.Implant.DefaultUA = values["user_agent"]
	}
	// Omitted fields keep their current value: an absent skip_tls used to mean
	// "false", which silently disarmed the fleet default on any partial save.
	if present["skip_tls"] {
		s.cfg.Implant.DefaultSkipTLS = settingsBool(values["skip_tls"])
	}
	if present["working_start"] {
		s.cfg.Implant.DefaultWorkingStart = values["working_start"]
	}
	if present["working_end"] {
		s.cfg.Implant.DefaultWorkingEnd = values["working_end"]
	}
	if present["working_tz"] {
		s.cfg.Implant.DefaultWorkingTZ = values["working_tz"]
	}

	// Fleet-default beacon timing randomization. An omitted value leaves the
	// current setting untouched rather than clobbering it; an explicit recognized
	// mode is applied; garbage (normalizes to "") is ignored rather than
	// persisted, keeping the value within the set Validate() will accept.
	if rawRand := values["beacon_randomization"]; present["beacon_randomization"] && rawRand != "" {
		if mode := normalizeBeaconRandomization(rawRand); mode != "" {
			s.cfg.Implant.BeaconRandomization = mode
		}
	}
	// A typed number (including 0 = uncap) is applied and clamped, so a single
	// save cannot push it out of range.
	if hasCap {
		s.cfg.Implant.MaxRandomIntervalMs = capMs
	}

	if !s.validateAndSaveConfigLocked(c, "agent_config") {
		s.configMu.Unlock()
		return
	}
	intervalOut, jitterOut, skipOut := s.cfg.Implant.DefaultInterval, s.cfg.Implant.DefaultJitter, s.cfg.Implant.DefaultSkipTLS
	randOut, capOut := s.cfg.Implant.BeaconRandomization, s.cfg.Implant.MaxRandomIntervalMs
	s.configMu.Unlock()

	slog.Info("Agent config updated", "interval", intervalOut, "jitter", jitterOut, "skip_tls", skipOut, "beacon_randomization", randOut, "max_random_interval_ms", capOut)
	respond(c, gin.H{"message": "Agent configuration saved successfully"})
}

// consumePasswordChangeSlot claims the caller's password-change cooldown. It
// returns the remaining wait and false while a previous attempt is still inside
// the window.
//
// Every attempt claims the slot, not just successful ones. Arming the window
// only on success meant a caller holding a valid session but not the current
// password could guess it an unlimited number of times: each wrong guess was
// rejected, yet nothing ever recorded the attempt.
func (s *Server) consumePasswordChangeSlot(userID uint) (time.Duration, bool) {
	now := time.Now()
	s.pwdChangeTimesMu.Lock()
	defer s.pwdChangeTimesMu.Unlock()
	for uid, ts := range s.pwdChangeTimes {
		if now.Sub(ts) >= PasswordChangeCooldown {
			delete(s.pwdChangeTimes, uid)
		}
	}
	if lastChange, exists := s.pwdChangeTimes[userID]; exists {
		if elapsed := now.Sub(lastChange); elapsed < PasswordChangeCooldown {
			return PasswordChangeCooldown - elapsed, false
		}
	}
	s.pwdChangeTimes[userID] = now
	return 0, true
}

func (s *Server) handleChangePassword(c *gin.Context) {
	// A missing user_id used to leave the lookup unscoped (First(&user, nil)
	// matched the first row), so the "current password" was checked against an
	// arbitrary account and that account's password was the one rotated.
	uid, ok := currentUserID(c)
	if !ok {
		respondError(c, http.StatusUnauthorized, "unauthorized")
		return
	}

	if remaining, ok := s.consumePasswordChangeSlot(uid); !ok {
		respondError(c, http.StatusTooManyRequests,
			fmt.Sprintf("Password change rate limited. Try again in %d seconds.", int(remaining.Seconds())))
		return
	}

	// Both body shapes: the console posts JSON, and reading only the form made
	// every console password change answer "Current password incorrect" (the
	// current password arrived as an empty string).
	values, _ := requestValues(c)
	current := values["current_password"]
	newPass := values["new_password"]
	confirm := values["confirm_password"]

	if newPass != confirm {
		respondError(c, http.StatusBadRequest, "Passwords do not match")
		return
	}
	if err := s.validatePasswordComplexity(newPass); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	userID := uid
	var user db.User
	if err := s.db.First(&user, userID).Error; err != nil {
		respondError(c, http.StatusUnauthorized, "User not found")
		return
	}

	if !middleware.CheckPassword(user.PasswordHash, current) {
		respondError(c, http.StatusUnauthorized, "Current password incorrect")
		return
	}

	var recentHistory []db.PasswordHistory
	if err := s.db.Where("user_id = ?", user.ID).Order("created_at DESC").Limit(5).Find(&recentHistory).Error; err != nil {
		slog.Error("Failed to query password history", "err", err)
	}
	for _, entry := range recentHistory {
		if middleware.CheckPassword(entry.PasswordHash, newPass) {
			respondError(c, http.StatusBadRequest, "Cannot reuse a recent password")
			return
		}
	}

	hash, err := middleware.HashPassword(newPass)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Hash failed")
		return
	}

	if err := s.db.Model(&user).Update("password_hash", hash).Error; err != nil {
		slog.Error("Failed to update password hash", "user_id", user.ID, "err", err)
		respondError(c, http.StatusInternalServerError, "Failed to update password")
		return
	}

	if err := s.db.Create(&db.PasswordHistory{
		UserID:       user.ID,
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}).Error; err != nil {
		slog.Error("Failed to record password history", "user_id", user.ID, "err", err)
	}

	var count int64
	if err := s.db.Model(&db.PasswordHistory{}).Where("user_id = ?", user.ID).Count(&count).Error; err != nil {
		slog.Error("Failed to count password history", "user_id", user.ID, "err", err)
	}
	if count > PasswordHistoryMax {
		var oldest []db.PasswordHistory
		if err := s.db.Where("user_id = ?", user.ID).Order("created_at ASC").Limit(int(count - PasswordHistoryMax)).Find(&oldest).Error; err != nil {
			slog.Error("Failed to query oldest password history", "err", err)
		}
		ids := make([]uint, len(oldest))
		for i, h := range oldest {
			ids[i] = h.ID
		}
		s.db.Delete(&db.PasswordHistory{}, ids)
	}

	s.LogAuditRecord(c, "password_change", "auth", user.Username, "Password changed", true, nil)

	if err := s.revokeAllUserSessions(user.ID); err != nil {
		// The password is already rotated and audited at this point, so a bare
		// 500 would tell the operator the change failed and invite a retry
		// against a password that no longer exists. Say exactly what landed.
		s.LogAuditRecord(c, "password_change_sessions_revoked", "auth", user.Username,
			"Password changed but existing sessions could not be revoked: "+err.Error(), false, err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success":          false,
			"error":            "password changed, but existing sessions could not be revoked",
			"password_changed": true,
			"sessions_revoked": false,
		})
		return
	}

	respond(c, gin.H{})
}

func (s *Server) handleSaveServerConfig(c *gin.Context) {
	values, present := requestValues(c)

	// Validate before mutating: an unparsable or out-of-range value used to be
	// ignored silently and the handler still answered "saved".
	if present["log_level"] && values["log_level"] != "" {
		switch values["log_level"] {
		case "debug", "info", "warn", "error":
		default:
			respondError(c, http.StatusBadRequest, "log_level must be debug, info, warn or error")
			return
		}
	}
	intInRange := func(key, label string, min, max int) (int, bool, bool) {
		if !present[key] || strings.TrimSpace(values[key]) == "" {
			return 0, false, true
		}
		v, err := strconv.Atoi(strings.TrimSpace(values[key]))
		if err != nil || v < min || v > max {
			respondError(c, http.StatusBadRequest,
				fmt.Sprintf("%s must be an integer between %d and %d", label, min, max))
			return 0, false, false
		}
		return v, true, true
	}
	offline, hasOffline, ok := intInRange("offline_threshold", "offline_threshold", MinOfflineThresholdSec, MaxOfflineThresholdSec)
	if !ok {
		return
	}
	sessionAge, hasSessionAge, ok := intInRange("session_max_age", "session_max_age", MinSessionMaxAgeHours, MaxSessionMaxAgeHours)
	if !ok {
		return
	}
	retention, hasRetention, ok := intInRange("cleanup_retention", "cleanup_retention", MinCleanupRetentionDays, MaxCleanupRetentionDays)
	if !ok {
		return
	}

	s.configMu.Lock()
	if present["log_level"] && values["log_level"] != "" {
		s.cfg.Logging.Level = values["log_level"]
	}
	if present["tcp_enabled"] {
		s.cfg.Server.TCPEnabled = settingsBool(values["tcp_enabled"])
	}
	if present["tcp_addr"] && values["tcp_addr"] != "" {
		s.cfg.Server.TCPAddr = values["tcp_addr"]
	}
	if hasOffline {
		s.cfg.Server.OfflineThreshold = offline
	}
	if hasSessionAge {
		s.cfg.Server.SessionMaxAgeHours = sessionAge
	}
	if hasRetention {
		s.cfg.Server.CleanupRetentionDays = retention
	}

	if !s.validateAndSaveConfigLocked(c, "server_config") {
		s.configMu.Unlock()
		return
	}
	levelOut, tcpOut := s.cfg.Logging.Level, s.cfg.Server.TCPEnabled
	s.configMu.Unlock()

	slog.Info("Server config updated", "log_level", levelOut, "tcp_enabled", tcpOut)
	respond(c, gin.H{"message": "Server configuration saved"})
}

func (s *Server) handlePurgeTasks(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	daysStr := c.PostForm("days")
	days, err := strconv.Atoi(daysStr)
	if err != nil || days < 1 {
		days = 30
	}
	if days > 365 {
		days = 365
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	result := s.tenantScope(s.db, c).Where("created_at < ?", cutoff).
		Where("status IN ?", []string{"completed", "failed"}).
		Delete(&db.Task{})
	if result.Error != nil {
		respondError(c, http.StatusInternalServerError, "Failed to purge tasks")
		return
	}
	slog.Info("Purged old tasks", "count", result.RowsAffected, "older_than_days", days)
	respond(c, gin.H{"message": fmt.Sprintf("Purged %d old tasks", result.RowsAffected)})
}

func (s *Server) handlePurgeAuditLogs(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	daysStr := c.PostForm("days")
	days, err := strconv.Atoi(daysStr)
	if err != nil || days < 1 {
		days = 90
	}
	if days < 90 {
		days = 90
	}
	if days > 730 {
		days = 730
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	scope := s.tenantScope(s.db.Model(&db.AuditLog{}), c)

	// Count first so the purge can describe itself: destroying audit history is
	// exactly the operation that must leave a record of its own.
	var toPurge int64
	if err := scope.Where("created_at < ?", cutoff).Count(&toPurge).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to count purgable audit logs")
		return
	}
	if toPurge > 0 {
		// Written before the delete so it cannot be removed by it: the marker is
		// newer than the cutoff.
		s.LogAuditRecord(c, "audit_purge", "audit", "",
			fmt.Sprintf("purged %d audit rows older than %d days", toPurge, days), true, nil)
	}

	result := s.tenantScope(s.db.Model(&db.AuditLog{}), c).
		Where("created_at < ?", cutoff).Delete(&db.AuditLog{})
	if result.Error != nil {
		respondError(c, http.StatusInternalServerError, "Failed to purge audit logs")
		return
	}
	slog.Info("Purged old audit logs", "count", result.RowsAffected, "older_than_days", days)
	respond(c, gin.H{"message": fmt.Sprintf("Purged %d old audit logs", result.RowsAffected)})
}

func (s *Server) handleRegenerateJWT(c *gin.Context) {
	// All storage keys (loot/ExtC2/backup/CSRF and the credential key) are
	// independent of the JWT secret, so rotating the JWT cannot invalidate
	// FC2ENC:/FC2EXT: ciphertext — no data re-encryption is required.

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		slog.Error("Failed to generate JWT secret", "err", err)
		respondError(c, http.StatusInternalServerError, "Failed to generate JWT secret")
		return
	}
	s.configMu.Lock()
	s.cfg.Server.JWTSecret = hex.EncodeToString(b)
	if !s.validateAndSaveConfigLocked(c, "regenerate_jwt") {
		s.configMu.Unlock()
		return
	}
	// InitJWTSecret reads (and, for a short/empty secret, rewrites) the live
	// config, so it runs inside the same lock window as the rotation.
	if err := middleware.InitJWTSecret(s.cfg, s.configPath); err != nil {
		s.configMu.Unlock()
		respondError(c, http.StatusInternalServerError, "Failed to reinitialize JWT secret")
		return
	}
	s.configMu.Unlock()

	slog.Info("JWT secret regenerated (independent encryption keys left untouched)")
	respond(c, gin.H{"message": "JWT secret regenerated successfully"})
}

func (s *Server) handleDBVacuum(c *gin.Context) {
	// The endpoint is named "vacuum" and the Settings button reads "Vacuum /
	// 压缩整理", promising reclaim of unused space plus planner optimization. The
	// v2.8 migration rewrote the body to ANALYZE only while keeping the requireSQLiteDB
	// gate -- so it answered 501 on the only production driver and did the wrong
	// thing on SQLite, matching neither its name nor its label.
	//
	// It does what the label promises: VACUUM then ANALYZE on SQLite. Both are
	// valid outside a transaction on the autocommit *sql.DB handle. ANALYZE-only
	// would leave the button lying about reclaiming space.
	rawDB, err := s.db.DB()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to get database connection")
		return
	}
	if _, err := rawDB.Exec("VACUUM"); err != nil {
		respondError(c, http.StatusInternalServerError, "VACUUM failed")
		return
	}
	if _, err := rawDB.Exec("ANALYZE"); err != nil {
		respondError(c, http.StatusInternalServerError, "ANALYZE failed")
		return
	}
	dbSize := s.databaseSizeBytes()
	slog.Info("Database vacuum completed", "size", dbSize)
	respond(c, gin.H{"message": "Database vacuum completed", "size": dbSize})
}

// databaseSizeBytes returns the live SQLite database's size in bytes using
// page_count * page_size (works for both on-disk and :memory: databases).
func (s *Server) databaseSizeBytes() int64 {
	var size int64
	if !isSQLiteDB(s.db) {
		return 0
	}
	if err := s.db.Raw("SELECT (SELECT page_count FROM pragma_page_count()) * (SELECT page_size FROM pragma_page_size())").Scan(&size).Error; err != nil {
		slog.Error("Failed to query sqlite database size", "err", err)
		return 0
	}
	return size
}

func (s *Server) handleDownloadConfig(c *gin.Context) {
	if !s.requireAdmin(c) {
		return
	}
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to read config")
		return
	}
	redacted := string(data)
	// Exhaustive list of every secret material in config.yaml. The server
	// holds the crown-jewel keys (loot/credential/CSRF/ExtC2/backup encryption, the
	// v2 fleet beacon key, SSH password, extc2 API token) — none may leak via
	// the admin "Download Config" endpoint (S2). Keep this list in sync with
	// config.go's secret fields.
	//
	// The snapshot runs under the config read lock: JWT regeneration mutates
	// Server.JWTSecret under the write lock, and a torn read here would put a
	// half-old/half-new value in the redaction list — leaking the real secret
	// into the download.
	s.configMu.RLock()
	secrets := []string{
		s.cfg.Server.JWTSecret,
		s.cfg.Server.BeaconKey,
		s.cfg.Server.SSHPassword,
		s.cfg.Auth.PasswordHash,
		s.cfg.AI.APIKey,
		s.cfg.Integrations.Slack.BotToken,
		s.cfg.Integrations.Slack.AppToken,
		s.cfg.Integrations.Slack.SigningSecret,
		s.cfg.Crypto.Key,
		s.cfg.Crypto.LootKey,
		s.cfg.Crypto.TotpKey,
		s.cfg.Crypto.CsrfKey,
		s.cfg.Crypto.ExtC2Key,
		s.cfg.Crypto.BackupKey,
		s.cfg.RateLimit.ExtC2.APIToken,
	}
	s.configMu.RUnlock()
	for _, secret := range secrets {
		if secret != "" {
			redacted = strings.ReplaceAll(redacted, secret, "****")
		}
	}
	c.Header("Content-Disposition", "attachment; filename=config.yaml")
	c.Data(http.StatusOK, "application/x-yaml", []byte(redacted))
}

func (s *Server) handleGetAuditLogs(c *gin.Context) {
	var logs []db.AuditLog
	p := parsePagination(c, 50, 200)
	// One filter implementation for the list and the CSV export: what an
	// operator sees here is exactly what the export writes.
	query, rejection := s.auditLogQuery(c)
	if rejection != "" {
		respondError(c, http.StatusBadRequest, rejection)
		return
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "failed to count audit logs")
		return
	}
	// The operations summary wants the failure count for the same selection.
	// It is a subset of total, not a second filter, so it cannot disagree.
	// A fresh query is used here: GORM's Count rewrites the statement's
	// SELECT, and reusing the paginated query afterwards can leave the
	// success filter attached to the row read.
	failedQuery, _ := s.auditLogQuery(c)
	var failed int64
	if err := failedQuery.Where("success = ?", false).Count(&failed).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "failed to count audit logs")
		return
	}

	if err := query.Limit(p.PageSize).Offset(p.Offset).Find(&logs).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "failed to query audit logs")
		return
	}

	// The name of the beacon each row belongs to. "Which host?" is the first
	// question about an operation, and the agent id alone does not answer it.
	names := s.agentHostnames(c, auditAgentIDs(logs))
	items := make([]auditLogItem, 0, len(logs))
	for i := range logs {
		items = append(items, auditLogItem{AuditLog: logs[i], AgentHostname: names[logs[i].AgentID]})
	}

	respond(c, gin.H{
		"logs":   items,
		"total":  total,
		"failed": failed,
	})
}

// auditAgentIDs collects the distinct beacon ids of the given rows.
func auditAgentIDs(rows []db.AuditLog) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(rows))
	for i := range rows {
		id := strings.TrimSpace(rows[i].AgentID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func (s *Server) handleGetSettingsWebhooks(c *gin.Context) {
	var cfg db.ServerConfig
	if err := s.db.Where("key = ?", "notification_targets").First(&cfg).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		slog.Error("Failed to load notification targets", "err", err)
		respondError(c, http.StatusInternalServerError, "Failed to load notification settings")
		return
	}
	if cfg.Value == "" {
		respond(c, gin.H{"notifications": []interface{}{}})
		return
	}
	var targets []interface{}
	if err := json.Unmarshal([]byte(cfg.Value), &targets); err != nil {
		slog.Error("Failed to parse stored notification targets", "err", err)
		respondError(c, http.StatusInternalServerError, "Failed to load notification settings")
		return
	}
	respond(c, gin.H{"notifications": targets})
}

func (s *Server) handleSaveSettingsWebhooks(c *gin.Context) {
	var req struct {
		// Raw so the SHAPE can be checked before it is stored: any non-array value
		// was persisted verbatim, and the GET then failed to unmarshal it, leaving
		// the notifications page answering 500 until someone repaired the row by
		// hand.
		Notifications *json.RawMessage `json:"notifications"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request")
		return
	}
	// An absent list (or an explicit null) means "no targets", which the GET
	// reports as [] -- storing the literal "null" made the two empty states
	// disagree.
	payload := "[]"
	if req.Notifications != nil {
		var targets []json.RawMessage
		if err := json.Unmarshal(*req.Notifications, &targets); err != nil {
			respondError(c, http.StatusBadRequest, "notifications must be an array of targets")
			return
		}
		data, err := json.Marshal(targets)
		if err != nil || len(targets) == 0 {
			payload = "[]"
		} else {
			payload = string(data)
		}
	}
	cfg := db.ServerConfig{Key: "notification_targets", Value: payload, UpdatedAt: time.Now()}
	if err := s.db.Save(&cfg).Error; err != nil {
		respondError(c, http.StatusInternalServerError, sanitizeError(err, "Notification config"))
		return
	}
	respond(c, gin.H{})
}

func (s *Server) handleTestSettingsWebhook(c *gin.Context) {
	var req struct {
		Type     string `json:"type"`
		URL      string `json:"url"`
		Secret   string `json:"secret"`
		To       string `json:"to"`
		SMTPHost string `json:"smtp_host"`
		SMTPPort int    `json:"smtp_port"`
		SMTPUser string `json:"smtp_user"`
		SMTPPass string `json:"smtp_pass"`
		From     string `json:"from"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request")
		return
	}

	if req.Type == "email" {
		cfg := EmailConfig{
			SMTPHost: req.SMTPHost,
			SMTPPort: req.SMTPPort,
			SMTPUser: req.SMTPUser,
			SMTPPass: req.SMTPPass,
			From:     req.From,
			To:       req.To,
		}
		msg := buildMIMEMessage(cfg.From, cfg.To, "Zshell Test Notification", "<h1>Zshell Test Notification</h1><p>This is a test email from Zshell.</p>")
		if err := sendEmailWithRetry(c.Request.Context(), cfg, msg); err != nil {
			respondError(c, http.StatusInternalServerError, sanitizeError(err, "Email test"))
			return
		}
		respond(c, gin.H{"message": "Test email sent successfully"})
		return
	}

	if req.URL == "" {
		respondError(c, http.StatusBadRequest, "webhook URL is required")
		return
	}

	// Full SSRF validation (scheme, ports, DNS resolution, cloud metadata):
	// the old isPrivateIP-literal check missed DNS rebinding and redirects.
	if err := validateExternalURL(req.URL); err != nil {
		respondError(c, http.StatusBadRequest, "webhook URL blocked: "+sanitizeError(err, "webhook URL"))
		return
	}

	payload := gin.H{"text": "Zshell test notification", "content": "This is a test notification from Zshell."}
	body, ok := marshalJSONSafe(payload)
	if !ok {
		respondError(c, http.StatusInternalServerError, "failed to marshal payload")
		return
	}
	reqHTTP, err := http.NewRequest("POST", req.URL, strings.NewReader(string(body)))
	if err != nil {
		respondError(c, http.StatusInternalServerError, "Failed to create request")
		return
	}
	reqHTTP.Header.Set("Content-Type", "application/json")
	resp, err := ssrfSafeClient(s.httpClient).Do(reqHTTP)
	if err != nil {
		respondError(c, http.StatusBadGateway, sanitizeError(err, "Settings save"))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		respond(c, gin.H{})
	} else {
		respondError(c, http.StatusBadGateway, fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode))
	}
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] > 126 {
			return false
		}
	}
	return true
}

func (s *Server) validatePasswordComplexity(password string) error {
	// The policy is mutated by a hot config reload (CopyFrom under the write
	// lock), so read it under the read lock. Callers hold no config lock.
	s.configMu.RLock()
	policy := &s.cfg.PasswordPolicy
	minLen := 8
	requireUpper := true
	requireLower := true
	requireDigit := true
	requireSymbol := false
	if policy != nil {
		if policy.MinLength > 0 {
			minLen = policy.MinLength
		}
		requireUpper = policy.RequireUpper
		requireLower = policy.RequireLower
		requireDigit = policy.RequireDigit
		requireSymbol = policy.RequireSymbol
	}
	s.configMu.RUnlock()
	if len(password) < minLen {
		return fmt.Errorf("password must be at least %d characters", minLen)
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, ch := range password {
		switch {
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsDigit(ch):
			hasDigit = true
		case unicode.IsPunct(ch) || unicode.IsSymbol(ch):
			hasSymbol = true
		}
	}
	if requireUpper && !hasUpper {
		return fmt.Errorf("password must contain at least one uppercase letter")
	}
	if requireLower && !hasLower {
		return fmt.Errorf("password must contain at least one lowercase letter")
	}
	if requireDigit && !hasDigit {
		return fmt.Errorf("password must contain at least one digit")
	}
	if requireSymbol && !hasSymbol {
		return fmt.Errorf("password must contain at least one special character")
	}
	return nil
}

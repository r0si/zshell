package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/r0si/zshell/internal/db"
	"gorm.io/gorm"
)

func (s *Server) serverContext() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// ── Retention cleanup + agent status thresholds ───────────────────────────

// auditRetentionDays resolves the forensic retention: default 365, floor 90
// (shorter windows would silently destroy the tamper chain investigators
// rely on). Zero value (bare test configs) means default.
func (s *Server) auditRetentionDays() int {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	v := DefaultAuditRetentionDays
	if s.cfg != nil {
		v = s.cfg.Server.AuditRetentionDays
		if v <= 0 {
			v = DefaultAuditRetentionDays
		}
	}
	if v < MinAuditRetentionDays {
		v = MinAuditRetentionDays
	}
	return v
}

// taskRetentionDays floors terminal-task auto-deletion at 90 days so a
// default 30-day ops retention cannot eat forensic task history.
func (s *Server) taskRetentionDays() int {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	v := DefaultCleanupRetentionDays
	if s.cfg != nil {
		v = s.cfg.Server.CleanupRetentionDays
	}
	if v < 1 {
		v = DefaultCleanupRetentionDays
	}
	if v < MinTaskRetentionDays {
		v = MinTaskRetentionDays
	}
	return v
}

// cleanupRetentionDays reads the ops retention window under the config lock
// (the settings save mutates it). Zero/negative falls back to the default.
func (s *Server) cleanupRetentionDays() int {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	v := DefaultCleanupRetentionDays
	if s.cfg != nil {
		v = s.cfg.Server.CleanupRetentionDays
	}
	if v < 1 {
		return DefaultCleanupRetentionDays
	}
	return v
}

// cleanupOldData removes old completed/failed tasks and old files (screenshots + uploads) to prevent bloat
func (s *Server) cleanupOldData() {
	if s.db == nil {
		return
	}
	ctx := s.serverContext()
	retention := s.cleanupRetentionDays()
	cutoff := time.Now().AddDate(0, 0, -retention)

	// delete old tasks (floored at 90 days regardless of ops retention).
	// cancelled joins completed/failed: it is terminal and otherwise grows
	// forever. sent joins too as a backstop for legacy zombie rows.
	taskCutoff := time.Now().AddDate(0, 0, -s.taskRetentionDays())
	if err := s.db.WithContext(ctx).Where("created_at < ? AND status IN ?", taskCutoff, []string{"completed", "failed", "cancelled", "sent"}).Delete(&db.Task{}).Error; err != nil {
		slog.Error("Cleanup tasks failed", "err", err)
	}

	// Forensic timelines outlive operational data: audit/opsec/circuit events
	// use the separate (longer, floored) audit retention.
	auditCutoff := time.Now().AddDate(0, 0, -s.auditRetentionDays())
	for _, table := range []string{"audit_logs", "opsec_history", "circuit_breaker_events"} {
		if err := s.db.WithContext(ctx).Table(table).Where("created_at < ?", auditCutoff).Delete(nil).Error; err != nil {
			slog.Error("Cleanup forensic table failed", "table", table, "err", err)
		}
	}

	// The credential-usage ledger is append-only and had no retention at all:
	// every spray/lateral/verify wrote a row forever, and the vault page read
	// the whole table to compute lifecycle labels. Purged on the forensic
	// clock rather than the ops one — deleting evidence of credential use
	// sooner than the audit trail that records the operator would be a
	// forensic regression. CredentialLifecycle only needs the newest row per
	// credential, which survives any cutoff shorter than the engagement.
	if err := s.db.WithContext(ctx).Where("created_at < ?", auditCutoff).Delete(&db.CredentialUsage{}).Error; err != nil {
		slog.Error("Cleanup credential usages failed", "err", err)
	}

	// delete old system metrics (monitoring persists one row every 30s; without
	// retention the table grows ~2.9k rows/day and bloats the SQLite database)
	if err := s.db.WithContext(ctx).Where("created_at < ?", cutoff).Delete(&db.SystemMetric{}).Error; err != nil {
		slog.Error("Cleanup system metrics failed", "err", err)
	}

	// Agent status flaps (online/stale/offline) are append-only and would grow
	// without bound on a flapping fleet; same retention as other telemetry.
	if err := s.db.WithContext(ctx).Where("timestamp < ?", cutoff).Delete(&db.AgentStatusEvent{}).Error; err != nil {
		slog.Error("Cleanup agent status events failed", "err", err)
	}

	// Periodic database maintenance: SQLite runs PRAGMA optimize and
	// incremental_vacuum (auto_vacuum=INCREMENTAL queues freed pages, so
	// without incremental_vacuum the .db grows monotonically).
	if sqlDB, err := s.db.DB(); err == nil {
		if err := sqlDB.PingContext(ctx); err == nil {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() {
					if r := recover(); r != nil {
						slog.Error("recovered from database maintenance panic", "err", r, "stack", string(debug.Stack()))
					}
				}()
				if isSQLiteDB(s.db) {
					if _, err := sqlDB.ExecContext(ctx, "PRAGMA optimize"); err != nil {
						slog.Debug("SQLite optimize failed", "err", err)
					}
					if _, err := sqlDB.ExecContext(ctx, "PRAGMA incremental_vacuum"); err != nil {
						slog.Debug("SQLite incremental_vacuum failed", "err", err)
					}
					return
				}
				if _, err := sqlDB.ExecContext(ctx, "ANALYZE"); err != nil {
					slog.Debug("Database ANALYZE failed", "err", err)
				}
			}()
		}
	}

	s.cleanupGhostAgents()

	s.configMu.RLock()
	var dataDir string
	if s.cfg != nil {
		dataDir = s.cfg.Server.DataDir
	}
	s.configMu.RUnlock()
	if dataDir == "" {
		dataDir = "data"
	}

	// Clean old screenshots
	s.cleanOldFiles(filepath.Join(dataDir, "screenshots"), cutoff)

	// Clean old uploads (exfil files)
	s.cleanOldFiles(filepath.Join(dataDir, "uploads"), cutoff)

	// Clean old agent binaries
	s.cleanOldFiles(filepath.Join(dataDir, "agents"), cutoff)

	s.cleanupStaleMapEntries()
	s.cleanupExpiredLoginGeo()

	slog.Info("Old data cleanup completed")
}

// cleanupExpiredLoginGeo drops cached countries past their TTL.
//
// This is a table rather than an in-memory map, but the failure shape is the
// one this repository keeps re-learning: a writer with no eviction. Before it
// existed, `login_geos` kept one row per source IP ever seen — forever — even
// though rows older than loginGeoTTL are never read.
func (s *Server) cleanupExpiredLoginGeo() {
	if s.db == nil {
		return
	}
	cutoff := time.Now().Add(-loginGeoTTL)
	res := s.db.WithContext(s.serverContext()).Where("resolved_at < ?", cutoff).Delete(&db.LoginGeo{})
	if res.Error != nil {
		slog.Warn("Pruning expired login geo rows failed", "err", res.Error)
		return
	}
	if res.RowsAffected > 0 {
		slog.Info("Pruned expired login geo rows", "rows", res.RowsAffected, "ttl", loginGeoTTL)
	}
}

func (s *Server) cleanupStaleMapEntries() {
	cutoff := time.Now().Add(-StaleMapCleanupAge)
	cleaned := 0

	// Clean stale agentStatusCooldown entries
	s.agentStatusCooldownMu.Lock()
	for k, v := range s.agentStatusCooldown {
		if v.Before(cutoff) {
			delete(s.agentStatusCooldown, k)
			cleaned++
		}
	}
	s.agentStatusCooldownMu.Unlock()

	// Clean stale screenMonitorImplants entries
	s.screenMonitorMu.Lock()
	for k, v := range s.screenMonitorImplants {
		if v.Before(cutoff) {
			delete(s.screenMonitorImplants, k)
			cleaned++
		}
	}
	s.screenMonitorMu.Unlock()

	// Live frames are kept in memory only as an HTTP fallback for consoles
	// whose WebSocket briefly reconnects. Bound their lifetime with the same
	// stale-map cleanup used by monitor registrations.
	s.screenFrameMu.Lock()
	for k, frame := range s.screenFrames {
		if frame.capturedAt.Before(cutoff) {
			delete(s.screenFrames, k)
			cleaned++
		}
	}
	s.screenFrameMu.Unlock()

	// Clean empty extC2TaskQueue entries. (Non-empty queues are bounded
	// per-channel by MaxExtC2QueuePerChan and keyed by live channel IDs, so
	// the key space can't grow without bound — contents are left alone so a
	// reconnecting channel never loses queued tasks.)
	s.extC2TaskMu.Lock()
	for k, v := range s.extC2TaskQueue {
		if len(v) == 0 {
			delete(s.extC2TaskQueue, k)
			cleaned++
		}
	}
	s.extC2TaskMu.Unlock()

	// Clean stale traffic-profile auto-adapt timestamps.
	s.autoAdaptMu.Lock()
	if s.autoAdaptLast != nil {
		for k, ts := range s.autoAdaptLast {
			if ts.Before(cutoff) {
				delete(s.autoAdaptLast, k)
				cleaned++
			}
		}
	}
	s.autoAdaptMu.Unlock()

	// Clean stale nav-stats cache snapshots (keyed by tenant; entries carry
	// their own timestamp and are cheaply recomputed on next request).
	s.navStatsCacheMu.Lock()
	if s.navStatsCache != nil {
		for k, e := range s.navStatsCache {
			if e.at.Before(cutoff) {
				delete(s.navStatsCache, k)
				cleaned++
			}
		}
	}
	s.navStatsCacheMu.Unlock()

	// Drop abandoned file-transfer chain links (agent died mid-transfer).
	if s.fileChains != nil {
		cleaned += s.fileChains.sweep(StaleMapCleanupAge)
	}

	// Expired remote-input limiter windows. Keys are attacker/operator chosen
	// (user id + agent id), so without a sweep a hostile client could leak one
	// map entry per agent id forever.
	cleaned += s.remoteInputLimiter.sweep(cutoff)

	// Drop link-quality snapshots for agents that stopped beaconing.
	cleaned += s.linkQualitySweep(StaleMapCleanupAge)

	if cleaned > 0 {
		slog.Info("Cleaned stale map entries", "count", cleaned)
	}
}

// offlineThresholdWarnGap throttles the invalid-threshold warning. The getter
// runs on every agent list, dashboard poll, metrics scrape and status
// recompute, so an unthrottled Warn emitted one line per call — a
// misconfigured server drowned in its own diagnostic.
const offlineThresholdWarnGap = time.Minute

// offlineThresholdSecLocked reads the configured threshold. The caller MUST
// hold s.configMu (read or write). Keeping the raw read separate from the
// locking wrappers means the composed getters (staleThreshold,
// offlineThresholdFor) take the lock exactly once: nested RLock calls would
// deadlock the moment a writer queued between the two acquisitions.
func (s *Server) offlineThresholdSecLocked() int { // config-lock: caller holds the read or write lock
	if s.cfg == nil {
		return DefaultOfflineThresholdSec
	}
	d := s.cfg.Server.OfflineThreshold
	if d < 1 {
		// Zero value works on bare test servers; CAS keeps exactly one writer
		// warning per gap across concurrent beacons and polls.
		now := time.Now().UnixNano()
		last := s.offlineWarnAt.Load()
		if now-last >= int64(offlineThresholdWarnGap) && s.offlineWarnAt.CompareAndSwap(last, now) {
			slog.Warn("OfflineThreshold is invalid, using default", "configured", d, "default", DefaultOfflineThresholdSec)
		}
		d = DefaultOfflineThresholdSec
	}
	return d
}

func (s *Server) offlineThreshold() time.Duration {
	s.configMu.RLock()
	d := s.offlineThresholdSecLocked()
	s.configMu.RUnlock()
	return time.Duration(d) * time.Second
}

func (s *Server) staleThreshold() time.Duration {
	s.configMu.RLock()
	d := s.offlineThresholdSecLocked()
	s.configMu.RUnlock()
	// The multiplier applies to the threshold in SECONDS, not to the bare int:
	// `time.Duration(d) * StaleThresholdMultiplier` yielded nanoseconds, which
	// made the "stale" band a 180-nanosecond window and classified every agent
	// older than the offline threshold as offline instead.
	return time.Duration(d) * StaleThresholdMultiplier * time.Second
}

// offlineThresholdFor scales the static offline threshold by the agent's own
// sleep interval: an agent that beacons every 5 minutes must not flap
// online/stale/offline between check-ins. Floor is the static threshold so
// chatty agents keep tight detection.
func (s *Server) offlineThresholdFor(a db.Implant) time.Duration {
	s.configMu.RLock()
	base := time.Duration(s.offlineThresholdSecLocked()) * time.Second
	s.configMu.RUnlock()
	if a.CurrentInterval > 0 {
		// 3x interval covers the beacon plus jitter and one missed cycle.
		if d := 3 * time.Duration(a.CurrentInterval) * time.Second; d > base {
			return d
		}
	}
	return base
}

func (s *Server) staleThresholdFor(a db.Implant) time.Duration {
	return s.offlineThresholdFor(a) * StaleThresholdMultiplier
}

// AgentStatusInfo holds display info for an agent's status
type AgentStatusInfo struct {
	Status    string // "online", "stale", "offline"
	Label     string // "Online", "Timeout", "Offline"
	DotColor  string // tailwind bg class
	BgColor   string // tailwind bg class
	TextColor string // tailwind text class
	Anim      string // animate-pulse or empty
}

func (s *Server) agentStatus(a db.Implant) AgentStatusInfo {
	since := time.Since(a.LastSeen)
	threshold := s.offlineThresholdFor(a)
	switch {
	case since < threshold:
		return AgentStatusInfo{"online", "Online", "bg-emerald-500", "bg-emerald-50", "text-emerald-700", "animate-pulse"}
	case since < s.staleThresholdFor(a):
		return AgentStatusInfo{"stale", "Timeout", "bg-amber-500", "bg-amber-50", "text-amber-700", ""}
	default:
		return AgentStatusInfo{"offline", "Offline", "bg-red-500", "bg-red-50", "text-red-700", ""}
	}
}

// cleanupGhostAgents removes invalid or long-dead implant records.
func (s *Server) cleanupGhostAgents() {
	ghostCutoff := time.Now().Add(-GhostAgentCutoff)
	var ghostIDs []string
	if err := s.db.Where("(hostname = '' OR hostname IS NULL) AND (ip = '' OR ip IS NULL) AND last_seen < ?", ghostCutoff).Limit(500).Pluck("id", &ghostIDs).Error; err != nil {
		return
	}
	if len(ghostIDs) > 0 {
		if err := s.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("agent_id IN ?", ghostIDs).Delete(&db.Task{}).Error; err != nil {
				return err
			}
			// Soft delete (tombstone): the row keeps id/hostname/last_seen/
			// listener_id for later forensics and lost-agent recovery.
			// Hard deletes previously destroyed the only record of weak
			// assets the moment they went quiet.
			return tx.Where("id IN ?", ghostIDs).Delete(&db.Implant{}).Error
		}); err != nil {
			slog.Error("Failed to remove ghost agents", "err", err)
		} else {
			slog.Info("Removed ghost agents", "count", len(ghostIDs))
		}
	}

	retention := s.cleanupRetentionDays()
	offlineCutoff := time.Now().AddDate(0, 0, -retention)
	var staleIDs []string
	if err := s.db.Where("last_seen < ?", offlineCutoff).Limit(500).Pluck("id", &staleIDs).Error; err != nil {
		return
	}
	if len(staleIDs) > 0 {
		slog.Info("Removing stale offline agents", "count", len(staleIDs), "age_days", retention)
		if err := s.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("agent_id IN ?", staleIDs).Delete(&db.Task{}).Error; err != nil {
				return err
			}
			// Soft delete (tombstone), same rationale as ghosts above.
			return tx.Where("id IN ?", staleIDs).Delete(&db.Implant{}).Error
		}); err != nil {
			slog.Error("Failed to remove stale agents", "err", err)
		}
	}
}

// cleanOldFiles recursively removes files older than cutoff in the given dir
func (s *Server) cleanOldFiles(dir string, cutoff time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("Failed to read cleanup directory", "dir", dir, "err", err)
		}
		return
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			s.cleanOldFiles(path, cutoff)
			// Remove succeeds only when recursion left the directory empty; a
			// second ReadDir walk was otherwise paid for every subdirectory.
			_ = os.Remove(path)
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			if err := os.Remove(path); err != nil {
				slog.Debug("Failed to remove old file", "path", path, "err", err)
			}
		}
	}
}

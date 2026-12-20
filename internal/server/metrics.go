package server

import (
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/r0si/zshell/internal/db"
)

type MetricsCollector struct {
	AgentsTotal          prometheus.Gauge
	AgentsOnline         prometheus.Gauge
	TasksTotal           prometheus.Counter
	TasksPending         prometheus.Gauge
	ListenersTotal       prometheus.Gauge
	CredsTotal           prometheus.Gauge
	UptimeSeconds        prometheus.GaugeFunc
	SessionRekeysTotal   *prometheus.CounterVec // label agent_id; lives server-side, fed from crypto.SessionManager stats
	RequestDuration      *prometheus.HistogramVec
	BeaconDuration       *prometheus.HistogramVec
	TaskExecuteDuration  *prometheus.HistogramVec
	AuditDroppedTotal    prometheus.Counter
	EventDroppedTotal    *prometheus.CounterVec
	VaultErrorsTotal     *prometheus.CounterVec
	TasksPendingByAgent  *prometheus.GaugeVec
	OldestPendingSeconds *prometheus.GaugeVec
	SocksDroppedTotal    *prometheus.CounterVec
	FileChainEventsTotal *prometheus.CounterVec
	AgentResultGapsTotal prometheus.Counter
	DBBusyRetriesTotal   *prometheus.CounterVec
	MalleableEventsTotal *prometheus.CounterVec

	BackupAgeSeconds           prometheus.Gauge
	BackupFailuresTotal        prometheus.Counter
	BackupSuccessTotal         prometheus.Counter
	BackupLastSuccessTimestamp prometheus.Gauge
	BackupNeverSucceeded       prometheus.Gauge
	BackupManagerUp            prometheus.Gauge
	BackupReadyStatus          prometheus.Gauge
	BackupReadyWarnings        prometheus.Gauge
	BackupProbeTimestamp       prometheus.Gauge
	BackupManagerFailuresTotal prometheus.Counter
	backupMu                   sync.Mutex

	// StatsCache* make the statistics cache observable: a hit rate near zero means the TTL is too
	// short for how the console polls, and a climbing eviction count means the key space is bigger
	// than the 256-entry cap.
	StatsCacheHitsTotal      prometheus.Counter
	StatsCacheMissesTotal    prometheus.Counter
	StatsCacheEvictionsTotal prometheus.Counter
	// BeaconRateLimitedTotal counts beacon requests rejected with 429. A
	// sustained climb means either an attack or a NAT/fleet sharing one IP
	// that needs rate_limit.beacon raised.
	BeaconRateLimitedTotal prometheus.Counter
	// BeaconShedTotal counts beacon requests answered 503 because
	// rate_limit.beacon.max_in_flight was full: the plane is alive but out of capacity,
	// and the implant retries after Retry-After. A sustained climb means the cap (or the
	// pool) is too small for the fleet's check-in rate.
	BeaconShedTotal prometheus.Counter
	// BeaconCloakedTotal counts beacon failures answered with the uniform
	// decoy response, labelled by failure stage. A climb means someone is
	// probing the listener; the logs deliberately stay quiet for these.
	BeaconCloakedTotal *prometheus.CounterVec
	// BeaconProtocolRejectedTotal counts beacons refused because the agent's
	// protocol version is not served (too_old / too_new). A climb means
	// deployed agents need a rebuild - or the server is behind.
	BeaconProtocolRejectedTotal *prometheus.CounterVec
	// BeaconProtocolDeprecatedTotal counts beacons served on a protocol
	// version inside the compatibility window. It is a rate, not an agent
	// count: the console lists the agents that need a rebuild.
	BeaconProtocolDeprecatedTotal prometheus.Counter
}

func NewMetricsCollector(s *Server) *MetricsCollector {
	mc := &MetricsCollector{
		AgentsTotal: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_agents_total",
			Help: "Total number of agents ever registered.",
		}),
		AgentsOnline: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_agents_online",
			Help: "Current number of online agents.",
		}),
		TasksTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_tasks_total",
			Help: "Total number of tasks created.",
		}),
		TasksPending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_tasks_pending",
			Help: "Current number of pending tasks.",
		}),
		ListenersTotal: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_listeners_total",
			Help: "Current number of enabled listeners.",
		}),
		CredsTotal: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_credentials_total",
			Help: "Total number of stored credentials.",
		}),
		UptimeSeconds: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "zshell_uptime_seconds",
			Help: "Server uptime in seconds.",
		}, func() float64 {
			return time.Since(s.startTime).Seconds()
		}),
		SessionRekeysTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_session_rekeys_total",
			Help: "Total number of crypto session rekeys, per agent.",
		}, []string{"agent_id"}),
		RequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "zshell_request_duration_seconds",
			Help:    "Histogram of API request durations.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "path", "status"}),
		BeaconDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "zshell_beacon_duration_seconds",
			Help:    "Histogram of beacon processing durations.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"transport"}),
		TaskExecuteDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "zshell_task_execute_duration_seconds",
			Help:    "Histogram of task execution durations (time between creation and completion).",
			Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 120, 300, 600},
		}, []string{"type"}),
		AuditDroppedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_audit_dropped_total",
			Help: "Total number of audit log entries dropped (queue full or persist failure).",
		}),
		EventDroppedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_event_dropped_total",
			Help: "Total number of internal bus events dropped, by reason.",
		}, []string{"reason"}),
		VaultErrorsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_vault_errors_total",
			Help: "Total number of vault crypto failures, by operation. An encrypt failure means output was dropped rather than stored as plaintext.",
		}, []string{"op"}),
		TasksPendingByAgent: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "zshell_tasks_pending_by_agent",
			Help: "Pending (undelivered) tasks per agent.",
		}, []string{"agent_id"}),
		OldestPendingSeconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "zshell_oldest_pending_seconds",
			Help: "Age of the oldest pending task per agent, in seconds.",
		}, []string{"agent_id"}),
		SocksDroppedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_socks_dropped_total",
			Help: "Total number of SOCKS relay frames dropped, by reason.",
		}, []string{"reason"}),
		FileChainEventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_filechain_events_total",
			Help: "File-transfer chain integrity events, by outcome (legacy_bypass, downgrade_rejected, mismatch).",
		}, []string{"outcome"}),
		AgentResultGapsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_agent_result_gaps_total",
			Help: "Total task results the agent discarded before delivery (queue-full/oversized); per-task detail is in the agent_result_gap audit record.",
		}),
		DBBusyRetriesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_db_busy_retries_total",
			Help: "SQLite lock-contention retries on the beacon hot path, by operation.",
		}, []string{"op"}),
		MalleableEventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_malleable_events_total",
			Help: "Malleable profile shaping events, by outcome and profile.",
		}, []string{"outcome", "profile"}),
		BackupAgeSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_age_seconds",
			Help: "Seconds since the last successful encrypted database backup; +Inf when no backup has succeeded or backups are unavailable.",
		}),
		BackupFailuresTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_backup_failures_total",
			Help: "Total failed encrypted backup attempts (scheduled or manual), counted once per attempt.",
		}),
		BackupLastSuccessTimestamp: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_last_success_timestamp_seconds",
			Help: "Unix timestamp of the last successful encrypted database backup; zero when none has succeeded.",
		}),
		BackupNeverSucceeded: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_never_succeeded",
			Help: "One when no encrypted database backup has succeeded in this process, otherwise zero.",
		}),
		BackupManagerUp: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_manager_up",
			Help: "One when the backup manager initialized and its schedule is running, otherwise zero.",
		}),
		BackupReadyStatus: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_ready_status",
			Help: "One when backup freshness and required restore verification are healthy, otherwise zero.",
		}),
		BackupReadyWarnings: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_ready_warnings",
			Help: "Number of current backup readiness warnings.",
		}),
		BackupProbeTimestamp: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "zshell_backup_probe_timestamp_seconds",
			Help: "Unix timestamp of the last backup health probe exported to metrics.",
		}),
		BackupManagerFailuresTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_backup_manager_failures_total",
			Help: "Total backup manager initialization or schedule startup failures.",
		}),
		StatsCacheHitsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_stats_cache_hits_total",
			Help: "Statistics reads served from the short-TTL cache instead of the database.",
		}),
		StatsCacheMissesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_stats_cache_misses_total",
			Help: "Statistics reads that had to query the database.",
		}),
		StatsCacheEvictionsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_stats_cache_evictions_total",
			Help: "Times the statistics cache hit its entry cap and was emptied.",
		}),
		BackupSuccessTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_backup_success_total",
			Help: "Total successful encrypted database backups.",
		}),
		BeaconRateLimitedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_beacon_rate_limited_total",
			Help: "Total beacon requests rejected with 429 by the per-IP beacon rate limiter.",
		}),
		BeaconShedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_beacon_shed_total",
			Help: "Total beacon requests answered 503 because the in-flight cap was full.",
		}),
		BeaconCloakedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_beacon_cloaked_total",
			Help: "Total unauthenticated beacon failures answered with the cloaking redirect, by stage.",
		}, []string{"reason"}),
		BeaconProtocolRejectedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "zshell_beacon_protocol_rejected_total",
			Help: "Total beacons refused because the agent's protocol version is not served, by reason (too_old, too_new).",
		}, []string{"reason"}),
		BeaconProtocolDeprecatedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "zshell_beacon_protocol_deprecated_total",
			Help: "Total beacons served on a protocol version inside the compatibility window (the agents still need a rebuild).",
		}),
	}
	// Fail closed from the first scrape: no backup has succeeded yet, so a
	// zero age must never be mistaken for fresh, proven backup coverage.
	mc.BackupAgeSeconds.Set(math.Inf(1))
	mc.BackupNeverSucceeded.Set(1)
	mc.BackupReadyWarnings.Set(1)
	return mc
}

func (mc *MetricsCollector) Register(reg prometheus.Registerer) {
	collectors := []prometheus.Collector{
		mc.AgentsTotal,
		mc.AgentsOnline,
		mc.TasksTotal,
		mc.TasksPending,
		mc.ListenersTotal,
		mc.CredsTotal,
		mc.UptimeSeconds,
		mc.SessionRekeysTotal,
		mc.RequestDuration,
		mc.BeaconDuration,
		mc.TaskExecuteDuration,
		mc.AuditDroppedTotal,
		mc.EventDroppedTotal,
		mc.VaultErrorsTotal,
		mc.TasksPendingByAgent,
		mc.OldestPendingSeconds,
		mc.SocksDroppedTotal,
		mc.FileChainEventsTotal,
		mc.AgentResultGapsTotal,
		mc.DBBusyRetriesTotal,
		mc.MalleableEventsTotal,
		mc.BackupAgeSeconds,
		mc.BackupFailuresTotal,
		mc.BackupSuccessTotal,
		mc.BackupLastSuccessTimestamp,
		mc.BackupNeverSucceeded,
		mc.BackupManagerUp,
		mc.BackupReadyStatus,
		mc.BackupReadyWarnings,
		mc.BackupProbeTimestamp,
		mc.BackupManagerFailuresTotal,
		mc.StatsCacheHitsTotal,
		mc.StatsCacheMissesTotal,
		mc.StatsCacheEvictionsTotal,
		mc.BeaconRateLimitedTotal,
		mc.BeaconShedTotal,
		mc.BeaconCloakedTotal,
		mc.BeaconProtocolRejectedTotal,
		mc.BeaconProtocolDeprecatedTotal,
	}
	for _, c := range collectors {
		err := reg.Register(c)
		if err != nil {
			if _, ok := err.(prometheus.AlreadyRegisteredError); !ok {
				slog.Error("Failed to register metrics collector", "error", err)
			}
		}
	}
}

func metricsMiddleware(mc *MetricsCollector) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		duration := time.Since(start).Seconds()
		status := c.Writer.Status()
		// Label the route template, never the raw path: raw paths embed
		// per-request identifiers (payload ids, phishing tokens, generated
		// task ids) and explode label cardinality on unmatched routes.
		route := c.FullPath()
		if route == "" {
			route = "unmatched"
		}
		mc.RequestDuration.WithLabelValues(c.Request.Method, route, itoa(status)).Observe(duration)
	}
}

func metricsPromHandler() gin.HandlerFunc {
	h := promhttp.Handler()
	return func(c *gin.Context) {
		h.ServeHTTP(c.Writer, c.Request)
	}
}

// updateMetricsFromDB refreshes the fast, predicate-indexed gauges plus the
// process-local syncs. The unfiltered full-table COUNT(*)s (implants,
// credential_entries) are deliberately NOT here: on the single-writer SQLite
// pool a 5-second unfiltered walk of credential_entries (which grows
// monotonically with every harvest, carrying encrypted blobs) would contend
// with beacons for the one connection. Those live in
// updateSlowMetricsFromDB, run on its own longer cadence.
func (s *Server) updateMetricsFromDB() {
	offlineCutoff := time.Now().Add(-s.offlineThreshold())
	var online int64
	if err := s.db.Model(&db.Implant{}).Where("last_seen > ?", offlineCutoff).Count(&online).Error; err != nil {
		slog.Error("Failed to count online agents for metrics", "err", err)
	}
	s.metrics.AgentsOnline.Set(float64(online))

	var pending int64
	if err := s.db.Model(&db.Task{}).Where("status = ?", "pending").Count(&pending).Error; err != nil {
		slog.Error("Failed to count pending tasks for metrics", "err", err)
	}
	s.metrics.TasksPending.Set(float64(pending))

	var listeners int64
	if err := s.db.Model(&db.Listener{}).Where("enabled = ?", true).Count(&listeners).Error; err != nil {
		slog.Error("Failed to count listeners for metrics", "err", err)
	}
	s.metrics.ListenersTotal.Set(float64(listeners))

	// Sync the per-agent rekey counters from the live session manager so the
	// exported series reflects reality (counters are process-local and reset
	// on server restart, so Reset+Add is safe and idempotent).
	if s.sessionManager != nil && s.metrics.SessionRekeysTotal != nil {
		st := s.sessionManager.Stats()
		s.metrics.SessionRekeysTotal.Reset()
		for _, entry := range st.RekeyCounts {
			c, err := s.metrics.SessionRekeysTotal.GetMetricWithLabelValues(entry.AgentID)
			if err == nil {
				c.Add(float64(entry.RekeyCount))
			}
		}
	}

	// Backup freshness: a job that silently stopped working must be visible,
	// and an unproven backup is never represented as zero-age freshness.
	s.updateBackupMetrics(time.Now())
}

func (mc *MetricsCollector) observeBackupResult(err error) {
	if err != nil {
		mc.BackupFailuresTotal.Inc()
		return
	}
	mc.BackupSuccessTotal.Inc()
}

func (s *Server) observeBackupResult(err error) {
	if s.metrics == nil {
		return
	}
	s.metrics.observeBackupResult(err)
	s.updateBackupMetrics(time.Now())
}

func (mc *MetricsCollector) noteBackupManagerFailure() {
	mc.backupMu.Lock()
	defer mc.backupMu.Unlock()
	mc.BackupManagerFailuresTotal.Inc()
	mc.BackupManagerUp.Set(0)
	mc.BackupReadyStatus.Set(0)
}

func (s *Server) noteBackupManagerFailure() {
	if s.metrics == nil {
		return
	}
	s.metrics.noteBackupManagerFailure()
	s.updateBackupMetrics(time.Now())
}

func (s *Server) updateBackupMetrics(now time.Time) {
	if s.metrics == nil {
		return
	}
	mc := s.metrics
	mc.backupMu.Lock()
	defer mc.backupMu.Unlock()

	health := BackupHealth{
		NeverSucceeded: true,
		Warnings:       []string{"backup manager is not initialized"},
		ProbedAt:       now,
	}
	if s.backupManager != nil {
		health = s.backupManager.Health()
	}
	age := math.Inf(1)
	if !health.NeverSucceeded {
		age = health.AgeSeconds
	}
	ready := 0.0
	if health.Ready {
		ready = 1
	}
	managerUp := 0.0
	if health.ManagerUp {
		managerUp = 1
	}
	neverSucceeded := 0.0
	if health.NeverSucceeded {
		neverSucceeded = 1
	}
	lastSuccess := 0.0
	if !health.LastSuccess.IsZero() {
		lastSuccess = float64(health.LastSuccess.Unix())
	}
	mc.BackupAgeSeconds.Set(age)
	mc.BackupLastSuccessTimestamp.Set(lastSuccess)
	mc.BackupNeverSucceeded.Set(neverSucceeded)
	mc.BackupManagerUp.Set(managerUp)
	mc.BackupReadyStatus.Set(ready)
	mc.BackupReadyWarnings.Set(float64(len(health.Warnings)))
	mc.BackupProbeTimestamp.Set(float64(now.Unix()))
}

// updateSlowMetricsFromDB refreshes the unfiltered COUNT(*) gauges (total
// agents, total credentials). Both are full-table walks, so they run on a
// much longer cadence instead of every 5-second tick.
func (s *Server) updateSlowMetricsFromDB() {
	var total int64
	if err := s.db.Model(&db.Implant{}).Count(&total).Error; err != nil {
		slog.Error("Failed to count total agents for metrics", "err", err)
	}
	s.metrics.AgentsTotal.Set(float64(total))

	var creds int64
	if err := s.db.Model(&db.CredentialEntry{}).Count(&creds).Error; err != nil {
		slog.Error("Failed to count credentials for metrics", "err", err)
	}
	s.metrics.CredsTotal.Set(float64(creds))
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/r0si/zshell/internal/db"
)

const (
	maxSIEMBatchSize     = 10000
	maxCorrelatorEntries = 10000
	correlatorSweepGap   = 30 * time.Second
)

type SIEMEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	AgentID   string    `json:"agent_id,omitempty"`
	User      string    `json:"user"`
	IP        string    `json:"ip"`
	Success   bool      `json:"success"`
	Error     string    `json:"error,omitempty"`
	Details   string    `json:"details,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
}

type SIEMWebhook struct {
	URL         string
	Token       string
	Enabled     bool
	server      *Server
	client      *http.Client
	actions     map[string]bool
	correlator  *EventCorrelator
	batch       []SIEMEvent
	batchMu     sync.Mutex
	batchTicker *time.Ticker
	ctx         context.Context
	cancel      context.CancelFunc
	stopCh      chan struct{}
	done        chan struct{}
	stopOnce    sync.Once
}

func NewSIEMWebhook(s *Server, url, token, actions string) *SIEMWebhook {
	if url == "" {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	sw := &SIEMWebhook{
		URL:         url,
		Token:       token,
		Enabled:     true,
		server:      s,
		client:      &http.Client{Timeout: 10 * time.Second},
		correlator:  NewEventCorrelator(),
		batch:       make([]SIEMEvent, 0, 100),
		ctx:         ctx,
		cancel:      cancel,
		stopCh:      make(chan struct{}),
		done:        make(chan struct{}),
		batchTicker: time.NewTicker(10 * time.Second),
	}
	if actions != "" {
		sw.actions = make(map[string]bool)
		for _, a := range strings.Split(actions, ",") {
			sw.actions[strings.TrimSpace(a)] = true
		}
	}
	go sw.flushLoop()
	return sw
}

// UpdateConfig hot-swaps the webhook target, token, action filter and
// enabled flag without dropping the queued batch or restarting flushLoop.
func (sw *SIEMWebhook) UpdateConfig(enabled bool, url, token, actions string) {
	var parsed map[string]bool
	if actions != "" {
		parsed = make(map[string]bool)
		for _, a := range strings.Split(actions, ",") {
			parsed[strings.TrimSpace(a)] = true
		}
	}
	sw.batchMu.Lock()
	defer sw.batchMu.Unlock()
	sw.Enabled = enabled
	sw.URL = url
	sw.Token = token
	sw.actions = parsed
}

// Snapshot returns the live endpoint summary for status reporting.
func (sw *SIEMWebhook) Snapshot() (enabled bool, url string, actions string) {
	sw.batchMu.Lock()
	defer sw.batchMu.Unlock()
	list := make([]string, 0, len(sw.actions))
	for a := range sw.actions {
		list = append(list, a)
	}
	return sw.Enabled, sw.URL, strings.Join(list, ",")
}

// ReloadRules re-loads user-authored correlation rules from the DB. If no
// custom rules are configured (or the DB is unavailable) it falls back to the
// built-in default rule set.
func (sw *SIEMWebhook) ReloadRules() {
	rules := defaultCorrelationRules()
	if sw.server != nil && sw.server.db != nil {
		var dbRules []db.SIEMRule
		if err := sw.server.db.Where("enabled = ?", true).Order("id asc").Find(&dbRules).Error; err != nil {
			slog.Warn("SIEM: failed to load custom rules, using defaults", "err", err)
		} else if len(dbRules) > 0 {
			rules = make([]CorrelationRule, 0, len(dbRules))
			for _, r := range dbRules {
				rules = append(rules, CorrelationRule{
					Name:         r.Name,
					Action:       r.Action,
					Window:       time.Duration(r.WindowSec) * time.Second,
					Threshold:    r.Threshold,
					AlertAction:  r.AlertAction,
					AlertDetails: r.AlertDetails,
				})
			}
		}
	}
	sw.correlator.SetRules(rules)
}

func (sw *SIEMWebhook) Send(event SIEMEvent) {
	if sw == nil {
		return
	}
	sw.batchMu.Lock()
	enabled, url, actions := sw.Enabled, sw.URL, sw.actions
	sw.batchMu.Unlock()
	if !enabled || url == "" {
		return
	}
	if actions != nil && !actions[event.Action] {
		return
	}
	var alerts []SIEMEvent
	if sw.correlator != nil {
		alerts = sw.correlator.ProcessEvent(event)
	}
	sw.batchMu.Lock()
	sw.batch = append(sw.batch, event)
	sw.batch = append(sw.batch, alerts...)
	if overflow := len(sw.batch) - maxSIEMBatchSize; overflow > 0 {
		// Shed the oldest events so an unreachable SIEM endpoint cannot grow
		// heap memory without bound while retries back off.
		copy(sw.batch, sw.batch[overflow:])
		sw.batch = sw.batch[:maxSIEMBatchSize]
		slog.Warn("SIEM batch full, shed oldest events", "dropped", overflow, "cap", maxSIEMBatchSize)
	}
	sw.batchMu.Unlock()
}

func (sw *SIEMWebhook) flushLoop() {
	defer close(sw.done)
	defer func() {
		if r := recover(); r != nil {
			slog.Error("recovered from SIEM flushLoop panic", "err", r, "stack", string(debug.Stack()))
		}
	}()
	for {
		select {
		case <-sw.batchTicker.C:
			sw.flush()
		case <-sw.stopCh:
			return
		}
	}
}

func (sw *SIEMWebhook) flush() {
	sw.batchMu.Lock()
	if len(sw.batch) == 0 {
		sw.batchMu.Unlock()
		return
	}
	events := make([]SIEMEvent, len(sw.batch))
	copy(events, sw.batch)
	sw.batch = sw.batch[:0]
	enabled := sw.Enabled
	targetURL := sw.URL
	token := sw.Token
	sw.batchMu.Unlock()

	if !enabled || targetURL == "" {
		return
	}

	data, err := json.Marshal(events)
	if err != nil {
		slog.Error("SIEM: failed to marshal events", "error", err)
		return
	}
	sw.sendWithRetry(targetURL, token, data)
}

func (sw *SIEMWebhook) sendWithRetry(targetURL, token string, data []byte) {
	const maxAttempts = 3
	ctx := sw.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	backoff := time.Second
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(data))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := sw.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("SIEM webhook delivery failed", "attempt", attempt+1, "err", err)
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return
			}
			slog.Warn("SIEM webhook returned non-2xx", "status", resp.StatusCode, "attempt", attempt+1)
		}
		if attempt+1 >= maxAttempts {
			return
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-sw.stopCh:
			timer.Stop()
			return
		case <-ctx.Done():
			timer.Stop()
			return
		}
		backoff *= 2
	}
}

func (sw *SIEMWebhook) Stop() {
	if sw == nil {
		return
	}
	sw.stopOnce.Do(func() {
		if sw.cancel != nil {
			sw.cancel()
		}
		close(sw.stopCh)
		if sw.batchTicker != nil {
			sw.batchTicker.Stop()
		}
		if sw.done != nil {
			<-sw.done
		}
		if sw.client != nil {
			sw.client.CloseIdleConnections()
		}
	})
}

type CorrelationRule struct {
	Name         string
	Action       string
	Window       time.Duration
	Threshold    int
	AlertAction  string
	AlertDetails string
}

type eventWindow struct {
	events []SIEMEvent
	Latest time.Time
}

type EventCorrelator struct {
	mu          sync.Mutex
	rules       []CorrelationRule
	windows     map[string]*eventWindow
	dedup       map[string]time.Time
	maxWindow   time.Duration
	lastCleanup time.Time
}

func defaultCorrelationRules() []CorrelationRule {
	return []CorrelationRule{
		{
			Name:         "multi_source_login_failure",
			Action:       "login_failed",
			Window:       5 * time.Minute,
			Threshold:    5,
			AlertAction:  "siem_alert",
			AlertDetails: "Multiple login failures from different sources within 5 minutes",
		},
		{
			Name:         "agent_beacon_anomaly",
			Action:       "implant_checkin",
			Window:       10 * time.Minute,
			Threshold:    10,
			AlertAction:  "siem_alert",
			AlertDetails: "Agent beacon frequency anomaly detected",
		},
		{
			Name:         "credential_dump_spike",
			Action:       "credential_ingest",
			Window:       1 * time.Minute,
			Threshold:    3,
			AlertAction:  "siem_alert",
			AlertDetails: "Multiple credentials found in short window",
		},
		{
			Name:         "task_cancel_spike",
			Action:       "cancel_task",
			Window:       2 * time.Minute,
			Threshold:    5,
			AlertAction:  "siem_alert",
			AlertDetails: "Multiple task cancellations in short window",
		},
		{
			Name:         "privilege_escalation",
			Action:       "agent_elevated",
			Window:       1 * time.Second,
			Threshold:    1,
			AlertAction:  "siem_alert",
			AlertDetails: "Agent privilege escalation detected",
		},
	}
}

func NewEventCorrelator() *EventCorrelator {
	rules := defaultCorrelationRules()
	var maxWindow time.Duration
	for _, r := range rules {
		if r.Window > maxWindow {
			maxWindow = r.Window
		}
	}
	return &EventCorrelator{
		rules:     rules,
		windows:   make(map[string]*eventWindow),
		dedup:     make(map[string]time.Time),
		maxWindow: maxWindow,
	}
}

// SetRules atomically replaces the active correlation rule set and recomputes
// the max-window cleanup bound. Windows are kept so in-flight correlations
// continue; rule-specific window size is applied at next event.
func (ec *EventCorrelator) SetRules(rules []CorrelationRule) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	ec.rules = rules
	ec.maxWindow = 0
	for _, r := range rules {
		if r.Window > ec.maxWindow {
			ec.maxWindow = r.Window
		}
	}
}

func (ec *EventCorrelator) evictOldestWindowLocked() {
	var oldestKey string
	var oldestAt time.Time
	for k, w := range ec.windows {
		if oldestKey == "" || w.Latest.Before(oldestAt) {
			oldestKey = k
			oldestAt = w.Latest
		}
	}
	if oldestKey != "" {
		delete(ec.windows, oldestKey)
	}
}

func (ec *EventCorrelator) evictOldestDedupLocked() {
	var oldestKey string
	var oldestAt time.Time
	for k, ts := range ec.dedup {
		if oldestKey == "" || ts.Before(oldestAt) {
			oldestKey = k
			oldestAt = ts
		}
	}
	if oldestKey != "" {
		delete(ec.dedup, oldestKey)
	}
}

func (ec *EventCorrelator) cleanupLocked(now time.Time) {
	force := len(ec.windows) > maxCorrelatorEntries || len(ec.dedup) > maxCorrelatorEntries
	if !force && !ec.lastCleanup.IsZero() && now.Sub(ec.lastCleanup) < correlatorSweepGap {
		return
	}
	ec.lastCleanup = now
	for key, w := range ec.windows {
		if now.Sub(w.Latest) > ec.maxWindow && ec.maxWindow > 0 {
			delete(ec.windows, key)
		}
	}
	// Dedup keys gate on rule windows (all <= maxWindow), so anything older
	// is dead weight — without this the map grows rules × agents forever.
	for key, ts := range ec.dedup {
		if now.Sub(ts) > ec.maxWindow && ec.maxWindow > 0 {
			delete(ec.dedup, key)
		}
	}
	// Hard cardinality cap: evict oldest entries if a flood of distinct agent
	// IDs arrives within a single maxWindow.
	for len(ec.windows) > maxCorrelatorEntries {
		ec.evictOldestWindowLocked()
	}
	for len(ec.dedup) > maxCorrelatorEntries {
		ec.evictOldestDedupLocked()
	}
}

func (ec *EventCorrelator) ProcessEvent(event SIEMEvent) []SIEMEvent {
	ec.mu.Lock()
	defer ec.mu.Unlock()

	now := time.Now()
	ec.cleanupLocked(now)

	var alerts []SIEMEvent
	for _, rule := range ec.rules {
		if rule.Action != event.Action {
			continue
		}
		key := rule.Name + ":" + event.AgentID
		w, ok := ec.windows[key]
		if !ok {
			if len(ec.windows) >= maxCorrelatorEntries {
				ec.evictOldestWindowLocked()
			}
			w = &eventWindow{}
			ec.windows[key] = w
		}
		cutoff := now.Add(-rule.Window)
		filtered := w.events[:0]
		for _, e := range w.events {
			if e.Timestamp.After(cutoff) {
				filtered = append(filtered, e)
			}
		}
		w.events = filtered
		w.events = append(w.events, event)
		// Bound per-window history so a high-rate flood on one key (e.g.
		// login_failed with empty AgentID) cannot cause unbounded heap growth
		// or O(N^2) linear filtering under ec.mu.
		maxKeep := rule.Threshold * 2
		if maxKeep < 64 {
			maxKeep = 64
		}
		if overflow := len(w.events) - maxKeep; overflow > 0 {
			copy(w.events, w.events[overflow:])
			w.events = w.events[:maxKeep]
		}
		w.Latest = now

		if len(w.events) >= rule.Threshold {
			dedupKey := rule.Name + ":" + event.AgentID
			if last, ok := ec.dedup[dedupKey]; ok && now.Sub(last) < rule.Window {
				continue
			}
			if _, exists := ec.dedup[dedupKey]; !exists && len(ec.dedup) >= maxCorrelatorEntries {
				ec.evictOldestDedupLocked()
			}
			ec.dedup[dedupKey] = now
			alerts = append(alerts, SIEMEvent{
				Timestamp: now,
				Action:    rule.AlertAction,
				Resource:  "siem_correlation",
				AgentID:   event.AgentID,
				User:      event.User,
				IP:        event.IP,
				Success:   true,
				Details:   rule.AlertDetails,
				Hostname:  event.Hostname,
			})
		}
	}
	return alerts
}

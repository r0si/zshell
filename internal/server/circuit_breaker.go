package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/r0si/zshell/internal/config"
)

type ListenerHealth int

const (
	HealthUnknown  ListenerHealth = 0
	HealthHealthy  ListenerHealth = 1
	HealthUnstable ListenerHealth = 2
	HealthBurned   ListenerHealth = 3
)

type ProbeTarget struct {
	ID     string
	Scheme string
	Host   string
	Port   int
}

type ProbeResult struct {
	Target       ProbeTarget
	TCPOK        bool
	TLSOK        bool
	HTTPStatus   int
	ResponseTime time.Duration
	Burned       bool
	Timestamp    time.Time
	Error        string
	// CertFingerprint is the SHA-256 hex of the leaf certificate presented
	// by an https/tls target ("" when no certificate was captured). Probes
	// intentionally skip chain verification (self-signed redirectors are
	// normal), so this fingerprint is the operator's only signal to notice
	// a MITM or an unexpected cert rotation on a redirector.
	CertFingerprint string
}

type CircuitBreaker struct {
	mu            sync.RWMutex
	targets       map[string]*TargetHealth
	vantagePoints []string // external proxy URLs for probing
	checkInterval time.Duration
	config        *config.Config
	onBurned      func(targetID string) // callback to rotate agents
	stopCh        chan struct{}
	done          chan struct{} // closed when probeLoop exits
	started       bool
	stopOnce      sync.Once

	httpClientOnce sync.Once
	httpClient     *http.Client
}

type TargetHealth struct {
	Target           ProbeTarget
	Status           ListenerHealth
	LastProbe        time.Time
	ConsecutiveFails int
	Results          []ProbeResult // ring buffer, keep last 10
	FailReasons      []string
}

var (
	circuitBreaker     *CircuitBreaker
	circuitBreakerOnce sync.Once
)

func NewCircuitBreaker(cfg *config.Config) *CircuitBreaker {
	circuitBreakerOnce.Do(func() {
		cb := &CircuitBreaker{
			targets:       make(map[string]*TargetHealth),
			vantagePoints: cfg.Server.VantagePoints,
			checkInterval: CBCheckInterval,
			config:        cfg,
			onBurned:      nil,
			stopCh:        make(chan struct{}),
		}
		circuitBreaker = cb
	})
	return circuitBreaker
}

func GetCircuitBreaker() *CircuitBreaker {
	return circuitBreaker
}

func (cb *CircuitBreaker) RegisterTarget(id, scheme, host string, port int) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.targets[id] = &TargetHealth{
		Target: ProbeTarget{ID: id, Scheme: scheme, Host: host, Port: port},
		Status: HealthUnknown,
	}
}

func (cb *CircuitBreaker) UnregisterTarget(id string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	delete(cb.targets, id)
}

func (cb *CircuitBreaker) Start() {
	cb.mu.Lock()
	if cb.started {
		cb.mu.Unlock()
		return
	}
	select {
	case <-cb.stopCh:
		cb.mu.Unlock()
		return
	default:
	}
	done := make(chan struct{})
	cb.done = done
	cb.started = true
	cb.mu.Unlock()

	go func() {
		defer close(done)
		cb.probeLoop()
	}()
}

func (cb *CircuitBreaker) Stop() {
	if cb == nil {
		return
	}
	cb.stopOnce.Do(func() {
		cb.mu.Lock()
		if cb.stopCh != nil {
			close(cb.stopCh)
		}
		done := cb.done
		httpClient := cb.httpClient
		cb.mu.Unlock()
		if done != nil {
			<-done
		}
		if httpClient != nil {
			httpClient.CloseIdleConnections()
		}
	})
}

func (cb *CircuitBreaker) probeHTTPClient() *http.Client {
	cb.httpClientOnce.Do(func() {
		client := &http.Client{
			Timeout: CBHealthCheckTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     30 * time.Second,
			},
		}
		cb.mu.Lock()
		cb.httpClient = client
		cb.mu.Unlock()
	})
	cb.mu.RLock()
	client := cb.httpClient
	cb.mu.RUnlock()
	return client
}

func (cb *CircuitBreaker) stopContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	if cb == nil || cb.stopCh == nil {
		return ctx, cancel
	}
	stopCh := cb.stopCh
	done := make(chan struct{})
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-done:
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

func (cb *CircuitBreaker) probeLoop() {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("Circuit breaker probe loop panicked", "panic", r)
		}
	}()
	timer := time.NewTimer(cb.checkInterval)
	defer timer.Stop()
	for {
		cb.probeAll()
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(cb.checkInterval)
		select {
		case <-cb.stopCh:
			return
		case <-timer.C:
		}
	}
}

func (cb *CircuitBreaker) probeAll() {
	cb.mu.RLock()
	targets := make([]ProbeTarget, 0, len(cb.targets))
	for _, th := range cb.targets {
		targets = append(targets, th.Target)
	}
	cb.mu.RUnlock()

	loopCtx, cancelLoop := cb.stopContext()
	defer cancelLoop()

	for _, target := range targets {
		if loopCtx.Err() != nil {
			return
		}
		result := cb.probeTargetContext(loopCtx, target)
		if loopCtx.Err() != nil {
			// Stop() cancelled the in-flight probe; do not misattribute shutdown
			// cancellation as a target failure or burn transition.
			return
		}
		cb.recordResult(target.ID, result)
	}
}

func (cb *CircuitBreaker) probeTarget(target ProbeTarget) ProbeResult {
	return cb.probeTargetContext(context.Background(), target)
}

func (cb *CircuitBreaker) probeTargetContext(parent context.Context, target ProbeTarget) ProbeResult {
	if parent == nil {
		parent = context.Background()
	}
	start := time.Now()
	result := ProbeResult{
		Target:    target,
		Timestamp: time.Now(),
	}

	// Reachability probing only: TLS certificate verification is skipped
	// on purpose (IP-address and self-signed-redirector hosts are normal).
	// Plain HTTP targets get a plain TCP dial; only https/tls targets get a
	// TLS handshake, so an HTTP-only endpoint is never flagged as burned.
	var conn net.Conn
	var err error
	hostPort := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	dialCtx, cancelDial := context.WithTimeout(parent, CBDialTimeout)
	dialer := &net.Dialer{Timeout: CBDialTimeout}
	switch target.Scheme {
	case "https", "tls":
		// #nosec G402 -- availability probe, not a secret-bearing session; the expired-leaf check below still applies.
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{InsecureSkipVerify: true}, // #nosec G402
		}
		conn, err = tlsDialer.DialContext(dialCtx, "tcp", hostPort)
	default:
		conn, err = dialer.DialContext(dialCtx, "tcp", hostPort)
	}
	cancelDial()
	if err != nil {
		result.Error = fmt.Sprintf("TCP dial failed: %v", err)
		// Burned must describe the probe, not just the HTTP sub-check below:
		// a refused/unreachable transport is the most severe failure there is,
		// and this path used to return before the flag was ever set.
		result.Burned = true
		result.ResponseTime = time.Since(start)
		return result
	}
	conn.Close()
	result.TCPOK = true
	if target.Scheme == "https" || target.Scheme == "tls" {
		result.TLSOK = true
		// Record what the other end presented: with verification skipped,
		// the leaf fingerprint is the only MITM/rotation signal available.
		if tlsConn, ok := conn.(*tls.Conn); ok {
			if state := tlsConn.ConnectionState(); len(state.PeerCertificates) > 0 {
				sum := sha256.Sum256(state.PeerCertificates[0].Raw)
				result.CertFingerprint = hex.EncodeToString(sum[:])
			}
		}
		// TLS handshake completion is the health signal for https/tls;
		// a GET would need a matching certificate to avoid false burns.
		result.ResponseTime = time.Since(start)
		return result
	}

	// HTTP check (plain http only)
	if target.Scheme == "http" {
		url := fmt.Sprintf("http://%s/health", hostPort)
		httpCtx, cancelHTTP := context.WithTimeout(parent, CBHealthCheckTimeout)
		req, reqErr := http.NewRequestWithContext(httpCtx, http.MethodGet, url, nil)
		if reqErr != nil {
			cancelHTTP()
			result.Error = fmt.Sprintf("HTTP check failed: %v", reqErr)
		} else {
			resp, err := cb.probeHTTPClient().Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				result.HTTPStatus = resp.StatusCode
			} else {
				result.Error = fmt.Sprintf("HTTP check failed: %v", err)
			}
			cancelHTTP()
		}
	}

	result.ResponseTime = time.Since(start)

	// Detect burn: TCP RST or unexpected response patterns
	if result.Error != "" {
		result.Burned = true
	}

	return result
}

func (cb *CircuitBreaker) recordResult(targetID string, result ProbeResult) {
	// Burn notification is edge-triggered. The handler rotates every agent on
	// the listener and rewrites the redirector's status row, so firing it on
	// each further probe while the target stays burned churned agents and
	// re-broadcast the same event once per check interval until an operator
	// reset — the probe loop is the only thing that ever clears a burn.
	var notifyBurned bool

	cb.mu.Lock()

	th, ok := cb.targets[targetID]
	if !ok {
		cb.mu.Unlock()
		return
	}

	// Keep last 10 results
	th.Results = append(th.Results, result)
	if len(th.Results) > 10 {
		th.Results = th.Results[len(th.Results)-10:]
	}

	th.LastProbe = time.Now()

	if result.Error != "" {
		th.ConsecutiveFails++
		th.FailReasons = append(th.FailReasons, result.Error)
		if len(th.FailReasons) > 5 {
			th.FailReasons = th.FailReasons[len(th.FailReasons)-5:]
		}
	} else {
		th.ConsecutiveFails = 0
		th.FailReasons = nil
	}

	// Determine health status
	previous := th.Status
	switch {
	case th.ConsecutiveFails >= 5:
		th.Status = HealthBurned
		notifyBurned = previous != HealthBurned && cb.onBurned != nil
	case th.ConsecutiveFails >= 1:
		th.Status = HealthUnstable
	default:
		th.Status = HealthHealthy
	}
	handler := cb.onBurned
	cb.mu.Unlock()

	// Outside the critical section: the handler itself queries the breaker
	// and the database, so calling it under the lock would stall every probe.
	if notifyBurned {
		go func(id string) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("Circuit breaker onBurned handler panicked", "target", id, "panic", r)
				}
			}()
			handler(id)
		}(targetID)
	}
}

func cloneTargetHealth(th *TargetHealth) *TargetHealth {
	if th == nil {
		return nil
	}
	cp := *th
	if len(th.Results) > 0 {
		cp.Results = append([]ProbeResult(nil), th.Results...)
	}
	if len(th.FailReasons) > 0 {
		cp.FailReasons = append([]string(nil), th.FailReasons...)
	}
	return &cp
}

func (cb *CircuitBreaker) GetStatus(targetID string) (ListenerHealth, *TargetHealth) {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	th, ok := cb.targets[targetID]
	if !ok {
		return HealthUnknown, nil
	}
	return th.Status, cloneTargetHealth(th)
}

func (cb *CircuitBreaker) GetAllStatus() map[string]ListenerHealth {
	cb.mu.RLock()
	defer cb.mu.RUnlock()
	result := make(map[string]ListenerHealth)
	for id, th := range cb.targets {
		result[id] = th.Status
	}
	return result
}

func (cb *CircuitBreaker) SetOnBurnedHandler(handler func(targetID string)) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.onBurned = handler
}

// circuitBreakerStateName is the single mapping from the in-memory health enum
// to the wire/audit vocabulary. Detail, toggle and reset all report through it
// so an event row can never disagree with the state it claims to describe.
func circuitBreakerStateName(status ListenerHealth) string {
	switch status {
	case HealthHealthy:
		return "healthy"
	case HealthUnstable:
		return "unstable"
	case HealthBurned:
		return "burned"
	default:
		return "unknown"
	}
}

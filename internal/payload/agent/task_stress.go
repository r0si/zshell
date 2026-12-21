//go:build linux || windows || darwin
// +build linux windows darwin

package main

// stress_test_start / stress_test_stop / stress_test_status — optional
// "stress" module (P5 parity).
//
// The tasks are explicitly operator-driven load tests bound by hard limits:
//   - modes: tcp, udp, http, https, icmp, rawip
//   - duration <= 300 s, workers <= 256, rate <= 65536 pps (rate=0 → as fast
//     as the workers can; the worker cap is the ceiling)
//   - icmp/rawip need an elevated agent (raw sockets); without elevation the
//     task reports the real "access denied" error
//   - the load stops when the duration expires, on stress_test_stop, on an
//     abort task, or when the agent shuts down (kill switch stops all)
//
// Every test runs in its own goroutine pool; the trackers live in an in-memory
// registry that is removed when a test completes. Nothing is persisted and
// nothing restarts on reboot. Load is sent only to the host the operator
// names; authorization is enforced by the server-side RoE/governance gates.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	stressMaxDuration = 300 * time.Second
	stressMaxWorkers  = 256
	stressMaxRate     = 65536
	stressMaxHostLen  = 253
)

var (
	stressModes = map[string]bool{"tcp": true, "udp": true, "http": true, "https": true, "icmp": true, "rawip": true}

	stressMu      sync.Mutex
	stressTests   = map[string]*stressTest{}
	stressTestSeq atomic.Uint64
)

type stressOptions struct {
	Mode     string
	Host     string
	Port     int
	Duration time.Duration
	Workers  int
	Rate     int // packets per second, 0 = unlimited (bounded by workers)
}

type stressTest struct {
	ID        string
	Mode      string
	Host      string
	Port      int
	StartedAt time.Time
	Deadline  time.Time
	Workers   int
	Rate      int
	cancel    context.CancelFunc
	sent      atomic.Int64 // packets/datagrams/requests
	bytes     atomic.Int64
	errors    atomic.Int64
	done      chan struct{}
	active    atomic.Bool
}

// stressStatus is the JSON returned by stress_test_status and stop.
type stressStatus struct {
	TestID    string `json:"test_id"`
	Mode      string `json:"mode"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	State     string `json:"state"`
	Sent      int64  `json:"sent"`
	Bytes     int64  `json:"bytes"`
	Errors    int64  `json:"errors"`
	Workers   int    `json:"workers"`
	Remaining int    `json:"remaining_seconds"`
	Active    bool   `json:"active"`
}

// parseStressStart parses "<mode>|<host>|<port>" and the optional data field
// "duration=<sec>,workers=<n>,rate=<pps>". It enforces every hard limit before
// any resource is allocated.
func parseStressStart(command, data string) (stressOptions, error) {
	opts := stressOptions{Duration: 30 * time.Second, Workers: 8, Rate: 0}
	parts := strings.Split(strings.TrimSpace(command), "|")
	if len(parts) != 3 {
		return opts, fmt.Errorf("stress_test_start: format <mode>|<host>|<port>")
	}
	mode := strings.ToLower(strings.TrimSpace(parts[0]))
	if !stressModes[mode] {
		return opts, fmt.Errorf("stress_test_start: unknown mode %q (want tcp, udp, http, https, icmp, rawip)", mode)
	}
	host := strings.TrimSpace(parts[1])
	if !stressHostOK(host) {
		return opts, fmt.Errorf("stress_test_start: invalid host (literal IP or DNS name only; no scheme, path or whitespace)")
	}
	port, perr := strconv.Atoi(strings.TrimSpace(parts[2]))
	if perr != nil || port < 1 || port > 65535 {
		return opts, fmt.Errorf("stress_test_start: port must be 1..65535")
	}
	opts.Mode, opts.Host, opts.Port = mode, host, port

	raw := strings.TrimSpace(data)
	if raw != "" {
		fields := strings.Split(raw, ",")
		for _, part := range fields {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				return opts, fmt.Errorf("stress_test_start: option %q must be key=value", part)
			}
			key := strings.ToLower(strings.TrimSpace(kv[0]))
			val := strings.TrimSpace(kv[1])
			switch key {
			case "duration":
				n, err := strconv.Atoi(val)
				if err != nil || n < 1 || n > int(stressMaxDuration/time.Second) {
					return opts, fmt.Errorf("stress_test_start: duration must be 1..%d seconds", int(stressMaxDuration/time.Second))
				}
				opts.Duration = time.Duration(n) * time.Second
			case "workers":
				n, err := strconv.Atoi(val)
				if err != nil || n < 1 || n > stressMaxWorkers {
					return opts, fmt.Errorf("stress_test_start: workers must be 1..%d", stressMaxWorkers)
				}
				opts.Workers = n
			case "rate":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 || n > stressMaxRate {
					return opts, fmt.Errorf("stress_test_start: rate must be 0..%d pps (0 = unlimited)", stressMaxRate)
				}
				opts.Rate = n
			default:
				return opts, fmt.Errorf("stress_test_start: unsupported option %q (want duration, workers, rate)", key)
			}
		}
	}
	return opts, nil
}

// stressHostOK accepts a literal IPv4/IPv6 address or a DNS hostname. Schemes,
// paths, whitespace, pipes and wildcards are refused so the command field can
// never be reinterpreted.
func stressHostOK(host string) bool {
	if host == "" || len(host) > stressMaxHostLen {
		return false
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return true
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	if strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") {
		return false
	}
	return strings.Contains(host, ".") || !strings.ContainsAny(host, "/:") // single-label names allowed only without separators
}

func newStressTestID() string {
	stressTestSeq.Add(1)
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("st-%s%04x", hex.EncodeToString(b[:]), stressTestSeq.Load())
}

// runStress executes one test under a context that ends at its deadline, on
// stop, or on process/agent abort. It never blocks the caller: the caller
// receives the tracker immediately.
func runStress(opts stressOptions) *stressTest {
	ctx, cancel := context.WithTimeout(context.Background(), opts.Duration)
	now := time.Now()
	t := &stressTest{
		ID: newStressTestID(), Mode: opts.Mode, Host: opts.Host, Port: opts.Port,
		StartedAt: now, Deadline: now.Add(opts.Duration), Workers: opts.Workers, Rate: opts.Rate,
		cancel: cancel, done: make(chan struct{}),
	}
	t.active.Store(true)
	var wg sync.WaitGroup
	var next atomic.Int64 // shared pacing index for rate limiting
	for i := 0; i < opts.Workers; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			stressWorker(ctx, t, worker, &next)
		}(i)
	}
	go func() {
		wg.Wait()
		cancel()
		t.active.Store(false)
		close(t.done)
		stressMu.Lock()
		delete(stressTests, t.ID)
		stressMu.Unlock()
	}()
	return t
}

// stressWorker runs the tight loop for one worker until the context ends.
func stressWorker(ctx context.Context, t *stressTest, worker int, next *atomic.Int64) {
	var conn net.Conn
	var client *http.Client
	var rawConn net.PacketConn
	var frame []byte
	var err error

	switch t.Mode {
	case "tcp":
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), 5*time.Second)
	case "http", "https":
		client = &http.Client{Timeout: 10 * time.Second}
	case "udp":
		conn, err = net.DialTimeout("udp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), 5*time.Second)
	case "icmp", "rawip":
		network := "ip4:icmp"
		if t.Mode == "rawip" {
			network = "ip4:253"
		}
		rawConn, err = net.ListenPacket(network, "0.0.0.0")
		if err == nil {
			if t.Mode == "icmp" {
				frame = buildICMPEchoFrame(worker)
			} else {
				frame = make([]byte, 32)
				frame[0] = 0x45 // bare IPv4 header fragment for a raw-IP datagram
			}
		}
	}
	if err != nil {
		t.errors.Add(1)
		return
	}
	if conn != nil {
		defer conn.Close()
	}
	if rawConn != nil {
		defer rawConn.Close()
	}
	payload := []byte("zshell-stress\n")
	for {
		if ctx.Err() != nil {
			return
		}
		if t.Rate > 0 {
			// Global pacing: every worker reserves a sequence number and sleeps
			// until its turn, so the aggregate rate stays at the configured pps.
			n := next.Add(1)
			due := t.StartedAt.Add(time.Duration(n) * time.Second / time.Duration(t.Rate))
			if wait := time.Until(due); wait > 0 {
				time.Sleep(wait)
			}
			if ctx.Err() != nil {
				return
			}
		}
		switch {
		case conn != nil:
			if _, werr := conn.Write(payload); werr != nil {
				t.errors.Add(1)
			} else {
				t.sent.Add(1)
				t.bytes.Add(int64(len(payload)))
			}
		case rawConn != nil:
			dst := &net.IPAddr{IP: net.ParseIP(t.Host)}
			if dst.IP == nil {
				t.errors.Add(1)
				return
			}
			if _, werr := rawConn.WriteTo(frame, dst); werr != nil {
				t.errors.Add(1)
			} else {
				t.sent.Add(1)
				t.bytes.Add(int64(len(frame)))
			}
		case client != nil:
			scheme := "http"
			if t.Mode == "https" {
				scheme = "https"
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(t.Host, strconv.Itoa(t.Port))+"/", nil)
			if req == nil {
				return
			}
			resp, rerr := client.Do(req)
			if rerr != nil {
				t.errors.Add(1)
			} else {
				t.sent.Add(1)
				t.bytes.Add(resp.ContentLength)
				_ = resp.Body.Close()
			}
		}
	}
}

// buildICMPEchoFrame builds an ICMPv4 echo-request packet with checksum.
func buildICMPEchoFrame(worker int) []byte {
	data := make([]byte, 24)
	data[0] = 8 // echo request
	data[1] = 0
	data[4], data[5] = 0xAB, 0xCD // identifier
	data[6] = byte(worker >> 8)
	data[7] = byte(worker)
	copy(data[8:], []byte("zshell-stress"))
	sum := icmpChecksum(data)
	data[2] = byte(sum >> 8)
	data[3] = byte(sum)
	return data
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// stressRawSocketSelfCheck probes whether the agent can open a raw ICMP socket
// at all; non-elevated Windows agents get a permission error here.
func stressRawSocketSelfCheck() error {
	pc, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err == nil {
		_ = pc.Close()
		return nil
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr
	}
	return err
}

// stressSnapshot renders one test's current status.
func stressSnapshot(t *stressTest) stressStatus {
	remaining := int(time.Until(t.Deadline).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	state := "stopped"
	if t.active.Load() {
		state = "running"
	}
	return stressStatus{TestID: t.ID, Mode: t.Mode, Host: t.Host, Port: t.Port, State: state,
		Sent: t.sent.Load(), Bytes: t.bytes.Load(), Errors: t.errors.Load(), Workers: t.Workers,
		Remaining: remaining, Active: t.active.Load()}
}

func stressActiveList() []stressStatus {
	stressMu.Lock()
	defer stressMu.Unlock()
	out := make([]stressStatus, 0, len(stressTests))
	for _, t := range stressTests {
		out = append(out, stressSnapshot(t))
	}
	return out
}

// stopStressTest cancels one test (or every test when id is empty) and waits
// up to 3 seconds for its workers to exit so callers can report a final count.
func stopStressTest(id string) []stressStatus {
	stressMu.Lock()
	targets := make([]*stressTest, 0, len(stressTests))
	if id == "" {
		for _, t := range stressTests {
			targets = append(targets, t)
		}
	} else if t, ok := stressTests[id]; ok {
		targets = append(targets, t)
	}
	stressMu.Unlock()
	for _, t := range targets {
		t.cancel()
	}
	for _, t := range targets {
		select {
		case <-t.done:
		case <-time.After(3 * time.Second):
		}
	}
	out := make([]stressStatus, 0, len(targets))
	for _, t := range targets {
		out = append(out, stressSnapshot(t))
	}
	return out
}

// ── handlers ───────────────────────────────────────────────────────────────

func handleStressTestStart(task Task, res *TaskResult) {
	opts, err := parseStressStart(task.Command, task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	stressMu.Lock()
	active := len(stressTests)
	stressMu.Unlock()
	if active >= 8 {
		res.Error = "stress_test_start: 8 tests already running; stop one first (stress_test_stop)"
		return
	}
	// Raw modes (icmp/rawip) need an elevated agent; dial/listen failures are
	// recorded as worker errors by stressWorker, so report the counts honestly
	// on status rather than inventing success here.
	if opts.Mode == "icmp" || opts.Mode == "rawip" {
		if err := stressRawSocketSelfCheck(); err != nil {
			res.Error = fmt.Sprintf("stress_test_start: %s requires a raw socket (%v); run the agent elevated", opts.Mode, err)
			return
		}
	}
	t := runStress(opts)
	stressMu.Lock()
	stressTests[t.ID] = t
	stressMu.Unlock()
	res.Output = fmt.Sprintf("stress_test_start: id=%s mode=%s host=%s port=%d workers=%d rate=%d duration=%s",
		t.ID, opts.Mode, opts.Host, opts.Port, opts.Workers, opts.Rate, opts.Duration)
}

func handleStressTestStop(task Task, res *TaskResult) {
	id := strings.TrimSpace(task.Command)
	if id != "" && !strings.HasPrefix(id, "st-") {
		res.Error = "stress_test_stop: command must be a st-… test id or empty (all)"
		return
	}
	stopped := stopStressTest(id)
	if len(stopped) == 0 {
		res.Output = "stress_test_stop: no matching active test"
		return
	}
	var sb strings.Builder
	for i, s := range stopped {
		if i > 0 {
			sb.WriteString("; ")
		}
		sb.WriteString(fmt.Sprintf("id=%s state=%s sent=%d bytes=%d errors=%d", s.TestID, s.State, s.Sent, s.Bytes, s.Errors))
	}
	res.Output = "stress_test_stop: " + sb.String()
}

func handleStressTestStatus(task Task, res *TaskResult) {
	list := stressActiveList()
	if len(list) == 0 {
		res.Output = "stress_test_status: no active tests"
		return
	}
	parts := make([]string, 0, len(list))
	for _, s := range list {
		parts = append(parts, fmt.Sprintf("id=%s mode=%s host=%s:%d state=%s sent=%d bytes=%d errors=%d remaining=%ds",
			s.TestID, s.Mode, s.Host, s.Port, s.State, s.Sent, s.Bytes, s.Errors, s.Remaining))
	}
	res.Output = "stress_test_status: " + strings.Join(parts, "; ")
}

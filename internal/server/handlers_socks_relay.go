package server

import (
	"container/heap"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/pkg/protocol"
	"gorm.io/gorm"
)

// ─── SOCKS Relay Frame Protocol ──────────────────────────────────────────────
// Server → Agent (carried in beacon response "socks_frames")
// Agent → Server (carried in beacon request  "socks_data")

type socksFrame struct {
	ConnID uint64 `json:"conn_id"`
	ID     string `json:"id,omitempty"`
	Action string `json:"action"` // connect, connected, data, close
	Data   []byte `json:"data,omitempty"`
}

// ─── In-memory Relay Engine ──────────────────────────────────────────────────

type socksRelayEngine struct {
	mu          sync.Mutex
	sessions    map[string]*socksRelaySession // agentID → session
	connections map[uint64]*socksRelayConn    // connID → conn
	nextConnID  uint64

	controlFrames   map[string][]socksFrame
	controlFramesMu sync.Mutex

	// rportfwdFrames is a dedicated per-agent FIFO for rportfwd
	// connect/data/close frames. They must NOT share the 200-slot control
	// queue: high-throughput tunnel data would evict closes (and vice
	// versa), leaking one side of the tunnel. Ordering within this queue
	// preserves connect -> data -> close per connection.
	rportfwdFrames map[string][]socksFrame
	rportfwdBytes  map[string]int
	rportfwdMu     sync.Mutex

	// lportfwdFrames is the same dedicated-FIFO treatment for lportfwd
	// data/close frames (see rportfwdFrames above).
	lportfwdFrames map[string][]socksFrame
	lportfwdBytes  map[string]int
	lportfwdMu     sync.Mutex

	// Reliable outbound operations and session teardown are serialized per
	// agent. Stripes avoid one global lock on the beacon hot path; stopAll
	// takes every stripe in index order so no new agent can slip through.
	tunnelAgentLocks [64]sync.Mutex
	tunnelAgentMu    sync.Mutex
	// Generations are short-lived teardown epochs, not a registry of
	// beaconing agents. They are cleared when teardown completes.
	tunnelGeneration map[string]uint64

	tunnelFrameMu   sync.Mutex
	tunnelFrames    map[string]tunnelFrameClaim
	tunnelFrameDone tunnelFrameDoneHeap
	tunnelOutbound  [64]map[string][]socksFrame

	// dropCounter, when set, counts silently-dropped frames by reason
	// (outbound_overflow, control_overflow). Wired by the server after
	// metrics init; nil in unit tests.
	dropCounter *prometheus.CounterVec
}

// SetDropCounter wires the drop metric. Safe to call once at startup.
func (e *socksRelayEngine) SetDropCounter(c *prometheus.CounterVec) {
	e.dropCounter = c
}

func (e *socksRelayEngine) noteDrop(reason string) {
	if e.dropCounter != nil {
		e.dropCounter.WithLabelValues(reason).Inc()
	}
}

const (
	tunnelFrameIDTTL                = 10 * time.Minute
	tunnelFrameIDCap                = 65536
	tunnelFrameIDMaxLen             = 128
	tunnelOutboundMaxBytesPerAgent  = 4 << 20
	tunnelOutboundMaxFramesPerAgent = 1024
)

type tunnelFrameClaim struct {
	processing bool
	seenAt     time.Time
	version    uint64
}

type tunnelFrameDoneEntry struct {
	key     string
	seenAt  time.Time
	version uint64
}

type tunnelFrameDoneHeap []tunnelFrameDoneEntry

func (h tunnelFrameDoneHeap) Len() int { return len(h) }
func (h tunnelFrameDoneHeap) Less(i, j int) bool {
	if h[i].seenAt.Equal(h[j].seenAt) {
		return h[i].key < h[j].key
	}
	return h[i].seenAt.Before(h[j].seenAt)
}
func (h tunnelFrameDoneHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *tunnelFrameDoneHeap) Push(x any)   { *h = append(*h, x.(tunnelFrameDoneEntry)) }
func (h *tunnelFrameDoneHeap) Pop() any {
	old := *h
	n := len(old)
	entry := old[n-1]
	old[n-1] = tunnelFrameDoneEntry{}
	*h = old[:n-1]
	return entry
}

type tunnelAgentGuard struct {
	engine     *socksRelayEngine
	agentID    string
	generation uint64
}

func (e *socksRelayEngine) lockTunnelAgent(agentID string) tunnelAgentGuard {
	stripe := e.tunnelAgentStripe(agentID)
	e.tunnelAgentLocks[stripe].Lock()
	e.tunnelAgentMu.Lock()
	generation := e.tunnelGeneration[agentID]
	e.tunnelAgentMu.Unlock()
	return tunnelAgentGuard{engine: e, agentID: agentID, generation: generation}
}

func (g tunnelAgentGuard) unlock() {
	g.engine.tunnelAgentLocks[g.engine.tunnelAgentStripe(g.agentID)].Unlock()
}

func (e *socksRelayEngine) tunnelAgentStripe(agentID string) int {
	hash := uint32(2166136261)
	for i := range len(agentID) {
		hash ^= uint32(agentID[i])
		hash *= 16777619
	}
	return int(hash % uint32(len(e.tunnelAgentLocks)))
}

func (e *socksRelayEngine) tunnelGenerationLocked(agentID string) uint64 {
	e.tunnelAgentMu.Lock()
	generation := e.tunnelGeneration[agentID]
	e.tunnelAgentMu.Unlock()
	return generation
}

func (e *socksRelayEngine) bumpTunnelGenerationLocked(agentID string) {
	e.tunnelAgentMu.Lock()
	if e.tunnelGeneration == nil {
		e.tunnelGeneration = make(map[string]uint64)
	}
	e.tunnelGeneration[agentID]++
	e.tunnelAgentMu.Unlock()
	delete(e.tunnelOutboundShardLocked(agentID), agentID)
}

func (e *socksRelayEngine) tunnelOutboundShardLocked(agentID string) map[string][]socksFrame {
	stripe := e.tunnelAgentStripe(agentID)
	if e.tunnelOutbound[stripe] == nil {
		e.tunnelOutbound[stripe] = make(map[string][]socksFrame)
	}
	return e.tunnelOutbound[stripe]
}

func (e *socksRelayEngine) lockAllTunnelAgents() {
	for i := range e.tunnelAgentLocks {
		e.tunnelAgentLocks[i].Lock()
	}
}

func (e *socksRelayEngine) unlockAllTunnelAgents() {
	for i := len(e.tunnelAgentLocks) - 1; i >= 0; i-- {
		e.tunnelAgentLocks[i].Unlock()
	}
}

type socksRelaySession struct {
	agentID    string
	port       int
	listener   net.Listener
	ctx        context.Context
	cancel     context.CancelFunc
	dbID       uint
	generation uint64
	connCount  int
	mu         sync.Mutex
}

type socksRelayConn struct {
	connID    uint64
	tcpConn   net.Conn
	udpConn   *net.UDPConn
	udpClient *net.UDPAddr
	isUDP     bool
	agentID   string
	destAddr  string
	mu        sync.Mutex
	outbound  [][]byte
	// outboundBytes bounds buffered-but-unsent data; beyond it the conn is
	// closed instead of silently shedding bytes (a shed data frame corrupts
	// the TCP stream without either end noticing).
	outboundBytes int
	closed        bool
	lastActive    time.Time
}

// socksMaxOutboundBytes caps per-connection buffered relay data (500 queued
// 64KB chunks ≈ 32MB today). Past it, close loudly instead of corrupting.
const socksMaxOutboundBytes = 2 << 20

// rportfwd queue bounds: dedicated per-agent FIFO so high-throughput tunnel
// data can't evict SOCKS closes (or vice versa). Same 2MB byte budget as
// SOCKS outbound — overflow closes loudly instead of corrupting the stream.
const (
	rportfwdMaxFramesPerAgent = 500
	rportfwdMaxBytesPerAgent  = 2 << 20
)

// lportfwd queue bounds: same isolation rationale as rportfwd. Close frames
// bypass the byte/data caps (up to a large safety cap) so a full queue can
// never swallow the teardown notification and leak both legs until the
// 5-minute sweep.
const (
	lportfwdMaxFramesPerAgent = 500
	lportfwdMaxBytesPerAgent  = 2 << 20
	lportfwdMaxCloseFrames    = 2000
)

func newSocksRelayEngine() *socksRelayEngine {
	return &socksRelayEngine{
		sessions:       make(map[string]*socksRelaySession),
		connections:    make(map[uint64]*socksRelayConn),
		controlFrames:  make(map[string][]socksFrame),
		rportfwdFrames: make(map[string][]socksFrame),
		rportfwdBytes:  make(map[string]int),
		lportfwdFrames: make(map[string][]socksFrame),
		lportfwdBytes:  make(map[string]int),
		tunnelFrames:   make(map[string]tunnelFrameClaim),

		tunnelGeneration: make(map[string]uint64),
	}
}

// ─── Lifecycle ───────────────────────────────────────────────────────────────

func (e *socksRelayEngine) startSession(s *Server, agentID string, port int) (int, error) {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()

	e.mu.Lock()
	defer e.mu.Unlock()

	if sess, ok := e.sessions[agentID]; ok {
		return sess.port, nil // already running
	}

	listenHost := "127.0.0.1"
	if h := listenHostMsg(s); h != "" {
		listenHost = h
	}
	addr := fmt.Sprintf("%s:%d", listenHost, port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("SOCKS relay listen %s: %w", addr, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithCancel(context.Background())
	sess := &socksRelaySession{
		agentID:    agentID,
		port:       actualPort,
		listener:   ln,
		ctx:        ctx,
		cancel:     cancel,
		generation: guard.generation,
	}

	// Persist
	if s != nil && s.db != nil {
		session := db.SocksSession{
			AgentID:    agentID,
			ListenPort: actualPort,
			Status:     "active",
		}
		if err := s.db.Create(&session).Error; err != nil {
			slog.Error("Failed to persist SOCKS session", "agent_id", agentID, "err", err)
		}
		sess.dbID = session.ID
	}

	e.sessions[agentID] = sess

	slog.Info("SOCKS relay started", "agent_id", agentID, "port", actualPort)
	go e.acceptLoop(s, sess)

	return actualPort, nil
}

func (e *socksRelayEngine) stopSession(s *Server, agentID string) error {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()

	e.mu.Lock()
	sess, ok := e.sessions[agentID]
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("no active SOCKS relay for agent %s", agentID)
	}
	delete(e.sessions, agentID)
	e.mu.Unlock()

	e.bumpTunnelGenerationLocked(agentID)
	sess.cancel()
	sess.listener.Close()

	// Close all active connections for this agent
	e.mu.Lock()
	for id, conn := range e.connections {
		if conn.agentID == agentID {
			conn.close()
			delete(e.connections, id)
		}
	}
	e.mu.Unlock()

	// Drop the agent's queued frames with the session: the keys would otherwise
	// stay in the maps (with a nil slice) for every agent that ever used a
	// tunnel, and a re-used agent id would inherit stale close frames.
	e.controlFramesMu.Lock()
	delete(e.controlFrames, agentID)
	e.controlFramesMu.Unlock()
	e.rportfwdMu.Lock()
	delete(e.rportfwdFrames, agentID)
	delete(e.rportfwdBytes, agentID)
	e.rportfwdMu.Unlock()
	e.lportfwdMu.Lock()
	delete(e.lportfwdFrames, agentID)
	delete(e.lportfwdBytes, agentID)
	e.lportfwdMu.Unlock()

	e.tunnelAgentMu.Lock()
	delete(e.tunnelGeneration, agentID)
	e.tunnelAgentMu.Unlock()

	if s != nil && s.db != nil {
		if err := s.db.Model(&db.SocksSession{}).Where("id = ?", sess.dbID).Updates(map[string]interface{}{
			"status":     "stopped",
			"updated_at": time.Now(),
		}).Error; err != nil {
			slog.Error("Failed to update SOCKS session on stop", "session_id", sess.dbID, "err", err)
		}
	}

	slog.Info("SOCKS relay stopped", "agent_id", agentID, "port", sess.port)
	return nil
}

func (e *socksRelayEngine) getSession(agentID string) *socksRelaySession {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sessions[agentID]
}

// sessionCurrentLocked verifies both the captured session identity and its
// teardown epoch. The caller must hold the agent's tunnel stripe so teardown
// cannot interleave between this check and connection registration or enqueue.
func (e *socksRelayEngine) sessionCurrentLocked(sess *socksRelaySession, generation uint64) bool {
	if sess == nil || generation != sess.generation || generation != e.tunnelGenerationLocked(sess.agentID) {
		return false
	}
	e.mu.Lock()
	current := e.sessions[sess.agentID]
	e.mu.Unlock()
	return current == sess
}

// enqueueSessionFrame validates a captured session under its stripe before
// every session-originated enqueue, including UDP data (which shares the
// control queue). Plain TCP data uses connection identity instead.
func (e *socksRelayEngine) enqueueSessionFrame(sess *socksRelaySession, f socksFrame) bool {
	guard := e.lockTunnelAgent(sess.agentID)
	defer guard.unlock()
	if !e.sessionCurrentLocked(sess, sess.generation) {
		return false
	}
	e.enqueueFrame(sess.agentID, f)
	return true
}

// dropSessionConn removes and closes a captured session's connection, then
// notifies the agent only if this call actually removed the live connection.
func (e *socksRelayEngine) dropSessionConn(sess *socksRelaySession, rc *socksRelayConn) {
	guard := e.lockTunnelAgent(sess.agentID)
	defer guard.unlock()
	if !e.sessionCurrentLocked(sess, sess.generation) {
		return
	}
	e.mu.Lock()
	current, ok := e.connections[rc.connID]
	if ok && current == rc {
		delete(e.connections, rc.connID)
	} else {
		ok = false
	}
	e.mu.Unlock()
	if !ok {
		return
	}
	rc.close()
	e.enqueueFrame(sess.agentID, socksFrame{ConnID: rc.connID, Action: "close"})
}

// stopAll cancels every session listener and closes every relay connection.
// Shutdown path: unlike stopSession it performs no DB writes (the store may
// already be draining) — it only releases FDs and stops accept loops.
func (e *socksRelayEngine) stopAll() {
	e.lockAllTunnelAgents()
	defer e.unlockAllTunnelAgents()

	e.tunnelAgentMu.Lock()
	// Shutdown ends every captured generation. Clearing the epochs also keeps
	// the map bounded to sessions torn down since startup, not every beacon.
	e.tunnelGeneration = make(map[string]uint64)
	e.tunnelAgentMu.Unlock()

	e.mu.Lock()
	sessions := make([]*socksRelaySession, 0, len(e.sessions))
	for _, sess := range e.sessions {
		sessions = append(sessions, sess)
	}
	conns := make([]*socksRelayConn, 0, len(e.connections))
	for _, c := range e.connections {
		conns = append(conns, c)
	}
	e.sessions = make(map[string]*socksRelaySession)
	e.connections = make(map[uint64]*socksRelayConn)
	e.mu.Unlock()

	e.controlFramesMu.Lock()
	e.controlFrames = make(map[string][]socksFrame)
	e.controlFramesMu.Unlock()
	e.rportfwdMu.Lock()
	e.rportfwdFrames = make(map[string][]socksFrame)
	e.rportfwdBytes = make(map[string]int)
	e.rportfwdMu.Unlock()
	e.lportfwdMu.Lock()
	e.lportfwdFrames = make(map[string][]socksFrame)
	e.lportfwdBytes = make(map[string]int)
	e.lportfwdMu.Unlock()
	for i := range e.tunnelOutbound {
		e.tunnelOutbound[i] = make(map[string][]socksFrame)
	}
	e.tunnelFrameMu.Lock()
	e.tunnelFrames = make(map[string]tunnelFrameClaim)
	e.tunnelFrameDone = nil
	e.tunnelFrameMu.Unlock()

	for _, sess := range sessions {
		if sess.cancel != nil {
			sess.cancel()
		}
		if sess.listener != nil {
			_ = sess.listener.Close()
		}
	}
	for _, c := range conns {
		c.close()
	}
}

// ─── Accept Loop (Operator → Server) ─────────────────────────────────────────

func (e *socksRelayEngine) acceptLoop(s *Server, sess *socksRelaySession) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("SOCKS relay accept loop panicked", "agent_id", sess.agentID, "err", r, "stack", string(debug.Stack()))
		}
	}()
	slog.Info("SOCKS relay accept loop started", "agent_id", sess.agentID, "port", sess.port)
	for {
		conn, err := sess.listener.Accept()
		if err != nil {
			select {
			case <-sess.ctx.Done():
				return
			default:
			}
			if isTemporaryNetErr(err) {
				backoff := time.NewTimer(50 * time.Millisecond)
				select {
				case <-sess.ctx.Done():
					backoff.Stop()
					return
				case <-backoff.C:
				}
				continue
			}
			slog.Error("SOCKS relay accept error", "agent_id", sess.agentID, "err", err)
			return
		}
		go e.handleOperatorConn(s, sess, conn)
	}
}

// handleOperatorConn performs the SOCKS5 handshake with the operator's client
// locally, then relays the connection through the beacon tunnel to the agent.
func (e *socksRelayEngine) handleOperatorConn(s *Server, sess *socksRelaySession, conn net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("SOCKS operator connection panicked", "agent_id", sess.agentID, "err", r, "stack", string(debug.Stack()))
		}
	}()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(SOCKSHandshakeTimeout)) // handshake timeout

	// ── SOCKS5 Greeting ──
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if header[0] != 0x05 {
		return
	}
	nmethods := int(header[1])
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	// No auth required
	_, _ = conn.Write([]byte{0x05, 0x00}) // a vanished client errors on the next read

	// ── SOCKS5 Request ──
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHeader); err != nil {
		return
	}
	if reqHeader[0] != 0x05 || (reqHeader[1] != 0x01 && reqHeader[1] != 0x03) {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	udpAssociate := reqHeader[1] == 0x03

	var destAddr string
	readAddr := func(b []byte) error {
		_, err := io.ReadFull(conn, b)
		return err
	}
	switch reqHeader[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		portb := make([]byte, 2)
		if err := readAddr(ip); err != nil {
			return
		}
		if err := readAddr(portb); err != nil {
			return
		}
		destAddr = fmt.Sprintf("%d.%d.%d.%d:%d", ip[0], ip[1], ip[2], ip[3], int(portb[0])<<8|int(portb[1]))
	case 0x03: // Domain
		lb := make([]byte, 1)
		if err := readAddr(lb); err != nil {
			return
		}
		dom := make([]byte, int(lb[0]))
		if err := readAddr(dom); err != nil {
			return
		}
		portb := make([]byte, 2)
		if err := readAddr(portb); err != nil {
			return
		}
		destAddr = fmt.Sprintf("%s:%d", string(dom), int(portb[0])<<8|int(portb[1]))
	case 0x04: // IPv6
		ip := make([]byte, 16)
		portb := make([]byte, 2)
		if err := readAddr(ip); err != nil {
			return
		}
		if err := readAddr(portb); err != nil {
			return
		}
		destAddr = fmt.Sprintf("[%s]:%d", net.IP(ip).String(), int(portb[0])<<8|int(portb[1]))
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Validate the captured session and register atomically with respect to
	// teardown. A connection accepted by an old listener must never appear in
	// a replacement session's connection table.
	generation := sess.generation
	guard := e.lockTunnelAgent(sess.agentID)
	if !e.sessionCurrentLocked(sess, generation) {
		guard.unlock()
		return
	}

	// Check connection limit per session and allocate a globally unique ID.
	var activeConns int
	e.mu.Lock()
	for _, c := range e.connections {
		if c.agentID == sess.agentID {
			activeConns++
		}
	}
	if activeConns >= SocksMaxConns {
		e.mu.Unlock()
		guard.unlock()
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		slog.Warn("SOCKS relay: max connections reached", "agent_id", sess.agentID, "limit", SocksMaxConns)
		return
	}
	e.nextConnID++
	connID := e.nextConnID
	rc := &socksRelayConn{
		connID:     connID,
		tcpConn:    conn,
		agentID:    sess.agentID,
		destAddr:   destAddr,
		lastActive: time.Now(),
		isUDP:      udpAssociate,
	}
	e.connections[connID] = rc
	e.mu.Unlock()
	guard.unlock()

	sess.mu.Lock()
	sess.connCount++
	countCopy := sess.connCount
	sess.mu.Unlock()

	// Update database atomically
	if s != nil && s.db != nil {
		if err := s.db.Model(&db.SocksSession{}).Where("id = ?", sess.dbID).Updates(map[string]interface{}{
			"conn_count": countCopy,
			"updated_at": time.Now(),
		}).Error; err != nil {
			slog.Error("Failed to update SOCKS conn_count", "session_id", sess.dbID, "err", err)
		}
	}

	if udpAssociate {
		e.startUDPAssociate(s, sess, rc, conn)
		return
	}

	// Send connect frame only if the captured session is still current.
	if !e.enqueueSessionFrame(sess, socksFrame{
		ConnID: connID,
		Action: "connect",
		Data:   []byte(destAddr),
	}) {
		return
	}

	// SOCKS5 success reply (bound address 0.0.0.0:0)
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// Clear deadline, now we relay
	conn.SetDeadline(time.Time{})

	slog.Info("SOCKS relay: operator connected", "agent_id", sess.agentID, "conn_id", connID, "dest", destAddr)

	// Read from operator → buffer for agent
	buf := make([]byte, SocksMaxFrameSize)
	var bytesAccum int64
	var pktCount int
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			e.enqueueFrame(sess.agentID, socksFrame{
				ConnID: connID,
				Action: "data",
				Data:   data,
			})
			// Accumulate stats, flush to DB every 100 packets
			bytesAccum += int64(n)
			pktCount++
			if pktCount >= SocksStatsFlushEvery {
				s.db.Model(&db.SocksSession{}).Where("id = ?", sess.dbID).
					UpdateColumn("bytes_in", gorm.Expr("bytes_in + ?", bytesAccum))
				bytesAccum = 0
				pktCount = 0
			}
			rc.mu.Lock()
			rc.lastActive = time.Now()
			rc.mu.Unlock()
		}
		if err != nil {
			break
		}
	}

	// Flush remaining accumulated bytes on connection close
	if bytesAccum > 0 {
		s.db.Model(&db.SocksSession{}).Where("id = ?", sess.dbID).
			UpdateColumn("bytes_in", gorm.Expr("bytes_in + ?", bytesAccum))
	}

	// Connection closed. Teardown or an agent close may already have removed
	// it; in that case no second close notification belongs on the wire.
	e.dropSessionConn(sess, rc)
	slog.Info("SOCKS relay: operator disconnected", "conn_id", connID)
}

// ─── Frame Queue ─────────────────────────────────────────────────────────────

// enqueueFrame adds a frame to the relay queue.
// "data" frames go to the connection's outbound buffer, bounded by
// socksMaxOutboundBytes: overflow closes the connection (with a close frame
// to the agent) instead of silently corrupting the stream.
// Control frames (connect/close) go to the session-level control queue,
// bounded at 200 per agent; overflow is logged + counted, never silent.
func (e *socksRelayEngine) enqueueFrame(agentID string, f socksFrame) {
	if f.Action == "data" {
		e.mu.Lock()
		conn, ok := e.connections[f.ConnID]
		e.mu.Unlock()
		if !ok {
			// Operator data for a dead leg (agent closed first): benign
			// race, but counted so a spike is visible.
			e.noteDrop("unknown_conn")
			return
		}
		conn.mu.Lock()
		overflow := conn.outboundBytes+len(f.Data) > socksMaxOutboundBytes
		if !overflow {
			if len(conn.outbound) < 500 {
				conn.outbound = append(conn.outbound, f.Data)
				conn.outboundBytes += len(f.Data)
			} else {
				overflow = true
			}
		}
		conn.mu.Unlock()
		if overflow {
			slog.Warn("SOCKS relay: outbound overflow, closing conn", "conn", f.ConnID, "agent_id", agentID)
			e.noteDrop("outbound_overflow")
			e.dropConn(agentID, f.ConnID)
		}
		return
	}
	// Control frame — bounds protect (max 200 per agent)
	e.controlFramesMu.Lock()
	if len(e.controlFrames[agentID]) < 200 {
		e.controlFrames[agentID] = append(e.controlFrames[agentID], f)
	} else {
		slog.Warn("SOCKS relay: control queue full, dropping frame", "agent_id", agentID, "action", f.Action)
		e.noteDrop("control_overflow")
	}
	e.controlFramesMu.Unlock()
}

// enqueueRPortFwdFrame queues a server→agent rportfwd frame on the dedicated
// per-agent FIFO. Returns false on overflow (caller must close loudly —
// dropping a data frame silently corrupts the TCP stream). Close frames
// bypass the byte/data caps so teardown is never swallowed by a full queue.
func (e *socksRelayEngine) enqueueRPortFwdFrame(agentID string, f socksFrame) bool {
	e.rportfwdMu.Lock()
	defer e.rportfwdMu.Unlock()
	if e.rportfwdFrames == nil {
		e.rportfwdFrames = make(map[string][]socksFrame)
		e.rportfwdBytes = make(map[string]int)
	}
	if f.Action != "rportfwd_close" {
		queued := e.rportfwdBytes[agentID] + len(f.Data)
		if len(e.rportfwdFrames[agentID]) >= rportfwdMaxFramesPerAgent || queued > rportfwdMaxBytesPerAgent {
			slog.Warn("Rportfwd queue full, dropping frame", "agent_id", agentID, "action", f.Action)
			e.noteDrop("rportfwd_overflow")
			return false
		}
		e.rportfwdFrames[agentID] = append(e.rportfwdFrames[agentID], f)
		e.rportfwdBytes[agentID] = queued
		return true
	}
	if len(e.rportfwdFrames[agentID]) >= lportfwdMaxCloseFrames {
		slog.Warn("Rportfwd close queue full, dropping close", "agent_id", agentID)
		e.noteDrop("rportfwd_overflow")
		return false
	}
	e.rportfwdFrames[agentID] = append(e.rportfwdFrames[agentID], f)
	return true
}

// collectRPortFwdFrames drains the dedicated rportfwd FIFO for an agent,
// preserving connect -> data -> close per connection. budget caps total data
// bytes emitted (budget<=0 drains all); the unemitted remainder is requeued
// losslessly at the head for the next beacon — this is what lets datagram
// transports (udp/icmp/dns) carry the tunnel without MTU blowups.
func (e *socksRelayEngine) collectRPortFwdFrames(agentID string, budget int) []socksFrame {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	frames, _ := e.collectRPortFwdFramesLocked(agentID, budget, 0, false)
	return frames
}

func (e *socksRelayEngine) collectRPortFwdFramesLocked(agentID string, budget, frameSize int, enforceFrameSize bool) ([]socksFrame, []socksFrame) {
	e.rportfwdMu.Lock()
	defer e.rportfwdMu.Unlock()
	queued := e.rportfwdFrames[agentID]
	if len(queued) == 0 {
		return nil, nil
	}
	var out, oversize []socksFrame
	used := 0
	i := 0
	for ; i < len(queued); i++ {
		f := queued[i]
		if enforceFrameSize && len(f.Data) > frameSize {
			oversize = append(oversize, f)
			continue
		}
		if budget > 0 && used+len(f.Data) > budget {
			break
		}
		out = append(out, f)
		used += len(f.Data)
	}
	rest := queued[i:]
	e.rportfwdFrames[agentID] = rest
	bytes := 0
	for _, f := range rest {
		bytes += len(f.Data)
	}
	e.rportfwdBytes[agentID] = bytes
	return out, oversize
}

// enqueueLPortFwdFrame queues a server→agent lportfwd frame on the dedicated
// per-agent FIFO. Same contract as enqueueRPortFwdFrame: data overflow
// returns false (caller closes loudly), closes bypass caps.
func (e *socksRelayEngine) enqueueLPortFwdFrame(agentID string, f socksFrame) bool {
	e.lportfwdMu.Lock()
	defer e.lportfwdMu.Unlock()
	if e.lportfwdFrames == nil {
		e.lportfwdFrames = make(map[string][]socksFrame)
		e.lportfwdBytes = make(map[string]int)
	}
	if f.Action != "lportfwd_close" {
		queued := e.lportfwdBytes[agentID] + len(f.Data)
		if len(e.lportfwdFrames[agentID]) >= lportfwdMaxFramesPerAgent || queued > lportfwdMaxBytesPerAgent {
			slog.Warn("Lportfwd queue full, dropping frame", "agent_id", agentID, "action", f.Action)
			e.noteDrop("lportfwd_overflow")
			return false
		}
		e.lportfwdFrames[agentID] = append(e.lportfwdFrames[agentID], f)
		e.lportfwdBytes[agentID] = queued
		return true
	}
	if len(e.lportfwdFrames[agentID]) >= lportfwdMaxCloseFrames {
		slog.Warn("Lportfwd close queue full, dropping close", "agent_id", agentID)
		e.noteDrop("lportfwd_overflow")
		return false
	}
	e.lportfwdFrames[agentID] = append(e.lportfwdFrames[agentID], f)
	return true
}

// collectLPortFwdFrames drains the dedicated lportfwd FIFO for an agent.
// Same budget/requeue contract as collectRPortFwdFrames.
func (e *socksRelayEngine) collectLPortFwdFrames(agentID string, budget int) []socksFrame {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	frames, _ := e.collectLPortFwdFramesLocked(agentID, budget, 0, false)
	return frames
}

func (e *socksRelayEngine) collectLPortFwdFramesLocked(agentID string, budget, frameSize int, enforceFrameSize bool) ([]socksFrame, []socksFrame) {
	e.lportfwdMu.Lock()
	defer e.lportfwdMu.Unlock()
	queued := e.lportfwdFrames[agentID]
	if len(queued) == 0 {
		return nil, nil
	}
	var out, oversize []socksFrame
	used := 0
	i := 0
	for ; i < len(queued); i++ {
		f := queued[i]
		if enforceFrameSize && len(f.Data) > frameSize {
			oversize = append(oversize, f)
			continue
		}
		if budget > 0 && used+len(f.Data) > budget {
			break
		}
		out = append(out, f)
		used += len(f.Data)
	}
	rest := queued[i:]
	e.lportfwdFrames[agentID] = rest
	bytes := 0
	for _, f := range rest {
		bytes += len(f.Data)
	}
	e.lportfwdBytes[agentID] = bytes
	return out, oversize
}

// dropConn removes a connection, closes its sockets, and tells the agent to
// tear down its side. Lock order: agent stripe, then e.mu briefly, then conn
// internals via close() — never the reverse.
func (e *socksRelayEngine) dropConn(agentID string, connID uint64) {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	e.dropConnLocked(agentID, connID)
}

// dropConnLocked is dropConn for callers already holding the agent stripe.
func (e *socksRelayEngine) dropConnLocked(agentID string, connID uint64) {
	e.mu.Lock()
	conn, ok := e.connections[connID]
	if ok {
		delete(e.connections, connID)
	}
	e.mu.Unlock()
	if !ok {
		return
	}
	conn.close()
	e.controlFramesMu.Lock()
	if len(e.controlFrames[agentID]) < 200 {
		e.controlFrames[agentID] = append(e.controlFrames[agentID], socksFrame{ConnID: connID, Action: "close"})
	} else {
		// The teardown itself was shed: count it, or a full control queue
		// hides agent-side leaks from every dashboard.
		e.noteDrop("control_overflow")
	}
	e.controlFramesMu.Unlock()
}

// collectPendingFrames gathers all pending frames for an agent.
// frameSize<=0 selects SocksMaxFrameSize; budget<=0 drains everything.
// On datagram transports pass the low-MTU pair so one beacon's tunnel
// payload fits the link; leftovers requeue losslessly, in order.
func (e *socksRelayEngine) collectPendingFrames(agentID string, frameSize, budget int) []socksFrame {
	return e.collectPendingFramesLimited(agentID, frameSize, budget, 0)
}

func (e *socksRelayEngine) collectPendingFramesLimited(agentID string, frameSize, budget, maxFrames int) []socksFrame {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	frames, _ := e.collectPendingFramesLimitedLocked(agentID, frameSize, budget, maxFrames, false)
	return frames
}

func (e *socksRelayEngine) collectPendingFramesLimitedLocked(agentID string, frameSize, budget, maxFrames int, enforceFrameSize bool) ([]socksFrame, []socksFrame) {
	if frameSize <= 0 {
		frameSize = SocksMaxFrameSize
	}
	var frames, oversize []socksFrame
	used := 0

	// 1. Control frames first (connect/close must arrive before data).
	// Legacy peers keep the historical full drain. Reliable collection
	// budgets control payloads too and never lets data overtake a blocked
	// connect/close frame.
	e.controlFramesMu.Lock()
	controlBlocked := false
	if cf, ok := e.controlFrames[agentID]; ok && len(cf) > 0 {
		if maxFrames > 0 {
			take := 0
			for take < len(cf) && len(frames) < maxFrames {
				f := cf[take]
				if enforceFrameSize && len(f.Data) > frameSize {
					oversize = append(oversize, f)
					take++
					continue
				}
				if budget > 0 && used+len(f.Data) > budget {
					break
				}
				frames = append(frames, f)
				used += len(f.Data)
				take++
			}
			if take < len(cf) {
				e.controlFrames[agentID] = append([]socksFrame(nil), cf[take:]...)
				controlBlocked = true
			} else {
				e.controlFrames[agentID] = nil
			}
		} else {
			frames = append(frames, cf...)
			e.controlFrames[agentID] = nil
			used = 0 // preserve legacy accounting (control payload was unbudgeted)
		}
	}
	e.controlFramesMu.Unlock()
	if controlBlocked {
		return frames, oversize
	}

	// Track data bytes against the budget across the three data FIFOs.
	remaining := func() int {
		if budget <= 0 {
			return -1
		}
		return budget - used
	}
	account := func(n int) { used += n }

	// 2. Rportfwd frames on their dedicated FIFO (isolated from the 200-slot
	// control queue so bulk tunnel data can't evict closes).
	if maxFrames == 0 || (len(frames) < maxFrames && (budget <= 0 || used < budget)) {
		out, rejected := e.collectRPortFwdFramesLocked(agentID, remaining(), frameSize, enforceFrameSize)
		for _, f := range out {
			frames = append(frames, f)
			account(len(f.Data))
		}
		oversize = append(oversize, rejected...)
	}

	// 3. Lportfwd frames on their own dedicated FIFO (same rationale).
	if maxFrames == 0 || (len(frames) < maxFrames && (budget <= 0 || used < budget)) {
		out, rejected := e.collectLPortFwdFramesLocked(agentID, remaining(), frameSize, enforceFrameSize)
		for _, f := range out {
			frames = append(frames, f)
			account(len(f.Data))
		}
		oversize = append(oversize, rejected...)
	}

	// 4. Data frames from connections — minimize lock hold time
	type connDrain struct {
		connID   uint64
		outbound [][]byte
	}
	var drained []connDrain

	e.mu.Lock()
	for _, conn := range e.connections {
		if conn.agentID != agentID {
			continue
		}
		conn.mu.Lock()
		if len(conn.outbound) > 0 {
			// Snapshot and drain under conn lock
			snapshot := make([][]byte, len(conn.outbound))
			copy(snapshot, conn.outbound)
			conn.outbound = conn.outbound[:0]
			conn.outboundBytes = 0
			conn.mu.Unlock()
			drained = append(drained, connDrain{connID: conn.connID, outbound: snapshot})
		} else {
			conn.mu.Unlock()
		}
	}
	e.mu.Unlock()

	// Process drained data outside e.mu
	for _, d := range drained {
		var merged []byte
		for _, chunk := range d.outbound {
			merged = append(merged, chunk...)
		}
		for len(merged) > 0 {
			sz := len(merged)
			if sz > frameSize {
				sz = frameSize
			}
			if budget > 0 && used+sz > budget {
				break
			}
			frames = append(frames, socksFrame{
				ConnID: d.connID,
				Action: "data",
				Data:   merged[:sz],
			})
			merged = merged[sz:]
			used += sz
		}
		if len(merged) > 0 {
			// Budget cut the stream mid-connection: requeue the remainder
			// at the head, in order, so the next beacon continues the
			// byte stream exactly where this one stopped.
			var rest [][]byte
			for len(merged) > 0 {
				sz := len(merged)
				if sz > frameSize {
					sz = frameSize
				}
				rest = append(rest, merged[:sz])
				merged = merged[sz:]
			}
			e.mu.Lock()
			if conn, ok := e.connections[d.connID]; ok && conn.agentID == agentID {
				conn.mu.Lock()
				conn.outbound = append(rest, conn.outbound...)
				for _, c := range rest {
					conn.outboundBytes += len(c)
				}
				conn.mu.Unlock()
			} else {
				e.noteDrop("mtu_requeue_orphan")
			}
			e.mu.Unlock()
		}
	}

	if maxFrames > 0 && len(frames) > maxFrames {
		e.requeuePendingFramesLocked(agentID, frames[maxFrames:])
		frames = frames[:maxFrames]
	}
	return frames, oversize
}

func (e *socksRelayEngine) requeuePendingFramesLocked(agentID string, frames []socksFrame) {
	var control, rportfwd, lportfwd []socksFrame
	var connOrder []uint64
	connFrames := make(map[uint64][]socksFrame)
	for _, f := range frames {
		switch {
		case strings.HasPrefix(f.Action, "rportfwd_"):
			rportfwd = append(rportfwd, f)
		case strings.HasPrefix(f.Action, "lportfwd_"):
			lportfwd = append(lportfwd, f)
		case f.Action == "data" || f.Action == "udp_data":
			if _, exists := connFrames[f.ConnID]; !exists {
				connOrder = append(connOrder, f.ConnID)
			}
			connFrames[f.ConnID] = append(connFrames[f.ConnID], f)
		default:
			control = append(control, f)
		}
	}
	if len(control) > 0 {
		e.controlFramesMu.Lock()
		queued := make([]socksFrame, 0, len(control)+len(e.controlFrames[agentID]))
		queued = append(queued, control...)
		queued = append(queued, e.controlFrames[agentID]...)
		e.controlFrames[agentID] = queued
		e.controlFramesMu.Unlock()
	}
	if len(rportfwd) > 0 {
		e.rportfwdMu.Lock()
		queued := make([]socksFrame, 0, len(rportfwd)+len(e.rportfwdFrames[agentID]))
		queued = append(queued, rportfwd...)
		queued = append(queued, e.rportfwdFrames[agentID]...)
		e.rportfwdFrames[agentID] = queued
		for _, f := range rportfwd {
			e.rportfwdBytes[agentID] += len(f.Data)
		}
		e.rportfwdMu.Unlock()
	}
	if len(lportfwd) > 0 {
		e.lportfwdMu.Lock()
		queued := make([]socksFrame, 0, len(lportfwd)+len(e.lportfwdFrames[agentID]))
		queued = append(queued, lportfwd...)
		queued = append(queued, e.lportfwdFrames[agentID]...)
		e.lportfwdFrames[agentID] = queued
		for _, f := range lportfwd {
			e.lportfwdBytes[agentID] += len(f.Data)
		}
		e.lportfwdMu.Unlock()
	}
	if len(connOrder) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, connID := range connOrder {
		conn, ok := e.connections[connID]
		if !ok || conn.agentID != agentID {
			e.noteDrop("mtu_requeue_orphan")
			continue
		}
		conn.mu.Lock()
		var chunks [][]byte
		for _, f := range connFrames[connID] {
			chunks = append(chunks, f.Data)
			conn.outboundBytes += len(f.Data)
		}
		conn.outbound = append(chunks, conn.outbound...)
		conn.mu.Unlock()
	}
}

// ─── Process Agent Data (from beacon request) ───────────────────────────────

func (e *socksRelayEngine) processAgentData(s *Server, agentID string, frames []socksFrame) {
	for _, f := range frames {
		// Ownership check (P1): ConnID is agent-controlled and the map is
		// global. Without this, implant B could write data into / close
		// implant A's live operator socket by replaying A's conn id.
		e.mu.Lock()
		conn, owned := e.connections[f.ConnID]
		if owned && conn.agentID != agentID {
			e.mu.Unlock()
			slog.Warn("SOCKS relay: dropped frame for foreign conn id",
				"agent_id", agentID, "conn", f.ConnID, "action", f.Action)
			e.noteDrop("foreign_conn")
			continue
		}
		e.mu.Unlock()
		switch f.Action {
		case "data":
			if !owned {
				// Benign race (data in flight while the leg closed) but
				// counted: a spike here means the agent is spraying stale
				// conn IDs.
				e.noteDrop("unknown_conn")
				continue
			}
			if len(f.Data) > 0 {
				conn.mu.Lock()
				conn.tcpConn.SetWriteDeadline(time.Now().Add(SOCKSRelayWriteTimeout))
				_, werr := conn.tcpConn.Write(f.Data)
				conn.tcpConn.SetWriteDeadline(time.Time{})
				if werr == nil {
					conn.lastActive = time.Now()
				}
				conn.mu.Unlock()
				if werr != nil {
					// Drop the entry (unlocked: dropConn closes the socket
					// itself, preserving the e.mu -> conn.mu lock order):
					// a closed-but-listed conn keeps occupying one of the
					// 256 slots until the 5-minute sweep, and the agent
					// keeps sending into the void.
					slog.Warn("SOCKS relay: write to operator failed, dropping conn",
						"conn", f.ConnID, "error", werr)
					e.dropConnLocked(agentID, f.ConnID)
					continue
				}
				// Update stats
				sess := e.getSession(agentID)
				if sess != nil {
					s.db.Model(&db.SocksSession{}).Where("id = ?", sess.dbID).
						UpdateColumn("bytes_out", gorm.Expr("bytes_out + ?", int64(len(f.Data))))
				}
			}
		case "connected":
			slog.Info("SOCKS relay: agent connected to target", "conn_id", f.ConnID)
		case "udp_data":
			if !owned || !conn.isUDP || conn.udpConn == nil || conn.udpClient == nil {
				e.noteDrop("udp_drop")
				continue
			}
			_, port, payload, err := decodeSocksUDPFrame(f.Data)
			if err != nil {
				slog.Warn("SOCKS relay: malformed UDP frame, dropping", "agent_id", agentID, "conn", f.ConnID)
				e.noteDrop("udp_drop")
				continue
			}
			_ = port
			conn.mu.Lock()
			_, _ = conn.udpConn.WriteToUDP(payload, conn.udpClient)
			conn.lastActive = time.Now()
			conn.mu.Unlock()
		case "close":
			e.mu.Lock()
			conn, ok := e.connections[f.ConnID]
			if ok {
				delete(e.connections, f.ConnID)
			}
			e.mu.Unlock()
			if ok {
				conn.close()
			}
			slog.Info("SOCKS relay: agent closed connection", "conn_id", f.ConnID)
		case "tun_up", "tun_data", "tun_down":
			if s != nil && s.tunEngine != nil {
				s.tunEngine.handleAgentFrame(agentID, f.Action, f.Data)
			}
		}
	}
}

func (e *socksRelayEngine) validTunnelFrameDoneLocked(entry tunnelFrameDoneEntry) bool {
	claim, ok := e.tunnelFrames[entry.key]
	return ok && !claim.processing && claim.version == entry.version && claim.seenAt.Equal(entry.seenAt)
}

func (e *socksRelayEngine) pruneTunnelFramesLocked(now time.Time) {
	cutoff := now.Add(-tunnelFrameIDTTL)
	for len(e.tunnelFrameDone) > 0 {
		entry := e.tunnelFrameDone[0]
		if !e.validTunnelFrameDoneLocked(entry) {
			heap.Pop(&e.tunnelFrameDone)
			continue
		}
		if !entry.seenAt.Before(cutoff) {
			return
		}
		heap.Pop(&e.tunnelFrameDone)
		delete(e.tunnelFrames, entry.key)
	}
}

func (e *socksRelayEngine) claimTunnelFrame(agentID, id string, now time.Time) (string, bool) {
	if id == "" {
		return "", true
	}
	if len(id) > tunnelFrameIDMaxLen {
		e.noteDrop("tunnel_frame_invalid")
		return "", false
	}
	key := agentID + "\x00" + id
	e.tunnelFrameMu.Lock()
	defer e.tunnelFrameMu.Unlock()
	if e.tunnelFrames == nil {
		e.tunnelFrames = make(map[string]tunnelFrameClaim)
	}
	e.pruneTunnelFramesLocked(now)
	if _, exists := e.tunnelFrames[key]; exists {
		return key, false
	}
	if len(e.tunnelFrames) >= tunnelFrameIDCap {
		evicted := false
		for len(e.tunnelFrameDone) > 0 {
			entry := e.tunnelFrameDone[0]
			if !e.validTunnelFrameDoneLocked(entry) {
				heap.Pop(&e.tunnelFrameDone)
				continue
			}
			heap.Pop(&e.tunnelFrameDone)
			delete(e.tunnelFrames, entry.key)
			evicted = true
			break
		}
		if !evicted {
			e.noteDrop("tunnel_dedupe_full")
			return "", false
		}
		e.noteDrop("tunnel_dedupe_evict")
	}
	e.tunnelFrames[key] = tunnelFrameClaim{processing: true, seenAt: now, version: 1}
	return key, true
}

func (e *socksRelayEngine) finishTunnelFrame(claim string, success bool) {
	if claim == "" {
		return
	}
	e.tunnelFrameMu.Lock()
	defer e.tunnelFrameMu.Unlock()
	current, ok := e.tunnelFrames[claim]
	if !ok {
		return
	}
	if !success {
		delete(e.tunnelFrames, claim)
		return
	}
	if !current.processing {
		return
	}
	current.processing = false
	current.seenAt = time.Now()
	current.version++
	e.tunnelFrames[claim] = current
	heap.Push(&e.tunnelFrameDone, tunnelFrameDoneEntry{key: claim, seenAt: current.seenAt, version: current.version})
}

func (s *Server) processTunnelFrame(agentID string, f socksFrame) {
	claim, ok := s.socksEngine.claimTunnelFrame(agentID, f.ID, time.Now())
	if !ok {
		return
	}
	success := false
	defer func() { s.socksEngine.finishTunnelFrame(claim, success) }()
	s.processAgentSocksData(agentID, []socksFrame{f})
	if strings.HasPrefix(f.Action, "rportfwd_") {
		s.processRPortFwdData(agentID, f)
	}
	if strings.HasPrefix(f.Action, "lportfwd_") {
		s.processLPortFwdData(agentID, f)
	}
	success = true
}

func (e *socksRelayEngine) trackTunnelOutbound(agentID string, frames []socksFrame) {
	if len(frames) == 0 {
		return
	}
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	e.trackTunnelOutboundLocked(agentID, guard.generation, frames)
}

func (e *socksRelayEngine) trackTunnelOutboundLocked(agentID string, generation uint64, frames []socksFrame) {
	if len(frames) == 0 || generation != e.tunnelGenerationLocked(agentID) {
		return
	}
	outbound := e.tunnelOutboundShardLocked(agentID)
	queued := outbound[agentID]
	used := 0
	for _, f := range queued {
		used += len(f.Data)
	}
	for i := range frames {
		if len(queued) >= tunnelOutboundMaxFramesPerAgent || used+len(frames[i].Data) > tunnelOutboundMaxBytesPerAgent {
			e.noteDrop("tunnel_outbound_overflow")
			break
		}
		if frames[i].ID == "" {
			frames[i].ID = protocol.UUIDv7()
		}
		queued = append(queued, frames[i])
		used += len(frames[i].Data)
	}
	if len(queued) == 0 {
		delete(outbound, agentID)
	} else {
		outbound[agentID] = queued
	}
}

func (e *socksRelayEngine) ackTunnelOutbound(agentID string, ids []string) {
	if len(ids) == 0 {
		return
	}
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	e.ackTunnelOutboundLocked(agentID, guard.generation, ids)
}

func (e *socksRelayEngine) ackTunnelOutboundLocked(agentID string, generation uint64, ids []string) {
	if len(ids) == 0 || generation != e.tunnelGenerationLocked(agentID) {
		return
	}
	acked := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		acked[id] = struct{}{}
	}
	outbound := e.tunnelOutboundShardLocked(agentID)
	queued := outbound[agentID]
	kept := queued[:0]
	for _, f := range queued {
		if _, ok := acked[f.ID]; !ok {
			kept = append(kept, f)
		}
	}
	if len(kept) == 0 {
		delete(outbound, agentID)
	} else {
		outbound[agentID] = kept
	}
}

func (e *socksRelayEngine) tunnelOutboundSnapshot(agentID string) []socksFrame {
	guard := e.lockTunnelAgent(agentID)
	defer guard.unlock()
	return e.tunnelOutboundSnapshotLocked(agentID, guard.generation)
}

func (e *socksRelayEngine) tunnelOutboundSnapshotLocked(agentID string, generation uint64) []socksFrame {
	if generation != e.tunnelGenerationLocked(agentID) {
		return nil
	}
	return append([]socksFrame(nil), e.tunnelOutboundShardLocked(agentID)[agentID]...)
}

func (e *socksRelayEngine) downgradeTunnelOutboundLocked(agentID string) {
	outbound := e.tunnelOutboundShardLocked(agentID)
	queued := outbound[agentID]
	if len(queued) == 0 {
		return
	}
	bytes := 0
	for _, f := range queued {
		bytes += len(f.Data)
	}
	delete(outbound, agentID)
	e.noteDrop("tunnel_reliability_downgrade")
	slog.Warn("Tunnel reliability downgraded; discarded retained outbound", "agent_id", agentID, "frames", len(queued), "bytes", bytes)
}

// cleanup removes stale connections.
// Collects stale conns under lock, then releases lock before closing TCP to avoid contention.
func (e *socksRelayEngine) cleanup() {
	e.mu.Lock()
	cutoff := time.Now().Add(-SocksCleanupTimeout)
	var stale []*socksRelayConn
	for id, conn := range e.connections {
		conn.mu.Lock()
		if conn.lastActive.Before(cutoff) {
			conn.closed = true
			stale = append(stale, conn)
			delete(e.connections, id)
			slog.Info("SOCKS relay: stale connection cleaned", "conn_id", id)
		}
		conn.mu.Unlock()
	}
	e.mu.Unlock()

	e.tunnelFrameMu.Lock()
	e.pruneTunnelFramesLocked(time.Now())
	e.tunnelFrameMu.Unlock()

	// Close TCP outside the engine lock to avoid contention with handleOperatorConn
	for _, conn := range stale {
		conn.tcpConn.Close()
	}
}

func (c *socksRelayConn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.tcpConn.Close()
		if c.udpConn != nil {
			c.udpConn.Close()
		}
	}
}

func (e *socksRelayEngine) startUDPAssociate(s *Server, sess *socksRelaySession, rc *socksRelayConn, ctrl net.Conn) {
	guard := e.lockTunnelAgent(sess.agentID)
	if !e.sessionCurrentLocked(sess, sess.generation) {
		guard.unlock()
		return
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		guard.unlock()
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	e.mu.Lock()
	rc.mu.Lock()
	registered := e.connections[rc.connID] == rc && !rc.closed
	if registered {
		rc.udpConn = udpConn
	}
	rc.mu.Unlock()
	e.mu.Unlock()
	if !registered {
		guard.unlock()
		_ = udpConn.Close()
		return
	}

	// The stripe is still held, so the validated session cannot be torn down
	// between attaching the socket and queueing its control frame.
	e.enqueueFrame(sess.agentID, socksFrame{ConnID: rc.connID, Action: "udp_associate"})
	guard.unlock()
	// Bind IPv4 0.0.0.0:port
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, byte(port >> 8), byte(port)}
	_, _ = ctrl.Write(reply)
	_ = ctrl.SetDeadline(time.Time{})

	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("SOCKS UDP associate reader panicked", "agent_id", sess.agentID, "conn", rc.connID, "panic", r)
			}
		}()
		buf := make([]byte, 65535)
		for {
			n, src, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			rc.mu.Lock()
			if rc.udpClient == nil {
				rc.udpClient = src
			}
			client := rc.udpClient
			rc.lastActive = time.Now()
			rc.mu.Unlock()
			if client == nil || src.Port != client.Port || !src.IP.Equal(client.IP) {
				// First datagram sets the client; ignore others.
				if client != nil {
					continue
				}
			}
			// SOCKS UDP header: RSV RSV FRAG ATYP DST.ADDR DST.PORT DATA
			if n < 10 || buf[0] != 0 || buf[1] != 0 {
				continue
			}
			dst, payload, err := parseOperatorUDPHeader(buf[:n])
			if err != nil {
				continue
			}
			host, portStr, _ := net.SplitHostPort(dst)
			p, _ := strconv.Atoi(portStr)
			if !e.enqueueSessionFrame(sess, socksFrame{
				ConnID: rc.connID,
				Action: "udp_data",
				Data:   encodeSocksUDPFrame(host, p, payload),
			}) {
				return
			}
		}
	}()

	// Hold the TCP control connection until the client disconnects.
	tmp := make([]byte, 1)
	_, _ = ctrl.Read(tmp)
	// Control gone: remove the entry now instead of leaving a dead UDP
	// socket listed until the 5-minute sweep. dropSessionConn tells the agent
	// only when it actually removed a connection from the current session.
	e.dropSessionConn(sess, rc)
}

func encodeSocksUDPFrame(addr string, port int, payload []byte) []byte {
	ab := []byte(addr)
	out := make([]byte, 2+len(ab)+2+len(payload))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(ab)))
	copy(out[2:], ab)
	binary.BigEndian.PutUint16(out[2+len(ab):], uint16(port))
	copy(out[4+len(ab):], payload)
	return out
}

func decodeSocksUDPFrame(data []byte) (addr string, port int, payload []byte, err error) {
	if len(data) < 4 {
		return "", 0, nil, fmt.Errorf("short")
	}
	n := int(binary.BigEndian.Uint16(data[0:2]))
	if len(data) < 2+n+2 {
		return "", 0, nil, fmt.Errorf("truncated")
	}
	addr = string(data[2 : 2+n])
	port = int(binary.BigEndian.Uint16(data[2+n : 4+n]))
	payload = data[4+n:]
	return
}

func parseOperatorUDPHeader(b []byte) (dst string, payload []byte, err error) {
	if len(b) < 7 {
		return "", nil, fmt.Errorf("short")
	}
	atyp := b[3]
	switch atyp {
	case 0x01:
		if len(b) < 10 {
			return "", nil, fmt.Errorf("short ipv4")
		}
		ip := net.IP(b[4:8])
		port := int(b[8])<<8 | int(b[9])
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), b[10:], nil
	case 0x03:
		l := int(b[4])
		if len(b) < 5+l+2 {
			return "", nil, fmt.Errorf("short domain")
		}
		host := string(b[5 : 5+l])
		port := int(b[5+l])<<8 | int(b[6+l])
		return net.JoinHostPort(host, strconv.Itoa(port)), b[7+l:], nil
	case 0x04:
		if len(b) < 22 {
			return "", nil, fmt.Errorf("short ipv6")
		}
		ip := net.IP(b[4:20])
		port := int(b[20])<<8 | int(b[21])
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), b[22:], nil
	default:
		return "", nil, fmt.Errorf("bad atyp")
	}
}

func listenHostMsg(s *Server) string {
	if s == nil || s.cfg == nil {
		return "127.0.0.1"
	}
	s.configMu.RLock()
	host := s.cfg.Server.SocksListenHost
	s.configMu.RUnlock()
	if host != "" {
		return host
	}
	return "127.0.0.1"
}

// ─── HTTP Handlers ───────────────────────────────────────────────────────────

func (s *Server) handleStartSocksRelay(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}

	portStr := c.PostForm("port")
	if portStr == "" {
		portStr = "1080"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		respondError(c, http.StatusBadRequest, "invalid port")
		return
	}

	actualPort, err := s.socksEngine.startSession(s, id, port)
	if err != nil {
		respondError(c, http.StatusInternalServerError, sanitizeError(err, "SOCKS relay"))
		return
	}

	s.LogAuditRecord(c, "socks_relay_start", "agent", id, fmt.Sprintf("port %d", actualPort), true, nil)
	respond(c, gin.H{
		"port":    actualPort,
		"message": fmt.Sprintf("SOCKS5 relay listening on %s:%d → Agent %s", listenHostMsg(s), actualPort, id),
	})
}

func (s *Server) handleStopSocksRelay(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	if err := s.socksEngine.stopSession(s, id); err != nil {
		respondErrorSafe(c, http.StatusBadRequest, err, "")
		return
	}

	s.LogAuditRecord(c, "socks_relay_stop", "agent", id, "", true, nil)
	respond(c, gin.H{"message": "SOCKS relay stopped"})
}

func (s *Server) handleSocksRelayStatus(c *gin.Context) {
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	sess := s.socksEngine.getSession(id)
	if sess == nil {
		respond(c, gin.H{"active": false})
		return
	}

	sess.mu.Lock()
	cc := sess.connCount
	sess.mu.Unlock()

	var activeConns int
	s.socksEngine.mu.Lock()
	for _, conn := range s.socksEngine.connections {
		if conn.agentID == id {
			activeConns++
		}
	}
	s.socksEngine.mu.Unlock()

	var dbSession db.SocksSession
	s.db.Where("id = ?", sess.dbID).First(&dbSession)

	respond(c, gin.H{
		"active":       true,
		"port":         sess.port,
		"conn_count":   cc,
		"active_conns": activeConns,
		"bytes_in":     dbSession.BytesIn,
		"bytes_out":    dbSession.BytesOut,
		"created_at":   dbSession.CreatedAt,
	})
}

func (s *Server) handleGetSocksSessions(c *gin.Context) {
	var sessions []db.SocksSession
	// SocksSession rows carry no tenant_id: scope through the owning agent
	// (same agent-join pattern as the dashboard credential queries).
	q := s.db.Where("agent_id IN (?)", s.tenantScope(s.db.Model(&db.Implant{}).Select("id"), c)).
		Order("created_at desc").Limit(50)
	if agentID := c.Query("agent_id"); agentID != "" {
		q = q.Where("agent_id = ?", agentID)
	}
	if err := q.Limit(50).Find(&sessions).Error; err != nil {
		slog.Error("Failed to query SOCKS sessions", "err", err)
	}

	// Enrich with live status
	type enrichedSession struct {
		db.SocksSession
		Active     bool `json:"active"`
		ActiveConn int  `json:"active_conn"`
	}

	var result []enrichedSession
	for _, sess := range sessions {
		es := enrichedSession{SocksSession: sess}
		live := s.socksEngine.getSession(sess.AgentID)
		if live != nil && live.dbID == sess.ID {
			es.Active = true
			s.socksEngine.mu.Lock()
			for _, conn := range s.socksEngine.connections {
				if conn.agentID == sess.AgentID {
					es.ActiveConn++
				}
			}
			s.socksEngine.mu.Unlock()
		}
		result = append(result, es)
	}

	respond(c, gin.H{"sessions": result})
}

// processAgentSocksData is called from processBeacon to handle relay data from agent.
func (s *Server) processAgentSocksData(agentID string, frames []socksFrame) {
	if len(frames) == 0 {
		return
	}
	s.socksEngine.processAgentData(s, agentID, frames)
}

// collectSocksFrames gathers pending frames for an agent (called from processBeacon).
// Legacy peers drain immediately. Reliable peers retain unacknowledged frames
// and receive a prefix bounded by the transport budget and per-agent caps.
func (s *Server) collectSocksFrames(agentID string, frameSize, budget int, reliable bool) []socksFrame {
	guard := s.socksEngine.lockTunnelAgent(agentID)
	defer guard.unlock()
	return s.collectSocksFramesLocked(agentID, frameSize, budget, reliable, guard.generation)
}

type tunnelConnKind uint8

const (
	tunnelConnSOCKS tunnelConnKind = iota
	tunnelConnRPortFwd
	tunnelConnLPortFwd
	tunnelConnTUN
)

type tunnelConnKey struct {
	kind   tunnelConnKind
	connID uint64
}

func tunnelTerminationForFrame(f socksFrame) tunnelConnKey {
	switch {
	case strings.HasPrefix(f.Action, "rportfwd_"):
		return tunnelConnKey{kind: tunnelConnRPortFwd, connID: f.ConnID}
	case strings.HasPrefix(f.Action, "lportfwd_"):
		return tunnelConnKey{kind: tunnelConnLPortFwd, connID: f.ConnID}
	case strings.HasPrefix(f.Action, "tun_"):
		return tunnelConnKey{kind: tunnelConnTUN}
	default:
		return tunnelConnKey{kind: tunnelConnSOCKS, connID: f.ConnID}
	}
}

func tunnelFrameMatchesConn(f socksFrame, key tunnelConnKey) bool {
	switch key.kind {
	case tunnelConnRPortFwd:
		return strings.HasPrefix(f.Action, "rportfwd_") && f.ConnID == key.connID
	case tunnelConnLPortFwd:
		return strings.HasPrefix(f.Action, "lportfwd_") && f.ConnID == key.connID
	case tunnelConnTUN:
		return strings.HasPrefix(f.Action, "tun_")
	default:
		return f.ConnID == key.connID && !strings.HasPrefix(f.Action, "rportfwd_") && !strings.HasPrefix(f.Action, "lportfwd_") && !strings.HasPrefix(f.Action, "tun_")
	}
}

func (s *Server) addTunnelOversize(agentID string, terminations map[tunnelConnKey]struct{}, f socksFrame) {
	terminations[tunnelTerminationForFrame(f)] = struct{}{}
	slog.Warn("Tunnel frame exceeds transport frame size; terminating connection", "agent_id", agentID, "conn", f.ConnID, "action", f.Action, "bytes", len(f.Data))
}

func filterTunnelFrames(frames []socksFrame, terminations map[tunnelConnKey]struct{}) ([]socksFrame, int) {
	if len(terminations) == 0 {
		return frames, 0
	}
	kept := frames[:0]
	dropped := 0
	for _, f := range frames {
		drop := false
		for key := range terminations {
			if tunnelFrameMatchesConn(f, key) {
				drop = true
				break
			}
		}
		if drop {
			dropped++
			continue
		}
		kept = append(kept, f)
	}
	return kept, dropped
}

func (e *socksRelayEngine) purgeTunnelConnFramesLocked(agentID string, key tunnelConnKey) {
	if key.kind == tunnelConnSOCKS {
		e.controlFramesMu.Lock()
		queued := e.controlFrames[agentID]
		kept := queued[:0]
		for _, f := range queued {
			if !tunnelFrameMatchesConn(f, key) {
				kept = append(kept, f)
			}
		}
		e.controlFrames[agentID] = kept
		e.controlFramesMu.Unlock()
	}
	if key.kind == tunnelConnRPortFwd {
		e.rportfwdMu.Lock()
		queued := e.rportfwdFrames[agentID]
		kept := queued[:0]
		bytes := 0
		for _, f := range queued {
			if !tunnelFrameMatchesConn(f, key) {
				kept = append(kept, f)
				bytes += len(f.Data)
			}
		}
		e.rportfwdFrames[agentID] = kept
		e.rportfwdBytes[agentID] = bytes
		e.rportfwdMu.Unlock()
	}
	if key.kind == tunnelConnLPortFwd {
		e.lportfwdMu.Lock()
		queued := e.lportfwdFrames[agentID]
		kept := queued[:0]
		bytes := 0
		for _, f := range queued {
			if !tunnelFrameMatchesConn(f, key) {
				kept = append(kept, f)
				bytes += len(f.Data)
			}
		}
		e.lportfwdFrames[agentID] = kept
		e.lportfwdBytes[agentID] = bytes
		e.lportfwdMu.Unlock()
	}
}

func (s *Server) terminateTunnelConn(agentID string, key tunnelConnKey) {
	s.socksEngine.purgeTunnelConnFramesLocked(agentID, key)
	switch key.kind {
	case tunnelConnSOCKS:
		s.socksEngine.dropConnLocked(agentID, key.connID)
	case tunnelConnRPortFwd:
		s.closeRPortFwdConn(agentID, key.connID)
	case tunnelConnLPortFwd:
		s.lportfwdClose(agentID, key.connID)
	case tunnelConnTUN:
		s.gateTunnelTUN(agentID)
	}
}

func (s *Server) gateTunnelTUN(agentID string) {
	if s.tunEngine != nil {
		if sess := s.tunEngine.get(agentID); sess != nil {
			sess.mu.Lock()
			sess.pending = nil
			sess.pendingBytes = 0
			sess.status = "down"
			sess.mu.Unlock()
		}
		_ = s.tunEngine.stop(agentID)
	}
	s.socksEngine.enqueueFrame(agentID, socksFrame{Action: "tun_down"})
}

func (s *Server) collectSocksFramesLocked(agentID string, frameSize, budget int, reliable bool, generation uint64) []socksFrame {
	engine := s.socksEngine
	if generation != engine.tunnelGenerationLocked(agentID) {
		return nil
	}
	if !reliable {
		engine.downgradeTunnelOutboundLocked(agentID)
		frames, _ := engine.collectPendingFramesLimitedLocked(agentID, frameSize, budget, 0, false)
		if s.tunEngine != nil {
			used := 0
			for _, f := range frames {
				used += len(f.Data)
			}
			if budget <= 0 {
				frames = append(frames, s.drainTunnelFramesLocked(agentID, 0, 0)...)
			} else if remaining := budget - used; remaining > 0 {
				frames = append(frames, s.drainTunnelFramesLocked(agentID, remaining, 0)...)
			}
		}
		return frames
	}

	if frameSize <= 0 {
		frameSize = SocksMaxFrameSize
	}
	retained := engine.tunnelOutboundSnapshotLocked(agentID, generation)
	terminations := make(map[tunnelConnKey]struct{})
	for _, f := range retained {
		if len(f.Data) > frameSize {
			s.addTunnelOversize(agentID, terminations, f)
		}
	}
	retained, droppedRetained := filterTunnelFrames(retained, terminations)
	used := 0
	for _, f := range retained {
		used += len(f.Data)
	}
	byteLimit := budget
	if byteLimit <= 0 || byteLimit > tunnelOutboundMaxBytesPerAgent {
		byteLimit = tunnelOutboundMaxBytesPerAgent
	}
	remaining := byteLimit - used
	var fresh, rejected []socksFrame
	if len(retained) < tunnelOutboundMaxFramesPerAgent && remaining > 0 {
		available := tunnelOutboundMaxFramesPerAgent - len(retained)
		var sourceOversize []socksFrame
		fresh, sourceOversize = engine.collectPendingFramesLimitedLocked(agentID, frameSize, remaining, available, true)
		rejected = append(rejected, sourceOversize...)
		for _, f := range fresh {
			remaining -= len(f.Data)
		}
		if s.tunEngine != nil && remaining > 0 && len(fresh) < available {
			for _, f := range s.drainTunnelFramesLocked(agentID, remaining, available-len(fresh)) {
				if len(f.Data) > frameSize {
					rejected = append(rejected, f)
				} else {
					fresh = append(fresh, f)
				}
			}
		}
	}
	for _, f := range rejected {
		s.addTunnelOversize(agentID, terminations, f)
	}
	retained, dropped := filterTunnelFrames(retained, terminations)
	droppedRetained += dropped
	fresh, droppedFresh := filterTunnelFrames(fresh, terminations)
	for range droppedRetained + droppedFresh + len(rejected) {
		engine.noteDrop("tunnel_frame_oversize")
	}
	for key := range terminations {
		s.terminateTunnelConn(agentID, key)
	}
	if len(retained) == 0 {
		delete(engine.tunnelOutboundShardLocked(agentID), agentID)
	} else {
		engine.tunnelOutboundShardLocked(agentID)[agentID] = retained
	}
	engine.trackTunnelOutboundLocked(agentID, generation, fresh)

	all := make([]socksFrame, 0, len(retained)+len(fresh))
	all = append(all, retained...)
	all = append(all, fresh...)
	out := make([]socksFrame, 0, len(all))
	used = 0
	for _, f := range all {
		if len(out) >= tunnelOutboundMaxFramesPerAgent || used+len(f.Data) > byteLimit {
			break
		}
		out = append(out, f)
		used += len(f.Data)
	}
	return out
}

func (s *Server) drainTunnelFramesLocked(agentID string, budget, maxFrames int) []socksFrame {
	if s.tunEngine == nil {
		return nil
	}
	frames := s.tunEngine.drain(agentID, budget)
	if maxFrames <= 0 || len(frames) <= maxFrames {
		return frames
	}
	rest := frames[maxFrames:]
	frames = frames[:maxFrames]
	s.tunEngine.mu.Lock()
	sess := s.tunEngine.sessions[agentID]
	s.tunEngine.mu.Unlock()
	if sess == nil {
		return frames
	}
	sess.mu.Lock()
	packets := make([][]byte, len(rest))
	for i, f := range rest {
		packets[i] = f.Data
		sess.pendingBytes += len(f.Data)
	}
	sess.pending = append(packets, sess.pending...)
	sess.mu.Unlock()
	return frames
}

// hasActiveSocks checks if an agent has an active SOCKS relay session.
func (s *Server) hasActiveSocks(agentID string) bool {
	return s.socksEngine.getSession(agentID) != nil
}

// cleanupStaleSocks runs periodically to clean dead connections.
func (s *Server) cleanupStaleSocks() {
	ticker := time.NewTicker(SocksCleanupTimeout)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if s.socksEngine != nil {
				s.socksEngine.cleanup()
			}
		case <-s.ctx.Done():
			return
		}
	}
}

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/util"
)

func gzipCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(data); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type batchedMessage struct {
	Messages []json.RawMessage `json:"messages"`
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  WSReadBufSize,
	WriteBufferSize: WSWriteBufSize,
	// Agent beacon WebSocket — agents are non-browser clients (no Origin header).
	// Accept empty origin unconditionally; if Origin IS present (browser), restrict.
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		originHost := u.Hostname()
		return originHost == "localhost" || originHost == "127.0.0.1" || originHost == "::1"
	},
}

// WebSocketBeacon represents an active WebSocket beacon connection
type WebSocketBeacon struct {
	Conn    *websocket.Conn
	AgentID string
	Send    chan []byte
	// lastSeenNano is atomic: written from the read pump's pong handler,
	// read by duplicate-connection checks on other goroutines (P3-10).
	lastSeenNano  atomic.Int64
	hubAgentID    atomic.Value // authenticated agent id; empty before first valid frame
	authenticated atomic.Bool
	BatchQueue    [][]byte
	BatchMutex    sync.Mutex
	BatchTimer    *time.Timer
	flush         chan struct{}
	closeOnce     sync.Once
	sendMu        sync.RWMutex
	closed        bool
	compress      bool
}

func (b *WebSocketBeacon) closeSend() {
	b.closeOnce.Do(func() {
		b.sendMu.Lock()
		b.closed = true
		if b.Send != nil {
			close(b.Send)
		}
		b.sendMu.Unlock()
	})
}

// trySend enqueues msg onto b.Send without racing closeSend().
// Returns (true, false) if sent, (false, true) if closed, or (false, false) if full.
func (b *WebSocketBeacon) trySend(msg []byte) (sent, closed bool) {
	b.sendMu.RLock()
	defer b.sendMu.RUnlock()
	if b.closed || b.Send == nil {
		return false, true
	}
	select {
	case b.Send <- msg:
		return true, false
	default:
		return false, false
	}
}

func (b *WebSocketBeacon) touchLastSeen()          { b.lastSeenNano.Store(time.Now().UnixNano()) }
func (b *WebSocketBeacon) setHubAgentID(id string) { b.hubAgentID.Store(id) }
func (b *WebSocketBeacon) hubID() string {
	if value := b.hubAgentID.Load(); value != nil {
		if id, ok := value.(string); ok {
			return id
		}
	}
	return ""
}
func (b *WebSocketBeacon) lastSeenAt() time.Time {
	return time.Unix(0, b.lastSeenNano.Load())
}

// WebSocketHub manages all active WebSocket beacon connections
type WebSocketHub struct {
	beacons map[string]*WebSocketBeacon
	mu      sync.RWMutex
}

func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		beacons: make(map[string]*WebSocketBeacon),
	}
}

func (h *WebSocketHub) Register(agentID string, beacon *WebSocketBeacon) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.beacons[agentID]; ok && existing != beacon {
		existing.closeSend()
	}
	h.beacons[agentID] = beacon
}

// RegisterExclusive atomically checks the active connection for agentID and
// registers a new beacon. If an existing connection has been active within
// staleWindow it is returned (and kept in place) so the caller can reject the
// new connection; otherwise the old connection is closed and replaced.
// This single critical section closes the check-and-register window that
// allowed two concurrent upgrades to both pass the duplicate check.
func (h *WebSocketHub) RegisterExclusive(agentID string, beacon *WebSocketBeacon, staleWindow time.Duration) (conflict *WebSocketBeacon) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.beacons[agentID]; ok && existing != beacon {
		if time.Since(existing.lastSeenAt()) < staleWindow {
			return existing
		}
		existing.closeSend()
	}
	h.beacons[agentID] = beacon
	return nil
}

// Unregister removes the entry for agentID and closes its Send channel,
// but ONLY if the current entry is the same connection. This prevents one
// connection from closing another connection's channel (cross-connection DoS).
func (h *WebSocketHub) Unregister(agentID string, beacon *WebSocketBeacon) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.beacons[agentID]; ok && existing == beacon {
		beacon.closeSend()
		delete(h.beacons, agentID)
	}
}

// Remove drops the entry for agentID without closing its Send channel.
// Used when a beacon connection migrates to its real agent UUID.
func (h *WebSocketHub) Remove(agentID string, beacon *WebSocketBeacon) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing, ok := h.beacons[agentID]; ok && existing == beacon {
		delete(h.beacons, agentID)
	}
}

func (h *WebSocketHub) Get(agentID string) *WebSocketBeacon {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.beacons[agentID]
}

// handleWebSocketBeacon handles WebSocket beacon connections.
// v2: frame-level envelopes are authenticated by decodeBeaconEnvelope, so the
// upgrade itself requires no separate key check.
func (s *Server) handleWebSocketBeacon(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		slog.Error("WebSocket upgrade failed", "error", err)
		return
	}

	agentID := c.Query("agent_id")
	if agentID == "" {
		agentID = util.NewString()
	} else if !isValidAgentID(agentID) {
		conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseProtocolError, "invalid agent_id"))
		conn.Close()
		return
	}

	slog.Info("WebSocket beacon upgraded", "agent_id", agentID, "remote_addr", conn.RemoteAddr())

	beacon := &WebSocketBeacon{
		Conn:       conn,
		AgentID:    agentID,
		Send:       make(chan []byte, 256),
		BatchQueue: make([][]byte, 0, 16),
		flush:      make(chan struct{}, 1),
		compress:   true,
	}
	beacon.touchLastSeen()

	s.wsHubOnce.Do(func() {
		if s.wsHub == nil {
			s.wsHub = NewWebSocketHub()
		}
	})

	// Start read and write pumps. The connection remains provisional until a
	// valid authenticated envelope selects its real hub identity.
	s.wg.Add(2)
	go s.wsWritePump(beacon)
	go s.wsReadPump(beacon)
}

func (s *Server) wsWritePump(beacon *WebSocketBeacon) {
	defer s.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			slog.Error("recovered from wsWritePump panic", "agent_id", beacon.AgentID, "err", r, "stack", string(debug.Stack()))
		}
	}()
	defer func() {
		beacon.BatchMutex.Lock()
		if beacon.BatchTimer != nil {
			beacon.BatchTimer.Stop()
			beacon.BatchTimer = nil
		}
		beacon.BatchMutex.Unlock()
		beacon.Conn.Close()
		if hubID := beacon.hubID(); hubID != "" {
			s.wsHub.Unregister(hubID, beacon)
		}
	}()

	ticker := time.NewTicker(BeaconPingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.shutdownDone():
			beacon.Conn.WriteMessage(websocket.CloseMessage, []byte{})
			return

		case message, ok := <-beacon.Send:
			if !ok {
				beacon.Conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			s.enqueueBatchMessage(beacon, message)

		case <-beacon.flush:
			s.flushBatchQueue(beacon)

		case <-ticker.C:
			beacon.Conn.SetWriteDeadline(time.Now().Add(BeaconWriteDeadline))
			if err := beacon.Conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				slog.Error("WebSocket ping error", "agent_id", beacon.AgentID, "error", err)
				return
			}
		}
	}
}

// signalBatchFlush schedules a flush on the write pump goroutine (non-blocking).
func (s *Server) signalBatchFlush(beacon *WebSocketBeacon) {
	select {
	case beacon.flush <- struct{}{}:
	default:
	}
}

func (s *Server) enqueueBatchMessage(beacon *WebSocketBeacon, message []byte) {
	beacon.BatchMutex.Lock()
	beacon.BatchQueue = append(beacon.BatchQueue, message)
	currentLen := len(beacon.BatchQueue)
	shouldFlush := false
	if currentLen == 1 {
		if beacon.BatchTimer != nil {
			beacon.BatchTimer.Stop()
		}
		beacon.BatchTimer = time.AfterFunc(BatchFlushDelay, func() {
			s.signalBatchFlush(beacon)
		})
	} else if currentLen >= BatchFlushThreshold {
		if beacon.BatchTimer != nil {
			beacon.BatchTimer.Stop()
			beacon.BatchTimer = nil
		}
		shouldFlush = true
	}
	beacon.BatchMutex.Unlock()

	if shouldFlush {
		s.signalBatchFlush(beacon)
	}
}

func (s *Server) flushBatchQueue(beacon *WebSocketBeacon) {
	beacon.BatchMutex.Lock()
	if beacon.BatchTimer != nil {
		beacon.BatchTimer.Stop()
		beacon.BatchTimer = nil
	}
	if len(beacon.BatchQueue) == 0 {
		beacon.BatchMutex.Unlock()
		return
	}

	var data []byte
	if len(beacon.BatchQueue) == 1 {
		data = beacon.BatchQueue[0]
	} else {
		batched := batchedMessage{
			Messages: make([]json.RawMessage, len(beacon.BatchQueue)),
		}
		for i, msg := range beacon.BatchQueue {
			batched.Messages[i] = json.RawMessage(msg)
		}
		var err error
		data, err = json.Marshal(batched)
		if err != nil {
			slog.Error("WebSocket batch marshal error", "agent_id", beacon.AgentID, "error", err)
			beacon.BatchQueue = beacon.BatchQueue[:0]
			beacon.BatchMutex.Unlock()
			return
		}
	}

	beacon.BatchQueue = beacon.BatchQueue[:0]
	beacon.BatchMutex.Unlock()

	// Keep the uncompressed form for retry: a gzip frame pushed back into the
	// queue would be double-compressed on the next flush.
	raw := data

	if beacon.compress && len(data) > 256 {
		var err error
		data, err = gzipCompress(data)
		if err != nil {
			slog.Warn("WebSocket gzip compress failed, sending uncompressed", "agent_id", beacon.AgentID, "err", err)
		} else {
			if serr := s.sendCompressedMessage(beacon, data); serr != nil {
				s.requeueBatch(beacon, raw)
				beacon.Conn.Close()
			}
			return
		}
	}
	if serr := s.sendTextMessage(beacon, data); serr != nil {
		// A failed writer cannot be retried by this pump: the flush signal was
		// already consumed. Close the socket so the agent reconnects and
		// retransmits instead of waiting forever for an unscheduled flush.
		s.requeueBatch(beacon, raw)
		beacon.Conn.Close()
	}
}

// requeueBatch pushes an undelivered (uncompressed) batch back to the FRONT of
// the queue so the next flush retries it. The retained backlog is bounded:
// oversize batches are trimmed message-by-message from the front, and once
// individual messages are exhausted a single oversized payload is kept as-is
// (already bounded upstream by the per-result size caps).
func (s *Server) requeueBatch(beacon *WebSocketBeacon, data []byte) {
	const maxRetained = 8 * 1024 * 1024
	beacon.BatchMutex.Lock()
	defer beacon.BatchMutex.Unlock()

	payload := data
	for len(payload) > maxRetained {
		var bm batchedMessage
		if err := json.Unmarshal(payload, &bm); err != nil || len(bm.Messages) <= 1 {
			break // cannot trim further without losing everything
		}
		out, err := json.Marshal(batchedMessage{Messages: bm.Messages[1:]})
		if err != nil {
			break
		}
		payload = out
	}

	// The batch being retried is never dropped: it is the frame the agent is
	// blocked on, and losing it would leave the agent waiting on a reply that
	// is never coming. It is a single frame, and upstream per-result size
	// caps keep it modest even when it alone exceeds the retention cap.
	kept := make([][]byte, 0, len(beacon.BatchQueue)+1)
	kept = append(kept, payload)
	total := len(payload)
	for _, b := range beacon.BatchQueue {
		if total+len(b) > maxRetained {
			slog.Warn("WebSocket requeue dropping backlog over retention cap", "agent_id", beacon.AgentID, "dropped_bytes", total+len(b))
			continue
		}
		total += len(b)
		kept = append(kept, b)
	}
	beacon.BatchQueue = kept
}

func (s *Server) sendTextMessage(beacon *WebSocketBeacon, data []byte) error {
	beacon.Conn.SetWriteDeadline(time.Now().Add(BeaconWriteDeadline))
	w, err := beacon.Conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		slog.Error("WebSocket write error", "agent_id", beacon.AgentID, "error", err)
		return err
	}
	_, _ = w.Write(data) // the Close() below reports the fatal error
	if err := w.Close(); err != nil {
		slog.Error("WebSocket close writer error", "agent_id", beacon.AgentID, "error", err)
		return err
	}
	return nil
}

func (s *Server) sendCompressedMessage(beacon *WebSocketBeacon, data []byte) error {
	beacon.Conn.SetWriteDeadline(time.Now().Add(BeaconWriteDeadline))
	w, err := beacon.Conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		slog.Error("WebSocket compressed write error", "agent_id", beacon.AgentID, "error", err)
		return err
	}
	_, _ = w.Write(data) // the Close() below reports the fatal error
	if err := w.Close(); err != nil {
		slog.Error("WebSocket compressed close writer error", "agent_id", beacon.AgentID, "error", err)
		return err
	}
	return nil
}

func (s *Server) wsReadPump(beacon *WebSocketBeacon) {
	defer s.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			slog.Error("recovered from wsReadPump panic", "agent_id", beacon.AgentID, "err", r, "stack", string(debug.Stack()))
		}
	}()
	defer func() {
		beacon.Conn.Close()
		if hubID := beacon.hubID(); hubID != "" {
			s.wsHub.Unregister(hubID, beacon)
			if beacon.authenticated.Load() {
				s.handleWSBeaconDisconnect(hubID)
			}
		}
	}()

	beacon.Conn.SetReadLimit(WSMaxMessageSize)
	beacon.Conn.SetReadDeadline(time.Now().Add(BeaconReadDeadline))
	beacon.Conn.SetPongHandler(func(string) error {
		beacon.Conn.SetReadDeadline(time.Now().Add(BeaconReadDeadline))
		beacon.touchLastSeen()
		return nil
	})

	for {
		_, message, err := beacon.Conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				slog.Error("WebSocket read error", "agent_id", beacon.AgentID, "error", err)
			}
			break
		}

		// Strip the ContentLengthJitter length-prefixed padding before
		// decoding the envelope.
		message = s.stripBodyPadding(message)
		env, req, kind := s.decodeBeaconEnvelope(message)
		if kind == frameRejected {
			// Same resync semantics as HTTP: a known agent with an unreadable
			// frame gets the MAC-signed resync (+rekey) pushed down the
			// socket instead of a silent drop.
			if body, ok := s.resyncResponseFor(env); ok {
				if sent, closed := beacon.trySend(body); !sent {
					if closed {
						slog.Warn("WebSocket resync dropped: send channel closed", "agent_id", beacon.AgentID)
					} else {
						slog.Warn("WebSocket resync dropped: send channel full", "agent_id", beacon.AgentID)
					}
				}
			} else {
				slog.Warn("WebSocket beacon envelope rejected", "agent_id", beacon.AgentID)
			}
			continue
		}

		// The upgrade is provisional. Only a valid authenticated envelope may
		// claim a hub identity, and the check+insert is one atomic operation so
		// an unauthenticated client cannot park or evict a real agent id.
		targetID := req.UUID
		if targetID == "" {
			targetID = env.UUID
		}
		if !isValidAgentID(targetID) {
			// WriteControl is the only write allowed to race the write pump.
			_ = beacon.Conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseProtocolError, "invalid agent_id"), time.Now().Add(5*time.Second))
			return
		}
		if hubID := beacon.hubID(); hubID == "" {
			beacon.setHubAgentID(targetID)
			if conflict := s.wsHub.RegisterExclusive(targetID, beacon, 30*time.Second); conflict != nil {
				slog.Warn("WebSocket hub: rejecting duplicate authenticated connection", "agent_id", targetID)
				_ = beacon.Conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "agent already connected"), time.Now().Add(5*time.Second))
				return
			}
			beacon.authenticated.Store(true)
			slog.Info("WebSocket beacon authenticated", "agent_id", targetID, "remote_addr", beacon.Conn.RemoteAddr())
		} else if targetID != hubID {
			_ = beacon.Conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "agent identity changed"), time.Now().Add(5*time.Second))
			return
		}

		var respJSON []byte
		if kind == frameEncrypted {
			// Process beacon (auth frames are handled without the pipeline:
			// the agent discards the auth response and re-beacons encrypted,
			// so claiming/fetching tasks here would lose them).
			resp := s.processBeacon(req, "")
			if s.sessionManager.NeedsRekey(req.UUID, BeaconSessionRekeyMessages) {
				resp.Rekey = true
			}
			var ok bool
			respJSON, ok = s.buildBeaconResponse(req.UUID, env.Seq, resp)
			if !ok {
				slog.Error("WebSocket response build error", "agent_id", beacon.AgentID)
				continue
			}
		} else {
			var ok bool
			respJSON, ok = s.processAuthFrame(env, kind)
			if !ok {
				slog.Warn("WebSocket auth frame rejected", "agent_id", beacon.AgentID)
				continue
			}
		}

		if sent, closed := beacon.trySend(respJSON); !sent {
			if closed {
				slog.Warn("WebSocket beacon send to closed channel", "agent_id", beacon.AgentID)
			} else {
				slog.Warn("WebSocket send channel full, closing connection", "agent_id", beacon.AgentID)
				beacon.Conn.Close()
			}
		}
	}
}

// WSOperatorSession tracks an operator's WebSocket session.
type WSOperatorSession struct {
	Conn        *websocket.Conn
	UserID      uint
	Username    string
	ConnectedAt time.Time
	Page        string
	// TenantID scopes agent-bound events exactly like wsClientConn.tenantID:
	// 0 is the legacy operator and receives every tenant.
	TenantID uint
	// CanViewScreen mirrors wsClientConn.canViewScreen so live screen frames
	// never reach a read-only custom role through /ws/operator.
	CanViewScreen bool
	// CanViewTasks mirrors wsClientConn.canViewTasks so task frames obey the
	// same tasks.read gate on both operator endpoints.
	CanViewTasks bool
	// CanViewPresence mirrors users.read for identity/viewing broadcasts.
	CanViewPresence bool
	CanViewAgents   bool
	AgentView       string
	// lastSeenNano is atomic: the read pump writes it on every frame while
	// presence scans read it concurrently (P3-10 data race fix).
	lastSeenNano atomic.Int64
	stateMu      sync.RWMutex // guards AgentView and Page
	writeMu      sync.Mutex   // guards Conn.WriteMessage (gorilla requires single-writer)
	// Outbound queue + dedicated writer goroutine: broadcasts must never do a
	// synchronous socket write per session, or one wedged browser stalls every
	// event-producing path (head-of-line blocking for ALL operators).
	send      chan []byte
	closeOnce sync.Once
	done      chan struct{}
}

func (s *WSOperatorSession) touchLastSeen() { s.lastSeenNano.Store(time.Now().UnixNano()) }
func (s *WSOperatorSession) lastSeenAt() time.Time {
	return time.Unix(0, s.lastSeenNano.Load())
}
func (s *WSOperatorSession) setAgentView(agentID string) {
	s.stateMu.Lock()
	s.AgentView = agentID
	s.stateMu.Unlock()
}

func (s *WSOperatorSession) agentView() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.AgentView
}

func (s *WSOperatorSession) setPage(page string) {
	s.stateMu.Lock()
	s.Page = page
	s.stateMu.Unlock()
}

func (s *Server) operatorCanViewAgent(session *WSOperatorSession, agentID string) bool {
	if !session.CanViewTasks {
		return false
	}
	q := s.db.Model(&db.Implant{}).Where("id = ?", agentID)
	if session.TenantID != 0 {
		q = q.Where("tenant_id = ?", session.TenantID)
	}
	var count int64
	return q.Count(&count).Error == nil && count == 1
}

func (s *WSOperatorSession) close() {
	if s == nil {
		return
	}
	if s.done != nil {
		s.closeOnce.Do(func() { close(s.done) })
	}
	if s.Conn != nil {
		_ = s.Conn.Close()
	}
}

// enqueue delivers msg to the session's writer without blocking. It reports
// whether the frame was queued and, separately, whether a reliable frame was
// shed because the queue was full (the session is closed in that case).
func (s *WSOperatorSession) enqueue(msg []byte, reliable bool) (queued, shed bool) {
	if s.send == nil {
		// Hand-built session with no outbound queue (presence placeholders,
		// tests): nothing to deliver to.
		return false, false
	}
	select {
	case s.send <- msg:
		return true, false
	case <-s.done:
		return false, false
	default:
		if !reliable {
			return false, false
		}
		// Buffer full: this operator cannot keep up. Drop the connection so
		// the reader unblocks and cleanup runs; the reconnect resyncs.
		s.close()
		return false, true
	}
}

// writePump drains the send queue onto the socket until done is closed.
func (s *WSOperatorSession) writePump() {
	if s.Conn == nil {
		s.close()
		return
	}
	for {
		// Prefer exit when done is closed even if a queued message remains.
		select {
		case <-s.done:
			return
		default:
		}
		select {
		case <-s.done:
			return
		case msg := <-s.send:
			s.writeMu.Lock()
			s.Conn.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
			err := s.Conn.WriteMessage(websocket.TextMessage, msg)
			s.writeMu.Unlock()
			if err != nil {
				slog.Warn("Operator WS writer failed, dropping connection", "user", s.Username, "error", err)
				s.close()
				return
			}
		}
	}
}

// operatorSessions tracks connected operator WebSocket sessions.
type operatorSessionTracker struct {
	mu       sync.Mutex
	sessions map[uint]*WSOperatorSession
	reserved int // upgrades in progress, counted against MaxOperatorWSConns
}

func (t *operatorSessionTracker) reserve() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.sessions)+t.reserved >= MaxOperatorWSConns {
		return false
	}
	t.reserved++
	return true
}

func (t *operatorSessionTracker) release() {
	t.mu.Lock()
	if t.reserved > 0 {
		t.reserved--
	}
	t.mu.Unlock()
}
func (t *operatorSessionTracker) add(s *WSOperatorSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.sessions[s.UserID]; ok && existing != s {
		existing.close()
	}
	t.sessions[s.UserID] = s
}

// addReserved promotes a previously reserved upgrade slot into an active
// session atomically so TotalCount does not double-count active connections.
func (t *operatorSessionTracker) addReserved(s *WSOperatorSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.sessions[s.UserID]; ok && existing != s {
		existing.close()
	}
	t.sessions[s.UserID] = s
	if t.reserved > 0 {
		t.reserved--
	}
}

func (t *operatorSessionTracker) remove(userID uint, s *WSOperatorSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.sessions[userID]; ok && cur == s {
		delete(t.sessions, userID)
	}
}

// snapshot returns the current sessions. Callers filter and enqueue outside
// the tracker lock so a slow delivery never blocks add/remove/presence.
func (t *operatorSessionTracker) snapshot() []*WSOperatorSession {
	t.mu.Lock()
	sessions := make([]*WSOperatorSession, 0, len(t.sessions))
	for _, session := range t.sessions {
		sessions = append(sessions, session)
	}
	t.mu.Unlock()
	return sessions
}

// operatorHeartbeatTimeout is how long since the last ping before an operator
// is considered inactive for soft-lock purposes.
const operatorHeartbeatTimeout = 60 * time.Second

// ActiveOperatorsForAgent returns task-authorized operators in the agent's
// tenant who are viewing it within the heartbeat window.
func (t *operatorSessionTracker) ActiveOperatorsForAgent(agentID string, excludeUserID uint, tenantID uint) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := time.Now().Add(-operatorHeartbeatTimeout)
	var names []string
	for uid, s := range t.sessions {
		if uid == excludeUserID || !s.CanViewTasks {
			continue
		}
		if tenantID != 0 && s.TenantID != 0 && s.TenantID != tenantID {
			continue
		}
		if s.agentView() == agentID && !s.lastSeenAt().Before(cutoff) {
			names = append(names, s.Username)
		}
	}
	return names
}

// TotalCount returns the number of open operator sockets (including ones
// that have missed heartbeats but have not yet been reaped).
func (t *operatorSessionTracker) TotalCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions) + t.reserved
}

// ActiveOperatorCount returns the number of operators connected and seen
// within operatorHeartbeatTimeout.
func (t *operatorSessionTracker) ActiveOperatorCount() int {
	return t.ActiveOperatorCountForTenant(0)
}

func (t *operatorSessionTracker) ActiveOperatorCountForTenant(tenantID uint) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := time.Now().Add(-operatorHeartbeatTimeout)
	count := 0
	for _, s := range t.sessions {
		if tenantID != 0 && s.TenantID != tenantID {
			continue
		}
		if !s.lastSeenAt().Before(cutoff) {
			count++
		}
	}
	return count
}

// OperatorPresenceSnapshot returns the global legacy-operator snapshot.
func (t *operatorSessionTracker) OperatorPresenceSnapshot() []map[string]interface{} {
	return t.OperatorPresenceSnapshotForTenant(0)
}

// OperatorPresenceSnapshotForTenant scopes usernames and agent views to the
// requesting tenant. Tenant 0 is the legacy global operator and sees all.
func (t *operatorSessionTracker) OperatorPresenceSnapshotForTenant(tenantID uint) []map[string]interface{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := time.Now().Add(-operatorHeartbeatTimeout)
	var ops []map[string]interface{}
	for _, s := range t.sessions {
		if tenantID != 0 && s.TenantID != tenantID {
			continue
		}
		if !s.lastSeenAt().Before(cutoff) {
			entry := map[string]interface{}{
				"user": s.Username,
			}
			if view := s.agentView(); view != "" {
				entry["agent_id"] = view
			}
			ops = append(ops, entry)
		}
	}
	return ops
}

// broadcastOperatorEvent dispatches a JSON event to every connected operator
// dashboard. The fan-out covers BOTH the legacy /ws hub and any /ws/operator
// sessions, so every browser client receives the same stream regardless of
// which endpoint it dialed. (The beacon wsHub is deliberately NOT used.)
//
// Operator events are reliable: losing a credential/listener/build event
// leaves a stale badge with nothing to correct it. A client whose queue is
// full is disconnected so it reconnects and resyncs.
func (s *Server) broadcastOperatorEvent(payload map[string]interface{}) {
	msg, ok := marshalJSONSafe(payload)
	if !ok {
		return
	}
	s.broadcastToClientsReliable(msg)
}

// broadcastOperatorPresence pushes the current operator presence snapshot to
// all connected clients. Called on connect/disconnect/heartbeat/agent_view
// changes so dashboards can show who is active and where.
func (s *Server) broadcastOperatorPresence() {
	if s.operatorSessions == nil {
		return
	}
	tenants := map[uint]struct{}{0: {}}
	for _, session := range s.operatorSessions.snapshot() {
		tenants[session.TenantID] = struct{}{}
	}
	s.wsMutex.RLock()
	for _, client := range s.wsClients {
		tenants[client.tenantID] = struct{}{}
	}
	s.wsMutex.RUnlock()
	for tenantID := range tenants {
		ops := s.operatorSessions.OperatorPresenceSnapshotForTenant(tenantID)
		msg, ok := marshalJSONSafe(map[string]interface{}{
			"type":      "operator_presence",
			"operators": ops,
		})
		if ok {
			s.broadcastPresenceToTenant(msg, tenantID)
		}
	}
}

// sendOperatorSyncSnapshot pushes the current state snapshot (active build
// jobs) to a freshly-connected operator socket, restricted to that operator's
// tenant so reconnects converge without disclosing another tenant's builds.
func (s *Server) sendOperatorSyncSnapshot(conn *websocket.Conn, tenantID uint) {
	msg, ok := marshalJSONSafe(gin.H{"type": "sync", "builds": s.buildJobSnapshotsForTenant(tenantID)})
	if !ok {
		return
	}
	conn.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
	if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
		slog.Warn("Failed to send operator sync snapshot", "error", err)
	}
}

// handleOperatorWS handles operator WebSocket connections for real-time updates.
// Requires a valid zshell_session cookie (unlike agent beacons which use the
// transport envelope for auth).
func (s *Server) handleOperatorWS(c *gin.Context) {
	claims, tokenStr, ok := s.authenticateOperatorWS(c)
	if !ok {
		return
	}
	tenantID, tenantOK := s.tenantIDForUserStrict(claims.Username)
	if !tenantOK {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success": false, "error": "tenant_unavailable"})
		return
	}

	// Cap concurrent operator sockets: a runaway reconnect loop (or scripted
	// flood of valid sessions) must not exhaust FDs / writer goroutines.
	if !s.operatorSessions.reserve() {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"success": false, "error": "operator_ws_limit"})
		return
	}

	promoted := false
	defer func() {
		if !promoted {
			s.operatorSessions.release()
		}
	}()

	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		slog.Error("Operator WS upgrade failed", "error", err)
		return
	}

	session := &WSOperatorSession{
		Conn:     conn,
		UserID:   claims.UserID,
		Username: claims.Username,
		// Same identity resolution as the legacy /ws hub: tenant 0 receives
		// every tenant, and the screen gate mirrors agents.write. Without
		// these, /ws/operator would either leak other tenants' agent events
		// or miss the ones it is entitled to.
		TenantID:        tenantID,
		CanViewScreen:   s.userCanViewScreen(claims.Username),
		CanViewTasks:    s.userCanViewTasks(claims.Username),
		CanViewPresence: s.userCanViewPresence(claims.Username),
		CanViewAgents:   s.userCanViewAgents(claims.Username),
		ConnectedAt:     time.Now(),
		send:            make(chan []byte, 256),
		done:            make(chan struct{}),
	}
	session.touchLastSeen()

	s.wsHubOnce.Do(func() {
		if s.wsHub == nil {
			s.wsHub = NewWebSocketHub()
		}
	})
	// Reconnect sync: every connect (fresh or re-established) receives the
	// current build snapshot so a client that dropped events while offline
	// converges immediately. Sent before registering the session so no
	// broadcast can interleave with (and corrupt ordering of) the snapshot.
	s.sendOperatorSyncSnapshot(conn, tenantID)

	s.operatorSessions.addReserved(session)
	promoted = true

	// Dedicated outbound writer: all broadcasts flow through session.send.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("operator WS write pump panicked", "user", session.Username, "panic", r)
			}
		}()
		session.writePump()
	}()

	// Re-check force-logout/disable/revoke while the socket is live so an
	// admin action during the session actually disconnects the operator.
	s.startWSAuthRecheck(tokenStr, claims, session.done, session.CanViewTasks, session.CanViewPresence, session.CanViewAgents, func() {
		session.closeOnce.Do(func() { close(session.done) })
		conn.Close()
	})

	defer func() {
		session.closeOnce.Do(func() { close(session.done) })
		s.operatorSessions.remove(session.UserID, session)
		s.broadcastOperatorPresence()
		conn.Close()
	}()

	readDeadline := 90 * time.Second
	conn.SetReadLimit(WSMaxMessageSize)
	conn.SetReadDeadline(time.Now().Add(readDeadline))
	conn.SetPongHandler(func(string) error {
		conn.SetReadDeadline(time.Now().Add(readDeadline))
		return nil
	})

	// Protocol-level pings are what keep the session alive: the pong handler
	// is the only code that refreshes the read deadline, so without a ping
	// ticker the absolute 90s deadline expired and every operator session was
	// force-disconnected exactly 90s after connect. The application-level
	// JSON "ping" below does NOT refresh it.
	//
	// The ticker is owned INSIDE the goroutine and exits via session.done:
	// time.Ticker.Stop() does not close its channel, so a `for range` loop
	// parked on it leaked one goroutine per operator connect/disconnect.
	wsCtx := s.ctx
	if wsCtx == nil {
		wsCtx = context.Background()
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("operator WS ping loop panicked", "user", session.Username, "panic", r)
				conn.Close()
			}
		}()
		pingTicker := time.NewTicker(BeaconPingInterval)
		defer pingTicker.Stop()
		for {
			select {
			case <-wsCtx.Done():
				session.closeOnce.Do(func() { close(session.done) })
				conn.Close()
				return
			case <-session.done:
				return
			case <-pingTicker.C:
			}
			session.writeMu.Lock()
			err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(OperatorWriteDeadline))
			session.writeMu.Unlock()
			if err != nil {
				// Write failed: close so the blocked ReadJSON unblocks.
				conn.Close()
				return
			}
		}
	}()

	for {
		var msg map[string]interface{}
		if err := conn.ReadJSON(&msg); err != nil {
			break
		}

		msgType, _ := msg["type"].(string)
		switch msgType {
		case "page_update":
			if page, ok := msg["page"].(string); ok {
				session.setPage(page)
			}
		case "agent_view":
			if agentID, ok := msg["agent_id"].(string); ok {
				if agentID != "" && !s.operatorCanViewAgent(session, agentID) {
					agentID = ""
				}
				session.setAgentView(agentID)
				session.touchLastSeen()
				s.broadcastOperatorPresence()
			}
		case "ping":
			session.touchLastSeen()
			session.writeMu.Lock()
			_ = conn.WriteJSON(map[string]string{"type": "pong"})
			session.writeMu.Unlock()
			s.broadcastOperatorPresence()
		}
	}
}

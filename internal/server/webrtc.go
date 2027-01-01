package server

// Real-time remote desktop over WebRTC.
//
// The browser is the offerer (recvonly video), the agent is the answerer
// (sendonly H.264). Media flows directly or through the embedded Pion TURN
// relay; it never touches the C2 HTTP server. Control events stay on the
// authenticated operator WebSocket and are forwarded to the agent's
// single-use signaling socket so the server keeps rate limiting and audit.
//
// Lifetime: POST /agents/:id/webrtc/start creates one session per agent and
// queues a screen_webrtc_start task carrying the one-shot signaling token and
// TURN credentials. The operator connects to /ws/rd/operator?session=..., the
// agent to /ws/rd/agent?session=...&token=...&agent=.... If either side
// disconnects, the session ends and the agent tears down ffmpeg.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/pion/logging"
	"github.com/pion/turn/v4"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/pkg/protocol"
)

const (
	webrtcAwaitAgent       = 90 * time.Second
	webrtcMaxSignalBytes   = 512 * 1024
	webrtcMaxPendingFrames = 128
	webrtcDefaultTTL       = time.Hour
	webrtcMaxTTL           = 24 * time.Hour
	webrtcTurnCredSlack    = 5 * time.Minute
	// MaxWebRTCDisplayIndex bounds the monitor selector: 0 is the whole virtual
	// desktop, 1..N is one monitor. The agent enforces the same bound.
	MaxWebRTCDisplayIndex = 8
	// MaxWebRTCClipboardBytes bounds one clipboard value in both directions.
	MaxWebRTCClipboardBytes = 64 * 1024
	// MaxWebRTCAudioDevice bounds the capture-device selector (per mode).
	MaxWebRTCAudioDevice = 15
	// MaxWebRTCWebcamDevice bounds the camera selector.
	MaxWebRTCWebcamDevice = 7
	// MaxWebRTCTilesFrameBytes bounds one region tile frame relayed to the
	// browser (the agent budgets its own payload below this).
	MaxWebRTCTilesFrameBytes = 400 * 1024
	// MaxCaptureDevicesFrameBytes bounds a relayed capture-device list (audio or video).
	MaxCaptureDevicesFrameBytes = 16 * 1024
	// MaxClipboardHistory is the bounded ring the agent keeps; the list frame
	// carries previews only, so its size stays a few KiB.
	MaxClipboardHistory = 20
	// MaxClipboardHistoryFrameBytes bounds the relayed history list frame.
	MaxClipboardHistoryFrameBytes = 16 * 1024
	// MaxClipboardSetsPerWindow throttles operator pastes. Ten in ten seconds
	// is far above human use and far below a write-amplification stream.
	MaxClipboardSetsPerWindow = 10
	ClipboardRateWindow       = 10 * time.Second
	// Chat messages are dialogs a human must dismiss: bound the size and the
	// rate so a session cannot become a pop-up flood.
	MaxWebRTCMessageBytes      = 1024
	MaxRemoteMessagesPerWindow = 5
	RemoteMessageRateWindow    = 10 * time.Second
	// MaxWebRTCKeysFrameBytes bounds one keystroke delta relayed to the
	// browser (the agent batches ~4 KiB; the envelope needs a little room).
	MaxWebRTCKeysFrameBytes       = 8 * 1024
	MaxKeysTogglesPerWindow       = 10
	webrtcMinBitrateKbps          = 500
	webrtcMaxBitrateKbps          = 8000
	webrtcMinFPS                  = 15
	webrtcMaxFPS                  = 30
	webrtcQualityChangesPerWindow = 6
	webrtcQualityRateWindow       = 10 * time.Second
	KeysToggleRateWindow          = 10 * time.Second
)

var errWebRTCDisabled = errors.New("WebRTC is disabled (set webrtc.enabled: true in config.yaml)")

// webrtcStartOptions is the media shape requested by the operator. The server
// validates it before it reaches the agent; dimensions are capped at 1080p.
type webrtcStartOptions struct {
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	FPS         int    `json:"fps"`
	BitrateKbps int    `json:"bitrate_kbps"`
	Encoder     string `json:"encoder"`
	// Display selects the captured monitor: 0 (default) is the whole virtual
	// desktop, N>=1 is monitor N in the agent's announced order. It travels in
	// the screen_webrtc_start task and can be changed live with a "display"
	// signal, so the console does not need to restart the session to switch.
	Display int `json:"display"`
	// Differential suppresses unchanged frames at the capture stage: ffmpeg's
	// mpdecimate drops frames that are near-identical to their predecessor, so a
	// static desktop costs one keyframe instead of a full frame rate. Changed
	// frames are never dropped (measured: 360/360 kept on moving content).
	Differential bool `json:"differential"`
	// Audio streams the target's microphone as Opus alongside the video. The
	// track is negotiated with the session; the flag controls capture.
	Audio bool `json:"audio"`
	// AudioMode is mic (default) or speaker (loopback); AudioDevice selects
	// among the devices of that mode.
	AudioMode   string `json:"audio_mode,omitempty"`
	AudioDevice int    `json:"audio_device,omitempty"`
	// AudioQuality is voice (24 kbps), standard (32 kbps, default) or high
	// (64 kbps, Opus audio mode).
	AudioQuality string `json:"audio_quality,omitempty"`
	// Region streams change-only 64 px tiles over the signaling socket instead
	// of H.264 video: bandwidth tracks the changed area and no media plane is
	// negotiated at all, so it needs neither ffmpeg nor a relay.
	Region bool `json:"region,omitempty"`
	// Source selects what the video track shows: screen (default) or webcam.
	// Camera mode is view-only: input injection targets a desktop, not a lens.
	Source string `json:"source,omitempty"`
	// WebcamDevice selects the camera among the platform's video devices.
	WebcamDevice int `json:"webcam_device,omitempty"`
}

// webrtcIceServer mirrors the browser RTCIceServer shape and Pion's
// webrtc.ICEServer JSON shape closely enough to pass it through.
type webrtcIceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// webrtcAgentStartData is the encrypted task payload. The token is single-use
// and is never returned to the browser.
type webrtcAgentStartData struct {
	SessionID  string             `json:"session_id"`
	Token      string             `json:"token"`
	AgentID    string             `json:"agent_id"`
	Path       string             `json:"path"`
	IceServers []webrtcIceServer  `json:"ice_servers"`
	Settings   webrtcStartOptions `json:"settings"`
}

type webrtcStartResponse struct {
	SessionID  string             `json:"session_id"`
	AgentID    string             `json:"agent_id"`
	IceServers []webrtcIceServer  `json:"ice_servers"`
	Settings   webrtcStartOptions `json:"settings"`
	ExpiresAt  time.Time          `json:"expires_at"`
}

type turnCredential struct {
	password string
	expires  time.Time
}

// webrtcSession is one live desktop. Conn pointers and pending frames are
// guarded by mu; writes use the per-side mutex because gorilla permits only
// one concurrent writer per connection.
type webrtcSession struct {
	hub        *webrtcHub
	ID         string
	AgentID    string
	OperatorID uint
	TenantID   uint
	Settings   webrtcStartOptions
	TokenHash  string
	TurnUser   string
	TurnPass   string
	CreatedAt  time.Time
	ExpiresAt  time.Time

	mu       sync.Mutex
	operator *websocket.Conn
	agent    *websocket.Conn
	pending  [][]byte
	ended    bool

	opWriteMu    sync.Mutex
	agentWriteMu sync.Mutex

	awaitTimer *time.Timer
	maxTimer   *time.Timer
	endOnce    sync.Once
}

func (s *webrtcSession) sendToOperator(v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return s.sendRawToOperator(raw)
}

func (s *webrtcSession) sendRawToOperator(raw []byte) bool {
	s.mu.Lock()
	conn := s.operator
	ended := s.ended
	s.mu.Unlock()
	if conn == nil || ended {
		return false
	}
	s.opWriteMu.Lock()
	defer s.opWriteMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
	return conn.WriteMessage(websocket.TextMessage, raw) == nil
}

// sendToAgent buffers signaling frames until the agent connects. The buffer
// is bounded; an operator that floods candidates before the agent shows up is
// disconnected rather than allowed to pin memory.
func (s *webrtcSession) sendRawToAgent(raw []byte) bool {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return false
	}
	if s.agent == nil {
		if len(s.pending) >= webrtcMaxPendingFrames {
			s.mu.Unlock()
			s.end("agent_signaling_buffer_full")
			return false
		}
		s.pending = append(s.pending, append([]byte(nil), raw...))
		s.mu.Unlock()
		return true
	}
	s.mu.Unlock()

	s.agentWriteMu.Lock()
	defer s.agentWriteMu.Unlock()
	s.mu.Lock()
	conn := s.agent
	ended := s.ended
	s.mu.Unlock()
	if conn == nil || ended {
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
	return conn.WriteMessage(websocket.TextMessage, raw) == nil
}

// attachOperator installs the operator socket and reports whether THIS attach
// succeeded. It deliberately does not report agent readiness: the caller used to
// treat the returned bool as "attached", so whenever the browser connected
// before the agent's signaling socket (the normal order — the operator dials as
// soon as it has the session, the agent attaches after a round trip) the
// operator socket was closed immediately and remote desktop never worked.
// Readiness is queried separately with agentAttached.
func (s *webrtcSession) attachOperator(conn *websocket.Conn) bool {
	s.mu.Lock()
	if s.operator != nil || s.ended {
		s.mu.Unlock()
		return false
	}
	s.operator = conn
	s.mu.Unlock()
	s.stopAwaitTimerIfReady()
	return true
}

// peersReady reports whether both sides of the signaling channel are present.
func (s *webrtcSession) peersReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.operator != nil && s.agent != nil
}

func (s *webrtcSession) stopAwaitTimerIfReady() {
	if s.peersReady() && s.awaitTimer != nil {
		s.awaitTimer.Stop()
	}
}

func (s *webrtcSession) attachAgent(conn *websocket.Conn) ([][]byte, bool) {
	// Hold agentWriteMu across installing the conn and flushing so no
	// concurrently relayed frame can overtake the buffered offer.
	s.agentWriteMu.Lock()
	defer s.agentWriteMu.Unlock()
	s.mu.Lock()
	if s.agent != nil || s.ended {
		s.mu.Unlock()
		return nil, false
	}
	s.agent = conn
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	for _, raw := range pending {
		_ = conn.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
		if err := conn.WriteMessage(websocket.TextMessage, raw); err != nil {
			return pending, false
		}
	}
	s.stopAwaitTimerIfReady()
	return pending, true
}

func (s *webrtcSession) agentAttached() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agent != nil
}

// end tears down both sockets exactly once and removes the session from the
// hub. It is safe to call from either read loop or a timer.
func (s *webrtcSession) end(reason string) {
	s.endOnce.Do(func() {
		s.mu.Lock()
		s.ended = true
		op := s.operator
		ag := s.agent
		s.operator = nil
		s.agent = nil
		s.pending = nil
		s.mu.Unlock()
		if s.awaitTimer != nil {
			s.awaitTimer.Stop()
		}
		if s.maxTimer != nil {
			s.maxTimer.Stop()
		}
		s.hub.remove(s)

		endMsg, _ := json.Marshal(gin.H{"type": "session_end", "reason": reason})
		if op != nil {
			s.opWriteMu.Lock()
			_ = op.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
			_ = op.WriteMessage(websocket.TextMessage, endMsg)
			s.opWriteMu.Unlock()
			_ = op.Close()
		}
		if ag != nil {
			s.agentWriteMu.Lock()
			_ = ag.SetWriteDeadline(time.Now().Add(OperatorWriteDeadline))
			_ = ag.WriteMessage(websocket.TextMessage, endMsg)
			s.agentWriteMu.Unlock()
			_ = ag.Close()
		}
		slog.Info("WebRTC session ended", "session_id", s.ID, "agent_id", s.AgentID, "reason", reason)
	})
}

type webrtcHub struct {
	cfg      *config.Config
	configMu *sync.RWMutex

	mu       sync.Mutex
	sessions map[string]*webrtcSession
	byAgent  map[string]*webrtcSession
	byToken  map[string]*webrtcSession
	turn     map[string]turnCredential

	turnMu       sync.Mutex
	turnServer   *turn.Server
	turnPublicIP string
	turnPort     string
}

func newWebRTCHub(cfg *config.Config) *webrtcHub {
	return newWebRTCHubWithLock(cfg, nil)
}

func newWebRTCHubWithLock(cfg *config.Config, configMu *sync.RWMutex) *webrtcHub {
	return &webrtcHub{
		cfg:      cfg,
		configMu: configMu,
		sessions: make(map[string]*webrtcSession),
		byAgent:  make(map[string]*webrtcSession),
		byToken:  make(map[string]*webrtcSession),
		turn:     make(map[string]turnCredential),
	}
}

type webrtcSettingsSnapshot struct {
	Enabled           bool
	TurnAddr          string
	PublicIP          string
	Realm             string
	RelayMinPort      int
	RelayMaxPort      int
	SessionTTLSeconds int
	MaxSessions       int
}

func (h *webrtcHub) webrtcConfig() (webrtcSettingsSnapshot, bool) {
	if h == nil || h.cfg == nil {
		return webrtcSettingsSnapshot{}, false
	}
	if h.configMu != nil {
		h.configMu.RLock()
		defer h.configMu.RUnlock()
	}
	w := h.cfg.WebRTC
	return webrtcSettingsSnapshot{
		Enabled:           w.Enabled,
		TurnAddr:          w.TurnAddr,
		PublicIP:          w.PublicIP,
		Realm:             w.Realm,
		RelayMinPort:      w.RelayMinPort,
		RelayMaxPort:      w.RelayMaxPort,
		SessionTTLSeconds: w.SessionTTLSeconds,
		MaxSessions:       w.MaxSessions,
	}, true
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (h *webrtcHub) createSession(agentID string, operatorID, tenantID uint, settings webrtcStartOptions, ttl time.Duration) (*webrtcSession, string, error) {
	sessionID, err := randomToken(16)
	if err != nil {
		return nil, "", err
	}
	token, err := randomToken(32)
	if err != nil {
		return nil, "", err
	}
	turnPass, err := randomToken(24)
	if err != nil {
		return nil, "", err
	}
	if ttl <= 0 {
		ttl = webrtcDefaultTTL
	}
	if ttl > webrtcMaxTTL {
		ttl = webrtcMaxTTL
	}
	now := time.Now()
	sess := &webrtcSession{
		hub:        h,
		ID:         sessionID,
		AgentID:    agentID,
		OperatorID: operatorID,
		TenantID:   tenantID,
		Settings:   settings,
		TokenHash:  hashToken(token),
		TurnUser:   "fc2_" + sessionID,
		TurnPass:   turnPass,
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}

	h.mu.Lock()
	if existing := h.byAgent[agentID]; existing != nil {
		h.mu.Unlock()
		return nil, "", fmt.Errorf("agent already has a live WebRTC session")
	}
	wcfg, _ := h.webrtcConfig()
	maxSessions := wcfg.MaxSessions
	if maxSessions <= 0 {
		maxSessions = 32
	}
	if len(h.sessions) >= maxSessions {
		h.mu.Unlock()
		return nil, "", fmt.Errorf("WebRTC session limit reached (%d)", maxSessions)
	}
	h.sessions[sessionID] = sess
	h.byAgent[agentID] = sess
	h.byToken[sess.TokenHash] = sess
	h.turn[sess.TurnUser] = turnCredential{password: turnPass, expires: sess.ExpiresAt.Add(webrtcTurnCredSlack)}
	// Assign the timers before publishing (unlocking) the session: a fast
	// operator/agent attach reads them without s.mu, so assigning after the
	// map insert would be a data race. A timer can fire while h.mu is still
	// held; end() only blocks on h.mu inside remove() until createSession
	// unlocks, which is safe.
	sess.awaitTimer = time.AfterFunc(webrtcAwaitAgent, func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("WebRTC await timer panicked", "session_id", sess.ID, "recover", r, "stack", string(debug.Stack()))
			}
		}()
		if !sess.peersReady() {
			sess.end("peer_timeout")
		}
	})
	sess.maxTimer = time.AfterFunc(ttl, func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("WebRTC expiry timer panicked", "session_id", sess.ID, "recover", r, "stack", string(debug.Stack()))
			}
		}()
		sess.end("session_expired")
	})
	h.mu.Unlock()
	return sess, token, nil
}

func (h *webrtcHub) remove(s *webrtcSession) {
	h.mu.Lock()
	if h.sessions[s.ID] == s {
		delete(h.sessions, s.ID)
	}
	if h.byAgent[s.AgentID] == s {
		delete(h.byAgent, s.AgentID)
	}
	if h.byToken[s.TokenHash] == s {
		delete(h.byToken, s.TokenHash)
	}
	delete(h.turn, s.TurnUser)
	h.mu.Unlock()
}

func (h *webrtcHub) byAgentSession(agentID string) *webrtcSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.byAgent[agentID]
}

func (h *webrtcHub) sessionForOperator(sessionID string, operatorID uint) (*webrtcSession, error) {
	h.mu.Lock()
	s := h.sessions[sessionID]
	h.mu.Unlock()
	if s == nil {
		return nil, errors.New("WebRTC session not found")
	}
	s.mu.Lock()
	ended := s.ended
	s.mu.Unlock()
	if ended {
		return nil, errors.New("WebRTC session not found")
	}
	if s.OperatorID != operatorID {
		return nil, errors.New("WebRTC session belongs to another operator")
	}
	if time.Now().After(s.ExpiresAt) {
		return nil, errors.New("WebRTC session expired")
	}
	return s, nil
}

// authenticateAgent consumes the one-shot token and returns the session. A
// failed agent-id match still consumes the token: the token is deliberately
// single-use and a mismatch is an attack signal, not a retry.
func (h *webrtcHub) authenticateAgent(sessionID, token, agentID string) (*webrtcSession, error) {
	hash := hashToken(token)
	h.mu.Lock()
	s := h.sessions[sessionID]
	if s == nil {
		h.mu.Unlock()
		return nil, errors.New("WebRTC session not found")
	}
	if time.Now().After(s.ExpiresAt) {
		h.mu.Unlock()
		return nil, errors.New("WebRTC session expired")
	}
	bound, ok := h.byToken[hash]
	if !ok || bound != s || s.TokenHash != hash {
		h.mu.Unlock()
		return nil, errors.New("invalid WebRTC signaling token")
	}
	delete(h.byToken, hash)
	h.mu.Unlock()

	s.mu.Lock()
	ended := s.ended
	s.mu.Unlock()
	if ended {
		return nil, errors.New("WebRTC session not found")
	}
	if agentID != "" && !strings.EqualFold(agentID, s.AgentID) {
		return nil, errors.New("WebRTC token is bound to a different agent")
	}
	return s, nil
}

// turnRealm returns the realm configured for the embedded TURN server, using
// the same fallback as ensureTURN. Keeping one helper prevents an empty YAML
// realm from making the auth key disagree with the realm Pion advertises.
func (h *webrtcHub) turnRealm() string {
	wcfg, ok := h.webrtcConfig()
	if !ok {
		return "zshell"
	}
	realm := strings.TrimSpace(wcfg.Realm)
	if realm == "" {
		return "zshell"
	}
	return realm
}

func (h *webrtcHub) authenticateTURN(username, realm string) ([]byte, bool) {
	effectiveRealm := h.turnRealm()
	if realm != "" && realm != effectiveRealm {
		return nil, false
	}
	now := time.Now()
	h.mu.Lock()
	cred, ok := h.turn[username]
	if ok && now.After(cred.expires) {
		delete(h.turn, username)
		ok = false
	}
	h.mu.Unlock()
	if !ok {
		return nil, false
	}
	return turn.GenerateAuthKey(username, effectiveRealm, cred.password), true
}

// ensureTURN starts the embedded TURN listener once. The listener is UDP-only
// in the first pass; an operator behind a UDP-blocking network can still use
// direct host candidates when both peers are reachable. Transient startup
// failures are not cached permanently so a subsequent attempt can succeed once
// the conflicting port or network interface settles.
func (h *webrtcHub) ensureTURN() error {
	wcfg, ok := h.webrtcConfig()
	if !ok || !wcfg.Enabled {
		return errWebRTCDisabled
	}
	h.turnMu.Lock()
	defer h.turnMu.Unlock()
	if h.turnServer != nil {
		return nil
	}
	addr := strings.TrimSpace(wcfg.TurnAddr)
	if addr == "" {
		addr = ":3478"
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("TURN listen %s: %w", addr, err)
	}
	publicIP := strings.TrimSpace(wcfg.PublicIP)
	if publicIP == "" {
		publicIP = detectLocalIPv4()
	}
	relayIP := net.ParseIP(publicIP)
	if relayIP == nil {
		_ = pc.Close()
		return fmt.Errorf("invalid webrtc.public_ip %q", publicIP)
	}
	port := "3478"
	if _, p, splitErr := net.SplitHostPort(addr); splitErr == nil && p != "" {
		port = p
	}
	realm := strings.TrimSpace(wcfg.Realm)
	if realm == "" {
		realm = "zshell"
	}
	minPort := wcfg.RelayMinPort
	maxPort := wcfg.RelayMaxPort
	if minPort <= 0 || maxPort <= 0 || minPort > maxPort {
		minPort, maxPort = 49152, 65535
	}
	factory := logging.NewDefaultLoggerFactory()
	factory.DefaultLogLevel = logging.LogLevelError
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm:         realm,
		LoggerFactory: factory,
		AuthHandler: func(username, turnRealm string, _ net.Addr) ([]byte, bool) {
			return h.authenticateTURN(username, turnRealm)
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: pc,
			RelayAddressGenerator: &turn.RelayAddressGeneratorPortRange{
				RelayAddress: relayIP,
				Address:      "0.0.0.0",
				MinPort:      uint16(minPort),
				MaxPort:      uint16(maxPort),
			},
		}},
	})
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("TURN server: %w", err)
	}
	h.turnServer = srv
	h.turnPublicIP = publicIP
	h.turnPort = port
	slog.Info("Embedded TURN server listening", "addr", addr, "public_ip", publicIP, "realm", realm)
	return nil
}

func (h *webrtcHub) turnURL(c *gin.Context) (string, error) {
	if err := h.ensureTURN(); err != nil {
		return "", err
	}
	h.turnMu.Lock()
	host := h.turnPublicIP
	port := h.turnPort
	h.turnMu.Unlock()
	// Prefer the host the operator actually used: a public hostname may be
	// fronted/proxied and need not equal the relay IP. public_ip remains the
	// fallback when the request has no usable host, and the same Host
	// validation as the one-liner generator applies (an injected value must not
	// reach the ICE server list).
	if reqHost, ok := sanitizeRequestHost(c.Request.Host); ok && reqHost != "" {
		if hostOnly, _, err := net.SplitHostPort(reqHost); err == nil && hostOnly != "" {
			host = hostOnly
		} else {
			host = strings.Trim(reqHost, "[]")
		}
	}
	if port == "" {
		port = "3478"
	}
	return "turn:" + net.JoinHostPort(host, port) + "?transport=udp", nil
}

func (h *webrtcHub) close() {
	h.mu.Lock()
	sessions := make([]*webrtcSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		sessions = append(sessions, s)
	}
	h.mu.Unlock()
	for _, s := range sessions {
		s.end("server_shutdown")
	}
	h.turnMu.Lock()
	srv := h.turnServer
	h.turnServer = nil
	h.turnMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

func detectLocalIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipnet.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return "127.0.0.1"
}

// ── HTTP + WebSocket handlers ───────────────────────────────────────────────

func (s *Server) webRTCHub() *webrtcHub {
	s.webrtcInitMu.Lock()
	defer s.webrtcInitMu.Unlock()
	if s.webrtc == nil {
		s.webrtc = newWebRTCHubWithLock(s.cfg, &s.configMu)
	}
	return s.webrtc
}

type webrtcStartRequest struct {
	Width        int    `json:"width"`
	Height       int    `json:"height"`
	FPS          int    `json:"fps"`
	BitrateKbps  int    `json:"bitrate_kbps"`
	Encoder      string `json:"encoder"`
	Display      int    `json:"display"`
	Differential bool   `json:"differential"`
	Audio        bool   `json:"audio"`
	AudioMode    string `json:"audio_mode"`
	AudioDevice  int    `json:"audio_device"`
	AudioQuality string `json:"audio_quality"`
	Region       bool   `json:"region"`
	Source       string `json:"source"`
	WebcamDevice int    `json:"webcam_device"`
}

func normalizeWebRTCStart(req webrtcStartRequest) (webrtcStartOptions, error) {
	opts := webrtcStartOptions{
		Width:        req.Width,
		Height:       req.Height,
		FPS:          req.FPS,
		BitrateKbps:  req.BitrateKbps,
		Encoder:      strings.ToLower(strings.TrimSpace(req.Encoder)),
		Display:      req.Display,
		Differential: req.Differential,
		Audio:        req.Audio,
		AudioMode:    strings.ToLower(strings.TrimSpace(req.AudioMode)),
		AudioDevice:  req.AudioDevice,
		AudioQuality: strings.ToLower(strings.TrimSpace(req.AudioQuality)),
		Region:       req.Region,
		Source:       strings.ToLower(strings.TrimSpace(req.Source)),
		WebcamDevice: req.WebcamDevice,
	}
	if opts.AudioMode != "" && opts.AudioMode != "mic" && opts.AudioMode != "speaker" {
		return opts, errors.New("audio_mode must be mic or speaker")
	}
	if opts.AudioDevice < 0 || opts.AudioDevice > MaxWebRTCAudioDevice {
		return opts, fmt.Errorf("audio_device must be 0-%d", MaxWebRTCAudioDevice)
	}
	if opts.AudioQuality == "" {
		opts.AudioQuality = "standard"
	}
	if opts.AudioQuality != "voice" && opts.AudioQuality != "standard" && opts.AudioQuality != "high" {
		return opts, errors.New("audio_quality must be voice, standard or high")
	}
	if opts.Source == "" {
		opts.Source = "screen"
	}
	if opts.Source != "screen" && opts.Source != "webcam" {
		return opts, errors.New("source must be screen or webcam")
	}
	if opts.WebcamDevice < 0 || opts.WebcamDevice > MaxWebRTCWebcamDevice {
		return opts, fmt.Errorf("webcam_device must be 0-%d", MaxWebRTCWebcamDevice)
	}
	if opts.Source == "webcam" && opts.Region {
		return opts, errors.New("region mode is available for screen capture only")
	}
	if opts.Display < 0 || opts.Display > MaxWebRTCDisplayIndex {
		return opts, fmt.Errorf("display must be 0 (all displays) to %d", MaxWebRTCDisplayIndex)
	}
	if opts.Width == 0 && opts.Height == 0 {
		opts.Width, opts.Height = 1280, 720
	}
	if opts.Width < 640 || opts.Width > 1920 || opts.Height < 360 || opts.Height > 1080 {
		return opts, fmt.Errorf("width must be 640-1920 and height 360-1080 (1080p maximum)")
	}
	if opts.Width%2 != 0 || opts.Height%2 != 0 {
		return opts, errors.New("width and height must be even")
	}
	if opts.FPS == 0 {
		opts.FPS = 30
	}
	if opts.FPS < webrtcMinFPS || opts.FPS > webrtcMaxFPS {
		return opts, errors.New("fps must be 15-30")
	}
	if opts.BitrateKbps == 0 {
		if opts.Width*opts.Height > 1280*720 {
			opts.BitrateKbps = 4500
		} else {
			opts.BitrateKbps = 2500
		}
	}
	if opts.BitrateKbps < webrtcMinBitrateKbps || opts.BitrateKbps > webrtcMaxBitrateKbps {
		return opts, errors.New("bitrate_kbps must be 500-8000")
	}
	switch opts.Encoder {
	case "", "auto", "libx264", "h264_nvenc", "h264_qsv", "h264_amf", "h264_videotoolbox":
	default:
		return opts, errors.New("unsupported encoder (use auto, libx264, h264_nvenc, h264_qsv, h264_amf or h264_videotoolbox)")
	}
	return opts, nil
}

func (s *Server) handleWebRTCStart(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	agent, ok := s.getAgentOrFail(c, id)
	if !ok {
		return
	}
	if agent.Status != "online" {
		respondError(c, http.StatusConflict, "agent is offline")
		return
	}
	if s.IsScreenMonitoring(id) {
		respondError(c, http.StatusConflict, "the still-image screen monitor is active; stop it before starting WebRTC")
		return
	}
	uid, ok := currentUserID(c)
	if !ok {
		respondError(c, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req webrtcStartRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			respondError(c, http.StatusBadRequest, "invalid WebRTC settings")
			return
		}
	}
	opts, err := normalizeWebRTCStart(req)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	hub := s.webRTCHub()
	wcfg, ok := hub.webrtcConfig()
	if !ok || !wcfg.Enabled {
		respondError(c, http.StatusServiceUnavailable, errWebRTCDisabled.Error())
		return
	}
	if existing := hub.byAgentSession(id); existing != nil {
		respondError(c, http.StatusConflict, "agent already has a live WebRTC session")
		return
	}
	// A session can be created in region mode and toggled to H.264 live, so
	// the media relay must be resolvable whichever way it starts. The tile
	// transport itself simply never uses the relay.
	turnURL, err := hub.turnURL(c)
	if err != nil {
		slog.Error("WebRTC TURN unavailable", "agent_id", id, "err", err)
		// No raw error text on the wire: the TURN failure carries the resolver error, which
		// names hosts and ports. sanitizeError keeps a class of message and the detail is
		// already logged above.
		respondError(c, http.StatusServiceUnavailable, sanitizeError(err, "WebRTC TURN relay"))
		return
	}
	ttl := time.Duration(wcfg.SessionTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = webrtcDefaultTTL
	}
	sess, token, err := hub.createSession(id, uid, agent.TenantID, opts, ttl)
	if err != nil {
		respondError(c, http.StatusConflict, err.Error())
		return
	}

	iceServers := []webrtcIceServer{{
		URLs:       []string{turnURL},
		Username:   sess.TurnUser,
		Credential: sess.TurnPass,
	}}
	data := webrtcAgentStartData{
		SessionID:  sess.ID,
		Token:      token,
		AgentID:    id,
		Path:       "/ws/rd/agent",
		IceServers: iceServers,
		Settings:   opts,
	}
	rawData, err := json.Marshal(data)
	if err != nil {
		sess.end("task_payload_failed")
		respondError(c, http.StatusInternalServerError, "failed to encode WebRTC task")
		return
	}
	task := s.issueAgentTask(c, id, TaskSpec{
		Type:           protocol.TaskTypeScreenWebRTCSt,
		Data:           string(rawData),
		IdempotencyKey: "webrtc:" + sess.ID,
	})
	if task == nil {
		sess.end("task_create_failed")
		return
	}
	if user, ok := c.Get("user"); ok {
		if username, ok := user.(string); ok && username != "" && task.CreatedBy == "" {
			s.persistTaskCreator(task, username)
		}
	}
	details := fmt.Sprintf("WebRTC session %s started (%dx%d@%d, %dkbps, encoder=%s)", sess.ID, opts.Width, opts.Height, opts.FPS, opts.BitrateKbps, opts.Encoder)
	s.LogAuditRecord(c, "webrtc_start", "agent", id, details, true, nil)
	s.broadcastTaskUpdate(id, *task)
	respond(c, webrtcStartResponse{
		SessionID:  sess.ID,
		AgentID:    id,
		IceServers: data.IceServers,
		Settings:   opts,
		ExpiresAt:  sess.ExpiresAt,
	})
}

func (s *Server) handleWebRTCStop(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	uid, ok := currentUserID(c)
	if !ok {
		respondError(c, http.StatusUnauthorized, "unauthorized")
		return
	}
	// The browser sends the session it is stopping so a delayed fallback stop
	// cannot tear down a newer session on the same agent.
	var req struct {
		SessionID string `json:"session_id"`
	}
	if c.Request.ContentLength > 0 {
		_ = c.ShouldBindJSON(&req) // optional; a malformed body means "current session"
	}
	hub := s.webRTCHub()
	sess := hub.byAgentSession(id)
	if sess == nil {
		respond(c, gin.H{"message": "no active WebRTC session"})
		return
	}
	if req.SessionID != "" && req.SessionID != sess.ID {
		respond(c, gin.H{"message": "the requested WebRTC session is no longer active"})
		return
	}
	if sess.OperatorID != uid {
		respondError(c, http.StatusForbidden, "WebRTC session belongs to another operator")
		return
	}
	sess.end("operator_stop")
	// The signaling socket is authoritative; the stop task is a fallback for
	// agents whose socket died between the request and the teardown.
	task := s.issueAgentTask(c, id, TaskSpec{Type: protocol.TaskTypeScreenWebRTCSp, Data: sess.ID})
	if task == nil {
		return // issueAgentTask already wrote the error response
	}
	s.LogAuditRecord(c, "webrtc_stop", "agent", id, "WebRTC session "+sess.ID+" stopped", true, nil)
	s.broadcastTaskUpdate(id, *task)
	respond(c, gin.H{"session_id": sess.ID})
}

type webrtcSignal struct {
	Type      string              `json:"type"`
	SDP       string              `json:"sdp,omitempty"`
	Candidate json.RawMessage     `json:"candidate,omitempty"`
	Event     *remoteInputRequest `json:"event,omitempty"`
	Reason    string              `json:"reason,omitempty"`
	// Action is the control-lease verb: take or release.
	Action string `json:"action,omitempty"`
	// Display is the monitor switch requested by the console (0 = all).
	Display *int `json:"display,omitempty"`
	// Clipboard payloads: text is the value, enabled toggles change streaming.
	Text    string `json:"text,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
	// Title is the optional dialog title for a chat message.
	Title string `json:"title,omitempty"`
	// Limit/Index address the bounded clipboard history.
	Limit *int `json:"limit,omitempty"`
	Index *int `json:"index,omitempty"`
	// Audio source selection: mode is mic|speaker, device is a 0-based index.
	Mode   string `json:"mode,omitempty"`
	Device *int   `json:"device,omitempty"`
	// Quality is the audio tier: voice|standard|high.
	Quality string `json:"quality,omitempty"`
	// BitrateKbps/FPS adjust the live video encoder without renegotiating.
	BitrateKbps int `json:"bitrate_kbps,omitempty"`
	FPS         int `json:"fps,omitempty"`
	// Keyword watch config (operator -> agent). Enabled toggles the watcher.
	Keywords      []string `json:"keywords,omitempty"`
	MinIntervalMs int      `json:"min_interval_ms,omitempty"`
	Clipboard     *bool    `json:"clipboard,omitempty"`
	WindowTitle   *bool    `json:"window_title,omitempty"`
}

func parseWebRTCSignal(raw []byte) (webrtcSignal, error) {
	var msg webrtcSignal
	if len(raw) > webrtcMaxSignalBytes {
		return msg, errors.New("signaling message too large")
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return msg, errors.New("invalid signaling JSON")
	}
	msg.Type = strings.ToLower(strings.TrimSpace(msg.Type))
	return msg, nil
}

// sanitizeClipboardPayload canonicalises operator clipboard text the same way
// the agent does (drop invalid UTF-8 and NUL bytes). Unlike a read, an
// oversized SET is refused rather than truncated: pasting half a script into a
// remote shell executes a command nobody wrote.
func sanitizeClipboardPayload(raw string) (string, error) {
	text := strings.ToValidUTF8(raw, "")
	text = strings.ReplaceAll(text, "\x00", "")
	if len(text) > MaxWebRTCClipboardBytes {
		return "", fmt.Errorf("clipboard text exceeds %d bytes", MaxWebRTCClipboardBytes)
	}
	return text, nil
}

// allowClipboardSet throttles operator pastes per (operator, agent): every one
// is a write into the target's clipboard and an audit record.
func (s *Server) allowClipboardSet(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":clipboard"
	return s.remoteInputLimiter.allow(key, MaxClipboardSetsPerWindow, ClipboardRateWindow, time.Now())
}

// sanitizeRemoteMessage bounds and cleans an operator chat message. The text is
// displayed on the target, never executed.
func sanitizeRemoteMessage(raw string) (string, error) {
	text := strings.ToValidUTF8(raw, "")
	text = strings.ReplaceAll(text, "\x00", "")
	text = strings.TrimSpace(text)
	if text == "" {
		return "", errors.New("message text is required")
	}
	if len(text) > MaxWebRTCMessageBytes {
		return "", fmt.Errorf("message text exceeds %d bytes", MaxWebRTCMessageBytes)
	}
	return text, nil
}

// allowRemoteMessage throttles chat dialogs per (operator, agent).
func (s *Server) allowRemoteMessage(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":message"
	return s.remoteInputLimiter.allow(key, MaxRemoteMessagesPerWindow, RemoteMessageRateWindow, time.Now())
}

// allowKeysToggle throttles keystroke-feed toggles per (operator, agent).
func (s *Server) allowKeysToggle(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":keys"
	return s.remoteInputLimiter.allow(key, MaxKeysTogglesPerWindow, KeysToggleRateWindow, time.Now())
}

// allowDifferentialToggle throttles differential-mode toggles: each one
// restarts the agent's capture pipeline, so a flood is a restart flood.
func (s *Server) allowDifferentialToggle(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":diff"
	return s.remoteInputLimiter.allow(key, MaxKeysTogglesPerWindow, KeysToggleRateWindow, time.Now())
}

// allowAudioToggle throttles live-audio switches: each one starts or stops a
// capture process on the target.
func (s *Server) allowAudioToggle(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":audio"
	return s.remoteInputLimiter.allow(key, MaxKeysTogglesPerWindow, KeysToggleRateWindow, time.Now())
}

// allowClipboardHistory throttles history reads: the history is sensitive and
// scrolling it is cheap, so 20 per 10 s is generous without being a bulk dump.
func (s *Server) allowClipboardHistory(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":cliph"
	return s.remoteInputLimiter.allow(key, 20, ClipboardRateWindow, time.Now())
}

// allowRegionToggle throttles region-mode switches: each one changes the
// capture pipeline on the target.
func (s *Server) allowRegionToggle(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":region"
	return s.remoteInputLimiter.allow(key, MaxKeysTogglesPerWindow, KeysToggleRateWindow, time.Now())
}

// allowAudioDevices throttles capture-device enumeration: each call spawns an
// ffmpeg/pactl probe on the target.
func (s *Server) allowAudioDevices(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":adev"
	return s.remoteInputLimiter.allow(key, 20, ClipboardRateWindow, time.Now())
}

// allowVideoDevices throttles camera enumeration (same cost profile as audio).
func (s *Server) allowVideoDevices(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":vdev"
	return s.remoteInputLimiter.allow(key, 20, ClipboardRateWindow, time.Now())
}

// allowDisplayList throttles monitor re-enumeration (nativeScreenRects walks OS APIs).
func (s *Server) allowDisplayList(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":dlist"
	return s.remoteInputLimiter.allow(key, 20, ClipboardRateWindow, time.Now())
}

func (s *Server) allowQualityChange(operatorID, agentID string) bool {
	key := operatorID + ":" + strings.ToLower(agentID) + ":quality"
	return s.remoteInputLimiter.allow(key, webrtcQualityChangesPerWindow, webrtcQualityRateWindow, time.Now())
}

func (s *Server) handleRDWebRTCSignal(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	uid, ok := currentUserID(c)
	if !ok {
		respondError(c, http.StatusUnauthorized, "unauthorized")
		return
	}
	sessionID := strings.TrimSpace(c.Query("session"))
	if sessionID == "" {
		respondError(c, http.StatusBadRequest, "session required")
		return
	}
	hub := s.webRTCHub()
	sess, err := hub.sessionForOperator(sessionID, uid)
	if err != nil {
		respondError(c, http.StatusNotFound, err.Error())
		return
	}
	if _, ok := s.getAgentOrFail(c, sess.AgentID); !ok {
		return
	}
	if origin := c.GetHeader("Origin"); origin != "" && !s.wsUpgrader.CheckOrigin(c.Request) {
		respondError(c, http.StatusForbidden, "origin not allowed")
		return
	}
	conn, err := s.wsUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		slog.Error("WebRTC operator upgrade failed", "err", err)
		return
	}
	if !sess.attachOperator(conn) {
		_ = conn.Close()
		return
	}
	agentReady := sess.agentAttached()
	if agentReady {
		sess.sendToOperator(gin.H{"type": "agent_ready", "session_id": sess.ID})
	} else {
		sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
	}
	// Tell the console who currently owns the beacon, so the badge is right on
	// the first frame instead of after the first rejected click.
	if holder, held := s.controlHolderFor(sess.AgentID); held {
		sess.sendToOperator(gin.H{
			"type":   "control",
			"holder": holder.Username,
			"you":    holder.OperatorID == uid,
			"since":  holder.Since.UTC(),
		})
	}
	s.LogAuditRecord(c, "webrtc_open", "agent", sess.AgentID, "WebRTC operator stream opened ("+sess.ID+")", true, nil)
	defer func() {
		sess.end("operator_closed")
		s.LogAuditRecord(c, "webrtc_close", "agent", sess.AgentID, "WebRTC operator stream closed ("+sess.ID+")", true, nil)
	}()

	conn.SetReadLimit(webrtcMaxSignalBytes)
	conn.SetReadDeadline(time.Now().Add(RemoteDesktopReadDeadline))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(RemoteDesktopReadDeadline))
	})
	pingDone := make(chan struct{})
	defer close(pingDone)
	ctxDone := s.shutdownDone()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("WebRTC operator ping panicked", "recover", r, "stack", string(debug.Stack()))
			}
		}()
		ticker := time.NewTicker(RemoteDesktopPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(RemoteDesktopWriteDeadline)); err != nil {
					_ = conn.Close()
					return
				}
			case <-pingDone:
				return
			case <-ctxDone:
				sess.end("server_shutdown")
				return
			}
		}
	}()

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(RemoteDesktopReadDeadline))
		msg, err := parseWebRTCSignal(raw)
		if err != nil {
			sess.sendToOperator(gin.H{"type": "error", "error": err.Error()})
			continue
		}
		switch msg.Type {
		case "offer":
			if strings.TrimSpace(msg.SDP) == "" || len(msg.SDP) > 256*1024 {
				sess.sendToOperator(gin.H{"type": "error", "error": "invalid offer"})
				continue
			}
			if !sess.agentAttached() {
				// Keep the browser informed while the task travels to the
				// agent; the offer stays buffered server-side.
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
			}
			if !sess.sendRawToAgent(raw) {
				return
			}
		case "ice":
			if len(msg.Candidate) == 0 || len(msg.Candidate) > 8192 {
				sess.sendToOperator(gin.H{"type": "error", "error": "invalid ICE candidate"})
				continue
			}
			if !sess.sendRawToAgent(raw) {
				return
			}
		case "input":
			if msg.Event == nil || !sess.agentAttached() {
				// Input before the agent's signaling socket is attached would
				// only sit in the pre-agent buffer; drop it instead.
				continue
			}
			event := *msg.Event
			if err := event.normalize(); err != nil {
				sess.sendToOperator(gin.H{"type": "input_rejected", "error": err.Error()})
				continue
			}
			// A camera view has no desktop to click: injecting would move the
			// mouse on a screen the operator cannot see. Release is always safe.
			if event.Type != "input_release" && sess.Settings.Source == "webcam" {
				sess.sendToOperator(gin.H{"type": "input_rejected", "error": "remote input is disabled in camera mode"})
				continue
			}
			if !s.allowRemoteInput(strconv.FormatUint(uint64(uid), 10), sess.AgentID, event.Type) {
				sess.sendToOperator(gin.H{"type": "input_rejected", "error": "input rate limit exceeded"})
				continue
			}
			// Exclusive control: only the lease holder may inject. The lease is
			// renewed by the event itself, so an operator who is actually
			// driving never loses it to the TTL. A previous holder may always
			// release its held keys/buttons after a take-over.
			if event.Type != "input_release" {
				if holder, granted := s.claimControl(sess.AgentID, uid, c.GetString("user"), false); !granted {
					sess.sendToOperator(gin.H{"type": "input_rejected", "error": controlConflictMessage(holder)})
					continue
				}
			}
			payload, err := json.Marshal(event)
			if err != nil {
				continue
			}
			forward, _ := json.Marshal(gin.H{"type": "input", "event": json.RawMessage(payload)})
			if !sess.sendRawToAgent(forward) {
				return
			}
		case "display":
			// Live monitor switch: validated here, forwarded unchanged to the
			// agent, which restarts its capture against the new region.
			if msg.Display == nil || *msg.Display < 0 || *msg.Display > MaxWebRTCDisplayIndex {
				sess.sendToOperator(gin.H{"type": "error", "error": "invalid display index"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			if !sess.sendRawToAgent(raw) {
				return
			}
		case "clipboard_get":
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			if !sess.sendRawToAgent(raw) {
				return
			}
		case "clipboard_set":
			text, err := sanitizeClipboardPayload(msg.Text)
			if err != nil {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": err.Error()})
				continue
			}
			// A paste is typing: it requires control as much as a keystroke does.
			if holder, granted := s.claimControl(sess.AgentID, uid, c.GetString("user"), false); !granted {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": controlConflictMessage(holder)})
				continue
			}
			if !s.allowClipboardSet(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": "clipboard rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "clipboard_set", "text": text})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			// Length only: the clipboard is exactly the kind of secret an audit
			// log must not copy into a second place.
			s.LogAuditRecord(c, "clipboard_sync", "agent", sess.AgentID,
				fmt.Sprintf("clipboard paste to target: %d bytes", len(text)), true, nil)
		case "clipboard_watch":
			if msg.Enabled == nil {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": "enabled is required"})
				continue
			}
			if !sess.sendRawToAgent(raw) {
				return
			}
		case "clipboard_history":
			// Bounded list request: previews only, newest first. The limit is
			// validated here so the agent never has to guess what the console
			// asked for.
			limit := MaxClipboardHistory
			if msg.Limit != nil {
				limit = *msg.Limit
			}
			if limit < 1 || limit > MaxClipboardHistory {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": "history limit must be 1-20"})
				continue
			}
			if !s.allowClipboardHistory(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": "clipboard history rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "clipboard_history", "limit": limit})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			s.LogAuditRecord(c, "clipboard_history", "agent", sess.AgentID,
				fmt.Sprintf("clipboard history read (limit %d)", limit), true, nil)
		case "clipboard_history_get":
			// One full remembered value, by newest-first index.
			if msg.Index == nil || *msg.Index < 0 || *msg.Index >= MaxClipboardHistory {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": "history index must be 0-19"})
				continue
			}
			if !s.allowClipboardHistory(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "clipboard_error", "reason": "clipboard history rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "clipboard_history_get", "index": *msg.Index})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
		case "message":
			text, err := sanitizeRemoteMessage(msg.Text)
			if err != nil {
				sess.sendToOperator(gin.H{"type": "message_status", "status": "failed", "reason": err.Error()})
				continue
			}
			if !s.allowRemoteMessage(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "message_status", "status": "failed", "reason": "message rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "message", "text": text, "title": msg.Title})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			s.LogAuditRecord(c, "remote_message", "agent", sess.AgentID,
				fmt.Sprintf("operator message to target: %d bytes", len(text)), true, nil)
		case "keyword_watch":
			// Configure keyword alerting. Forwarded verbatim as a bounded
			// signal; the agent normalizes terms/interval and reports the
			// enabled state back. Rate-limited like other watch toggles.
			if !s.allowDisplayList(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "keyword_watch", "enabled": false, "reason": "keyword watch rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{
				"type":            "keyword_watch",
				"keywords":        msg.Keywords,
				"min_interval_ms": msg.MinIntervalMs,
				"clipboard":       msg.Clipboard,
				"window_title":    msg.WindowTitle,
			})
			if marshalErr != nil || len(forward) > webrtcMaxSignalBytes {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			s.LogAuditRecord(c, "keyword_watch", "agent", sess.AgentID,
				fmt.Sprintf("keyword watch configured: %d terms", len(msg.Keywords)), true, nil)
		case "keys":
			if msg.Enabled == nil {
				sess.sendToOperator(gin.H{"type": "keys", "enabled": false, "reason": "enabled is required"})
				continue
			}
			if !s.allowKeysToggle(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "keys", "enabled": false, "reason": "keystroke feed rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "keys", "enabled": *msg.Enabled})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			state := "off"
			if *msg.Enabled {
				state = "on"
			}
			s.LogAuditRecord(c, "remote_keys", "agent", sess.AgentID, "live keystroke feed "+state, true, nil)
		case "quality":
			if msg.BitrateKbps < webrtcMinBitrateKbps || msg.BitrateKbps > webrtcMaxBitrateKbps ||
				msg.FPS < webrtcMinFPS || msg.FPS > webrtcMaxFPS {
				sess.sendToOperator(gin.H{"type": "quality_error", "reason": "bitrate_kbps must be 500-8000 and fps must be 15-30"})
				continue
			}
			if !s.allowQualityChange(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "quality_error", "reason": "quality change rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "quality_error", "reason": "agent is not attached"})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "quality", "bitrate_kbps": msg.BitrateKbps, "fps": msg.FPS})
			if marshalErr != nil || !sess.sendRawToAgent(forward) {
				return
			}
		case "differential":
			// Live switch of the change-only capture mode. It restarts the
			// agent's pipeline, so it is rate-limited like the key feed toggle.
			if msg.Enabled == nil {
				sess.sendToOperator(gin.H{"type": "differential", "enabled": false, "reason": "enabled is required"})
				continue
			}
			if !s.allowDifferentialToggle(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "differential", "enabled": false, "reason": "differential toggle rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "differential", "enabled": *msg.Enabled})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
		case "audio":
			// Live audio capture on the target. Same policy as the other
			// process-changing toggles: validated, rate-limited, forwarded.
			if msg.Enabled == nil {
				sess.sendToOperator(gin.H{"type": "audio", "enabled": false, "reason": "enabled is required"})
				continue
			}
			mode := strings.ToLower(strings.TrimSpace(msg.Mode))
			if mode != "" && mode != "mic" && mode != "speaker" {
				sess.sendToOperator(gin.H{"type": "audio", "enabled": false, "reason": "mode must be mic or speaker"})
				continue
			}
			if msg.Device != nil && (*msg.Device < 0 || *msg.Device > MaxWebRTCAudioDevice) {
				sess.sendToOperator(gin.H{"type": "audio", "enabled": false, "reason": "device must be 0-15"})
				continue
			}
			quality := strings.ToLower(strings.TrimSpace(msg.Quality))
			if quality != "" && quality != "voice" && quality != "standard" && quality != "high" {
				sess.sendToOperator(gin.H{"type": "audio", "enabled": false, "reason": "quality must be voice, standard or high"})
				continue
			}
			if !s.allowAudioToggle(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "audio", "enabled": false, "reason": "audio toggle rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forwardPayload := gin.H{"type": "audio", "enabled": *msg.Enabled}
			if mode != "" {
				forwardPayload["mode"] = mode
			}
			if msg.Device != nil {
				forwardPayload["device"] = *msg.Device
			}
			if quality != "" {
				forwardPayload["quality"] = quality
			}
			forward, marshalErr := json.Marshal(forwardPayload)
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			state := "off"
			if *msg.Enabled {
				state = "on"
			}
			s.LogAuditRecord(c, "remote_audio", "agent", sess.AgentID,
				fmt.Sprintf("live audio capture %s (mode=%s)", state, mode), true, nil)
		case "audio_devices":
			// Enumerate the target's capture devices so the console can offer
			// names instead of an index the operator has to guess.
			mode := strings.ToLower(strings.TrimSpace(msg.Mode))
			if mode != "" && mode != "mic" && mode != "speaker" {
				sess.sendToOperator(gin.H{"type": "audio_devices", "items": []any{}, "reason": "mode must be mic or speaker"})
				continue
			}
			if !s.allowAudioDevices(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "audio_devices", "items": []any{}, "reason": "audio device list rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forwardPayload := gin.H{"type": "audio_devices"}
			if mode != "" {
				forwardPayload["mode"] = mode
			}
			forward, marshalErr := json.Marshal(forwardPayload)
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			s.LogAuditRecord(c, "audio_devices", "agent", sess.AgentID,
				"capture device list requested (mode="+mode+")", true, nil)
		case "video_devices":
			// Camera list: the console needs names before it can pick a
			// webcam_device index that exists on the target.
			if !s.allowVideoDevices(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "video_devices", "items": []any{}, "reason": "camera list rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "video_devices"})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
			s.LogAuditRecord(c, "video_devices", "agent", sess.AgentID, "camera list requested", true, nil)
		case "display_list":
			// Monitor hotplug: ask the agent to re-enumerate displays. The reply
			// is a normal `state: displays` frame, already relayed to the operator.
			if !s.allowDisplayList(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "error", "error": "display list rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			if !sess.sendRawToAgent([]byte(`{"type":"display_list"}`)) {
				return
			}
			s.LogAuditRecord(c, "display_list", "agent", sess.AgentID, "display list requested", true, nil)
		case "region":
			// Live switch to change-only tiles (or back to H.264).
			if msg.Enabled == nil {
				sess.sendToOperator(gin.H{"type": "region", "enabled": false, "reason": "enabled is required"})
				continue
			}
			if !s.allowRegionToggle(strconv.FormatUint(uint64(uid), 10), sess.AgentID) {
				sess.sendToOperator(gin.H{"type": "region", "enabled": false, "reason": "region toggle rate limit exceeded"})
				continue
			}
			if !sess.agentAttached() {
				sess.sendToOperator(gin.H{"type": "waiting", "session_id": sess.ID})
				continue
			}
			forward, marshalErr := json.Marshal(gin.H{"type": "region", "enabled": *msg.Enabled})
			if marshalErr != nil {
				continue
			}
			if !sess.sendRawToAgent(forward) {
				return
			}
		case "control":
			switch strings.ToLower(strings.TrimSpace(msg.Action)) {
			case "take":
				prev, _ := s.controlHolderFor(sess.AgentID)
				holder, _ := s.claimControl(sess.AgentID, uid, c.GetString("user"), true)
				if prev.OperatorID != 0 && prev.OperatorID != uid {
					s.LogAuditRecord(c, "remote_control_take", "agent", sess.AgentID,
						fmt.Sprintf("%s took control from %s", holder.Username, prev.Username), true, nil)
				}
				sess.sendToOperator(gin.H{"type": "control", "holder": holder.Username, "you": true, "since": holder.Since.UTC()})
			case "release":
				s.releaseControl(sess.AgentID, uid)
				s.LogAuditRecord(c, "remote_control_release", "agent", sess.AgentID, "control released", true, nil)
				sess.sendToOperator(gin.H{"type": "control", "holder": "", "you": false})
			default:
				sess.sendToOperator(gin.H{"type": "error", "error": "control action must be take or release"})
			}
		case "stop":
			sess.end("operator_stop")
			return
		case "ping":
			sess.sendToOperator(gin.H{"type": "pong"})
		default:
			sess.sendToOperator(gin.H{"type": "error", "error": "unsupported signaling message"})
		}
	}
}

func (s *Server) handleRDWebRTCAgent(c *gin.Context) {
	sessionID := strings.TrimSpace(c.Query("session"))
	token := strings.TrimSpace(c.Query("token"))
	agentID := strings.TrimSpace(c.Query("agent"))
	if sessionID == "" || token == "" {
		respondError(c, http.StatusBadRequest, "session and token required")
		return
	}
	hub := s.webRTCHub()
	sess, err := hub.authenticateAgent(sessionID, token, agentID)
	if err != nil {
		respondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	if sess.agentAttached() {
		sess.end("duplicate_agent_socket")
		respondError(c, http.StatusConflict, "WebRTC session already has an agent")
		return
	}
	conn, err := s.wsUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		sess.end("agent_upgrade_failed")
		return
	}
	if _, ok := sess.attachAgent(conn); !ok {
		_ = conn.Close()
		sess.end("agent_attach_failed")
		return
	}
	sess.sendToOperator(gin.H{"type": "agent_ready", "session_id": sess.ID})
	s.LogAuditRecord(c, "webrtc_agent_connect", "agent", sess.AgentID, "WebRTC agent signaling connected ("+sess.ID+")", true, nil)
	defer sess.end("agent_closed")

	conn.SetReadLimit(webrtcMaxSignalBytes)
	conn.SetReadDeadline(time.Now().Add(RemoteDesktopReadDeadline))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(RemoteDesktopReadDeadline))
	})
	pingDone := make(chan struct{})
	defer close(pingDone)
	ctxDone := s.shutdownDone()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("WebRTC agent ping panicked", "recover", r, "stack", string(debug.Stack()))
			}
		}()
		ticker := time.NewTicker(RemoteDesktopPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(RemoteDesktopWriteDeadline)); err != nil {
					_ = conn.Close()
					return
				}
			case <-pingDone:
				return
			case <-ctxDone:
				sess.end("server_shutdown")
				return
			}
		}
	}()

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(RemoteDesktopReadDeadline))
		msg, err := parseWebRTCSignal(raw)
		if err != nil {
			continue
		}
		switch msg.Type {
		case "answer":
			if strings.TrimSpace(msg.SDP) == "" || len(msg.SDP) > 256*1024 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "ice":
			if len(msg.Candidate) == 0 || len(msg.Candidate) > 8192 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "state":
			// Agent state is advisory; forward the display/status text.
			sess.sendRawToOperator(raw)
		case "error", "input_error":
			// Forward the truncated frame, not the raw one: the cap used to be
			// applied to a value that was then discarded, so an agent could
			// relay an error reason up to the whole read limit. input_error is
			// an injection that did not land, NOT a session failure - the
			// console shows it without tearing the desktop down.
			if len(msg.Reason) > 512 {
				msg.Reason = truncateUTF8Bytes(msg.Reason, 512)
				clipped, marshalErr := json.Marshal(msg)
				if marshalErr != nil {
					continue
				}
				sess.sendRawToOperator(clipped)
				continue
			}
			sess.sendRawToOperator(raw)
		case "clipboard", "clipboard_error":
			// The agent caps clipboard text at MaxWebRTCClipboardBytes; anything
			// larger is not a clipboard frame and is dropped rather than relayed
			// to a browser.
			if len(raw) > MaxWebRTCClipboardBytes+2048 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "clipboard_history":
			// Previews only; a frame larger than the list bound is not a
			// history response and is dropped.
			if len(raw) > MaxClipboardHistoryFrameBytes {
				continue
			}
			sess.sendRawToOperator(raw)
		case "keyword_watch", "keyword_alert":
			// Watch config ack and keyword alerts. Both are tiny, bounded
			// advisory frames (a short preview, never full clipboard content).
			if len(raw) > 4096 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "message_status":
			// Chat delivery outcome (shown / failed). Advisory, bounded frame.
			if len(raw) > 4096 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "keys":
			// Live keystroke delta. The agent batches ~4 KiB; a larger frame is
			// not keystrokes and is dropped rather than relayed.
			if len(raw) > MaxWebRTCKeysFrameBytes {
				continue
			}
			sess.sendRawToOperator(raw)
		case "differential":
			// Confirmation of the change-only mode (advisory, tiny frame).
			if len(raw) > 512 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "audio":
			// Audio on/off confirmation and failure reason (advisory, bounded).
			if len(raw) > 1024 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "audio_devices":
			// Capture-device list (names + indices). Bounded: a host cannot
			// force a large frame through the operator socket.
			if len(raw) > MaxCaptureDevicesFrameBytes {
				continue
			}
			sess.sendRawToOperator(raw)
		case "video_devices":
			// Camera list: names + the indices webcam_device accepts, same bound.
			if len(raw) > MaxCaptureDevicesFrameBytes {
				continue
			}
			sess.sendRawToOperator(raw)
		case "quality":
			if len(raw) > 512 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "quality_error":
			if len(raw) > 1024 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "region":
			// Region-mode confirmation (advisory, tiny frame).
			if len(raw) > 512 {
				continue
			}
			sess.sendRawToOperator(raw)
		case "tiles":
			// Change-only tile frame. The agent budgets the payload; the relay
			// still refuses anything past the signaling limit so a compromised
			// agent cannot force a huge frame through the operator socket.
			if len(raw) > MaxWebRTCTilesFrameBytes {
				continue
			}
			sess.sendRawToOperator(raw)
		case "stop":
			sess.end("agent_stop")
			return
		}
	}
}

// truncateUTF8Bytes caps s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

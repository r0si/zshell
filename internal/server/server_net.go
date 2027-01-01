package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/pkg/protocol"
)

// udpFragments reassembles fragmented UDP beacons. Keys are the peer address
// plus the random per-message id, so a spoofed source can only fill its own
// key; the assembler's cardinality/byte caps bound the whole table. It is
// swept from runPeriodicCleanup so a stopped flood cannot pin entries forever.
var udpFragments = protocol.NewDatagramAssembler()

const maxUDPDatagramBytes = 65535

// ── Periodic sweeps, port utils, raw TCP/UDP transports ───────────────────

func (s *Server) runPeriodicCleanup() {
	s.cleanupOldData()
	udpFragments.GC()
	gcTransportMigrations()
	ticker := time.NewTicker(PeriodicCleanupInterval)
	fragTicker := time.NewTicker(protocol.ICMPFragTTL)
	defer ticker.Stop()
	defer fragTicker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-fragTicker.C:
			// 30 s TTL: sweep far more often than the 24 h general cleanup,
			// otherwise a stopped fragment flood pins its tables for a day.
			udpFragments.GC()
			gcTransportMigrations()
			s.sweepExpiredControlLeases()
		case <-ticker.C:
			s.cleanupOldData()
		}
	}
}

func (s *Server) periodicRPortFwdCleanup() {
	ticker := time.NewTicker(RPortFwdCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.cleanupStaleRPortFwd()
			s.cleanupStaleLPortFwd()
			s.cleanupStaleTun()
		}
	}
}

// cleanupStaleLPortFwd drops tunneled lportfwd connections whose agent no
// longer exists or is offline (LastSeen threshold, mirroring the rportfwd
// sweep — the old Status=="online" check lagged on flapping agents), plus
// legs idle past lportfwdConnIdleTimeout.
func (s *Server) cleanupStaleLPortFwd() {
	s.lportfwdMu.Lock()
	type leg struct {
		key        string
		agentID    string
		connID     uint64
		lastActive time.Time
	}
	legs := make([]leg, 0, len(s.lportfwdTargets))
	seenAgents := make(map[string]bool)
	for key, t := range s.lportfwdTargets {
		legs = append(legs, leg{key: key, agentID: t.agentID, connID: connIDFromKey(key), lastActive: t.lastActive})
		seenAgents[t.agentID] = true
	}
	// Include agents that only declared targets (no active leg). Otherwise a
	// declaration whose agent went offline and never reopened a tunnel would
	// linger forever and be inherited by a replacement using the same id.
	for agentID := range s.lportfwdDeclared {
		seenAgents[agentID] = true
	}
	s.lportfwdMu.Unlock()
	if len(seenAgents) == 0 {
		return
	}
	agentIDs := make([]string, 0, len(seenAgents))
	for id := range seenAgents {
		agentIDs = append(agentIDs, id)
	}
	var agents []db.Implant
	if err := s.db.Where("id IN ?", agentIDs).Limit(len(agentIDs)).Find(&agents).Error; err != nil {
		slog.Error("Failed to batch-load agents for lportfwd cleanup", "error", err)
		return
	}
	byID := make(map[string]db.Implant, len(agents))
	for _, a := range agents {
		byID[a.ID] = a
	}
	now := time.Now()
	threshold := s.offlineThreshold() * 2
	for _, l := range legs {
		a, ok := byID[l.agentID]
		if !ok || now.Sub(a.LastSeen) > threshold {
			s.lportfwdClose(l.agentID, l.connID)
			continue
		}
		if !l.lastActive.IsZero() && now.Sub(l.lastActive) > lportfwdConnIdleTimeout {
			slog.Info("lportfwd: reaping idle leg", "agent_id", l.agentID, "conn", l.connID)
			s.lportfwdClose(l.agentID, l.connID)
		}
	}
	// Drop stale declarations under the same threshold. A declaration is an
	// operator-granted allowlist; a replacement agent reusing the id must not
	// inherit it — it has to re-declare through a fresh lportfwd_start.
	for agentID := range seenAgents {
		a, ok := byID[agentID]
		if !ok || now.Sub(a.LastSeen) > threshold {
			s.clearLPortFwdDecl(agentID)
		}
	}
}

func itoa(i int) string {
	return strconv.Itoa(i)
}

// isPortAvailable checks whether the given host:port can be listened on.
func isPortAvailable(host string, port int) bool {
	addr := host + ":" + itoa(port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// isWildcardHost reports whether host binds every local interface: an empty
// host, IPv4 0.0.0.0 or IPv6 :: (with or without brackets).
func isWildcardHost(host string) bool {
	switch strings.TrimSpace(strings.ToLower(host)) {
	case "", "0.0.0.0", "::", "[::]":
		return true
	}
	return false
}

// isLoopbackAlias reports whether host is the IPv4 loopback in either its
// name or dotted-quad spelling. ::1 is deliberately not an alias of
// 127.0.0.1: the two bind different address families and can coexist on the
// same port.
func isLoopbackAlias(host string) bool {
	switch strings.TrimSpace(strings.ToLower(host)) {
	case "localhost", "127.0.0.1":
		return true
	}
	return false
}

// listenerOverlapsMainAddr reports whether a listener bound to host:port would
// collide with the main server bind mainHost:mainPort. Wildcards cover every
// interface on their port, and "localhost" aliases 127.0.0.1. Two different
// concrete addresses on the same port are allowed to coexist.
func listenerOverlapsMainAddr(host string, port int, mainHost string, mainPort int) bool {
	if port != mainPort {
		return false
	}
	h := strings.TrimSpace(strings.ToLower(host))
	mh := strings.TrimSpace(strings.ToLower(mainHost))
	if isWildcardHost(h) || isWildcardHost(mh) {
		return true
	}
	if isLoopbackAlias(h) && isLoopbackAlias(mh) {
		return true
	}
	return h == mh
}

// startTCPListener starts a raw TCP transport listener for agents using Protocol=tcp.
// Uses length-prefixed JSON (4-byte BE len + JSON) for BeaconRequest / BeaconResponse.
func (s *Server) startTCPListener() {
	s.configMu.RLock()
	addr := s.cfg.Server.TCPAddr
	s.configMu.RUnlock()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Error("Failed to start TCP listener", "addr", addr, "err", err)
		return
	}
	s.transportMu.Lock()
	if s.transportsClosed {
		s.transportMu.Unlock()
		_ = ln.Close()
		return
	}
	s.tcpLn = ln
	s.transportMu.Unlock()
	slog.Info("TCP transport layer listening", "addr", addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.ctx.Done():
				return
			default:
				// Logged from the captured address: the socket is bound to
				// it for its whole life, and the settings page can rewrite
				// cfg.Server.TCPAddr concurrently (server.tcp is static in
				// the reload contract, so the running listener keeps the
				// old one).
				slog.Error("TCP accept error", "addr", addr, "err", err)
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					backoff := time.NewTimer(50 * time.Millisecond)
					select {
					case <-s.ctx.Done():
						backoff.Stop()
						return
					case <-backoff.C:
					}
					continue
				}
				return
			}
		}
		s.wg.Add(1)
		go s.handleTCPConnection(conn)
	}
}

func (s *Server) handleTCPConnection(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	slog.Info("TCP agent connected", "remote", conn.RemoteAddr().String())

	for {
		conn.SetReadDeadline(time.Now().Add(TCPReadDeadline))
		if err := conn.SetWriteDeadline(time.Now().Add(TCPWriteDeadline)); err != nil {
			slog.Error("TCP set write deadline error", "remote", conn.RemoteAddr().String(), "error", err)
		}

		frame, err := protocol.ReadFrame(conn, TCPMaxMessageSize)
		if err != nil {
			return
		}

		env, req, kind := s.decodeBeaconEnvelope(frame)
		if kind == frameRejected {
			// Length-prefixed resync instead of a bare close: the agent
			// fast-forwards and re-handshakes on the same connection.
			if body, ok := s.resyncResponseFor(env); ok {
				syncBytes := s.applyMalleableWrapping(body, "")
				if err := protocol.WriteFrame(conn, syncBytes, TCPMaxMessageSize); err != nil {
					return
				}
			}
			continue
		}

		var respBytes []byte
		if kind == frameEncrypted {
			resp := s.processBeacon(req, "")
			if s.sessionManager.NeedsRekey(req.UUID, BeaconSessionRekeyMessages) {
				resp.Rekey = true
			}
			var ok bool
			// Wrap the response in the same transport envelope as HTTP so the
			// agent-side ECDH handshake/decryption logic works over TCP too.
			respBytes, ok = s.buildBeaconResponse(req.UUID, env.Seq, resp)
			if !ok {
				return
			}
		} else {
			var ok bool
			respBytes, ok = s.processAuthFrame(env, kind)
			if !ok {
				return
			}
		}

		// Apply the same malleable prepend/append cover used by the HTTP
		// transport so raw TCP links are not distinguishable by an un-wrapped
		// JSON envelope on the wire (I2). The agent strips these bytes on read.
		respBytes = s.applyMalleableWrapping(respBytes, "")
		s.jitterBeaconResponse()
		if err := protocol.WriteFrame(conn, respBytes, TCPMaxMessageSize); err != nil {
			return
		}
	}
}

// startUDPListener starts a connectionless UDP datagram transport for agents
// using Protocol=udp. Each beacon is one or more datagrams carrying the same
// raw v2 envelope as TCP; the server answers with datagrams in kind. Bodies
// above protocol.DatagramFragMaxPayload use the transport-neutral FC2I framing
// shared with ICMP, so large results no longer need a connection-oriented
// transport. Partial streams stay in a capped, TTL-swept assembler.
func (s *Server) startUDPListener() {
	s.configMu.RLock()
	udpAddr := s.cfg.Server.UDPAddr
	s.configMu.RUnlock()
	pc, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		slog.Error("Failed to start UDP listener", "addr", udpAddr, "err", err)
		return
	}
	s.transportMu.Lock()
	if s.transportsClosed {
		s.transportMu.Unlock()
		_ = pc.Close()
		return
	}
	s.udpConn = pc
	s.transportMu.Unlock()
	slog.Info("UDP transport layer listening", "addr", udpAddr)

	buf := make([]byte, maxUDPDatagramBytes)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer pc.Close()
		for {
			_ = pc.SetReadDeadline(time.Now().Add(1 * time.Second))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				select {
				case <-s.ctx.Done():
					return
				default:
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				slog.Error("UDP read error", "err", err)
				return
			}
			if n == 0 {
				continue
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			resp := s.handleUDPBeacon(data, addr)
			if len(resp) == 0 {
				continue
			}
			// A reply that exceeds one datagram is fragmented with the same
			// FC2I framing; the agent reassembles before parsing the envelope.
			if err := writeDatagramResponse(pc, resp, addr); err != nil {
				slog.Error("UDP response write failed", "remote", addr.String(), "error", err)
			}
		}
	}()
}

// writeDatagramResponse fragments and writes one complete response. An
// unassemblable body is an error, not a silent success with zero datagrams.
func writeDatagramResponse(pc net.PacketConn, response []byte, addr net.Addr) error {
	frags := protocol.DatagramFragSplit(response)
	if len(frags) == 0 {
		return fmt.Errorf("response of %d bytes exceeds datagram assembly limit", len(response))
	}
	for _, frag := range frags {
		if _, err := pc.WriteTo(frag, addr); err != nil {
			return err
		}
	}
	return nil
}

// handleUDPBeacon processes one UDP beacon datagram and returns the response
// datagram bytes (or nil to send nothing). It reuses the shared raw-listener
// beacon core so UDP behaves identically to TCP/ICMP at the envelope level.
func (s *Server) handleUDPBeacon(data []byte, addr net.Addr) []byte {
	// A body larger than one datagram arrives as FC2I parts. Reassemble per
	// (peer, random msg id) before the envelope parser sees it; a partial reply
	// is normal (wait for the remaining fragments) and never yields a response.
	if !protocol.DatagramMaybePlain(data) {
		msgID, total, index, payload, ok := protocol.DatagramFragParse(data)
		if !ok {
			return nil
		}
		key := addr.String() + "/" + strconv.FormatUint(uint64(msgID), 10)
		full, err := udpFragments.Add(key, total, index, payload)
		if err != nil || full == nil {
			return nil
		}
		data = full
	}
	resp := s.handleListenerBeacon("udp", "", data, SocksLowMTUFrameSize, SocksLowMTUBudget)
	if len(resp) == 0 {
		return nil
	}
	// Mirror the TCP transport's optional malleable cover (a no-op unless a
	// malleable profile with prepend/append is configured).
	s.jitterBeaconResponse()
	return s.applyMalleableWrapping(resp, "")
}

type udpPacketCloser struct {
	pc net.PacketConn
}

func (u *udpPacketCloser) Close() error {
	if u == nil || u.pc == nil {
		return nil
	}
	return u.pc.Close()
}

func (s *Server) startExtraUDPListener(key string) error {
	addr := strings.TrimPrefix(key, "udp://")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	closer := &udpPacketCloser{pc: pc}
	if err := s.commitExtraListener(key, closer); err != nil {
		return err
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			_ = pc.Close()
			s.removeExtraListenerIfMatch(key, closer)
		}()
		buf := make([]byte, maxUDPDatagramBytes)
		for {
			if s.ctx != nil {
				select {
				case <-s.ctx.Done():
					return
				default:
				}
			}
			n, raddr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			if n == 0 {
				continue
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			resp := s.handleUDPBeacon(data, raddr)
			if len(resp) == 0 {
				continue
			}
			if err := writeDatagramResponse(pc, resp, raddr); err != nil {
				slog.Error("Extra UDP listener response write failed", "remote", raddr.String(), "error", err)
			}
		}
	}()
	slog.Info("Extra UDP listener started", "addr", addr, "key", key)
	return nil
}

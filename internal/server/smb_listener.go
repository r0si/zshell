package server

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/r0si/zshell/pkg/protocol"
)

// newSMBListener is a package-level var so Windows can override via init()
var newSMBListener = defaultSMBListen

func defaultSMBListen(addr string) (net.Listener, error) {
	dir := filepath.Dir(addr)
	if dir != "." {
		_ = os.MkdirAll(dir, 0700) // net.Listen below is the real gate
	}
	os.Remove(addr)
	return net.Listen("unix", addr)
}

func (s *Server) startSMBListener() {
	s.configMu.RLock()
	listenAddr := s.cfg.Server.SMBPipe
	s.configMu.RUnlock()
	if listenAddr == "" {
		slog.Warn("SMB listener: no pipe/addr configured")
		return
	}

	ln, err := newSMBListener(listenAddr)
	if err != nil {
		slog.Error("Failed to start SMB listener", "addr", listenAddr, "err", err)
		return
	}
	s.transportMu.Lock()
	if s.transportsClosed {
		s.transportMu.Unlock()
		_ = ln.Close()
		return
	}
	s.smbLn = ln
	s.transportMu.Unlock()
	slog.Info("SMB transport layer listening", "addr", listenAddr)

	s.wg.Add(1)
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || (s.ctx != nil && s.ctx.Err() != nil) {
				return
			}
			slog.Error("SMB accept error", "addr", listenAddr, "err", err)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				backoff := time.NewTimer(100 * time.Millisecond)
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
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleSMBConnection(c)
		}(conn)
	}
}

func (s *Server) handleSMBConnection(conn net.Conn) {
	defer conn.Close()
	slog.Info("SMB agent connected", "remote", conn.RemoteAddr().String())

	for {
		frame, err := protocol.ReadFrame(conn, protocol.MaxBeaconFrameSize)
		if err != nil {
			return
		}

		env, req, kind := s.decodeBeaconEnvelope(frame)
		if kind == frameRejected {
			// Length-prefixed resync instead of a bare close, mirroring TCP.
			if body, ok := s.resyncResponseFor(env); ok {
				syncBytes := s.applyMalleableWrapping(body, "")
				if err := protocol.WriteFrame(conn, syncBytes, protocol.MaxBeaconFrameSize); err != nil {
					return
				}
			} else {
				// Any unauthenticated failure (bad JSON, bad MAC with a live
				// session, stale timestamp) ends the connection like a failed
				// auth frame. Keeping it open for one failure shape turns the
				// listener into an oracle. The peer cannot read logs, so this
				// is Debug-only instead of an Error line per probe.
				slog.Debug("SMB beacon envelope rejected without resync", "remote", conn.RemoteAddr().String())
				return
			}
			continue
		}

		var respBytes []byte
		if kind == frameEncrypted {
			resp := s.processBeacon(req, "")
			if s.sessionManager != nil && s.sessionManager.NeedsRekey(req.UUID, BeaconSessionRekeyMessages) {
				resp.Rekey = true
			}
			var ok bool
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
		respBytes = s.applyMalleableWrapping(respBytes, "")
		s.jitterBeaconResponse()
		if err := protocol.WriteFrame(conn, respBytes, protocol.MaxBeaconFrameSize); err != nil {
			return
		}
	}
}

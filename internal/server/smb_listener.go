package server

import (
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

func (s *Server) startSMBListener() { // config-lock: boot listener start, no reload can overlap yet
	listenAddr := s.cfg.Server.SMBPipe
	if listenAddr == "" {
		slog.Warn("SMB listener: no pipe/addr configured")
		return
	}

	ln, err := newSMBListener(listenAddr)
	if err != nil {
		slog.Error("Failed to start SMB listener", "addr", listenAddr, "err", err)
		return
	}
	s.smbLn = ln
	slog.Info("SMB transport layer listening", "addr", listenAddr)

	s.wg.Add(1)
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			slog.Error("SMB accept error", "addr", listenAddr, "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.handleSMBConnection(conn)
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

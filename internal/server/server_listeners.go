package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/r0si/zshell/internal/db"
)

// listenerReadinessFailure is additive detail for checks.listener_failures.
// The existing checks.listeners value remains a count for existing monitors.
type listenerReadinessFailure struct {
	ListenerID uint   `json:"listener_id"`
	Name       string `json:"name"`
	Scheme     string `json:"scheme"`
	Address    string `json:"address,omitempty"`
	Reason     string `json:"reason"`
}

type listenerRuntimeSnapshot struct {
	available bool
	running   map[string]bool
}

// listenerRuntimeSnapshot reports what this process actually owns. A nil map
// is distinguishable from an empty registry: the former cannot confirm any
// configured listener, while the latter is normal for a console-only server.
func (s *Server) listenerRuntimeSnapshot() listenerRuntimeSnapshot {
	s.extraListenersMu.Lock()
	if s.extraListeners == nil {
		s.extraListenersMu.Unlock()
		return listenerRuntimeSnapshot{running: make(map[string]bool)}
	}
	handles := make(map[string]io.Closer, len(s.extraListeners))
	for key, handle := range s.extraListeners {
		handles[key] = handle
	}
	s.extraListenersMu.Unlock()

	snapshot := listenerRuntimeSnapshot{
		available: true,
		running:   make(map[string]bool, len(handles)),
	}
	for key, handle := range handles {
		if handle == nil {
			// A nil entry is the startup reservation, not a serving socket.
			continue
		}
		if live, ok := handle.(interface{ IsRunning() bool }); ok {
			snapshot.running[key] = live.IsRunning()
		} else {
			// net.Listener and http.Server do not expose a common liveness
			// method. Their registry entries are removed when serving stops.
			snapshot.running[key] = true
		}
	}
	return snapshot
}

// listenerServedByMain recognises the seeded/default HTTP listener. Startup
// deliberately does not put it in extraListeners because the main HTTP server
// already serves that address; handling /ready proves that server is serving.
func (s *Server) listenerServedByMain(l *db.Listener) bool {
	if s == nil || s.cfg == nil {
		return false
	}
	scheme := l.Scheme
	if scheme == "" {
		scheme = l.Type
	}
	s.configMu.RLock()
	mainScheme := "http"
	if s.cfg.Server.TLSEnabled {
		mainScheme = "https"
	}
	mainHost, mainPort := s.cfg.Server.Host, s.cfg.Server.Port
	s.configMu.RUnlock()
	return scheme == mainScheme && listenerOverlapsMainAddr(l.Host, l.Port, mainHost, mainPort)
}

func listenerReadinessAddress(l *db.Listener) string {
	scheme := l.Scheme
	if scheme == "" {
		scheme = l.Type
	}
	switch scheme {
	case "dns":
		if l.DNSDomain != "" {
			return l.DNSDomain
		}
		return l.Host
	case "icmp":
		if l.ICMPAddr != "" {
			return l.ICMPAddr
		}
		return l.Host
	default:
		return net.JoinHostPort(l.Host, itoa(l.Port))
	}
}

// listenerReadinessFailures combines persisted error state with the live
// registry. Disabled listeners are intentionally ignored: a stopped, disabled
// profile is normal configuration, not a failed C2 transport.
func (s *Server) listenerReadinessFailures(listeners []db.Listener) []listenerReadinessFailure {
	failures := make([]listenerReadinessFailure, 0)
	if len(listeners) == 0 {
		return failures
	}
	runtime := s.listenerRuntimeSnapshot()
	health := make(map[uint]listenerHealth)
	for _, h := range lhTracker.snapshot() {
		health[h.ListenerID] = h
	}
	for i := range listeners {
		l := &listeners[i]
		if !l.Enabled {
			continue
		}
		var reasons []string
		// Confirm against this process, not against the persisted row:
		// status="error" is written when a bind or probe failed, and used to
		// survive restarts (the startup restore path now clears it). A row
		// that says "error" while the socket is actually serving must neither
		// fail /ready nor keep lying, so the stale value is corrected here.
		servedByMain := s.listenerServedByMain(l)
		running := false
		if servedByMain {
			running = true
		} else {
			key := listenerKey(l)
			live, exists := runtime.running[key]
			switch {
			case !runtime.available:
				reasons = append(reasons, "listener registry is unavailable; configured listener cannot be confirmed running")
			case !exists:
				reasons = append(reasons, "configured listener is enabled but not running in this process")
			case !live:
				reasons = append(reasons, "listener runtime reports stopped")
			default:
				running = true
			}
		}
		if running {
			if l.Status == "error" {
				if uerr := s.db.Model(&db.Listener{}).Where("id = ? AND status = ?", l.ID, "error").
					Update("status", "running").Error; uerr != nil {
					slog.Error("Readiness: failed to clear stale listener error status", "listener_id", l.ID, "err", uerr)
				}
			}
			continue
		}
		if l.Status == "error" {
			reasons = append(reasons, "database status is error")
			if h, ok := health[l.ID]; ok && h.Error != "" {
				reasons = append(reasons, "listener health: "+h.Error)
			}
		}
		if len(reasons) == 0 {
			continue
		}
		name := l.Name
		scheme := l.Scheme
		if scheme == "" {
			scheme = l.Type
		}
		if name == "" {
			name = listenerReadinessAddress(l)
		}
		failures = append(failures, listenerReadinessFailure{
			ListenerID: l.ID,
			Name:       name,
			Scheme:     scheme,
			Address:    listenerReadinessAddress(l),
			Reason:     strings.Join(reasons, "; "),
		})
	}
	return failures
}

// ── DB-backed extra listeners (http/tcp/tls/dns/icmp/ssh/h2c/quic/udp) ─────

// startExtraListenersFromDB starts extra listeners for all enabled listeners
// stored in the database. Called at server startup.
func (s *Server) startExtraListenersFromDB() {
	var listeners []db.Listener
	// Load all enabled listeners (DNS/ICMP are loaded from DB too now)
	if err := s.db.Find(&listeners, "enabled = ?", true).Error; err != nil {
		slog.Error("Failed to load listeners from DB", "err", err)
		return
	}
	for _, l := range listeners {
		scheme := l.Scheme
		if scheme == "" {
			scheme = l.Type
		}
		key := listenerKey(&l)

		// For HTTP/TCP, skip listeners that would collide with the main bind.
		// The comparison is wildcard/loopback aware: the seeded default
		// listener for a server bound to 0.0.0.0:8000 is stored as
		// 127.0.0.1:8000, and binding that row as an "extra" listener wins the
		// port race and then fails the main bind with "address already in use".
		if scheme == "http" || scheme == "https" || scheme == "tcp" || scheme == "tls" {
			addr := l.Host + ":" + itoa(l.Port)
			s.configMu.RLock()
			mainHost, mainPort := s.cfg.Server.Host, s.cfg.Server.Port
			s.configMu.RUnlock()
			if listenerOverlapsMainAddr(l.Host, l.Port, mainHost, mainPort) {
				slog.Debug("Skipping extra listener — matches main server address", "key", key, "addr", addr)
				continue
			}
			// Check port availability
			if !isPortAvailable(l.Host, l.Port) {
				slog.Warn("Port not available for extra listener, skipping", "key", key, "addr", addr)
				continue
			}
		}

		slog.Info("Restoring extra listener from DB", "key", key, "scheme", scheme)
		if err := s.startExtraListener(&l, key, scheme); err != nil {
			slog.Error("Failed to start extra listener from DB", "key", key, "err", err)
			// Write the failure back immediately so the row does not claim
			// "running" until the health loop flips it minutes later.
			if uerr := s.db.Model(&db.Listener{}).Where("id = ?", l.ID).
				Updates(map[string]interface{}{"status": "error"}).Error; uerr != nil {
				slog.Error("Failed to persist listener error status", "listener_id", l.ID, "err", uerr)
			}
			continue
		}
		// The bind succeeded, so the row is running now. Without this write a
		// listener that failed once kept status="error" across every restart
		// (only failures were persisted here), which made /ready report the
		// listener as broken even though the socket was serving traffic.
		if l.Status != "running" {
			if uerr := s.db.Model(&db.Listener{}).Where("id = ?", l.ID).
				Update("status", "running").Error; uerr != nil {
				slog.Error("Failed to persist listener running status", "listener_id", l.ID, "err", uerr)
			}
		}
	}
}

// frameBudgetForTransport maps a listener transport to its tunnel frame
// budget. Datagram transports (udp/icmp/dns) get small frames + a capped
// total so one beacon's tunnel payload fits the link; stream transports
// return zeros (64KB uncapped frames).
func frameBudgetForTransport(transport string) (frameSize, budget int) {
	switch transport {
	case "udp", "icmp", "dns":
		return SocksLowMTUFrameSize, SocksLowMTUBudget
	default:
		return 0, 0
	}
}

// makeBeaconHandler creates a closure that wraps processBeacon for listener callbacks.
// It enforces the same beacon_key auth and ECDH envelope semantics as the HTTP
// beacon handler, so no listener transport (DNS, ICMP, gRPC, TCP) can bypass
// authentication or downgrade to plaintext when ECDH is forced.
func (s *Server) makeBeaconHandler(transport string) func(string, []byte) []byte {
	frameSize, budget := frameBudgetForTransport(transport)
	return func(agentID string, reqJSON []byte) []byte {
		return s.handleListenerBeacon(transport, agentID, reqJSON, frameSize, budget)
	}
}

// handleListenerBeacon processes a beacon envelope received over a non-HTTP
// listener. It decodes/authenticates the envelope the same way as the HTTP
// handler (protocol v2: timestamp window, seq replay window, ECDH/AES-256-GCM
// ciphertext, authenticated handshake/registration frames) and builds the
// response with matching encryption semantics.
func (s *Server) handleListenerBeacon(transport, agentID string, reqJSON []byte, frameSize, budget int) []byte {
	raw := reqJSON
	if len(raw) == 0 {
		// No embedded payload: minimal envelope with just the UUID
		env, err := json.Marshal(map[string]string{"uuid": agentID})
		if err != nil {
			return nil
		}
		raw = env
	}

	env, req, kind := s.decodeBeaconEnvelope(raw)
	if kind == frameRejected {
		// Resync instead of nil: the caller's transport framing carries these
		// bytes back, so desynced agents recover on every listener type.
		if body, ok := s.resyncResponseFor(env); ok {
			slog.Info("Listener beacon resync", "transport", transport, "agent", env.UUID, "seq", env.Seq, "body_len", len(body))
			return body
		}
		slog.Info("Listener beacon rejected nil", "transport", transport, "agent", env.UUID, "cipher", env.CipherB64 != "")
		return nil
	}
	if req.UUID == "" {
		req.UUID = agentID
	}
	var respJSON []byte
	if kind == frameEncrypted {
		resp := s.processBeaconWithBudget(req, "", frameSize, budget)
		if s.sessionManager.NeedsRekey(req.UUID, BeaconSessionRekeyMessages) {
			resp.Rekey = true
		}
		var ok bool
		respJSON, ok = s.buildBeaconResponse(req.UUID, env.Seq, resp)
		if !ok {
			return nil
		}
	} else {
		var ok bool
		respJSON, ok = s.processAuthFrame(env, kind)
		if !ok {
			return nil
		}
	}
	return respJSON
}

// startExtraListener starts an additional listener for the given scheme and key.
// The limit check reserves a placeholder under lock to prevent concurrent
// callers from both passing the check and exceeding the limit.
func (s *Server) startExtraListener(l *db.Listener, key, scheme string) error {
	s.extraListenersMu.Lock()
	if s.extraListenersClosed {
		s.extraListenersMu.Unlock()
		return fmt.Errorf("server is shutting down")
	}
	// A Server built without the registry (tests, future constructors) must
	// not panic on the placeholder insert below.
	if s.extraListeners == nil {
		s.extraListeners = make(map[string]io.Closer)
	}
	if len(s.extraListeners) >= MaxExtraListeners {
		s.extraListenersMu.Unlock()
		return fmt.Errorf("extra listener limit reached (%d)", MaxExtraListeners)
	}
	// Reject a key that is already taken -- either by a live handle or by an
	// in-flight reservation. The reservation is stored as a nil placeholder, so
	// the old `existing != nil` test let a concurrent POST with the same key slip
	// through the guard and race the binder: the loser got a raw
	// "address already in use" instead of the intended refusal, and the winner's
	// handle could be overwritten (leaking the socket).
	if _, taken := s.extraListeners[key]; taken {
		s.extraListenersMu.Unlock()
		return fmt.Errorf("listener already running or starting for key %q", key)
	}
	// Reserve placeholder to make the limit check atomic with insertion.
	s.extraListeners[key] = nil
	delete(s.extraListenersAborted, key)
	s.extraListenersMu.Unlock()
	var err error
	defer func() {
		if err != nil {
			s.extraListenersMu.Lock()
			if s.extraListeners[key] == nil {
				delete(s.extraListeners, key)
			}
			s.extraListenersMu.Unlock()
		}
	}()

	switch scheme {
	case "http", "https":
		err = s.startExtraHTTPListener(key, scheme, listenerTLSOverridesFor(l))
		return err
	case "tcp", "tls":
		err = s.startExtraTCPListener(key, scheme, listenerTLSOverridesFor(l))
		return err
	case "dns":
		err = s.startExtraDNSListener(key)
		return err
	case "icmp":
		err = s.startExtraICMPListener(key)
		return err
	case "h2c":
		err = s.startExtraH2CListener(key)
		return err
	case "quic":
		err = s.startExtraQUICListener(key)
		return err
	case "udp":
		err = s.startExtraUDPListener(key)
		return err
	case "ssh":
		err = s.startExtraSSHListener(key)
		return err
	case "mqtt":
		err = s.startExtraMQTTListener(key)
		return err
	default:
		// Unknown schemes must fail loudly: silently returning nil used to
		// leave a "running" DB row with nothing bound (creation callers treat
		// nil as success). grpc/smb are intentionally not bindable here (see
		// listenerSchemeHint); legacy rows with odd schemes now surface at
		// startup instead of pretending to serve.
		return fmt.Errorf("unsupported listener scheme %q (%s)", scheme, listenerSchemeHint(scheme))
	}
}

func (s *Server) startExtraHTTPListener(key, scheme string, o listenerTLSOverrides) error {
	// Key format: "http://host:port" or "https://host:port"
	addr := key[len(scheme)+3:] // strip "scheme://"
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.router,
		ReadTimeout:       HTTPReadTimeout,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      HTTPWriteTimeout,
		IdleTimeout:       HTTPIdleTimeout,
	}
	// Synchronous bind: ListenAndServe in a goroutine reported bind failures
	// (e.g. port conflicts) only as background logs while the caller already
	// recorded "running". Binding here makes failures synchronous.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("binding extra %s listener %s: %w", scheme, addr, err)
	}
	if scheme == "https" {
		// Extra HTTPS listeners share the main server's TLS posture (JARM/JA3
		// fingerprint wrapping, TLS floor, mTLS requirements) and layer the
		// listener's own hardening on top. The config is resolved BEFORE the
		// listener is registered or served: a listener whose client CA cannot
		// be loaded, or that demands client certificates without one, must fail
		// its start instead of serving a weaker posture. The certificate itself
		// stays hot-reloadable (see tlsCertLoader).
		if cfgErr := s.configureTLSWith(srv, o); cfgErr != nil {
			ln.Close()
			return fmt.Errorf("extra HTTPS listener %s TLS config: %w", addr, cfgErr)
		}
	}
	if err := s.commitExtraListener(key, srv); err != nil {
		_ = ln.Close()
		return err
	}
	s.wg.Add(1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic", "err", r, "stack", string(debug.Stack()))
			}
		}()
		defer s.wg.Done()
		var err error
		if scheme == "https" {
			slog.Info("Extra HTTPS listener started", "addr", addr, "key", key)
			err = srv.ServeTLS(ln, "", "")
		} else {
			slog.Info("Extra HTTP listener started", "addr", addr, "key", key)
			err = srv.Serve(ln)
		}
		if err != nil && err != http.ErrServerClosed {
			slog.Error("Extra HTTP listener error", "key", key, "addr", addr, "err", err)
		}
		s.removeExtraListenerIfMatch(key, srv)
	}()
	return nil
}

func (s *Server) startExtraTCPListener(key, scheme string, o listenerTLSOverrides) error {
	// Key format: "tcp://host:port" or "tls://host:port"
	addr := key[len(scheme)+3:] // strip "scheme://"
	var ln net.Listener
	var err error
	if scheme == "tls" {
		s.configMu.RLock()
		certFile, keyFile := s.cfg.Server.CertFile, s.cfg.Server.KeyFile
		s.configMu.RUnlock()
		cert, certErr := tls.LoadX509KeyPair(certFile, keyFile)
		if certErr != nil {
			return fmt.Errorf("loading TLS cert for extra TCP listener: %w", certErr)
		}
		floor, ok := minTLSVersionFloor(o.MinTLSVersion)
		if !ok {
			return fmt.Errorf("invalid min_tls_version %q", o.MinTLSVersion)
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   floor,
		}
		// Raw tls:// listeners honour the same per-listener hardening as https
		// listeners, client-certificate requirement included; a posture that
		// cannot be honoured fails the start (fail closed).
		requireClientCert, caPool, authErr := s.effectiveClientAuth(o)
		if authErr != nil {
			return authErr
		}
		if requireClientCert {
			tlsCfg.ClientCAs = caPool
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		if tfm := s.tlsFingerprintManager(); tfm != nil {
			tlsCfg = tfm.Live(tlsCfg)
		}
		ln, err = tls.Listen("tcp", addr, tlsCfg)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("starting extra TCP listener: %w", err)
	}

	if err := s.commitExtraListener(key, ln); err != nil {
		return err
	}

	slog.Info("Extra TCP listener started", "addr", addr, "key", key, "tls", scheme == "tls")
	s.wg.Add(1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic", "err", r, "stack", string(debug.Stack()))
			}
		}()
		defer s.wg.Done()
		defer func() {
			_ = ln.Close()
			s.removeExtraListenerIfMatch(key, ln)
		}()
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				if errors.Is(aErr, net.ErrClosed) {
					return
				}
				if s.ctx != nil {
					select {
					case <-s.ctx.Done():
						return
					default:
					}
				}
				if isTemporaryNetErr(aErr) {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				slog.Error("Extra TCP accept error (listener exiting)", "key", key, "addr", addr, "err", aErr)
				return
			}
			// handleTCPConnection owns the matching wg.Done (same
			// convention as the main TCP listener in server_net.go): adding
			// a second Done here decremented the counter per connection and
			// eventually panicked with "sync: negative WaitGroup counter".
			s.wg.Add(1)
			go s.handleTCPConnection(conn)
		}
	}()
	return nil
}

func (s *Server) startExtraDNSListener(key string) error {
	// Key format: "dns://domain" — we need to look up the listener record for full config
	var l db.Listener
	if err := s.db.Where("scheme = ? AND dns_domain = ?", "dns", key[6:]).First(&l).Error; err != nil {
		return fmt.Errorf("DNS listener record not found for domain %s: %w", key[6:], err)
	}
	addr := l.DNSListenAddr
	s.configMu.RLock()
	fallbackAddr, obscure := s.cfg.Server.DNSAddr, s.cfg.Server.DNSObscure
	s.configMu.RUnlock()
	if addr == "" {
		addr = fallbackAddr
	}
	if addr == "" {
		addr = ":53"
	}

	dl := NewDNSBeaconListener(l.DNSDomain, l.Host, l.ID, addr)
	dl.SetObscure(obscure)
	dl.SetHandler(s.makeBeaconHandler("dns"))

	// Start() binds synchronously and returns the bind error — calling it in
	// a fire-and-forget goroutine meant a port conflict left a dead listener
	// registered as "running", silently dropping all DNS C2 traffic.
	if err := dl.Start(); err != nil {
		return fmt.Errorf("extra DNS listener %s: %w", key, err)
	}

	if err := s.commitExtraListener(key, dl); err != nil {
		return err
	}

	slog.Info("Extra DNS listener started", "domain", l.DNSDomain, "addr", addr)
	return nil
}

func (s *Server) startExtraICMPListener(key string) error {
	// Key format: "icmp://addr" — we need to look up the listener record for full config
	var l db.Listener
	addrPart := key[7:] // strip "icmp://"
	if err := s.db.Where("scheme = ? AND icmp_addr = ?", "icmp", addrPart).First(&l).Error; err != nil {
		return fmt.Errorf("ICMP listener record not found for addr %s: %w", addrPart, err)
	}
	addr := l.ICMPAddr
	if addr == "" {
		addr = addrPart
	}

	il := NewICMPBeaconListener(addr)
	il.SetHandler(s.makeBeaconHandler("icmp"))

	if err := il.Start(); err != nil {
		return fmt.Errorf("starting extra ICMP listener: %w", err)
	}

	if err := s.commitExtraListener(key, il); err != nil {
		return err
	}

	slog.Info("Extra ICMP listener started", "addr", addr)
	return nil
}

// commitExtraListener publishes a newly started extra listener into the
// registry unless the server is shutting down, the reservation was stopped in
// flight, or another handle already owns key. On refusal handle is closed so
// sockets and goroutines cannot leak.
func (s *Server) commitExtraListener(key string, handle io.Closer) error {
	s.extraListenersMu.Lock()
	if s.extraListenersClosed {
		s.extraListenersMu.Unlock()
		if handle != nil {
			_ = handle.Close()
		}
		return fmt.Errorf("extra listener %q cancelled during shutdown", key)
	}
	if s.extraListenersAborted[key] {
		delete(s.extraListenersAborted, key)
		s.extraListenersMu.Unlock()
		if handle != nil {
			_ = handle.Close()
		}
		return fmt.Errorf("extra listener %q stopped during startup", key)
	}
	if s.extraListeners == nil {
		s.extraListeners = make(map[string]io.Closer)
	}
	if existing, ok := s.extraListeners[key]; ok && existing != nil {
		s.extraListenersMu.Unlock()
		if handle != nil {
			_ = handle.Close()
		}
		return fmt.Errorf("listener already running for key %q", key)
	}
	s.extraListeners[key] = handle
	s.extraListenersMu.Unlock()
	return nil
}

// removeExtraListenerIfMatch removes key only when it still points to handle,
// so a slow shutdown of an old listener cannot evict a freshly restarted
// replacement registered under the same key.
func (s *Server) removeExtraListenerIfMatch(key string, handle io.Closer) {
	s.extraListenersMu.Lock()
	if s.extraListeners[key] == handle {
		delete(s.extraListeners, key)
	}
	s.extraListenersMu.Unlock()
}

// stopExtraListener gracefully stops an extra listener by key.
func (s *Server) stopExtraListener(key string) error {
	s.extraListenersMu.Lock()
	closer, ok := s.extraListeners[key]
	if ok {
		delete(s.extraListeners, key)
		if closer == nil {
			// Stop raced an in-flight start reservation: mark aborted so
			// commitExtraListener closes the newly bound socket immediately.
			if s.extraListenersAborted == nil {
				s.extraListenersAborted = make(map[string]bool)
			}
			s.extraListenersAborted[key] = true
		}
	}
	s.extraListenersMu.Unlock()
	if !ok || closer == nil {
		return nil
	}
	return closer.Close()
}

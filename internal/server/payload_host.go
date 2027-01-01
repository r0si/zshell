package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// payloadHost is the dedicated read-only HTTP listener that serves generated
// one-liner payloads. It is deliberately separate from the operator plane and
// from the C2 listener: URLs handed to targets contain only the host, the
// configured prefix and an HMAC-derived download id — never the console port,
// the API path, or a session token.
type payloadHost struct {
	addr       string
	publicHost string
	prefix     string
	ttl        time.Duration
	key        []byte
	decoyTitle string
	payloadDir string
	// events is the server-wide delivery log shared with the operator read
	// route. Tests that build a payloadHost literal leave it nil; recording
	// is then a no-op.
	events *payloadEventLog

	srv  *http.Server
	ln   net.Listener
	done chan struct{}
}

// StartPayloadHost binds the dedicated payload-hosting listener when
// payload_host.enabled is true. A bind failure is logged and the feature
// degrades to the panel URL, never taking the server down.
func (s *Server) StartPayloadHost() {
	if s == nil || s.cfg == nil {
		return
	}
	s.configMu.RLock()
	cfg := s.cfg.PayloadHost
	serverCfg := s.cfg.Server
	s.configMu.RUnlock()
	if !cfg.Enabled {
		return
	}
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		slog.Warn("payload_host enabled without addr; disabled")
		return
	}
	dir := strings.TrimSpace(serverCfg.DataDir)
	if dir == "" {
		slog.Warn("payload_host needs server.data_dir; disabled")
		return
	}
	prefix := normalizePayloadPrefix(cfg.Prefix)
	key := s.payloadHostKey(serverCfg.DataDir)
	ttl := time.Duration(cfg.URLTTLHours) * time.Hour
	host := payloadHostFromConfig(cfg.Host, addr)
	s.StopPayloadHost()
	ph := &payloadHost{
		addr:       addr,
		publicHost: host,
		prefix:     prefix,
		ttl:        ttl,
		key:        key,
		decoyTitle: cfg.DecoyTitle,
		payloadDir: filepath.Join(dir, "payloads"),
		events:     &s.payloadEvents,
		done:       make(chan struct{}),
	}
	mux := http.HandlerFunc(ph.serveHTTP)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Error("payload_host bind failed; one-liners will use the panel URL", "addr", addr, "err", err)
		return
	}
	ph.ln = ln
	ph.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}
	s.payloadHostMu.Lock()
	prev := s.payloadHostSrv
	s.payloadHostSrv = ph
	s.wg.Add(1)
	s.payloadHostMu.Unlock()
	go func() {
		defer s.wg.Done()
		defer close(ph.done)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("payload_host panicked", "recover", r)
			}
		}()
		slog.Info("payload_host listening", "addr", ln.Addr().String(), "prefix", prefix)
		if serveErr := ph.srv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
			slog.Error("payload_host server stopped", "err", serveErr)
		}
	}()
	if prev != nil {
		stopPayloadHostInstance(prev)
	}
}

// StopPayloadHost closes the dedicated listener during shutdown.
func (s *Server) StopPayloadHost() {
	s.payloadHostMu.Lock()
	ph := s.payloadHostSrv
	s.payloadHostSrv = nil
	s.payloadHostMu.Unlock()
	stopPayloadHostInstance(ph)
}

func stopPayloadHostInstance(ph *payloadHost) {
	if ph == nil {
		return
	}
	if ph.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ph.srv.Shutdown(ctx)
	}
	if ph.ln != nil {
		_ = ph.ln.Close()
	}
	if ph.done != nil {
		<-ph.done
	}
}

// payloadHostKey derives a server-local HMAC key from the configured beacon
// key, falling back to a persistent per-data-dir random key. The key never
// leaves the process and is not the C2 traffic key.
func (s *Server) payloadHostKey(dataDir string) []byte {
	if b := strings.TrimSpace(s.serverBeaconKey()); b != "" {
		sum := sha256.Sum256([]byte("zshell-payload-host-v1|" + b))
		return sum[:]
	}
	path := filepath.Join(strings.TrimSpace(dataDir), "payload_host.key")
	if data, err := os.ReadFile(path); err == nil && len(data) >= 32 {
		return data[:32]
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return sha256.New().Sum(nil)
	}
	_ = os.MkdirAll(filepath.Dir(path), 0700)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		slog.Warn("payload_host: cannot persist key; links are process-local", "err", err)
	}
	return raw
}

// payloadHostFromConfig returns the host[:port] callers use in URLs. The
// explicit public_host wins; otherwise the bind address is mapped to loopback
// for wildcard binds and keeps the configured port.
func payloadHostFromConfig(publicHost, addr string) string {
	if h := strings.TrimSpace(publicHost); h != "" {
		return h
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func normalizePayloadPrefix(raw string) string {
	p := strings.Trim(strings.TrimSpace(raw), "/")
	if p == "" {
		return "s"
	}
	// single path segment only: no traversal, no control chars
	if strings.ContainsAny(p, "\\?#") || strings.Contains(p, "..") {
		return "s"
	}
	if idx := strings.Index(p, "/"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "s"
	}
	return p
}

// payloadDownloadToken is the stable, URL-safe id for one payload directory
// name. It is HMAC-derived: deterministic across restarts (same key + id) and
// unguessable without the key.
func (ph *payloadHost) payloadDownloadToken(payloadID string) string {
	mac := hmac.New(sha256.New, ph.key)
	_, _ = mac.Write([]byte("payload:" + payloadID))
	return hex.EncodeToString(mac.Sum(nil))[:24]
}

// payloadURL builds the download URL for a hosted payload. When the public
// host is empty or the payload host is not running the caller falls back to
// its panel URL.
func (s *Server) payloadHostURL(payloadID, filename string) (string, bool) {
	s.payloadHostMu.Lock()
	ph := s.payloadHostSrv
	s.payloadHostMu.Unlock()
	if ph == nil {
		return "", false
	}
	u := fmt.Sprintf("http://%s/%s/%s/%s", ph.publicHost, ph.prefix, ph.payloadDownloadToken(payloadID), pathEscapeSegment(filename))
	return u, true
}

// pathEscapeSegment percent-escapes one path segment.
func pathEscapeSegment(name string) string {
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, c := range []byte(name) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// payloadDownloadExpired applies the configured URL TTL against the payload
// directory's mtime (payloads are written before the link is handed out).
func (ph *payloadHost) payloadDownloadExpired(info os.FileInfo) bool {
	if ph.ttl <= 0 || info == nil {
		return false
	}
	return time.Since(info.ModTime()) > ph.ttl
}

func (ph *payloadHost) serveDecoy(w http.ResponseWriter, r *http.Request, status int) {
	ph.writeDecoyPage(w, status)
}

// serveLanding answers the landing-page shape (the root and the prefix root)
// with the same decoy page the 404 responses show, but as a real 200 so an
// operator-supplied landing link has something to open. It is the only
// non-download path that is recorded as an "open" event.
func (ph *payloadHost) serveLanding(w http.ResponseWriter, r *http.Request) {
	ph.writeDecoyPage(w, http.StatusOK)
}

func (ph *payloadHost) writeDecoyPage(w http.ResponseWriter, status int) {
	title := ph.decoyTitle
	if strings.TrimSpace(title) == "" {
		title = "Atlas Edge Gateway"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1><p>This edge node is up.</p></body></html>",
		htmlEscape(title), htmlEscape(title))
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&#39;")
	return r.Replace(s)
}

// serveHTTP is the only handler on the dedicated payload port. The landing
// shape (root or prefix root) returns the decoy page with 200 and records an
// "open" event; the exact download shape returns the file and records a
// "download" event; every other path returns the same decoy page with 404 and
// is not recorded. The download lookup is constant-time to avoid becoming a
// token oracle.
func (ph *payloadHost) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	if r.URL.RawQuery != "" {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if trimmed == "" || trimmed == ph.prefix || trimmed == ph.prefix+"/" {
		if r.Method == http.MethodGet {
			ph.recordPayloadHostEvent("open", "", "", r)
		}
		ph.serveLanding(w, r)
		return
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 3 || parts[0] != ph.prefix || parts[1] == "" || parts[2] == "" {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	token, filename := parts[1], parts[2]
	entries, err := os.ReadDir(ph.payloadDir)
	if err != nil {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	var matchedID string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		want := ph.payloadDownloadToken(e.Name())
		if subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
			matchedID = e.Name()
		}
	}
	if matchedID == "" {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	// Only the exact file inside the matched directory. Names containing
	// separators or traversal are refused outright.
	if strings.ContainsAny(filename, "/\\") || filename == "." || filename == ".." || strings.Contains(filename, "..") {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	subDir := filepath.Join(ph.payloadDir, matchedID)
	payloadPath := filepath.Join(subDir, filename)
	if err := validateFilePath(payloadPath, subDir); err != nil {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	info, err := os.Stat(payloadPath)
	if err != nil || info.IsDir() {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	if ph.payloadDownloadExpired(info) {
		// Expired links are not 410 on this port: 410 would confirm the token
		// was once valid. The decoy covers existence uniformly.
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	f, err := os.Open(payloadPath)
	if err != nil {
		ph.serveDecoy(w, r, http.StatusNotFound)
		return
	}
	defer f.Close()
	if r.Method == http.MethodGet {
		ph.recordPayloadHostEvent("download", matchedID, filename, r)
	}
	http.ServeContent(w, r, filepath.Base(filename), info.ModTime(), f)
}

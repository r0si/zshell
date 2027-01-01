package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/r0si/zshell/internal/infrastructure"
)

// ── ACME renewal ───────────────────────────────────────────────────────────
//
// A certificate obtained through the ACME provision endpoint used to live
// exactly as long as nobody remembered to provision it again: the endpoint
// wrote the pair, reported its expiry, and the operator was expected to come
// back before it lapsed. That is a countdown, not a feature.
//
// Renewal is stored as a small JSON state file beside the certificate:
//
//	<data_dir>/certs/<domain>/acme-state.json
//
// It records the domain, account email, port and staging flag the certificate
// was issued under, so a later process can re-run the same order without the
// operator re-typing anything (and without a schema change). The renewal loop
// polls at most daily, runs in this standalone server, and rewrites the pair
// in place; the live TLS server picks it up through tlsCertLoader's mtime
// check, so no restart is needed.
//
// Failure is loud but not fatal: a failed renewal is logged and audited, and
// the next tick retries. An expired certificate is already a beacon outage, so
// the loop must not also take the console down.

const (
	// acmeStateFile is the per-domain renewal record.
	acmeStateFile = "acme-state.json"

	// acmeRenewCheckInterval is how often the loop asks whether a cert is due.
	// Daily: a 30-day renewal window does not need minute-level polling, and
	// each check is a stat plus a parse of one certificate.
	acmeRenewCheckInterval = 24 * time.Hour

	// acmeRenewTimeout bounds one renewal attempt.
	acmeRenewTimeout = 5 * time.Minute
)

// acmeRenewalState is persisted beside the certificate. It intentionally holds
// no secrets: the private key is privkey.pem next to it.
type acmeRenewalState struct {
	Domain     string    `json:"domain"`
	Email      string    `json:"email"`
	Port       int       `json:"port"`
	UseStaging bool      `json:"use_staging"`
	UpdatedAt  time.Time `json:"updated_at"`
	RenewedAt  time.Time `json:"renewed_at,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

// acmeStatePath returns the state file for a sanitized domain directory.
func acmeStatePath(dataDir string) string {
	return filepath.Join(dataDir, acmeStateFile)
}

// writeACMEState persists the renewal record for a domain directory. A write
// failure is returned, not swallowed: the next process must be able to renew.
func writeACMEState(dataDir string, st acmeRenewalState) error {
	st.UpdatedAt = time.Now()
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(acmeStatePath(dataDir), raw, 0600)
}

// readACMEState loads a domain's renewal record. A missing file is not an
// error (a certificate provisioned before this feature has none), so callers
// treat !ok as "nothing to renew automatically".
func readACMEState(dataDir string) (acmeRenewalState, bool) {
	raw, err := os.ReadFile(acmeStatePath(dataDir))
	if err != nil {
		return acmeRenewalState{}, false
	}
	var st acmeRenewalState
	if err := json.Unmarshal(raw, &st); err != nil || st.Domain == "" {
		return acmeRenewalState{}, false
	}
	return st, true
}

// startACMERenewalLoop runs the daily renewal check. It is a no-op when no
// certificate carries a state file.
func (s *Server) startACMERenewalLoop() {
	if s.ctx == nil {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic in ACME renewal loop", "err", r, "stack", string(debug.Stack()))
			}
		}()
		ticker := time.NewTicker(acmeRenewCheckInterval)
		defer ticker.Stop()
		// One check shortly after boot (staggered so a fleet restarting
		// together does not hammer the CA), then daily.
		startTimer := time.NewTimer(2 * time.Minute)
		select {
		case <-s.ctx.Done():
			startTimer.Stop()
			return
		case <-startTimer.C:
		}
		s.renewDueCertificates("startup")
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.renewDueCertificates("daily")
			}
		}
	}()
}

// renewDueCertificates walks data/certs/*/acme-state.json and renews every
// certificate inside its renewal window. Errors are per-domain: one broken
// domain must not stop the others.
func (s *Server) renewDueCertificates(reason string) {
	root, err := s.certsRootDir()
	if err != nil {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return // no certificates directory yet
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dataDir := filepath.Join(root, entry.Name())
		st, ok := readACMEState(dataDir)
		if !ok {
			continue
		}
		s.renewOneCertificate(dataDir, st, reason)
	}
}

// renewOneCertificate decides and performs one renewal.
func (s *Server) renewOneCertificate(dataDir string, st acmeRenewalState, reason string) {
	client := infrastructure.NewACMEClient(infrastructure.ACMEConfig{
		Domain:     st.Domain,
		Email:      st.Email,
		DataDir:    dataDir,
		UseStaging: st.UseStaging,
		Port:       st.Port,
	})
	due, daysLeft, checkErr := client.RenewalDue(time.Now())
	if checkErr != nil {
		slog.Warn("ACME renewal: cannot read the cached certificate", "domain", st.Domain, "err", checkErr)
	}
	if !due {
		slog.Debug("ACME renewal not due", "domain", st.Domain, "days_left", daysLeft)
		return
	}

	slog.Info("ACME renewal starting", "domain", st.Domain, "days_left", daysLeft, "reason", reason)
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, acmeRenewTimeout)
	defer cancel()
	certPEM, keyPEM, err := client.Renew(ctx)
	if err != nil {
		st.LastError = sanitizeError(err, "ACME renewal")
		if werr := writeACMEState(dataDir, st); werr != nil {
			slog.Warn("ACME renewal: failed to record the error", "domain", st.Domain, "err", werr)
		}
		slog.Error("ACME renewal failed", "domain", st.Domain, "err", err)
		s.LogAuditRecord(nil, "acme_renew_failed", "settings", st.Domain, st.LastError, false, err)
		return
	}

	certFile := filepath.Join(dataDir, "fullchain.pem")
	keyFile := filepath.Join(dataDir, "privkey.pem")
	// #nosec G306 -- the public fullchain is meant to be served; only the key
	// below is kept owner-readable.
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil { // #nosec G306
		slog.Error("ACME renewal: failed to write certificate", "domain", st.Domain, "err", err)
		return
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		slog.Error("ACME renewal: failed to write key", "domain", st.Domain, "err", err)
		return
	}

	st.RenewedAt = time.Now()
	st.LastError = ""
	if err := writeACMEState(dataDir, st); err != nil {
		slog.Warn("ACME renewal: renewed but failed to record state", "domain", st.Domain, "err", err)
	}

	// The main TLS listener reloads by mtime, but an extra HTTPS listener holds
	// its own loader; asking it to reload now closes the window between the
	// file write and the next handshake.
	s.reloadTLSCertificates()

	slog.Info("ACME renewal completed", "domain", st.Domain)
	s.LogAuditRecord(nil, "acme_renewed", "settings", st.Domain,
		fmt.Sprintf("renewed %s (was %d days from expiry)", st.Domain, daysLeft), true, nil)
}

// reloadTLSCertificates asks the hot-reloadable certificate loader to re-read
// the pair. A missing loader (plain HTTP, or before boot) is a no-op.
func (s *Server) reloadTLSCertificates() {
	if s == nil || s.tlsCerts == nil {
		return
	}
	if err := s.tlsCerts.loadNow(); err != nil {
		slog.Warn("TLS certificate reload after renewal failed", "err", err)
	}
}

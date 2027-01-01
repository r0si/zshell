package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/r0si/zshell/internal/crypto"
	"github.com/r0si/zshell/internal/db"
)

// v3 per-implant registration secrets: generated at build time, sealed at rest
// (AES-256-GCM under a server-only HKDF key), and embedded into exactly one
// binary. The fleet master beacon key is no longer compiled into new payloads,
// so extracting a single implant cannot derive the registration keys of any
// other implant.

// createRegSecret persists a fresh per-implant registration secret and returns
// its public id and the base64 secret to embed in the implant's config blob.
// tenantID is the minting operator's tenant, recorded on the row so the
// implant binds to that tenant when it first registers (0 = legacy unscoped).
func (s *Server) createRegSecret(tenantID uint) (id string, secretB64 string, err error) {
	store := s.regSecretStore()
	if store == nil {
		return "", "", errors.New("v3 reg secret store not initialized")
	}
	secret, err := store.GenerateSecret()
	if err != nil {
		return "", "", err
	}
	sealed, err := store.Seal(secret)
	if err != nil {
		return "", "", err
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", "", err
	}
	id = hex.EncodeToString(idBytes)
	if err := s.db.Create(&db.RegSecret{ID: id, SecretEnc: sealed, TenantID: tenantID}).Error; err != nil {
		return "", "", err
	}
	return id, base64.StdEncoding.EncodeToString(secret), nil
}

// regSecretByID returns the unsealed registration secret for a public secret
// id, or nil when the id is unknown or the store is unavailable.
func (s *Server) regSecretByID(id string) []byte {
	store := s.regSecretStore()
	if id == "" || store == nil {
		return nil
	}
	// The unsealed key is immutable for the life of the store; the memo collapses
	// the repeated DB read + AEAD unseal on the beacon and file-chain paths. The
	// cache is cleared whenever regSecrets is rebuilt (master-key rotation).
	if key, ok := s.regKeyCache.get(id); ok {
		return key
	}
	secret := s.unsealRegSecretWithStore(store, id)
	if secret != nil {
		// Only cache if the store has not rotated while we were unsealing.
		s.regSecretsMu.RLock()
		if s.regSecrets == store {
			s.regKeyCache.put(id, secret)
		}
		s.regSecretsMu.RUnlock()
	}
	return secret
}

// unsealRegSecretByID is the uncached DB read + AEAD unseal. Kept separate so
// the benchmark can measure the raw path against the memoized one.
func (s *Server) unsealRegSecretByID(id string) []byte {
	store := s.regSecretStore()
	if store == nil {
		return nil
	}
	return s.unsealRegSecretWithStore(store, id)
}

func (s *Server) unsealRegSecretWithStore(store *crypto.RegSecretStore, id string) []byte {
	var row db.RegSecret
	if err := s.db.Where("id = ?", id).First(&row).Error; err != nil {
		return nil
	}
	secret, err := store.Unseal(row.SecretEnc)
	if err != nil {
		return nil
	}
	return secret
}

// regSecretTenantByID resolves the minting tenant for a presented secret id.
// Legacy rows (minted before tenant attribution, or by the CLI without
// -tenant) carry 0 and stay on the default-tenant bootstrap path.
func (s *Server) regSecretTenantByID(id string) uint {
	if id == "" {
		return 0
	}
	var row db.RegSecret
	if err := s.db.Select("tenant_id").Where("id = ?", id).First(&row).Error; err != nil {
		return 0
	}
	return row.TenantID
}

// regSecretTenantForAgent is the registry direction of the same chain: once a
// secret has bound to an agent (see bindRegSecret), the agent's owning tenant
// is whatever tenant awarded that secret. Enrollment paths that never present
// a raw secret id (HTTP beacons reach the server without v3 frames) resolve
// the implant's tenant through this reverse lookup; it falls back to the
// bootstrap default for agents without a bound secret.
func (s *Server) regSecretTenantForAgent(agentID string) uint {
	if agentID == "" {
		return 0
	}
	var row db.RegSecret
	if err := s.db.Select("tenant_id").Where("agent_id = ?", agentID).First(&row).Error; err != nil {
		return 0
	}
	return row.TenantID
}

// regSecretOrphanTTL returns the configured lifetime of an unbound v3
// registration secret. The value is read live so a reload applies to both the
// sweep and authentication checks; a missing/zero value keeps the built-in
// seven-day default.
func (s *Server) regSecretOrphanTTL() time.Duration {
	if s != nil && s.cfg != nil {
		// s.cfg is mutated in place by the hot reloader; take the read lock so
		// a concurrent reload cannot race this read.
		s.configMu.RLock()
		hours := s.cfg.Server.RegSecretOrphanTTLHours
		s.configMu.RUnlock()
		if hours > 0 {
			return time.Duration(hours) * time.Hour
		}
	}
	return defaultRegSecretOrphanTTL
}

// regSecretForAuth resolves the per-implant secret for an authentication frame
// and enforces that the secret is bound to the presenting agent. A secret that
// has already been bound to a different agent_id is rejected, so a secret
// extracted from one implant cannot be replayed to impersonate another. An
// unbound secret (agent_id == "") is allowed and is bound to agentID on first
// registration (see bindRegSecret) — but only while it is younger than the
// configured orphan TTL. Enforcing the TTL here (not just in the hourly sweep)
// closes the window where an expired build secret could still enroll an agent.
// Bound secrets never expire: they are the deployed agent's long-term
// credential, and revoking one is an explicit operator action.
func (s *Server) regSecretForAuth(id, agentID string) ([]byte, bool) {
	store := s.regSecretStore()
	if id == "" || store == nil {
		return nil, false
	}
	var row db.RegSecret
	if err := s.db.Where("id = ?", id).First(&row).Error; err != nil {
		return nil, false
	}
	if row.AgentID != "" && row.AgentID != agentID {
		return nil, false
	}
	if row.AgentID == "" && time.Since(row.CreatedAt) > s.regSecretOrphanTTL() {
		slog.Warn("rejected expired unbound registration secret",
			"secret_id", id, "age", time.Since(row.CreatedAt).Round(time.Hour),
			"ttl", s.regSecretOrphanTTL())
		return nil, false
	}
	secret, err := store.Unseal(row.SecretEnc)
	if err != nil {
		return nil, false
	}
	return secret, true
}

// ensureV3RegSecret creates a fresh per-implant v3 registration secret and
// returns its public id and base64 secret. On success beaconKey is cleared,
// because v3 payloads must never carry the fleet master key.
//
// tenantID is the minting operator's tenant (0 = legacy unscoped); the row
// carries it so first registration lands the implant in the building team
// rather than the bootstrap default.
//
// A creation failure is fatal: with v2 master-key auth deprecated and rejected
// server-side, silently falling back to the master key would build an implant
// that can never register. Callers must abort the build when err is non-nil.
// When beaconKey is empty there is no auth material at all — processAuthFrame
// rejects any frame without a SecretID — so generation must FAIL instead of
// handing the operator a payload that can never register (P2-4).
func (s *Server) ensureV3RegSecret(beaconKey string, tenantID uint) (id, secretB64, clearedKey string, err error) {
	if s == nil || beaconKey == "" {
		return "", "", "", fmt.Errorf("server.beacon_key is not configured: generated payloads could never register (v2 master-key auth is deprecated)")
	}
	id, secretB64, err = s.createRegSecret(tenantID)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to create v3 registration secret: %w", err)
	}
	return id, secretB64, "", nil
}

// bindRegSecret records which implant a v3 secret registered with, so a stolen
// secret can only ever impersonate that one agent.
func (s *Server) bindRegSecret(id, agentID string) {
	if id == "" {
		return
	}
	s.db.Model(&db.RegSecret{}).Where("id = ?", id).Updates(map[string]interface{}{
		"agent_id": agentID,
		"bound":    true,
	})
}

// cleanupOrphanedRegSecrets deletes v3 registration secrets that were never
// bound to an agent and are older than ttl. A secret is created before the
// toolchain runs, so a failed build leaves an unbound, unusable row behind;
// without this sweep they accumulate indefinitely. A successfully deployed
// agent binds its secret on first check-in well within the TTL, so only true
// orphans are removed.
func (s *Server) cleanupOrphanedRegSecrets(ttl time.Duration) {
	if s.regSecretStore() == nil {
		return
	}
	cutoff := time.Now().Add(-ttl)
	res := s.db.Where("bound = ? AND created_at < ?", false, cutoff).Delete(&db.RegSecret{})
	if res.Error != nil {
		slog.Warn("cleanup orphaned reg secrets failed", "err", res.Error)
	}
}

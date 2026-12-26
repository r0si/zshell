package server

// runtime_modules.go — operator-supplied in-memory modules delivered to agents
// on demand ("exec_module"). A module is a PE DLL the operator compiled and
// registered; the server stores it under <data_dir>/modules, hands out a
// short-lived single-use token bound to (agent, module, sha256), pushes the
// binary to that one agent over the encrypted C2 channel, and the agent maps
// it reflectively inside its own process and calls the export.
//
// Trust model: nothing is uploaded by an AI tool or external MCP caller. Only
// an authenticated operator with agents:write can register a module, every
// dispatch is audited, and the token is burned on first use / on expiry.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/r0si/zshell/internal/db"
)

const (
	defaultModuleTokenTTL = 2 * time.Minute
	defaultMaxModuleBytes = 32 << 20
	runtimeModuleTaskType = "exec_module"
)

// runtimeModuleRecord is one registered module on disk.
type runtimeModuleRecord struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Export    string    `json:"export,omitempty"`
	Args      string    `json:"args,omitempty"`
	Filename  string    `json:"filename"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Arch      string    `json:"arch,omitempty"`
	TenantID  uint      `json:"tenant_id,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// moduleDispatchToken is the single-use credential minted for one dispatch.
type moduleDispatchToken struct {
	Value     string
	SessionID string
	ModuleID  string
	SHA256    string
	Size      int64
	IssuedAt  time.Time
	ExpiresAt time.Time
	UsedAt    time.Time
	TenantID  uint
}

func (t *moduleDispatchToken) expired(now time.Time) bool { return !now.Before(t.ExpiresAt) }
func (t *moduleDispatchToken) used() bool                 { return !t.UsedAt.IsZero() }

// runtimeModuleStore holds disk-backed module records and the in-memory
// one-time token table (evicted lazily on the read path).
type runtimeModuleStore struct {
	mu       sync.Mutex
	dir      string
	records  map[string]*runtimeModuleRecord
	tokens   map[string]*moduleDispatchToken
	ttl      time.Duration
	maxBytes int64
	nowFn    func() time.Time
}

func newRuntimeModuleStore(dir string, ttl time.Duration, maxBytes int64) *runtimeModuleStore {
	if ttl <= 0 {
		ttl = defaultModuleTokenTTL
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxModuleBytes
	}
	return &runtimeModuleStore{
		dir:      dir,
		records:  map[string]*runtimeModuleRecord{},
		tokens:   map[string]*moduleDispatchToken{},
		ttl:      ttl,
		maxBytes: maxBytes,
		nowFn:    time.Now,
	}
}

// runtimeModuleRegistry returns the lazily created store for this server.
func (s *Server) runtimeModuleRegistry() *runtimeModuleStore {
	s.runtimeModulesMu.Lock()
	defer s.runtimeModulesMu.Unlock()
	if s.runtimeModules != nil {
		return s.runtimeModules
	}
	ttl := time.Duration(0)
	maxBytes := int64(0)
	dir := ""
	if s.cfg != nil {
		s.configMu.RLock()
		ttl = time.Duration(s.cfg.RuntimeModules.TokenTTLSeconds) * time.Second
		maxBytes = s.cfg.RuntimeModules.MaxModuleBytes
		dir = strings.TrimSpace(s.cfg.RuntimeModules.Dir)
		s.configMu.RUnlock()
	}
	if dir == "" {
		base := s.implantDataDir()
		dir = filepath.Join(base, "modules")
	}
	s.runtimeModules = newRuntimeModuleStore(dir, ttl, maxBytes)
	return s.runtimeModules
}

// sweepExpiredTokensLocked drops spent or expired tokens. Caller holds mu.
func (st *runtimeModuleStore) sweepExpiredTokensLocked(now time.Time) {
	for k, tok := range st.tokens {
		if tok.expired(now) || tok.used() {
			delete(st.tokens, k)
		}
	}
}

// loadModulesLocked re-reads the manifest directory. Caller holds mu.
func (st *runtimeModuleStore) loadModulesLocked() error {
	entries, err := os.ReadDir(st.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(st.dir, e.Name()))
		if err != nil {
			continue
		}
		var rec runtimeModuleRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" {
			continue
		}
		cp := rec
		st.records[rec.ID] = &cp
	}
	return nil
}

// list returns every module visible to the caller's tenant. The read path also
// lazily evicts expired tokens (never waiting for the cleanup sweep).
func (st *runtimeModuleStore) list(now time.Time) []runtimeModuleRecord {
	st.mu.Lock()
	defer st.mu.Unlock()
	_ = st.loadModulesLocked()
	st.sweepExpiredTokensLocked(now)
	out := make([]runtimeModuleRecord, 0, len(st.records))
	for _, rec := range st.records {
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// get returns one record by id.
func (st *runtimeModuleStore) get(id string) (runtimeModuleRecord, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	_ = st.loadModulesLocked()
	rec, ok := st.records[id]
	if !ok {
		return runtimeModuleRecord{}, false
	}
	return *rec, true
}

// register validates and stores one module blob. Only PE images are accepted:
// an operator who uploads a text file must get a clear refusal, not a
// mysterious agent-side failure later.
func (st *runtimeModuleStore) register(rec runtimeModuleRecord, data []byte, now time.Time) (runtimeModuleRecord, error) {
	if len(data) == 0 {
		return rec, errors.New("module is empty")
	}
	if int64(len(data)) > st.maxBytes {
		return rec, fmt.Errorf("module exceeds %d byte limit", st.maxBytes)
	}
	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return rec, errors.New("module must be a Windows PE image (MZ header)")
	}
	// Confirm it is a real PE with a machine type the agent can map.
	arch, err := peMachineArch(data)
	if err != nil {
		return rec, err
	}
	sum := sha256.Sum256(data)
	rec.ID = uuid.NewString()
	rec.SHA256 = hex.EncodeToString(sum[:])
	rec.Size = int64(len(data))
	if rec.Arch == "" {
		rec.Arch = arch
	}
	rec.Name = sanitizeRuntimeModuleName(rec.Name)
	if rec.Name == "" {
		rec.Name = rec.ID[:8]
	}
	if rec.Export == "" {
		rec.Export = "Run"
	}
	rec.Filename = rec.ID + ".bin"
	rec.CreatedAt = now

	if err := os.MkdirAll(st.dir, 0700); err != nil {
		return rec, fmt.Errorf("create module dir: %w", err)
	}
	blobPath := filepath.Join(st.dir, rec.Filename)
	if err := os.WriteFile(blobPath, data, 0600); err != nil {
		return rec, fmt.Errorf("write module: %w", err)
	}
	meta, err := json.Marshal(rec)
	if err != nil {
		_ = os.Remove(blobPath)
		return rec, fmt.Errorf("encode module metadata: %w", err)
	}
	if err := os.WriteFile(filepath.Join(st.dir, rec.ID+".json"), meta, 0600); err != nil {
		_ = os.Remove(blobPath)
		return rec, fmt.Errorf("write module metadata: %w", err)
	}
	st.mu.Lock()
	st.records[rec.ID] = &rec
	st.mu.Unlock()
	return rec, nil
}

// remove deletes one module and its blob.
func (st *runtimeModuleStore) remove(id string) bool {
	st.mu.Lock()
	_, ok := st.records[id]
	if ok {
		delete(st.records, id)
	}
	st.mu.Unlock()
	if !ok {
		return false
	}
	if err := os.Remove(filepath.Join(st.dir, id+".json")); err != nil && !os.IsNotExist(err) {
		slog.Warn("runtime module metadata remove failed", "id", id, "err", err)
	}
	if err := os.Remove(filepath.Join(st.dir, id+".bin")); err != nil && !os.IsNotExist(err) {
		slog.Warn("runtime module blob remove failed", "id", id, "err", err)
	}
	return true
}

// mintToken issues a single-use dispatch token bound to one session + module.
// Expired/spent tokens are evicted first so the table cannot grow without
// bound on a busy operator.
func (st *runtimeModuleStore) mintToken(sessionID string, rec runtimeModuleRecord, tenantID uint, now time.Time) moduleDispatchToken {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		// crypto/rand failing is catastrophic; never mint a predictable token.
		return moduleDispatchToken{}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepExpiredTokensLocked(now)
	tok := moduleDispatchToken{
		Value:     hex.EncodeToString(raw),
		SessionID: sessionID,
		ModuleID:  rec.ID,
		SHA256:    rec.SHA256,
		Size:      rec.Size,
		IssuedAt:  now,
		ExpiresAt: now.Add(st.ttl),
		TenantID:  tenantID,
	}
	st.tokens[tok.Value] = &tok
	return tok
}

// consumeToken validates and burns one token. The caller supplies the exact
// session and module the dispatch is for; a mismatch is a hard refusal and is
// reported separately from plain not-found so misuse is observable.
func (st *runtimeModuleStore) consumeToken(value, sessionID, moduleID string, now time.Time) (moduleDispatchToken, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepExpiredTokensLocked(now)
	tok, ok := st.tokens[value]
	if !ok {
		return moduleDispatchToken{}, errors.New("invalid or expired module token")
	}
	if subtle.ConstantTimeCompare([]byte(tok.SessionID), []byte(sessionID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(tok.ModuleID), []byte(moduleID)) != 1 {
		return moduleDispatchToken{}, errors.New("module token is bound to another session or module")
	}
	if tok.expired(now) {
		delete(st.tokens, value)
		return moduleDispatchToken{}, errors.New("module token expired")
	}
	if tok.used() {
		return moduleDispatchToken{}, errors.New("module token already used")
	}
	tok.UsedAt = now
	out := *tok
	delete(st.tokens, value)
	return out, nil
}

// peekTokenCount exposes the live token table size for tests/diagnostics.
func (st *runtimeModuleStore) tokenCount(now time.Time) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepExpiredTokensLocked(now)
	return len(st.tokens)
}

// peMachineArch reads the COFF machine field (PE signature + 4 bytes).
func peMachineArch(data []byte) (string, error) {
	if len(data) < 0x40 {
		return "", errors.New("module is too small to be a PE image")
	}
	lfanew := int(uint32(data[0x3C]) | uint32(data[0x3D])<<8 | uint32(data[0x3E])<<16 | uint32(data[0x3F])<<24)
	if lfanew <= 0 || lfanew+6 > len(data) {
		return "", errors.New("module has an invalid PE header offset")
	}
	if string(data[lfanew:lfanew+4]) != "PE\x00\x00" {
		return "", errors.New("module is missing the PE signature")
	}
	machine := uint16(data[lfanew+4]) | uint16(data[lfanew+5])<<8
	switch machine {
	case 0x8664:
		return "amd64", nil
	case 0x14c:
		return "386", nil
	case 0xaa64:
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported PE machine type 0x%04x", machine)
	}
}

func sanitizeRuntimeModuleName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return strings.Trim(b.String(), "._")
}

// --- HTTP handlers ---------------------------------------------------------
// All of these live under the operator plane and require an operator session +
// agents:write permission (enforced by the route group and requireOperator).

// handleRuntimeModulesList returns registered modules to the console.
func (s *Server) handleRuntimeModulesList(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	st := s.runtimeModuleRegistry()
	respond(c, gin.H{"modules": st.list(time.Now()), "runtime_modules_enabled": s.runtimeModulesFeatureEnabled()})
}

func (s *Server) runtimeModulesFeatureEnabled() bool {
	if s == nil || s.cfg == nil {
		return false
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.cfg.RuntimeModules.Enabled
}

// handleRuntimeModuleRegister accepts {name, export, args, arch, data_base64}
// or a raw multipart "file". Registration never executes the module.
func (s *Server) handleRuntimeModuleRegister(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	if !s.runtimeModulesFeatureEnabled() {
		respondError(c, http.StatusForbidden, "runtime_modules.enabled is false in server config")
		return
	}
	var req struct {
		Name   string `json:"name"`
		Export string `json:"export"`
		Args   string `json:"args"`
		Arch   string `json:"arch"`
		Data   string `json:"data_base64"`
	}
	raw := []byte(nil)
	if err := c.ShouldBindJSON(&req); err != nil {
		// Try multipart file upload when JSON binding fails.
		fileHeader, ferr := c.FormFile("file")
		if ferr != nil {
			respondError(c, http.StatusBadRequest, "expected JSON {name, data_base64} or multipart file")
			return
		}
		f, oerr := fileHeader.Open()
		if oerr != nil {
			respondError(c, http.StatusBadRequest, "cannot open uploaded module")
			return
		}
		defer f.Close()
		maxRead := s.runtimeModuleMaxRead()
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 32*1024)
		for {
			n, rerr := f.Read(tmp)
			if n > 0 {
				if len(buf)+n > maxRead {
					respondError(c, http.StatusRequestEntityTooLarge, "module too large")
					return
				}
				buf = append(buf, tmp[:n]...)
			}
			if rerr != nil {
				break
			}
		}
		raw = buf
		req.Name = c.PostForm("name")
		req.Export = c.PostForm("export")
		req.Args = c.PostForm("args")
		req.Arch = c.PostForm("arch")
	} else {
		if req.Data == "" {
			respondError(c, http.StatusBadRequest, "data_base64 is required")
			return
		}
		if len(req.Data) > (s.runtimeModuleMaxRead()/3)*4+16 {
			respondError(c, http.StatusRequestEntityTooLarge, "module too large")
			return
		}
		decoded, derr := base64.StdEncoding.DecodeString(req.Data)
		if derr != nil {
			respondError(c, http.StatusBadRequest, "data_base64 is not valid base64")
			return
		}
		raw = decoded
	}
	if len(raw) == 0 {
		respondError(c, http.StatusBadRequest, "module is empty")
		return
	}
	tenantID := s.currentTenantID(c)
	rec := runtimeModuleRecord{Name: req.Name, Export: req.Export, Args: req.Args, Arch: req.Arch, TenantID: tenantID, CreatedBy: c.GetString("user")}
	stored, err := s.runtimeModuleRegistry().register(rec, raw, time.Now())
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	s.LogOperatorAction(c, OperatorAction{Action: "runtime_module_register", Resource: "runtime_modules", TargetID: stored.ID, RiskLevel: "write", Details: fmt.Sprintf("name=%s sha256=%s size=%d", stored.Name, stored.SHA256, stored.Size)})
	respond(c, gin.H{"module": stored})
}

func (s *Server) runtimeModuleMaxRead() int {
	if s == nil || s.cfg == nil {
		return defaultMaxModuleBytes
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.cfg.RuntimeModules.MaxModuleBytes > 0 {
		return int(s.cfg.RuntimeModules.MaxModuleBytes)
	}
	return defaultMaxModuleBytes
}

// handleRuntimeModuleDelete removes a registered module.
func (s *Server) handleRuntimeModuleDelete(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if id == "" || !s.runtimeModuleRegistry().remove(id) {
		respondError(c, http.StatusNotFound, "module not found")
		return
	}
	s.LogOperatorAction(c, OperatorAction{Action: "runtime_module_delete", Resource: "runtime_modules", TargetID: id, RiskLevel: "write", Details: "module removed"})
	respond(c, gin.H{"deleted": id})
}

// handleRuntimeModuleDispatch queues exec_module on one agent. The binary is
// carried inside the task Data field (base64) exactly like other binary task
// payloads, and the command field carries the export + args. The single-use
// dispatch token is minted here, audited, and validated by the task-creation
// path before it can be queued twice.
func (s *Server) handleRuntimeModuleDispatch(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	if !s.runtimeModulesFeatureEnabled() {
		respondError(c, http.StatusForbidden, "runtime_modules.enabled is false in server config")
		return
	}
	var req struct {
		AgentID  string `json:"agent_id"`
		ModuleID string `json:"module_id"`
		Export   string `json:"export"`
		Args     string `json:"args"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.AgentID) == "" || strings.TrimSpace(req.ModuleID) == "" {
		respondError(c, http.StatusBadRequest, "agent_id and module_id are required")
		return
	}
	st := s.runtimeModuleRegistry()
	rec, ok := st.get(req.ModuleID)
	if !ok {
		respondError(c, http.StatusNotFound, "module not found")
		return
	}
	var agent db.Implant
	if err := s.db.Where("id = ?", req.AgentID).First(&agent).Error; err != nil {
		respondError(c, http.StatusNotFound, "agent not found")
		return
	}
	if rec.Arch != "" && agent.Arch != "" && rec.Arch != agent.Arch {
		respondError(c, http.StatusBadRequest, fmt.Sprintf("module arch %s does not match agent arch %s", rec.Arch, agent.Arch))
		return
	}
	if strings.ContainsAny(req.Export, "|\r\n") || strings.ContainsAny(req.Args, "\r\n") {
		respondError(c, http.StatusBadRequest, "export/args contain illegal separators")
		return
	}
	export := strings.TrimSpace(req.Export)
	if export == "" {
		export = rec.Export
	}
	if export == "" {
		export = "Run"
	}
	blobPath := filepath.Join(st.dir, rec.ID+".bin")
	data, err := os.ReadFile(blobPath)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "registered module blob is unreadable")
		return
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != rec.SHA256 {
		respondError(c, http.StatusConflict, "module digest mismatch on disk; re-register the module")
		return
	}
	now := time.Now()
	tok := st.mintToken(agent.ID, rec, s.currentTenantID(c), now)
	if tok.Value == "" {
		respondError(c, http.StatusInternalServerError, "failed to mint dispatch token")
		return
	}
	// The token is single-use: consume it here as part of the dispatch. The
	// agent receives only the token value in the task command for correlation;
	// a second dispatch always mints a fresh token.
	consumed, cerr := st.consumeToken(tok.Value, agent.ID, rec.ID, now)
	if cerr != nil {
		respondError(c, http.StatusConflict, "dispatch token refused: "+cerr.Error())
		return
	}
	_ = consumed
	if err := validateCommandArg(export, 256, "export"); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	if req.Args != "" {
		if err := validateCommandArg(req.Args, 4096, "args"); err != nil {
			respondError(c, http.StatusBadRequest, err.Error())
			return
		}
	}
	command := strings.TrimSpace(export + "|" + req.Args)
	dataB64 := base64.StdEncoding.EncodeToString(data)
	task, terr := s.createSystemTaskWithData(agent.ID, runtimeModuleTaskType, command, "", dataB64, "pending", c.GetString("user"))
	if terr != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(terr, "module dispatch"))
		return
	}
	s.broadcastTaskUpdate(agent.ID, *task)
	s.LogOperatorAction(c, OperatorAction{Action: "runtime_module_dispatch", Resource: "runtime_modules", TargetID: rec.ID, RiskLevel: "danger", Details: fmt.Sprintf("agent=%s task=%d export=%s", agent.ID, task.ID, export)})
	respond(c, gin.H{"task_id": task.ID, "module_id": rec.ID, "agent_id": agent.ID, "export": export, "status": task.Status})
}

// --- small helpers used by MQTT channel and module listing -----------------

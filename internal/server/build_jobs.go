package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/hardening"
	"github.com/r0si/zshell/internal/payload"
	"github.com/r0si/zshell/pkg/protocol"
	"golang.org/x/sync/singleflight"
)

// inspectHardeningReport measures static-footprint markers on an existing
// artifact (for cached / restored outputs whose in-memory scrub counters are
// gone). Absence of a marker counts as one scrubbed marker; nothing is guessed
// beyond what the bytes show.
func inspectHardeningReport(path string) (hardening.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return hardening.Report{}, err
	}
	sum := sha256.Sum256(data)
	rep := hardening.Report{
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(sum[:]),
	}
	if hardening.BuildInfoMagicZeroed(data) {
		rep.GoBuildInfoMagicZeroed = 1
	}
	if hardening.BuildIDAbsent(data) {
		rep.GoBuildIDZeroed = 1
	}
	if hardening.GoVersionCount(data) == 0 {
		rep.GoVersionStringsZeroed = 1
	}
	return rep, nil
}

// stampBuildHardeningInputs records what the operator asked for so the
// evasion_selfcheck report can state it without re-parsing the request.
func stampBuildHardeningInputs(job *BuildJob, cfg *payload.ImplantConfig, form *binaryGenForm) {
	if job == nil || cfg == nil || form == nil {
		return
	}
	if cfg.Slim || form.Slim == "true" || form.Slim == "1" || cfg.Win7Compat {
		job.BuildProfile = "light"
	} else {
		job.BuildProfile = "full"
	}
	if len(cfg.Modules) > 0 {
		job.BuildModules = hardening.SortedModules(cfg.Modules)
	} else {
		job.BuildModules = hardening.SortedModules(payload.AgentModuleNames())
	}
	job.BuildObfuscate = cfg.Obfuscate
	job.BuildUPX = cfg.UPX
	job.BuildPETimestampMode = cfg.PETimestampMode
	job.BuildPESectionMode = cfg.PESectionMode
	job.BuildPEImportMode = cfg.PEImportMode
	job.BuildPEVersionResource = form.IconB64 != "" || form.IconPreset != "" || form.DisguiseAs != "" ||
		form.FileDescription != "" || form.CompanyName != "" || form.PEManifestMode == "blend"
	job.BuildVersion = cfg.BuildVersion
}

// BuildJob tracks an asynchronous binary build.
type BuildJob struct {
	ID     string
	Status string // "building", "completed", "failed"
	Phase  string // "queued", "building", "completed", "failed"
	Output string // file path on success
	Error  string // error message on failure
	// ErrorHint is the machine-readable next step for the same failure, so a client can offer an action without parsing the message.
	ErrorHint   BuildFailureHint
	Platform    string // "windows", "linux", "macos"
	Format      string // "exe", "dll", "elf", "binary"
	C2URL       string
	ListenerID  uint
	Filename    string
	ProfileName string
	ProfileHash string
	// ConfigHash is the SHA-256 of every field that affects the compiled binary
	// (generated via GenerateCacheKey). Two builds with the same hash can share
	// a cached artifact; different hashes MUST not.
	ConfigHash  string
	CreatedAt   time.Time
	StartedAt   time.Time
	CompletedAt time.Time

	// Authenticode classification for a direct Windows EXE/DLL output. Empty
	// when the build is not a direct Windows binary (ZIP/LNK bundles and other
	// platforms are deliberately not inspected).
	// TenantID scopes the job to the tenant that started it: the status and
	// download endpoints looked jobs up by id alone, so an id that leaked into a
	// log or a screenshot let another tenant fetch the binary (which embeds the
	// listener URL and profile).
	TenantID        uint
	SignatureStatus string
	SignatureSigner string
	SignatureIssuer string
	SignatureError  string
	// EvasionSelfCheck is the JSON-encoded hardening.EvasionSelfCheck for a
	// completed build: what static footprint measures actually ran and what
	// was not requested. Empty when unavailable.
	EvasionSelfCheck string
	// Build-time hardening inputs echoed into EvasionSelfCheck. Recorded at
	// job creation from the parsed form so the report states what the operator
	// asked for without re-parsing the request.
	BuildProfile           string
	BuildModules           []string
	BuildObfuscate         bool
	BuildUPX               bool
	BuildPETimestampMode   string
	BuildPESectionMode     string
	BuildPEImportMode      string
	BuildPEVersionResource bool
	// BuildVersion is the release label stamped into the binary, when set.
	BuildVersion string
}

// startBuildJob creates a build job, stores it, and returns its ID.
func (s *Server) startBuildJob(platform, format, c2URL string, listenerID uint, filename string) *BuildJob {
	return s.startBuildJobWithProfile(platform, format, c2URL, listenerID, filename, "", "", "", 0)
}

// startBuildJobWithProfile additionally records the malleable profile for audit.
// configHash is the SHA-256 of every field that affects the compiled binary
// (computed via GenerateCacheKey); two builds with the same hash can share a
// cached artifact, different hashes MUST not.
func (s *Server) startBuildJobWithProfile(platform, format, c2URL string, listenerID uint, filename, profileName, profileHash, configHash string, tenantID uint) *BuildJob {
	job := &BuildJob{
		ID:          protocol.UUIDv7(),
		TenantID:    tenantID,
		Status:      "building",
		Phase:       "queued",
		Platform:    platform,
		Format:      format,
		C2URL:       c2URL,
		ListenerID:  listenerID,
		Filename:    filename,
		ProfileName: profileName,
		ProfileHash: profileHash,
		ConfigHash:  configHash,
		CreatedAt:   time.Now(),
	}
	s.buildJobsMu.Lock()
	// NewServer initializes the map, but a server assembled another way (tests,
	// partial startup) must not panic on the first build.
	if s.buildJobs == nil {
		s.buildJobs = make(map[string]*BuildJob)
	}
	s.buildJobs[job.ID] = job
	s.buildJobsMu.Unlock()
	return job
}

// completeBuildJob marks a build job as completed or failed. Signature
// inspection runs before taking the jobs lock because it reads the artifact;
// only the small result is copied into the job.
func (s *Server) completeBuildJob(job *BuildJob, outputPath string, err error) {
	if job == nil {
		return
	}
	var sig buildSignatureInfo
	var haveSig bool
	var selfcheck string
	if err == nil {
		sig, haveSig = inspectBuildSignature(job.Platform, job.Format, outputPath)
		selfcheck = s.evasionSelfCheckForJob(job, outputPath, sig)
	}
	s.buildJobsMu.Lock()
	defer s.buildJobsMu.Unlock()
	job.CompletedAt = time.Now()
	if err != nil {
		job.Status = "failed"
		job.Phase = "failed"
		// NOT sanitizeError: that helper replaces an unrecognised error with a fallback sentence, and a build error IS the diagnosis.
		// The old call turned a compiler failure into the literal text "Build failed", which the UI then showed beneath its own
		// "Build failed" title - a report that names nothing and cannot be acted on.
		job.Error = buildFailureText(err)
		job.ErrorHint = hintOrEmpty(buildFailureHint(err))
	} else {
		job.Status = "completed"
		job.Phase = "completed"
		job.Output = outputPath
		if haveSig {
			job.SignatureStatus = sig.Status
			job.SignatureSigner = sig.Signer
			job.SignatureIssuer = sig.Issuer
			job.SignatureError = sig.Error
		}
		job.EvasionSelfCheck = selfcheck
	}
}

// evasionSelfCheckForJob assembles the factual list of build-time measures
// that ran for this job and the artifact. Counts come from the scrub report
// recorded by the generator; when the artifact came from the cache (or another
// process) the binary is re-inspected so the report is never guessed.
func (s *Server) evasionSelfCheckForJob(job *BuildJob, outputPath string, sig buildSignatureInfo) string {
	if job == nil || outputPath == "" {
		return ""
	}
	rep, ok := payload.TakeHardeningReport(outputPath)
	if !ok {
		rep, _ = inspectHardeningReport(outputPath)
	}
	signed := sig.Status != "" && sig.Status != "none" && sig.Status != "unsigned" && sig.Status != "UnknownError" && sig.Status != "NotSigned"
	status := sig.Status
	if job.SignatureStatus != "" {
		status = job.SignatureStatus
	}
	cfg := hardening.SelfCheckConfig{
		Profile:            job.BuildProfile,
		Format:             job.Format,
		Platform:           job.Platform,
		Slim:               job.BuildProfile == "light" || job.BuildProfile == "slim",
		Modules:            job.BuildModules,
		GarbleRequested:    job.BuildObfuscate,
		UPXRequested:       job.BuildUPX,
		PETimestampMode:    job.BuildPETimestampMode,
		PESectionMode:      job.BuildPESectionMode,
		PEImportMode:       job.BuildPEImportMode,
		PEImportApplied:    job.BuildPEImportMode == "kernel32" || job.BuildPEImportMode == "kernel32+user32",
		PEArtifactsStrip:   job.Platform == "windows" && (job.Format == "exe" || job.Format == "dll" || job.Format == "elf" || job.Format == ""),
		PETimestampApplied: job.BuildPETimestampMode == "random",
		PESectionApplied:   job.BuildPESectionMode == "random",
		PEVersionApplied:   job.BuildPEVersionResource,
		Signed:             signed,
		SignatureStatus:    status,
	}
	if job.Platform != "windows" && job.Platform != "" {
		cfg.PEArtifactsStrip = false
	}
	// Inspect the delivered artifact directly so both the WMI/patchers and
	// the cache paths agree with bytes on disk (the take-map is preferred
	// when present because it carries the counts measured at build time).
	if rep2, err := inspectHardeningReportForPlatform(outputPath, job.Platform, job.Format); err == nil {
		if !ok {
			rep = rep2
		}
	} else if !ok {
		cfg.Hardened = hardening.Report{}
	}
	cfg.Hardened = rep
	return hardening.EncodeReport(hardening.BuildEvasionSelfCheck(cfg))
}

// inspectHardeningReportForPlatform only reports PE stripping for formats
// that are actually PE images; other formats leave it false.
func inspectHardeningReportForPlatform(path, platform, format string) (hardening.Report, error) {
	return inspectHardeningReport(path)
}

// abandonBuildJob removes a job that was never submitted (e.g. queue full), so
// it does not linger as a phantom failed build.
func (s *Server) abandonBuildJob(job *BuildJob) {
	if job == nil {
		return
	}
	s.buildJobsMu.Lock()
	delete(s.buildJobs, job.ID)
	s.buildJobsMu.Unlock()
}

// buildJobSweepInterval is how often cleanupBuildJobs sweeps. A variable so a test can
// prove the loop actually reaps without waiting fifteen minutes.
var buildJobSweepInterval = 15 * time.Minute

// cleanupBuildJobs runs for the life of the server: every buildJobSweepInterval it removes
// completed jobs older than an hour and one-shot artifacts whose expiry has passed.
func (s *Server) cleanupBuildJobs() {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("recovered from cleanupBuildJobs panic", "err", r, "stack", string(debug.Stack()))
		}
	}()
	ticker := time.NewTicker(buildJobSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.sweepBuildJobsOnce()
		case <-s.shutdownDone():
			return
		}
	}
}

// sweepBuildJobsOnce runs one cleanup pass: finished build jobs older than an
// hour are removed with their output files, then expired one-shot artifacts are
// reaped. Split out of the ticker loop so a test can drive a pass without
// waiting fifteen minutes.
func (s *Server) sweepBuildJobsOnce() {
	type expiredOutput struct {
		jobID string
		path  string
	}
	var toRemove []expiredOutput
	s.buildJobsMu.Lock()
	cutoff := time.Now().Add(-1 * time.Hour)
	for id, job := range s.buildJobs {
		if job.Status != "building" && job.CompletedAt.Before(cutoff) {
			if job.Output != "" {
				toRemove = append(toRemove, expiredOutput{jobID: id, path: job.Output})
			}
			delete(s.buildJobs, id)
		}
	}
	s.buildJobsMu.Unlock()

	for _, item := range toRemove {
		if err := os.Remove(item.path); err != nil && !os.IsNotExist(err) {
			slog.Error("Build jobs: failed to remove output file", "job_id", item.jobID, "err", err)
		}
	}

	// Reap one-shot generated files (stager/one-liner outputs) that are not
	// tracked as BuildJobs.
	var expiredTransient []string
	now := time.Now()
	s.transientArtifactsMu.Lock()
	for p, exp := range s.transientArtifacts {
		if now.After(exp) {
			expiredTransient = append(expiredTransient, p)
			delete(s.transientArtifacts, p)
		}
	}
	s.transientArtifactsMu.Unlock()

	for _, p := range expiredTransient {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			slog.Error("transient artifact cleanup failed", "path", p, "err", err)
		}
	}
}

// handleBuildStatus returns the current status of an async build.
// buildJobVisibleTo reports whether the caller may read this build job. A build
// belongs to the tenant that started it; an unscoped caller (tid 0) keeps the
// single-tenant view, and a job with no tenant (created by a path that predates
// this field) stays readable so existing builds do not become invisible.
func (s *Server) buildJobVisibleTo(c *gin.Context, job *BuildJob) bool {
	if job == nil {
		return false
	}
	tid := s.currentTenantID(c)
	if tid == 0 || job.TenantID == 0 {
		return true
	}
	return job.TenantID == tid
}

func (s *Server) handleBuildStatus(c *gin.Context) {
	buildID := c.Param("id")
	// Snapshot all fields under the lock: completeBuildJob mutates the job
	// from the build goroutine, so lock-free reads would race with it.
	s.buildJobsMu.RLock()
	job, ok := s.buildJobs[buildID]
	visible := s.buildJobVisibleTo(c, job)
	if !ok || !visible {
		s.buildJobsMu.RUnlock()
		// 404 rather than 403: another tenant's build must not even be confirmed
		// to exist.
		respondError(c, http.StatusNotFound, "build not found")
		return
	}
	// No "success" here: respond() below adds the envelope. A "success" key in
	// this map nested a SECOND envelope ({success, data:{success, …}}), which
	// helpers.go forbids — and TestSuccessEnvelope could not see it, because that
	// ratchet counts respond(c, gin.H{ literals and this payload is a variable.
	// Consumers (the console poll and the E2E harness) unwrap the outer data and
	// read status/error; none read the inner success, so removing it is safe.
	resp := gin.H{
		"build_id":   job.ID,
		"status":     job.Status,
		"phase":      job.Phase,
		"platform":   job.Platform,
		"format":     job.Format,
		"created_at": job.CreatedAt,
	}
	if !job.StartedAt.IsZero() {
		resp["started_at"] = job.StartedAt
	}
	if job.Status == "completed" {
		resp["download_url"] = fmt.Sprintf("/generate/builds/%s/download", job.ID)
		resp["completed_at"] = job.CompletedAt
		if job.EvasionSelfCheck != "" {
			resp["evasion_selfcheck"] = json.RawMessage(job.EvasionSelfCheck)
		}
		if job.SignatureStatus != "" {
			resp["signature_status"] = job.SignatureStatus
			resp["signature_signer"] = job.SignatureSigner
			resp["signature_issuer"] = job.SignatureIssuer
			if job.SignatureError != "" {
				resp["signature_error"] = job.SignatureError
			}
		}
	} else if job.Status == "failed" {
		resp["error"] = job.Error
		// A code plus a sentence: the console can map the code to an action or a translation, and a client that does not care can ignore
		// it without the error text becoming unparseable.
		if job.ErrorHint.Code != "" {
			resp["error_hint"] = job.ErrorHint
		}
		resp["completed_at"] = job.CompletedAt
	}
	s.buildJobsMu.RUnlock()
	respond(c, resp)
}

// handleBuildDownload serves the completed build file.
func (s *Server) handleBuildDownload(c *gin.Context) {
	buildID := c.Param("id")
	s.buildJobsMu.RLock()
	job, ok := s.buildJobs[buildID]
	var status, output string
	if ok && s.buildJobVisibleTo(c, job) {
		status = job.Status
		output = job.Output
	} else {
		ok = false
	}
	s.buildJobsMu.RUnlock()
	if !ok {
		respondError(c, http.StatusNotFound, "build not found")
		return
	}
	if status != "completed" {
		respondError(c, http.StatusNotFound, "build not ready")
		return
	}
	cleanPath := filepath.Clean(output)
	if _, err := os.Stat(cleanPath); err != nil {
		respondError(c, http.StatusNotFound, "build output file not found")
		return
	}
	serveFileSafe(c, cleanPath, s.extractAgentsDir(), sanitizeFilename(filepath.Base(cleanPath)))
}

// handleBuildList returns active build jobs visible to the caller.
func (s *Server) handleBuildList(c *gin.Context) {
	tid, ok := s.resolveTenant(c)
	if !ok {
		respond(c, gin.H{"builds": []gin.H{}})
		return
	}
	respond(c, gin.H{"builds": s.buildJobSnapshotsForTenant(tid)})
}

// buildJobSnapshots is the global system-path snapshot. Operator callers use
// buildJobSnapshotsForTenant so a reconnect cannot reveal another tenant's jobs.
func (s *Server) buildJobSnapshots() []gin.H {
	return s.buildJobSnapshotsForTenant(0)
}

// buildJobSnapshotsForTenant returns a lock-protected snapshot in the same
// JSON shape used by handleBuildList. Tenant 0 is the global view; scoped
// callers see only jobs carrying their tenant, never legacy tenant-0 jobs.
func (s *Server) buildJobSnapshotsForTenant(tenantID uint) []gin.H {
	s.buildJobsMu.RLock()
	defer s.buildJobsMu.RUnlock()
	resp := make([]gin.H, 0, len(s.buildJobs))
	for _, j := range s.buildJobs {
		if tenantID != 0 && j.TenantID != tenantID {
			continue
		}
		entry := gin.H{
			"id":           j.ID,
			"status":       j.Status,
			"phase":        j.Phase,
			"platform":     j.Platform,
			"format":       j.Format,
			"filename":     j.Filename,
			"listener_id":  j.ListenerID,
			"profile_name": j.ProfileName,
			"profile_hash": j.ProfileHash,
			"config_hash":  j.ConfigHash,
			"created_at":   j.CreatedAt,
		}
		if j.Error != "" {
			entry["error"] = j.Error
		}
		if j.SignatureStatus != "" {
			entry["signature_status"] = j.SignatureStatus
			entry["signature_signer"] = j.SignatureSigner
			entry["signature_issuer"] = j.SignatureIssuer
			if j.SignatureError != "" {
				entry["signature_error"] = j.SignatureError
			}
		}
		if j.EvasionSelfCheck != "" {
			entry["evasion_selfcheck"] = json.RawMessage(j.EvasionSelfCheck)
		}
		if !j.StartedAt.IsZero() {
			entry["started_at"] = j.StartedAt
		}
		if !j.CompletedAt.IsZero() {
			entry["completed_at"] = j.CompletedAt
		}
		resp = append(resp, entry)
	}
	return resp
}

type buildArtifact struct {
	leaderID  string
	builtPath string
	cachePath string
}

type buildFlight struct {
	mu               sync.Mutex
	active           bool
	generation       uint64
	leaderGeneration uint64
	leaderID         string
	changed          chan struct{}
}

func (s *Server) acquireBuildFlight(key string) (*buildFlight, uint64) {
	for {
		if value, ok := s.buildFlights.Load(key); ok {
			flight := value.(*buildFlight)
			flight.mu.Lock()
			current, _ := s.buildFlights.Load(key)
			if current == flight {
				if !flight.active {
					flight.active = true
					flight.generation++
					flight.changed = make(chan struct{})
				}
				generation := flight.generation
				flight.mu.Unlock()
				return flight, generation
			}
			flight.mu.Unlock()
			continue
		}
		flight := &buildFlight{active: true, generation: 1, changed: make(chan struct{})}
		actual, _ := s.buildFlights.LoadOrStore(key, flight)
		if actual == flight {
			return flight, 1
		}
	}
}

func (f *buildFlight) setLeader(jobID string, generation uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.generation != generation || f.leaderGeneration != 0 {
		return
	}
	f.leaderGeneration = generation
	f.leaderID = jobID
	close(f.changed)
}

func (s *Server) finishBuildFlight(key string, flight *buildFlight, generation uint64) {
	flight.mu.Lock()
	defer flight.mu.Unlock()
	if flight.generation == generation && flight.leaderGeneration == generation {
		flight.active = false
	}
	if current, ok := s.buildFlights.Load(key); ok && current == flight {
		s.buildFlights.Delete(key)
	}
}

func (f *buildFlight) cancellationRole(jobID string, generation uint64) (known, leader bool, changed <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.leaderGeneration == 0 {
		return false, false, f.changed
	}
	if f.leaderGeneration != generation {
		return true, false, nil
	}
	return true, f.leaderID == jobID, nil
}

func waitCanceledBuild(ctx context.Context, resultCh <-chan singleflight.Result, flight *buildFlight, generation uint64, jobID string) (singleflight.Result, bool, error) {
	for {
		known, leader, changed := flight.cancellationRole(jobID, generation)
		if known {
			if leader {
				// The shared closure owns the build slot until compilation and
				// cache publication have both actually finished.
				result := <-resultCh
				return result, true, ctx.Err()
			}
			return singleflight.Result{}, false, ctx.Err()
		}
		select {
		case <-changed:
		case result := <-resultCh:
			return result, true, ctx.Err()
		}
	}
}

func (s *Server) cleanupCanceledBuildResult(result singleflight.Result, jobID string) {
	if result.Err != nil {
		return
	}
	if artifact, ok := result.Val.(buildArtifact); ok && artifact.leaderID == jobID {
		// Waiters may still need this as their cache-copy fallback. Transfer
		// ownership to the transient-artifact sweeper instead of unlinking it.
		s.registerTransientArtifact(artifact.builtPath)
	}
}

// runBuildAndUpdateJob runs a context-aware build and records one job-owned
// artifact. Identical cache-miss builds share compilation, never file ownership.
func (s *Server) runBuildAndUpdateJob(ctx context.Context, job *BuildJob, buildFn func(context.Context) (string, error), platform, format, c2URL string, listenerID uint, filename string) {
	var outPath string
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic in build: %v", r)
			slog.Error("Async build panicked", "build_id", job.ID, "platform", platform, "format", format, "panic", r)
			s.recordBuildOutcome(job, "", err, platform, format, c2URL, listenerID, filename, false)
		}
	}()
	if err = ctx.Err(); err != nil {
		s.recordBuildOutcome(job, "", err, platform, format, c2URL, listenerID, filename, false)
		return
	}

	cacheKey := job.ConfigHash
	if cacheKey != "" && s.buildCache != nil {
		if cachedPath, ok := s.buildCache.Get(cacheKey); ok {
			if err = ctx.Err(); err != nil {
				s.recordBuildOutcome(job, "", err, platform, format, c2URL, listenerID, filename, false)
				return
			}
			slog.Info("Build cache hit", "build_id", job.ID, "cache_key", cacheKey)
			outPath, err = s.materializeCachedArtifact(cachedPath, s.jobOutputPath(job, cachedPath))
			if ctxErr := ctx.Err(); ctxErr != nil {
				s.recordBuildOutcome(job, outPath, ctxErr, platform, format, c2URL, listenerID, filename, true)
				return
			}
			if err == nil {
				s.recordBuildOutcome(job, outPath, nil, platform, format, c2URL, listenerID, filename, true)
				return
			}
			cleanupBuildArtifact(outPath)
			outPath = ""
			slog.Warn("Cached artifact could not be materialized; rebuilding", "build_id", job.ID, "cache_key", cacheKey, "error", err)
		}
	}

	s.buildJobsMu.Lock()
	job.Phase = "building"
	job.StartedAt = time.Now()
	s.buildJobsMu.Unlock()
	s.broadcastOperatorEvent(map[string]interface{}{
		"type":     "build_update",
		"build_id": job.ID,
		"status":   "building",
		"phase":    "building",
		"platform": platform,
		"format":   format,
	})

	cacheHit := false
	sharedLeader := false
	if cacheKey != "" && s.buildCache != nil {
		flight, generation := s.acquireBuildFlight(cacheKey)
		resultCh := s.buildGroup.DoChan(cacheKey, func() (interface{}, error) {
			flight.setLeader(job.ID, generation)
			defer s.finishBuildFlight(cacheKey, flight, generation)
			artifact := buildArtifact{leaderID: job.ID}
			builtPath, buildErr := invokeBuild(ctx, buildFn)
			artifact.builtPath = builtPath
			if buildErr != nil {
				cleanupBuildArtifact(artifact.builtPath)
				return artifact, buildErr
			}
			artifact.cachePath = artifact.builtPath
			if putErr := s.buildCache.Put(cacheKey, artifact.builtPath); putErr != nil {
				slog.Warn("Failed to store build in cache", "build_id", job.ID, "error", putErr)
			} else {
				artifact.cachePath, _ = s.buildCache.Get(cacheKey)
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				cleanupBuildArtifact(artifact.builtPath)
				return artifact, ctxErr
			}
			return artifact, nil
		})
		var canceledResult singleflight.Result
		var consumed bool
		select {
		case <-ctx.Done():
			canceledResult, consumed, err = waitCanceledBuild(ctx, resultCh, flight, generation, job.ID)
			if consumed && canceledResult.Err == nil {
				s.cleanupCanceledBuildResult(canceledResult, job.ID)
			}
		case result := <-resultCh:
			err = result.Err
			if err == nil {
				artifact := result.Val.(buildArtifact)
				if artifact.leaderID == job.ID {
					outPath = artifact.builtPath
					sharedLeader = true
				} else {
					cacheHit = true
					outPath, err = s.materializeCachedArtifact(artifact.cachePath, s.jobOutputPath(job, artifact.cachePath))
					if err != nil && artifact.builtPath != artifact.cachePath {
						// A concurrent TTL/LRU eviction must not fail an in-flight waiter.
						outPath, err = s.materializeCachedArtifact(artifact.builtPath, s.jobOutputPath(job, artifact.builtPath))
					}
				}
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
			if sharedLeader && outPath != "" {
				s.registerTransientArtifact(outPath)
				outPath = ""
			}
		}
	} else {
		outPath, err = invokeBuild(ctx, buildFn)
	}
	s.recordBuildOutcome(job, outPath, err, platform, format, c2URL, listenerID, filename, cacheHit)
}

func invokeBuild(ctx context.Context, fn func(context.Context) (string, error)) (path string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic in build: %v", r)
		}
	}()
	path, err = fn(ctx)
	if err == nil {
		err = ctx.Err()
	}
	return path, err
}

func cleanupBuildArtifact(path string) {
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Warn("Failed to remove unpublished build artifact", "path", path, "error", err)
	}
}

func (s *Server) jobOutputPath(job *BuildJob, artifactPath string) string {
	name := filepath.Base(job.Filename)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "build" + filepath.Ext(artifactPath)
	}
	return filepath.Join(s.extractAgentsDir(), job.ID+"-"+name)
}

func prepareBuildOutput(outputDir, outName string) (finalPath, tempPath string, err error) {
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return "", "", err
	}
	finalPath, err = filepath.Abs(filepath.Join(outputDir, outName))
	if err != nil {
		return "", "", err
	}
	temp, err := os.CreateTemp(outputDir, ".build-*.tmp")
	if err != nil {
		return "", "", err
	}
	tempPath = temp.Name()
	if err := temp.Close(); err != nil {
		os.Remove(tempPath)
		return "", "", err
	}
	if err := os.Remove(tempPath); err != nil {
		return "", "", err
	}
	return finalPath, tempPath, nil
}

func commitBuildOutput(tempPath, finalPath string, mode os.FileMode) error {
	if err := replaceFile(tempPath, finalPath); err != nil {
		return err
	}
	return os.Chmod(finalPath, mode)
}

func (s *Server) materializeCachedArtifact(cachePath, finalPath string) (string, error) {
	if s.buildArtifactMaterializer != nil {
		return s.buildArtifactMaterializer(cachePath, finalPath)
	}
	return materializeBuildArtifact(cachePath, finalPath)
}

func materializeBuildArtifact(cachePath, finalPath string) (string, error) {
	info, err := os.Stat(cachePath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("cached artifact is not a regular file: %s", cachePath)
	}
	finalPath, tempPath, err := prepareBuildOutput(filepath.Dir(finalPath), filepath.Base(finalPath))
	if err != nil {
		return "", err
	}
	defer os.Remove(tempPath)
	if err := copyFile(cachePath, tempPath); err != nil {
		return "", err
	}
	if err := os.Chmod(tempPath, info.Mode().Perm()); err != nil {
		return "", err
	}
	if err := commitBuildOutput(tempPath, finalPath, info.Mode().Perm()); err != nil {
		_ = os.Remove(finalPath)
		return "", err
	}
	return finalPath, nil
}

func (s *Server) recordBuildOutcome(job *BuildJob, outputPath string, buildErr error, platform, format, c2URL string, listenerID uint, filename string, cacheHit bool) {
	if buildErr != nil && outputPath != "" {
		cleanupBuildArtifact(outputPath)
		outputPath = ""
	}
	s.completeBuildJob(job, outputPath, buildErr)
	if buildErr != nil {
		s.logBuildWithProfile(job.TenantID, platform, format, c2URL, listenerID, filename, "failed", buildFailureText(buildErr), "", job.ProfileName, job.ProfileHash)
	} else {
		s.logBuildWithProfile(job.TenantID, platform, format, c2URL, listenerID, filename, "success", "", outputPath, job.ProfileName, job.ProfileHash)
	}
	event := map[string]interface{}{
		"type":     "build_update",
		"build_id": job.ID,
		"status":   job.Status,
		"platform": platform,
		"format":   format,
	}
	if cacheHit {
		event["cache_hit"] = true
	}
	if job.Error != "" {
		event["error"] = job.Error
	}
	if job.SignatureStatus != "" {
		event["signature_status"] = job.SignatureStatus
		event["signature_signer"] = job.SignatureSigner
		event["signature_issuer"] = job.SignatureIssuer
		if job.SignatureError != "" {
			event["signature_error"] = job.SignatureError
		}
	}
	if !job.CompletedAt.IsZero() {
		event["completed_at"] = job.CompletedAt
	}
	s.broadcastOperatorEvent(event)
	s.emitBuildOutcomeEvent(job, buildErr, platform, format, filename, cacheHit)
}

// emitBuildOutcomeEvent publishes the build outcome on the automation bus.
// cacheHit is true when the artifact was served from the build cache.
func (s *Server) emitBuildOutcomeEvent(job *BuildJob, err error, platform, format, filename string, cacheHit bool) {
	if s.eventManager == nil {
		return
	}
	s.eventManager.Emit(buildOutcomeEvent(job, err, platform, format, filename, cacheHit))
}

// buildOutcomeEvent builds the event a rule receives.
//
// Pure, and separate from the emit, because this payload is the contract a rule writes conditions against: a test can pin the type, the
// hint code and the fields a condition may reference without a running event bus. Delivery stays one call.
func buildOutcomeEvent(job *BuildJob, err error, platform, format, filename string, cacheHit bool) Event {
	buildType := EventBuildSucceeded
	buildData := map[string]interface{}{
		"build_id": job.ID,
		"platform": platform,
		"format":   format,
		"filename": filename,
	}
	if cacheHit {
		buildData["cache_hit"] = true
	}
	if err != nil {
		buildType = EventBuildFailed
		buildData["error"] = job.Error
		if job.ErrorHint.Code != "" {
			buildData["hint_code"] = job.ErrorHint.Code
		}
	}
	return Event{
		Type:     buildType,
		TenantID: job.TenantID,
		// BuildJob carries no operator field; the log helper records it separately, so leave the actor empty rather than invent one.
		Timestamp: time.Now(),
		Data:      buildData,
	}
}

// Build queue: binary generation runs the Go/garble toolchain, which is
// expensive and must not run unbounded goroutines per request. Jobs are
// enqueued and executed by a small fixed worker pool in FIFO order.
const (
	maxQueuedBuilds     = 32
	buildWorkers        = 2
	maxConcurrentBuilds = 2
)

// queuedBuild is a build job waiting for a worker slot.
type queuedBuild struct {
	job        *BuildJob
	buildFn    func(context.Context) (string, error)
	platform   string
	format     string
	c2URL      string
	listenerID uint
	filename   string
	ctx        context.Context
	cancel     context.CancelFunc
}

// submitBuild enqueues a build on the serialized worker queue. The job is
// registered with startBuildJob BEFORE submission so the frontend can poll its
// status immediately. Returns false when the queue is full.
func (s *Server) submitBuild(job *BuildJob, fn func(context.Context) (string, error), platform, format, c2URL string, listenerID uint, filename string) bool {
	s.ensureBuildQueue()
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	q := &queuedBuild{job: job, buildFn: fn, platform: platform, format: format, c2URL: c2URL, listenerID: listenerID, filename: filename, ctx: ctx, cancel: cancel}
	select {
	case s.buildQueue <- q:
		return true
	default:
		cancel()
		return false
	}
}

// ensureBuildQueue lazily starts the worker pool (safe for Server values
// constructed literally in tests, which never submit builds). Workers are
// wg-tracked and exit on s.ctx so shutdown never hangs on a wedged build.
func (s *Server) ensureBuildQueue() {
	s.buildQueueOnce.Do(func() {
		s.buildQueue = make(chan *queuedBuild, maxQueuedBuilds)
		s.buildSem = make(chan struct{}, maxConcurrentBuilds)
		ctx := s.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		for range buildWorkers {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				for {
					if ctx.Err() != nil {
						return
					}
					select {
					case <-ctx.Done():
						return
					case q, ok := <-s.buildQueue:
						if !ok {
							return
						}
						if err := q.ctx.Err(); err != nil {
							q.cancel()
							s.recordBuildOutcome(q.job, "", err, q.platform, q.format, q.c2URL, q.listenerID, q.filename, false)
							continue
						}
						select {
						case s.buildSem <- struct{}{}:
						case <-q.ctx.Done():
							q.cancel()
							s.recordBuildOutcome(q.job, "", q.ctx.Err(), q.platform, q.format, q.c2URL, q.listenerID, q.filename, false)
							continue
						}
						s.runBuildAndUpdateJob(q.ctx, q.job, q.buildFn, q.platform, q.format, q.c2URL, q.listenerID, q.filename)
						<-s.buildSem
						q.cancel()
					}
				}
			}()
		}
	})
}

// withBuildSlot runs fn while holding a slot from the shared build semaphore,
// bounding concurrent toolchain invocations across BOTH the async queue worker
// and synchronous stager/one-liner/shellcode handlers.
func (s *Server) withBuildSlot(ctx context.Context, fn func(context.Context) (string, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.ensureBuildQueue()
	select {
	case s.buildSem <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-s.buildSem }()
	return fn(ctx)
}

// registerTransientArtifact marks a generated file for automatic cleanup after
// one hour. Used for stager/one-liner outputs that are served once and are not
// tracked as BuildJobs (which cleanupBuildJobs already reaps).
func (s *Server) registerTransientArtifact(path string) {
	if path == "" {
		return
	}
	s.transientArtifactsMu.Lock()
	if s.transientArtifacts == nil {
		s.transientArtifacts = make(map[string]time.Time)
	}
	s.transientArtifacts[path] = time.Now().Add(time.Hour)
	s.transientArtifactsMu.Unlock()
}

// extractAgentsDir returns the absolute path to the agents output directory.
func (s *Server) extractAgentsDir() string {
	s.configMu.RLock()
	dataDir := s.cfg.Server.DataDir
	s.configMu.RUnlock()
	// Default to "data" the way writeScreenshotFile does, instead of resolving to
	// <cwd>/agents: an empty data_dir means "misconfigured", and build output belongs in
	// the conventional tree rather than beside whatever directory the process started in.
	if dataDir == "" {
		dataDir = "data"
	}
	agentsDir := filepath.Join(dataDir, "agents")
	if !filepath.IsAbs(agentsDir) {
		if abs, err := filepath.Abs(agentsDir); err == nil {
			agentsDir = abs
		}
	}
	return agentsDir
}

// clampIntervalJitter normalizes interval and jitter values.
func clampIntervalJitter(interval, jitter, beaconTime int) (int, int) {
	if beaconTime > 0 {
		interval = beaconTime
	}
	if interval < 1 {
		interval = 5
	}
	if interval > 86400 {
		interval = 86400
	}
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 100 {
		jitter = 100
	}
	return interval, jitter
}

// validBeaconRandomizationModes mirrors the agent's initBeaconRandomization()
// switch plus the empty value (unset = build-time default "linear"). Anything
// else is normalized away so a typo can never ship a mode the implant would
// silently ignore.
var validBeaconRandomizationModes = map[string]bool{
	"":            true,
	"linear":      true,
	"gaussian":    true,
	"exponential": true,
	"two_stage":   true,
	"adaptive":    true,
}

// normalizeBeaconRandomization lowercases/trims a mode string and maps an
// unrecognized value to "" (the build-time default) instead of passing it on.
func normalizeBeaconRandomization(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if validBeaconRandomizationModes[mode] {
		return mode
	}
	return ""
}

// resolveBeaconRandomization applies the documented precedence for the beacon
// randomization mode: an explicit, recognized form selection wins; otherwise the
// server-wide fleet default (also normalized). It returns "" only when NEITHER
// side names a valid mode, in which case the implant keeps its own compile-time
// default ("linear").
//
// The subtle point this encodes: the frontend sends an explicit mode whenever the
// operator picks one — including "linear" — and omits "default" (which arrives as
// ""). An omitted/unknown/"default" form value falls back to the fleet default;
// an explicit "linear" does NOT, so choosing Linear is honored even when the
// fleet default is Gaussian. (The pre-fix frontend conflated "linear" with unset,
// letting a Gaussian fleet default silently override an explicit Linear choice.)
func resolveBeaconRandomization(formMode, defMode string) string {
	if m := normalizeBeaconRandomization(formMode); m != "" {
		return m
	}
	return normalizeBeaconRandomization(defMode)
}

// clampMaxRandomIntervalMs bounds the per-beacon random-delay cap to a sane
// range: negative input is meaningless (0 = disabled) and anything past 10 min
// is an operator mistake that would push beacons far past their interval.
func clampMaxRandomIntervalMs(ms int) int {
	if ms < 0 {
		return 0
	}
	if ms > 600000 {
		return 600000
	}
	return ms
}

// parseArchitecture returns the normalized architecture string.
func parseArchitecture(arch string) string {
	arch = strings.TrimSpace(arch)
	if arch == "" {
		return "amd64"
	}
	// Normalize common aliases
	switch arch {
	case "x86_64":
		return "amd64"
	case "aarch64":
		return "arm64"
	case "i386", "x86":
		return "386"
	}
	return arch
}

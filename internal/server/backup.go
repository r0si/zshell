package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
)

const (
	backupKeySize   = 32
	backupIVSize    = 12
	backupSaltSize  = 16
	backupTagSize   = 16
	backupTimestamp = "20060102_150405"
)

type BackupManager struct {
	db        *gorm.DB
	dbPath    string
	backupDir string
	key       []byte
	keyID     string
	running   bool
	mu        sync.Mutex
	// runMu serialises snapshot creation (scheduled vs manual).
	runMu  sync.Mutex
	ticker *time.Ticker
	stopCh chan struct{}
	// done closes when the schedule goroutine has returned. Stop waits on it so a
	// caller (Shutdown, a test cleaning up its temp dir) is not racing a backup that is
	// still writing files.
	done chan struct{}
	// retain is how many encrypted .fbk snapshots to keep (>=1). The previous
	// hard-coded 7 made retention a non-operational decision.
	retain int
	// lastSuccess / lastFailure back the freshness metrics, so a silently
	// failing backup job is visible in Prometheus and /ready.
	lastSuccess time.Time
	lastFailure time.Time
	lastError   string
	// resultObserver is called exactly once by noteBackupResult, after the
	// health state is updated. Scheduled and manual runs share this path.
	resultObserver func(error)
	// Startup failures are distinct from backup attempts: a manager that never
	// started must be visible without inflating backup_failures_total.
	lastStartError string
	// Restore evidence is kept separately from backup freshness.
	lastRestore        time.Time
	lastRestoreFailure time.Time
	lastRestoreError   string
	// Sidecar, when set, supplies non-secret snapshot metadata written
	// alongside each .fbk (key fingerprint, server identity). The restore
	// path compares key_id up front for an early, explicit mismatch error.
	Sidecar func() backupSidecar
}

// defaultBackupRetention keeps the historical behaviour when the operator has
// not chosen a retention count.
const defaultBackupRetention = 7

// SetRetention configures how many encrypted snapshots are kept.
func (bm *BackupManager) SetRetention(n int) {
	if n < 1 {
		return
	}
	bm.mu.Lock()
	bm.retain = n
	bm.mu.Unlock()
}

func (bm *BackupManager) retention() int {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if bm.retain < 1 {
		return defaultBackupRetention
	}
	return bm.retain
}

type BackupHealth struct {
	Enabled            bool      `json:"enabled"`
	Retain             int       `json:"retain"`
	LastSuccess        time.Time `json:"last_success,omitempty"`
	LastFailure        time.Time `json:"last_failure,omitempty"`
	LastError          string    `json:"last_error,omitempty"`
	AgeSeconds         float64   `json:"age_seconds"`
	NeverSucceeded     bool      `json:"never_succeeded"`
	ManagerUp          bool      `json:"manager_up"`
	Ready              bool      `json:"ready"`
	Warnings           []string  `json:"warnings,omitempty"`
	ProbedAt           time.Time `json:"probed_at"`
	SnapshotDir        string    `json:"snapshot_dir"`
	LastRestore        time.Time `json:"last_restore,omitempty"`
	LastRestoreFailure time.Time `json:"last_restore_failure,omitempty"`
	LastRestoreError   string    `json:"last_restore_error,omitempty"`
}

// Health reports backup and restore-verification freshness. AgeSeconds remains
// zero in JSON until the first success for compatibility; NeverSucceeded and
// Ready make that state explicit, while Prometheus exports an infinite age.
func (bm *BackupManager) Health() BackupHealth {
	now := time.Now().UTC()
	bm.mu.Lock()
	retain := bm.retain
	if retain < 1 {
		retain = defaultBackupRetention
	}
	h := BackupHealth{
		Enabled:            true,
		Retain:             retain,
		LastSuccess:        bm.lastSuccess,
		LastFailure:        bm.lastFailure,
		LastError:          bm.lastError,
		NeverSucceeded:     bm.lastSuccess.IsZero(),
		ManagerUp:          bm.running && bm.lastStartError == "",
		Warnings:           []string{},
		ProbedAt:           now,
		SnapshotDir:        bm.backupDir,
		LastRestore:        bm.lastRestore,
		LastRestoreFailure: bm.lastRestoreFailure,
		LastRestoreError:   bm.lastRestoreError,
	}
	bm.mu.Unlock()
	if !h.LastSuccess.IsZero() {
		h.AgeSeconds = time.Since(h.LastSuccess).Seconds()
		if h.AgeSeconds < 0 {
			h.AgeSeconds = 0
		}
	}
	if !h.ManagerUp {
		h.Warnings = append(h.Warnings, "backup manager is not running")
	}
	if h.NeverSucceeded {
		h.Warnings = append(h.Warnings, "no encrypted database backup has succeeded")
	} else if h.LastFailure.After(h.LastSuccess) {
		h.Warnings = append(h.Warnings, "latest backup attempt failed: "+h.LastError)
	}
	h.Ready = len(h.Warnings) == 0
	return h
}

func (bm *BackupManager) noteBackupResult(err error) {
	bm.mu.Lock()
	if err != nil {
		bm.lastFailure = time.Now()
		bm.lastError = err.Error()
	} else {
		bm.lastSuccess = time.Now()
		bm.lastError = ""
	}
	observer := bm.resultObserver
	bm.mu.Unlock()
	if observer != nil {
		observer(err)
	}
}

// setResultObserver connects the manager's single result path to Prometheus.
// It does not replay earlier results; production installs it before Start.
func (bm *BackupManager) setResultObserver(observer func(error)) {
	bm.mu.Lock()
	bm.resultObserver = observer
	bm.mu.Unlock()
}

func (bm *BackupManager) noteManagerFailure(err error) {
	if err == nil {
		return
	}
	bm.mu.Lock()
	if !bm.running {
		bm.lastStartError = err.Error()
	}
	bm.mu.Unlock()
}

func (bm *BackupManager) noteRestoreResult(err error) {
	now := time.Now().UTC()
	bm.mu.Lock()
	if err != nil {
		bm.lastRestoreFailure = now
		bm.lastRestoreError = err.Error()
	} else {
		bm.lastRestore = now
		bm.lastRestoreError = ""
	}
	bm.mu.Unlock()
}

// backupSidecar is the non-secret companion of a .fbk file. It deliberately
// carries no key material or credentials — only identity needed to validate
// a restore before attempting decryption.
type backupSidecar struct {
	Version         string           `json:"version"`
	CreatedAt       string           `json:"created_at"`
	KeyID           string           `json:"key_id"`
	ServerVersion   string           `json:"server_version"`
	Host            string           `json:"host"`
	Port            int              `json:"port"`
	TLSEnabled      bool             `json:"tls_enabled"`
	DBDriver        string           `json:"db_driver"`
	Format          string           `json:"format,omitempty"`
	StartedAt       string           `json:"started_at,omitempty"`
	CompletedAt     string           `json:"completed_at,omitempty"`
	RestoredAt      string           `json:"restored_at,omitempty"`
	DurationSeconds float64          `json:"duration_seconds,omitempty"`
	SizeBytes       int64            `json:"size_bytes,omitempty"`
	SHA256          string           `json:"sha256,omitempty"`
	RowCounts       map[string]int64 `json:"row_counts,omitempty"`
}

func NewBackupManager(db *gorm.DB, dbPath, backupDir, key string) (*BackupManager, error) {
	var backupKey []byte
	if key != "" {
		parsedKey, err := hex.DecodeString(key)
		if err != nil {
			return nil, err
		}
		if len(parsedKey) != backupKeySize {
			return nil, fmt.Errorf("backup key must be %d bytes (64 hex chars)", backupKeySize)
		}
		backupKey = parsedKey
	} else {
		// Refuse to run scheduled encrypted backups without a configured
		// key: the old random-key fallback produced .fbk files that became
		// permanently unrestorable after the next restart, discovered only
		// at disaster time. Set crypto.backup_key explicitly.
		return nil, fmt.Errorf("crypto.backup_key is not configured: scheduled encrypted backups refuse to start without it")
	}

	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return nil, err
	}

	// keyID fingerprints the actual key (not a date): restores and sidecars
	// can name exactly which key generation they belong to.
	sum := sha256.Sum256(backupKey)
	return &BackupManager{
		db:        db,
		dbPath:    dbPath,
		backupDir: backupDir,
		key:       backupKey,
		keyID:     hex.EncodeToString(sum[:])[:8],
	}, nil
}

// isSQLiteDB reports whether the live connection is SQLite.
func isSQLiteDB(db *gorm.DB) bool {
	if db == nil || db.Dialector == nil {
		return false
	}
	return db.Dialector.Name() == "sqlite"
}

func databaseDriver(database *gorm.DB) string {
	if database == nil || database.Dialector == nil {
		return "unknown"
	}
	return database.Dialector.Name()
}

func (bm *BackupManager) Start(cronSchedule string) error {
	duration, err := parseCronSchedule(cronSchedule)
	if err != nil {
		bm.noteManagerFailure(err)
		return err
	}
	bm.mu.Lock()
	if bm.running {
		bm.mu.Unlock()
		return nil
	}
	bm.running = true
	bm.lastStartError = ""

	slog.Info("Backup manager started", "schedule", cronSchedule, "interval", duration)

	ticker := time.NewTicker(duration)
	stopCh := make(chan struct{})
	done := make(chan struct{})
	// Keep initialization atomic under the lock acquired above. Locking again
	// here deadlocks Start before it can publish the scheduler handles.
	bm.ticker = ticker
	bm.stopCh = stopCh
	bm.done = done
	bm.mu.Unlock()
	// The goroutine must use the local ticker: Stop() sets bm.ticker = nil
	// under the mutex, and reading the field from here raced that write.
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("recovered from panic", "err", r, "stack", string(debug.Stack()))
			}
		}()
		bm.PerformBackup()
		for {
			select {
			case <-ticker.C:
				bm.PerformBackup()
			case <-stopCh:
				return
			}
		}
	}()

	return nil
}

func (bm *BackupManager) Stop() {
	bm.mu.Lock()
	bm.running = false
	if bm.ticker != nil {
		bm.ticker.Stop()
		bm.ticker = nil
	}
	if bm.stopCh != nil {
		close(bm.stopCh)
		bm.stopCh = nil
	}
	done := bm.done
	bm.done = nil
	bm.mu.Unlock()

	// Wait for the goroutine to actually return: it may be inside PerformBackup, and a
	// caller that proceeds immediately (Shutdown closing the DB, a test removing its
	// temp dir) would race the files it is still writing.
	if done != nil {
		timer := time.NewTimer(backupStopDrainTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			slog.Warn("Backup manager stopped with a run still in flight", "timeout", backupStopDrainTimeout)
		}
	}
	slog.Info("Backup manager stopped")
}

// backupStopDrainTimeout bounds how long Stop waits for an in-flight backup.
const backupStopDrainTimeout = 30 * time.Second

func parseCronSchedule(schedule string) (time.Duration, error) {
	switch schedule {
	case "hourly":
		return 1 * time.Hour, nil
	case "daily":
		return 24 * time.Hour, nil
	case "weekly":
		return 7 * 24 * time.Hour, nil
	case "monthly":
		return 30 * 24 * time.Hour, nil
	default:
		duration, err := time.ParseDuration(schedule)
		if err != nil {
			return 0, fmt.Errorf("invalid backup schedule: %s", schedule)
		}
		if duration <= 0 {
			return 0, fmt.Errorf("backup schedule duration must be positive: %s", schedule)
		}
		return duration, nil
	}
}

func (bm *BackupManager) PerformBackup() error {
	bm.mu.Lock()
	if !bm.running {
		bm.mu.Unlock()
		return nil
	}
	bm.mu.Unlock()

	_, _, err := bm.createBackup()
	bm.noteBackupResult(err)
	return err
}

// createBackup runs one encrypted backup immediately, independent of the
// schedule. Used by PerformBackup (scheduled) and the manual backup
// endpoint. Returns the .fbk filename and size.
func (bm *BackupManager) createBackup() (string, int64, error) {
	// One backup at a time: a scheduled run and a manual one can overlap.
	bm.runMu.Lock()
	defer bm.runMu.Unlock()
	if !isSQLiteDB(bm.db) {
		return "", 0, fmt.Errorf("unsupported database driver %q for backups", databaseDriver(bm.db))
	}
	start := time.Now()
	slog.Info("Starting database backup")

	// Snapshot inside the backup dir (same filesystem for the later rename,
	// 0600 from creation). os.TempDir() may live on another volume and with
	// looser ACLs.
	snapshotPath := filepath.Join(bm.backupDir, fmt.Sprintf(".zshell-snapshot-%d.tmp", time.Now().UnixNano()))
	defer os.Remove(snapshotPath)

	// VACUUM INTO is the only snapshot path: the old BEGIN IMMEDIATE +
	// raw file-copy fallback held the write lock for the whole copy and
	// risked WAL inconsistency. Retry briefly on busy, then fail loudly.
	bm.mu.Lock()
	stopCh := bm.stopCh
	bm.mu.Unlock()
	var vacErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			retryTimer := time.NewTimer(time.Duration(attempt) * 500 * time.Millisecond)
			if stopCh != nil {
				select {
				case <-retryTimer.C:
				case <-stopCh:
					retryTimer.Stop()
					return "", 0, fmt.Errorf("backup cancelled during stop")
				}
			} else {
				<-retryTimer.C
			}
		}
		if vacErr = bm.db.Exec("VACUUM INTO ?", snapshotPath).Error; vacErr == nil {
			break
		}
	}
	if vacErr != nil {
		slog.Error("VACUUM INTO backup failed after retries", "error", vacErr)
		return "", 0, vacErr
	}

	backupFile := bm.nextBackupPath()

	data, err := os.ReadFile(snapshotPath)
	if err != nil {
		slog.Error("Failed to read backup file", "error", err)
		return "", 0, err
	}

	encryptedData, err := bm.encrypt(data)
	if err != nil {
		slog.Error("Failed to encrypt backup", "error", err)
		return "", 0, err
	}

	// Write atomically via temp + rename so a crash never leaves a half .fbk.
	tmpOut := backupFile + ".tmp"
	if err := os.WriteFile(tmpOut, encryptedData, 0600); err != nil {
		os.Remove(tmpOut)
		slog.Error("Failed to write backup file", "error", err)
		return "", 0, err
	}
	if err := os.Rename(tmpOut, backupFile); err != nil {
		os.Remove(tmpOut)
		slog.Error("Failed to finalize backup file", "error", err)
		return "", 0, err
	}

	slog.Info("Backup completed", "file", backupFile, "size", len(encryptedData), "duration", time.Since(start))

	if bm.Sidecar != nil {
		if err := writeBackupSidecar(backupFile+".meta.json", bm.Sidecar()); err != nil {
			slog.Warn("Failed to write backup sidecar", "err", err)
		}
	}

	bm.cleanupOldBackups()

	return filepath.Base(backupFile), int64(len(encryptedData)), nil
}

func (bm *BackupManager) nextBackupPath() string {
	timestamp := time.Now().Format(backupTimestamp)
	backupFile := filepath.Join(bm.backupDir, fmt.Sprintf("zshell_backup_%s.fbk", timestamp))
	for i := 2; ; i++ {
		if _, statErr := os.Stat(backupFile); os.IsNotExist(statErr) {
			return backupFile
		}
		backupFile = filepath.Join(bm.backupDir, fmt.Sprintf("zshell_backup_%s_%d.fbk", timestamp, i))
	}
}

func (bm *BackupManager) encrypt(data []byte) ([]byte, error) {
	return bm.encryptWithKey(data, bm.key)
}

func (bm *BackupManager) decrypt(encryptedData []byte) ([]byte, error) {
	return bm.decryptWithKey(encryptedData, bm.key)
}

func (bm *BackupManager) cleanupOldBackups() {
	files, err := os.ReadDir(bm.backupDir)
	if err != nil {
		return
	}
	bm.cleanupOldBackupsFromEntries(files)
}

func (bm *BackupManager) cleanupOldBackupsFromEntries(files []os.DirEntry) {
	bm.removeStaleTempFiles(files)

	keepCount := bm.retention()
	var backupFiles []os.FileInfo

	for _, file := range files {
		if !file.IsDir() && filepath.Ext(file.Name()) == ".fbk" {
			info, err := file.Info()
			if err != nil || info == nil {
				continue
			}
			backupFiles = append(backupFiles, info)
		}
	}

	if len(backupFiles) <= keepCount {
		return
	}

	sort.Slice(backupFiles, func(i, j int) bool {
		ti, tj := backupFiles[i].ModTime(), backupFiles[j].ModTime()
		if ti.Equal(tj) {
			return backupFiles[i].Name() < backupFiles[j].Name()
		}
		return ti.Before(tj)
	})

	for i := 0; i < len(backupFiles)-keepCount; i++ {
		name := backupFiles[i].Name()
		if err := os.Remove(filepath.Join(bm.backupDir, name)); err != nil {
			slog.Warn("Failed to remove old backup", "file", name, "error", err)
		}
		// Prune its sidecar with it so stale metadata cannot mislead a
		// future restore's key_id check.
		os.Remove(filepath.Join(bm.backupDir, name+".meta.json"))
	}

	slog.Info("Cleaned up old backups", "deleted", len(backupFiles)-keepCount, "remaining", keepCount)
}

// backupTempMaxAge bounds how long a half-written backup artefact may linger.
// A crash (or a Stop during shutdown) can leave the VACUUM snapshot or the
// ".fbk.tmp" output behind, and nothing else ever removes them: retention only
// looks at ".fbk", so they accumulated until an operator noticed the disk. The
// age gate keeps an in-flight backup safe.
const backupTempMaxAge = time.Hour

// removeStaleTempFiles deletes leftover snapshot/temp artefacts older than
// backupTempMaxAge. Takes the directory listing so the caller reads it once.
func (bm *BackupManager) removeStaleTempFiles(files []os.DirEntry) {
	cutoff := time.Now().Add(-backupTempMaxAge)
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		name := file.Name()
		if !strings.HasSuffix(name, ".fbk.tmp") && !strings.HasPrefix(name, ".zshell-snapshot-") &&
			!strings.HasPrefix(name, ".zshell-pg-dump-") && !strings.HasPrefix(name, ".zshell-restore-") {
			continue
		}
		info, err := file.Info()
		if err != nil || info == nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(bm.backupDir, name)); err != nil {
			slog.Warn("Failed to remove stale backup temp file", "file", name, "error", err)
			continue
		}
		slog.Info("Removed stale backup temp file", "file", name, "age", time.Since(info.ModTime()).Round(time.Minute))
	}
}

func (bm *BackupManager) encryptWithKey(data []byte, key []byte) ([]byte, error) {
	salt := make([]byte, backupSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	iv := make([]byte, backupIVSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext := append(salt, data...)
	ciphertext := aead.Seal(nil, iv, plaintext, nil)
	result := make([]byte, 0, len(iv)+len(ciphertext))
	result = append(result, iv...)
	result = append(result, ciphertext...)
	return result, nil
}

func (bm *BackupManager) decryptWithKey(encryptedData []byte, key []byte) ([]byte, error) {
	return decryptBackupData(encryptedData, key)
}

// decryptBackupData decrypts an encrypted .fbk backup blob with a 32-byte key.
// It accepts both the newer HMAC-authenticated format and the legacy format.
func decryptBackupData(encryptedData []byte, key []byte) ([]byte, error) {
	// Try HMAC-SHA256 verification first (new format)
	hasHMAC := false
	if len(encryptedData) >= backupIVSize+backupTagSize+32 {
		dataWithIV := encryptedData[:len(encryptedData)-32]
		receivedHMAC := encryptedData[len(encryptedData)-32:]

		mac := hmac.New(sha256.New, key)
		mac.Write(dataWithIV)
		expectedHMAC := mac.Sum(nil)

		if hmac.Equal(receivedHMAC, expectedHMAC) {
			hasHMAC = true
			encryptedData = dataWithIV
		}
	}

	if !hasHMAC {
		if len(encryptedData) < backupIVSize+backupTagSize {
			return nil, fmt.Errorf("backup data too short")
		}
	}

	iv := encryptedData[:backupIVSize]
	ciphertext := encryptedData[backupIVSize:]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, iv, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	if len(plaintext) < backupSaltSize {
		return nil, fmt.Errorf("invalid backup format")
	}
	return plaintext[backupSaltSize:], nil
}

// backupKeyHex returns the hex key used to encrypt/decrypt .fbk backup files.
// crypto.backup_key is REQUIRED (validated at startup): the legacy derivation
// cascade (crypto.key, then the JWT secret) was removed so backups are
// cryptographically independent of other secrets. Backups created by older
// versions that re-used the derived key can no longer be restored.
func (s *Server) backupKeyHex() string {
	if s == nil {
		return ""
	}
	s.configMu.RLock()
	var key string
	if s.cfg != nil {
		key = s.cfg.Crypto.BackupKey
	}
	s.configMu.RUnlock()
	return key
}

// backupKey decodes backupKeyHex into the 32 raw key bytes used for .fbk
// encryption/decryption. Strict: an invalid value is an error, never a
// silent SHA-256 derivation — the old fallback masked misconfiguration and
// produced unrestorable backups discovered only at disaster time.
func (s *Server) backupKey() ([]byte, error) {
	b, err := hex.DecodeString(s.backupKeyHex())
	if err != nil || len(b) != backupKeySize {
		return nil, fmt.Errorf("crypto.backup_key must be %d bytes (64 hex chars)", backupKeySize)
	}
	return b, nil
}

// backupKeyID fingerprints the configured backup key for sidecar metadata.
func (s *Server) backupKeyID() string {
	b, err := hex.DecodeString(s.backupKeyHex())
	if err != nil || len(b) != backupKeySize {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:8]
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".atomic-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err == nil {
		return nil
	}
	// Windows does not replace an existing destination with os.Rename. Keep a
	// rollback copy so metadata updates never destroy the previous sidecar.
	previous := path + ".old"
	_ = os.Remove(previous)
	if err := os.Rename(path, previous); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Rename(previous, path)
		return err
	}
	_ = os.Remove(previous)
	return nil
}

func writeBackupSidecar(path string, meta backupSidecar) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0600)
}

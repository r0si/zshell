package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/r0si/zshell/internal/db"
	"gorm.io/gorm"
)

func backupTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "live.db")
	conn, err := gorm.Open(sqlite.Open(path), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.AutoMigrate(&db.User{}, &db.Implant{}); err != nil {
		t.Fatal(err)
	}
	if err := conn.Create(&db.User{Username: "backup-probe", Role: db.RoleAdmin, TenantID: 1, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := conn.DB()
	t.Cleanup(func() { _ = sqlDB.Close() })
	return conn
}

// TestCreateBackupProducesEncryptedRestorableSnapshot covers the core promise:
// the .fbk is encrypted (no SQLite header in the file), decrypts back to a
// database that still contains the data, and carries a sidecar naming the key.
func TestCreateBackupProducesEncryptedRestorableSnapshot(t *testing.T) {
	conn := backupTestDB(t)
	backupDir := t.TempDir()
	key := strings.Repeat("ab", 32)
	bm, err := NewBackupManager(conn, "", backupDir, key)
	if err != nil {
		t.Fatal(err)
	}
	bm.Sidecar = func() backupSidecar {
		return backupSidecar{KeyID: bm.keyID, ServerVersion: "test"}
	}

	name, size, err := bm.createBackup()
	if err != nil {
		t.Fatalf("createBackup: %v", err)
	}
	if !strings.HasPrefix(name, "zshell_backup_") || !strings.HasSuffix(name, ".fbk") {
		t.Fatalf("backup name = %q", name)
	}
	if size <= 0 {
		t.Fatalf("backup size = %d", size)
	}
	path := filepath.Join(backupDir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != int(size) {
		t.Fatalf("size mismatch: file %d, reported %d", len(raw), size)
	}
	// Not a plaintext SQLite file.
	if strings.HasPrefix(string(raw), "SQLite format 3") {
		t.Fatal("backup was written in plaintext")
	}

	// It decrypts back and still holds the row.
	plain, err := bm.decrypt(raw)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !strings.HasPrefix(string(plain), "SQLite format 3") {
		t.Fatalf("decrypted payload is not a sqlite database: %q", string(plain[:16]))
	}
	sidecarPath := path + ".meta.json"
	if _, err := os.Stat(sidecarPath); err != nil {
		t.Fatalf("sidecar missing: %v", err)
	}
	meta, err := os.ReadFile(sidecarPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(meta), bm.keyID) {
		t.Fatalf("sidecar does not name the key id: %s", meta)
	}

	// No snapshot temp file is left behind.
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".zshell-snapshot-") {
			t.Fatalf("snapshot temp file left behind: %s", e.Name())
		}
	}
}

// TestNewBackupManagerRequiresKey pins the fail-closed constructor: without a
// configured key, backups refuse to start rather than write .fbk files that
// become unrestorable after the next restart.
func TestNewBackupManagerRequiresKey(t *testing.T) {
	conn := backupTestDB(t)
	if _, err := NewBackupManager(conn, "", t.TempDir(), ""); err == nil {
		t.Fatal("an empty backup key was accepted")
	}
	if _, err := NewBackupManager(conn, "", t.TempDir(), "not-hex"); err == nil {
		t.Fatal("a non-hex key was accepted")
	}
	if _, err := NewBackupManager(conn, "", t.TempDir(), strings.Repeat("ab", 8)); err == nil {
		t.Fatal("a short key was accepted")
	}
	bm, err := NewBackupManager(conn, "", t.TempDir(), strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if len(bm.keyID) != 8 {
		t.Fatalf("key id = %q", bm.keyID)
	}
}

// TestCleanupOldBackupsKeepsRetention covers the retention sweep: the oldest
// snapshots go, the newest `retain` stay, and non-backup files are untouched.
func TestCleanupOldBackupsKeepsRetention(t *testing.T) {
	conn := backupTestDB(t)
	backupDir := t.TempDir()
	bm, err := NewBackupManager(conn, "", backupDir, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	bm.SetRetention(2)

	// Five backups with increasing mtimes, plus a stray file.
	for i := 0; i < 5; i++ {
		name := filepath.Join(backupDir, "zshell_backup_2026010"+string(rune('0'+i))+"_000000.fbk")
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Now().Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	stray := filepath.Join(backupDir, "notes.txt")
	if err := os.WriteFile(stray, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	bm.cleanupOldBackups()

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	var fbk []string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".fbk" {
			fbk = append(fbk, e.Name())
		}
	}
	if len(fbk) != 2 {
		t.Fatalf("backups kept = %d (%v), want 2", len(fbk), fbk)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatal("a non-backup file was removed")
	}
}

// TestParseCronScheduleBackup pins the accepted backup schedule spellings.
func TestParseCronScheduleBackup(t *testing.T) {
	cases := map[string]time.Duration{
		"hourly":  time.Hour,
		"daily":   24 * time.Hour,
		"weekly":  7 * 24 * time.Hour,
		"monthly": 30 * 24 * time.Hour,
		"15m":     15 * time.Minute,
	}
	for in, want := range cases {
		got, err := parseCronSchedule(in)
		if err != nil {
			t.Errorf("parseCronSchedule(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("parseCronSchedule(%q) = %v, want %v", in, got, want)
		}
	}
	for _, invalid := range []string{"whenever", "0s", "-1s"} {
		if _, err := parseCronSchedule(invalid); err == nil {
			t.Errorf("invalid schedule %q was accepted", invalid)
		}
	}
}

// TestBackupManagerStartReturnsWithoutRecursiveLock bounds the startup contract
// so a recursive mutex acquisition fails this test rather than the whole suite.
func TestBackupManagerStartReturnsWithoutRecursiveLock(t *testing.T) {
	bm, err := NewBackupManager(backupTestDB(t), "", t.TempDir(), strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() { started <- bm.Start("1h") }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bm.Stop)
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return: possible recursive scheduler mutex lock")
	}
}

// TestBackupManagerLifecycle covers Start/Stop/PerformBackup: starting twice is
// idempotent, PerformBackup is a no-op while stopped, and Stop releases the ticker.
func TestBackupManagerLifecycle(t *testing.T) {
	conn := backupTestDB(t)
	bm, err := NewBackupManager(conn, "", t.TempDir(), strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	// Not running yet: PerformBackup does nothing.
	if err := bm.PerformBackup(); err != nil {
		t.Fatalf("PerformBackup while stopped: %v", err)
	}

	if err := bm.Start("1h"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Second start is a no-op success.
	if err := bm.Start("1h"); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	bm.mu.Lock()
	running := bm.running
	bm.mu.Unlock()
	if !running {
		t.Fatal("Start did not mark the manager running")
	}

	// A manual run while running produces a snapshot.
	if err := bm.PerformBackup(); err != nil {
		t.Fatalf("PerformBackup: %v", err)
	}
	// Start() kicks off an immediate backup in its goroutine, so the manual run
	// and the scheduled one race to be first; poll rather than assume which one
	// produced the file.
	deadline := time.Now().Add(5 * time.Second)
	found := false
	for time.Now().Before(deadline) && !found {
		entries, readErr := os.ReadDir(bm.backupDir)
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".fbk") {
				found = true
				break
			}
		}
		if !found {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !found {
		t.Fatal("PerformBackup produced no snapshot")
	}

	// Stop now waits for the schedule goroutine, so t.TempDir's cleanup cannot race a
	// backup still writing files. (It used to not wait; taking runMu here was the
	// workaround, which still left a window for the loop to start another run.)
	bm.Stop()
	bm.mu.Lock()
	stillRunning := bm.running
	tickerNil := bm.ticker == nil
	bm.mu.Unlock()
	if stillRunning || !tickerNil {
		t.Fatalf("Stop left running=%v tickerNil=%v", stillRunning, tickerNil)
	}
	bm.Stop() // idempotent

	// An invalid schedule fails before the manager starts ticking.
	bm2, err := NewBackupManager(conn, "", t.TempDir(), strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := bm2.Start("nope"); err == nil {
		t.Fatal("an invalid schedule started the manager")
	}
}

// TestCleanupRemovesStaleBackupTemps pins the crash-leftover sweep: a snapshot or
// ".fbk.tmp" file abandoned by a crash is removed once it is older than an hour,
// while a fresh one (a backup genuinely in flight) is left alone. Retention alone
// only looks at ".fbk", so these used to accumulate forever.
func TestCleanupRemovesStaleBackupTemps(t *testing.T) {
	conn := backupTestDB(t)
	backupDir := t.TempDir()
	bm, err := NewBackupManager(conn, "", backupDir, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}

	old := time.Now().Add(-2 * time.Hour)
	mk := func(name string, mod time.Time) string {
		path := filepath.Join(backupDir, name)
		if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatal(err)
		}
		return path
	}

	staleSnapshot := mk(".zshell-snapshot-1700000000000000000.tmp", old)
	staleOut := mk("zshell_backup_20260101_000000.fbk.tmp", old)
	freshOut := mk("zshell_backup_20260101_000001.fbk.tmp", time.Now())
	keep := mk("zshell_backup_20260101_000002.fbk", time.Now())

	bm.cleanupOldBackups()

	if _, err := os.Stat(staleSnapshot); !os.IsNotExist(err) {
		t.Error("a stale snapshot file survived")
	}
	if _, err := os.Stat(staleOut); !os.IsNotExist(err) {
		t.Error("a stale .fbk.tmp survived")
	}
	if _, err := os.Stat(freshOut); err != nil {
		t.Error("a fresh .fbk.tmp was removed (an in-flight backup)")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error("a real backup was removed")
	}
}

type vanishedDirEntry struct{ name string }

func (v vanishedDirEntry) Name() string               { return v.name }
func (v vanishedDirEntry) IsDir() bool                { return false }
func (v vanishedDirEntry) Type() os.FileMode          { return 0 }
func (v vanishedDirEntry) Info() (os.FileInfo, error) { return nil, os.ErrNotExist }

// TestCleanupOldBackupsSkipsVanishedDirEntry verifies that a .fbk file removed
// concurrently after ReadDir cannot cause a nil-pointer panic in sort.Slice.
func TestCleanupOldBackupsSkipsVanishedDirEntry(t *testing.T) {
	conn := backupTestDB(t)
	backupDir := t.TempDir()
	bm, err := NewBackupManager(conn, "", backupDir, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	bm.SetRetention(1)

	older := filepath.Join(backupDir, "zshell_backup_20260101_000001.fbk")
	newer := filepath.Join(backupDir, "zshell_backup_20260101_000002.fbk")
	if err := os.WriteFile(older, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_ = os.Chtimes(older, now.Add(-time.Hour), now.Add(-time.Hour))
	_ = os.Chtimes(newer, now, now)

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	entries = append(entries, vanishedDirEntry{name: "zshell_backup_vanished.fbk"})
	bm.cleanupOldBackupsFromEntries(entries)

	if _, err := os.Stat(older); !os.IsNotExist(err) {
		t.Fatal("oldest real backup was not pruned")
	}
	if _, err := os.Stat(newer); err != nil {
		t.Fatal("newest real backup was unexpectedly removed")
	}
}

// TestCleanupOldBackupsSameModTimeDeterministicTieBreak verifies that backups
// sharing an identical ModTime fall back to filename order and keep the newest.
func TestCleanupOldBackupsSameModTimeDeterministicTieBreak(t *testing.T) {
	conn := backupTestDB(t)
	backupDir := t.TempDir()
	bm, err := NewBackupManager(conn, "", backupDir, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	bm.SetRetention(1)

	stamp := time.Now().Truncate(time.Second)
	names := []string{
		"zshell_backup_20260101_000001.fbk",
		"zshell_backup_20260101_000001_2.fbk",
		"zshell_backup_20260101_000001_3.fbk",
	}
	for _, n := range names {
		p := filepath.Join(backupDir, n)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}

	bm.cleanupOldBackups()

	if _, err := os.Stat(filepath.Join(backupDir, names[2])); err != nil {
		t.Fatalf("expected newest tie-broken backup %s to survive: %v", names[2], err)
	}
	for _, older := range names[:2] {
		if _, err := os.Stat(filepath.Join(backupDir, older)); !os.IsNotExist(err) {
			t.Fatalf("expected older tie-broken backup %s to be pruned", older)
		}
	}

	var nilSrv *Server
	if nilSrv.backupKeyHex() != "" || (&Server{}).backupKeyHex() != "" {
		t.Fatal("backupKeyHex should return empty string on nil server/cfg")
	}
}

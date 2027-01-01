package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/payload"
)

func cacheTestKey(ch byte) string { return strings.Repeat(string(ch), 64) }

func newCacheForTest(t *testing.T, maxSize int64, maxEntries int) *BuildCache {
	t.Helper()
	cache, err := NewBuildCache(BuildCacheConfig{CacheDir: t.TempDir(), MaxSize: maxSize, MaxEntries: maxEntries, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)
	return cache
}

func writeCacheSource(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "artifact.bin")
	if err := os.WriteFile(path, data, 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestGenerateCacheKeyDistinguishesTLSFingerprint(t *testing.T) {
	base := &payload.ImplantConfig{Architecture: "amd64", C2URL: "https://c2.example"}
	keys := make(map[string]bool)
	for _, mode := range []string{"stable", "random", "firefox"} {
		cfg := *base
		cfg.TLSFingerprint = mode
		key := GenerateCacheKey(&cfg, "windows", "exe", "go1.26.0", "", "")
		if keys[key] {
			t.Fatalf("TLS fingerprint %q reused a cache key", mode)
		}
		keys[key] = true
	}
}

func TestGenerateCacheKeyDistinguishesArchitecture(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64", C2URL: "https://c2.example"}
	other := *cfg
	other.Architecture = "arm64"
	if GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") == GenerateCacheKey(&other, "windows", "exe", "go1.26.0", "", "") {
		t.Fatal("different architectures produced the same cache key")
	}
}

func TestGenerateCacheKeyDistinguishesObfuscate(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64"}
	other := *cfg
	other.Obfuscate = true
	if GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") == GenerateCacheKey(&other, "windows", "exe", "go1.26.0", "", "") {
		t.Fatal("obfuscate on/off produced the same cache key")
	}
}

func TestGenerateCacheKeyDistinguishesSigning(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64", SignMode: "none"}
	other := *cfg
	other.SignMode, other.SignOrg = "sign", "TestOrg"
	if GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") == GenerateCacheKey(&other, "windows", "exe", "go1.26.0", "", "") {
		t.Fatal("different signing configurations produced the same cache key")
	}
}

func TestGenerateCacheKeyDistinguishesUPX(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64"}
	other := *cfg
	other.UPX = true
	if GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") == GenerateCacheKey(&other, "windows", "exe", "go1.26.0", "", "") {
		t.Fatal("UPX on/off produced the same cache key")
	}
}

func TestGenerateCacheKeyDistinguishesPlatform(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64"}
	if GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") == GenerateCacheKey(cfg, "linux", "elf", "go1.26.0", "", "") {
		t.Fatal("windows/linux produced the same cache key")
	}
}

func TestGenerateCacheKeyDistinguishesC2URL(t *testing.T) {
	cfg := &payload.ImplantConfig{C2URL: "https://c2-a.example"}
	other := *cfg
	other.C2URL = "https://c2-b.example"
	if GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") == GenerateCacheKey(&other, "windows", "exe", "go1.26.0", "", "") {
		t.Fatal("different C2 URLs produced the same cache key")
	}
}

func TestGenerateCacheKeySameConfig(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64", C2URL: "https://c2.example", Obfuscate: true, UPX: true}
	first := GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "garble", "upx")
	for range 100 {
		if next := GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "garble", "upx"); next != first {
			t.Fatal("identical inputs produced different cache keys")
		}
	}
}

func TestGenerateCacheKeyDifferentGoVersion(t *testing.T) {
	cfg := &payload.ImplantConfig{Architecture: "amd64"}
	if GenerateCacheKey(cfg, "windows", "exe", "go1.25.0", "", "") == GenerateCacheKey(cfg, "windows", "exe", "go1.26.0", "", "") {
		t.Fatal("different Go versions produced the same cache key")
	}
}

func TestGenerateCacheKeyIsStableHash(t *testing.T) {
	key := GenerateCacheKey(&payload.ImplantConfig{}, "windows", "exe", "go1.26.0", "", "")
	if len(key) != 64 {
		t.Fatalf("cache key length = %d, want 64", len(key))
	}
	if _, err := hex.DecodeString(key); err != nil {
		t.Fatalf("cache key is not hexadecimal: %v", err)
	}
}

func TestGenerateCacheKeyIncludesEveryConfigField(t *testing.T) {
	var cfg payload.ImplantConfig
	value := reflect.ValueOf(&cfg).Elem()
	for i := range value.NumField() {
		field := value.Field(i)
		switch field.Kind() {
		case reflect.String:
			field.SetString("value-" + value.Type().Field(i).Name)
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			field.SetInt(1)
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			field.SetUint(1)
		case reflect.Slice:
			if field.Type().Elem().Kind() == reflect.Uint8 {
				field.SetBytes([]byte{1})
			} else {
				field.Set(reflect.MakeSlice(field.Type(), 1, 1))
				field.Index(0).SetString("value")
			}
		case reflect.Map:
			field.Set(reflect.MakeMap(field.Type()))
			field.SetMapIndex(reflect.ValueOf("key"), reflect.ValueOf("value"))
		default:
			t.Fatalf("unsupported config field %s (%s)", value.Type().Field(i).Name, field.Kind())
		}
	}
	baseline := GenerateCacheKey(&cfg, "windows", "exe", "go", "garble", "upx")
	for i := range value.NumField() {
		t.Run(value.Type().Field(i).Name, func(t *testing.T) {
			modified := cfg
			field := reflect.ValueOf(&modified).Elem().Field(i)
			switch field.Kind() {
			case reflect.String:
				field.SetString(field.String() + "-changed")
			case reflect.Bool:
				field.SetBool(false)
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				field.SetInt(field.Int() + 1)
			case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
				field.SetUint(field.Uint() + 1)
			case reflect.Slice:
				copyValue := reflect.MakeSlice(field.Type(), field.Len(), field.Len())
				reflect.Copy(copyValue, field)
				field.Set(reflect.Append(copyValue, reflect.Zero(field.Type().Elem())))
			case reflect.Map:
				copyValue := reflect.MakeMapWithSize(field.Type(), field.Len()+1)
				iter := field.MapRange()
				for iter.Next() {
					copyValue.SetMapIndex(iter.Key(), iter.Value())
				}
				copyValue.SetMapIndex(reflect.ValueOf("changed"), reflect.ValueOf("value"))
				field.Set(copyValue)
			}
			if next := GenerateCacheKey(&modified, "windows", "exe", "go", "garble", "upx"); next == baseline {
				t.Fatalf("changing %s did not change the cache key", value.Type().Field(i).Name)
			}
		})
	}
}

func TestGenerateCacheKeyIncludesToolAndFormatFingerprints(t *testing.T) {
	cfg := &payload.ImplantConfig{}
	baseline := GenerateCacheKey(cfg, "windows", "exe", "go", "garble", "upx")
	variants := [][6]string{
		{"windows", "dll", "go", "garble", "upx", "format"},
		{"windows", "exe", "go2", "garble", "upx", "go"},
		{"windows", "exe", "go", "garble2", "upx", "garble"},
		{"windows", "exe", "go", "garble", "upx2", "upx"},
	}
	for _, variant := range variants {
		if next := GenerateCacheKey(cfg, variant[0], variant[1], variant[2], variant[3], variant[4]); next == baseline {
			t.Fatalf("changing %s did not change the cache key", variant[5])
		}
	}
	if GenerateCacheKey(nil, "windows", "exe", "go", "", "") == GenerateCacheKey(&payload.ImplantConfig{}, "windows", "exe", "go", "", "") {
		t.Fatal("nil and empty configs share a cache key")
	}
}

func TestGenerateCacheKeyIncludesEmbeddedFingerprints(t *testing.T) {
	cfg := &payload.ImplantConfig{}
	baseline := generateCacheKeyWithFingerprints(cfg, "windows", "exe", "go", "garble", "upx", "source", "module", "generator")
	variants := [][3]string{
		{"source2", "module", "generator"},
		{"source", "module2", "generator"},
		{"source", "module", "generator2"},
	}
	for _, variant := range variants {
		if next := generateCacheKeyWithFingerprints(cfg, "windows", "exe", "go", "garble", "upx", variant[0], variant[1], variant[2]); next == baseline {
			t.Fatalf("changing embedded fingerprints %v did not change the cache key", variant)
		}
	}
	publicKey := GenerateCacheKey(cfg, "windows", "exe", "go", "garble", "upx")
	if expected := generateCacheKeyWithFingerprints(cfg, "windows", "exe", "go", "garble", "upx", payload.SourceFingerprint(), payload.ModuleGraphFingerprint(), generatorFingerprint()); publicKey != expected {
		t.Fatal("GenerateCacheKey omitted an embedded fingerprint")
	}
}

func TestBuildCacheConcurrentPutAndReload(t *testing.T) {
	cache := newCacheForTest(t, 48<<10, 8)
	const count = 24
	sources := make(map[string]string, count)
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := range count {
		key := fmt.Sprintf("%064x", i+1)
		data := []byte(fmt.Sprintf("artifact-%02d-%s", i, strings.Repeat("x", 4096)))
		src := writeCacheSource(t, data)
		sources[key] = src
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- cache.Put(key, src)
		}()
	}
	wg.Wait()
	close(errs)
	successes := 0
	for err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes == 0 {
		t.Fatal("every concurrent Put failed")
	}
	stats := cache.Stats()
	if stats.TotalSize > stats.MaxSize || stats.Entries > stats.MaxEntries {
		t.Fatalf("cache exceeded limits: %+v", stats)
	}
	for key, entry := range cache.entries {
		if got, want := fileDigest(t, entry.OutputPath), fileDigest(t, sources[key]); got != want {
			t.Fatalf("cached bytes differ for %s", key)
		}
	}

	reloaded, err := NewBuildCache(BuildCacheConfig{CacheDir: cache.cacheDir, MaxSize: cache.maxSize, MaxEntries: cache.maxEntries, TTL: cache.ttl})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reloaded.Close)
	if after := reloaded.Stats(); after.Entries != stats.Entries || after.TotalSize != stats.TotalSize {
		t.Fatalf("reloaded stats = %+v, before = %+v", after, stats)
	}
	reloaded.mu.RLock()
	defer reloaded.mu.RUnlock()
	if len(reloaded.entries) != len(cache.entries) || reloaded.currentSize != cache.currentSize {
		t.Fatalf("reloaded entries/accounting differ from memory")
	}
	for key, want := range cache.entries {
		got := reloaded.entries[key]
		if got == nil || got.OutputPath != want.OutputPath || got.Size != want.Size {
			t.Fatalf("reloaded entry %s differs: got=%+v want=%+v", key, got, want)
		}
	}
	entries, err := os.ReadDir(cache.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") || strings.HasPrefix(entry.Name(), ".old-") || strings.HasPrefix(entry.Name(), ".index-") {
			t.Fatalf("temporary cache file left behind: %s", entry.Name())
		}
	}
}

func TestBuildCachePutReplacesEntryAtomically(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 8)
	key := cacheTestKey('a')
	if err := cache.Put(key, writeCacheSource(t, []byte("old"))); err != nil {
		t.Fatal(err)
	}
	if stats := cache.Stats(); stats.Entries != 1 || stats.TotalSize != int64(len("old")) {
		t.Fatalf("fresh Put accounting = %+v", stats)
	}
	newSource := writeCacheSource(t, []byte("new-artifact"))
	if err := cache.Put(key, newSource); err != nil {
		t.Fatal(err)
	}
	path, ok := cache.Get(key)
	if !ok || fileDigest(t, path) != fileDigest(t, newSource) {
		t.Fatal("replacement did not publish the new artifact")
	}
	stats := cache.Stats()
	if stats.Entries != 1 || stats.TotalSize != int64(len("new-artifact")) {
		t.Fatalf("replacement accounting = %+v", stats)
	}
	entries, err := os.ReadDir(cache.cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") || strings.HasPrefix(entry.Name(), ".old-") {
			t.Fatalf("replacement left temporary file %s", entry.Name())
		}
	}
}

func TestBuildCachePutRejectsConcurrentSameKey(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 4)
	key := cacheTestKey('a')
	oldSource := writeCacheSource(t, []byte("old-artifact"))
	if err := cache.Put(key, oldSource); err != nil {
		t.Fatal(err)
	}
	oldPath, _ := cache.Get(key)
	cache.mu.Lock()
	cache.pendingPuts[key] = 32
	cache.pendingPutDeltas[key] = 32
	cache.reservedBytes = 32
	cache.mu.Unlock()
	if err := cache.Put(key, writeCacheSource(t, []byte("new-artifact"))); !errors.Is(err, errBuildCachePutInProgress) {
		t.Fatalf("second Put error = %v, want %v", err, errBuildCachePutInProgress)
	}
	cache.mu.Lock()
	pendingSize, pending := cache.pendingPuts[key]
	reserved, current := cache.reservedBytes, cache.currentSize
	cache.mu.Unlock()
	if !pending || pendingSize != 32 || reserved != 32 || current != int64(len("old-artifact")) {
		t.Fatalf("rejected Put changed pending reservation: pending=%v size=%d reserved=%d current=%d", pending, pendingSize, reserved, current)
	}
	cache.mu.Lock()
	delete(cache.pendingPuts, key)
	delete(cache.pendingPutDeltas, key)
	cache.reservedBytes = 0
	cache.mu.Unlock()
	got, ok := cache.Get(key)
	if !ok || got != oldPath || fileDigest(t, got) != fileDigest(t, oldSource) {
		t.Fatal("failed concurrent Put damaged the old entry")
	}
}

func TestBuildCacheRejectsUnsafeIndexEntries(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 8)
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "outside.bin")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	validKey := cacheTestKey('b')
	entries := map[string]*BuildCacheEntry{
		validKey:          {Key: validKey, OutputPath: outside, Size: 7},
		"not-a-key":       {Key: "not-a-key", OutputPath: outside, Size: 7},
		cacheTestKey('c'): {Key: cacheTestKey('c'), OutputPath: filepath.Join("..", filepath.Base(outsideDir), "outside.bin"), Size: 7},
		cacheTestKey('d'): {Key: cacheTestKey('d'), OutputPath: filepath.Join(cache.cacheDir, "missing.bin"), Size: 7},
		cacheTestKey('e'): {Key: cacheTestKey('e'), OutputPath: outside, Size: 8},
	}
	if err := os.Symlink(outsideDir, filepath.Join(cache.cacheDir, "linked-dir")); err == nil {
		key := cacheTestKey('f')
		entries[key] = &BuildCacheEntry{Key: key, OutputPath: filepath.Join(cache.cacheDir, "linked-dir", "outside.bin"), Size: 7}
		key = cacheTestKey('1')
		entries[key] = &BuildCacheEntry{Key: key, OutputPath: filepath.Join(cache.cacheDir, "linked-file"), Size: 7}
		if err := os.Symlink(outside, filepath.Join(cache.cacheDir, "linked-file")); err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache.cacheDir, "index.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cache.loadFromDisk(); err != nil {
		t.Fatal(err)
	}
	if stats := cache.Stats(); stats.Entries != 0 || stats.TotalSize != 0 {
		t.Fatalf("unsafe entries loaded: %+v", stats)
	}
}

func TestBuildCacheGetNeverDeletesOutsidePath(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 8)
	key := cacheTestKey('a')
	outside := writeCacheSource(t, []byte("operator-data"))
	cache.entries[key] = &BuildCacheEntry{Key: key, OutputPath: outside, Size: int64(len("operator-data")), CreatedAt: time.Now()}
	cache.currentSize = int64(len("operator-data"))
	if _, ok := cache.Get(key); ok {
		t.Fatal("outside cache path was accepted")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("invalid cache lookup removed outside file: %v", err)
	}
	if stats := cache.Stats(); stats.Entries != 0 || stats.TotalSize != 0 {
		t.Fatalf("invalid entry accounting was not corrected: %+v", stats)
	}
}

func TestBuildCacheClearAndExpiryPersistIndex(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 8)
	key := cacheTestKey('a')
	if err := cache.Put(key, writeCacheSource(t, []byte("artifact"))); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(cache.cacheDir, "index.json")
	before, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get(key); !ok {
		t.Fatal("cache miss after Put")
	}
	after, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("Get persisted access metadata")
	}
	cache.entries[key].CreatedAt = time.Now().Add(-2 * time.Hour)
	cache.cleanupExpired()
	var index map[string]*BuildCacheEntry
	data, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &index); err != nil || len(index) != 0 {
		t.Fatalf("expired index = %v, error = %v", index, err)
	}
	if err := cache.Put(key, writeCacheSource(t, []byte("artifact"))); err != nil {
		t.Fatal(err)
	}
	if err := cache.ClearEntry(key); err != nil {
		t.Fatal(err)
	}
	if err := cache.Clear(); err != nil {
		t.Fatal(err)
	}
}

func TestBuildCachePutValidatesInputs(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 8)
	source := writeCacheSource(t, []byte("artifact"))
	if err := cache.Put("short", source); err == nil {
		t.Fatal("Put accepted a non-SHA-256 key")
	}
	if err := cache.Put(cacheTestKey('a'), t.TempDir()); err == nil {
		t.Fatal("Put accepted a directory source")
	}
	if err := cache.Put(cacheTestKey('a'), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("Put accepted a missing source")
	}
	if stats := cache.Stats(); stats.Entries != 0 || stats.TotalSize != 0 {
		t.Fatalf("invalid Put changed cache accounting: %+v", stats)
	}
}

func TestBuildContextWithBuildSlotCancellation(t *testing.T) {
	s := newBuildTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	if _, err := s.withBuildSlot(ctx, func(context.Context) (string, error) {
		called = true
		return "", nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("withBuildSlot error = %v, want context.Canceled", err)
	}
	if called {
		t.Fatal("canceled build acquired a slot")
	}
}

func TestBuildContextQueueCancellation(t *testing.T) {
	s := newBuildTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	started := make(chan struct{})
	job := s.startBuildJob("linux", "elf", "https://c2.example", 1, "cancel.elf")
	if !s.submitBuild(job, func(ctx context.Context) (string, error) {
		close(started)
		<-ctx.Done()
		return "", ctx.Err()
	}, "linux", "elf", "https://c2.example", 1, "cancel.elf") {
		t.Fatal("queue rejected build")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("build did not start")
	}
	cancel()
	done := waitForBuildJob(t, s, job.ID, 5*time.Second)
	if done.Status != "failed" || !strings.Contains(done.Error, context.Canceled.Error()) {
		t.Fatalf("canceled job = %+v", done)
	}
}

func TestBuildJobSingleflightOwnsUniqueArtifacts(t *testing.T) {
	s := newBuildTestServer(t)
	cache := newCacheForTest(t, 1<<20, 8)
	s.buildCache = cache
	key := cacheTestKey('d')
	data := []byte("singleflight artifact")
	var builds atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	buildFn := func(context.Context) (string, error) {
		builds.Add(1)
		once.Do(func() { close(started) })
		<-release
		return writeCacheSource(t, data), nil
	}
	const count = 8
	jobs := make([]*BuildJob, count)
	var wg sync.WaitGroup
	for i := range count {
		jobs[i] = s.startBuildJobWithProfile("linux", "elf", "https://c2.example", 1, fmt.Sprintf("job-%d.elf", i), "", "", key, 0)
		wg.Add(1)
		go func(job *BuildJob) {
			defer wg.Done()
			s.runBuildAndUpdateJob(context.Background(), job, buildFn, "linux", "elf", "https://c2.example", 1, job.Filename)
		}(jobs[i])
	}
	<-started
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		allBuilding := true
		for _, job := range jobs {
			s.buildJobsMu.RLock()
			building := job.Phase == "building"
			s.buildJobsMu.RUnlock()
			if !building {
				allBuilding = false
				break
			}
		}
		if allBuilding {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	if got := builds.Load(); got != 1 {
		t.Fatalf("buildFn called %d times, want 1", got)
	}
	paths := make(map[string]bool)
	for _, job := range jobs {
		if job.Status != "completed" {
			t.Fatalf("job %s failed: %s", job.ID, job.Error)
		}
		if paths[job.Output] {
			t.Fatalf("jobs share output path %s", job.Output)
		}
		paths[job.Output] = true
		if got := fileDigest(t, job.Output); got != fileDigest(t, writeCacheSource(t, data)) {
			t.Fatalf("job %s has wrong artifact bytes", job.ID)
		}
	}
}

func TestBuildJobCacheHitCleanupPreservesCache(t *testing.T) {
	s := newBuildTestServer(t)
	cache := newCacheForTest(t, 1<<20, 8)
	s.buildCache = cache
	key := cacheTestKey('e')
	data := []byte("cache-owned artifact")
	if err := cache.Put(key, writeCacheSource(t, data)); err != nil {
		t.Fatal(err)
	}
	cachePath, _ := cache.Get(key)
	for i := range 2 {
		job := s.startBuildJobWithProfile("linux", "elf", "https://c2.example", 1, fmt.Sprintf("hit-%d.elf", i), "", "", key, 0)
		called := false
		s.runBuildAndUpdateJob(context.Background(), job, func(context.Context) (string, error) {
			called = true
			return "", errors.New("cache miss")
		}, "linux", "elf", "https://c2.example", 1, job.Filename)
		if called || job.Status != "completed" || job.Output == cachePath {
			t.Fatalf("cache-hit job %d: called=%v job=%+v", i, called, job)
		}
		if fileDigest(t, job.Output) != fileDigest(t, cachePath) {
			t.Fatal("materialized bytes differ from cache")
		}
		s.buildJobsMu.Lock()
		job.CompletedAt = time.Now().Add(-2 * time.Hour)
		s.buildJobsMu.Unlock()
		s.sweepBuildJobsOnce()
		if _, err := os.Stat(job.Output); !os.IsNotExist(err) {
			t.Fatal("expired job artifact was not removed")
		}
		if _, err := os.Stat(cachePath); err != nil {
			t.Fatalf("job cleanup removed cache artifact: %v", err)
		}
	}
}

func TestBuildJobWithoutConfigHashBypassesCache(t *testing.T) {
	s := newBuildTestServer(t)
	cache := newCacheForTest(t, 1<<20, 8)
	s.buildCache = cache
	before := cache.Stats()
	job := s.startBuildJob("linux", "elf", "https://c2.example", 1, "uncached.elf")
	called := false
	s.runBuildAndUpdateJob(context.Background(), job, func(context.Context) (string, error) {
		called = true
		return writeCacheSource(t, []byte("uncached")), nil
	}, "linux", "elf", "https://c2.example", 1, job.Filename)
	if !called || job.Status != "completed" {
		t.Fatalf("uncached job: called=%v job=%+v", called, job)
	}
	if after := cache.Stats(); after.Entries != before.Entries || after.TotalSize != before.TotalSize || after.HitCount != before.HitCount || after.MissCount != before.MissCount {
		t.Fatalf("uncached job touched cache: before=%+v after=%+v", before, after)
	}
}

func TestBuildContextQueueCancellationAllowsNextJob(t *testing.T) {
	s := newBuildTestServer(t)
	s.ensureBuildQueue()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	job := s.startBuildJob("linux", "elf", "https://c2.example", 1, "queued-cancel.elf")
	q := &queuedBuild{job: job, buildFn: func(context.Context) (string, error) {
		t.Error("canceled queued build executed")
		return "", nil
	}, platform: "linux", format: "elf", c2URL: "https://c2.example", listenerID: 1, filename: job.Filename, ctx: ctx, cancel: cancel}
	s.buildQueue <- q
	next := s.startBuildJob("linux", "elf", "https://c2.example", 1, "next.elf")
	if !s.submitBuild(next, func(context.Context) (string, error) {
		return writeCacheSource(t, []byte("next")), nil
	}, "linux", "elf", "https://c2.example", 1, next.Filename) {
		t.Fatal("queue rejected next build")
	}
	if done := waitForBuildJob(t, s, job.ID, 5*time.Second); done.Status != "failed" || !strings.Contains(done.Error, context.Canceled.Error()) {
		t.Fatalf("canceled queued job = %+v", done)
	}
	if done := waitForBuildJob(t, s, next.ID, 5*time.Second); done.Status != "completed" {
		t.Fatalf("worker did not process next job: %+v", done)
	}
}

func TestBuildContextWithBuildSlotWaitCancellation(t *testing.T) {
	s := newBuildTestServer(t)
	s.ensureBuildQueue()
	s.buildSem <- struct{}{}
	s.buildSem <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := s.withBuildSlot(ctx, func(context.Context) (string, error) {
			t.Error("canceled slot wait executed build")
			return "", nil
		})
		result <- err
	}()
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("slot wait error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("slot wait ignored cancellation")
	}
	<-s.buildSem
	<-s.buildSem
}

func BenchmarkGenerateCacheKey(b *testing.B) {
	cfg := &payload.ImplantConfig{
		C2URL:               "https://primary.example.com:8443",
		Protocol:            "https",
		BeaconURI:           "/updates",
		Method:              "POST",
		Modules:             []string{"collection", "credentials"},
		ContentLengthJitter: 256,
	}
	b.ReportAllocs()
	for b.Loop() {
		key := GenerateCacheKey(cfg, "windows", "exe", "go1.26.11", "", "")
		if len(key) != 64 {
			b.Fatalf("cache key length = %d, want 64", len(key))
		}
	}
}

func BenchmarkBuildCacheConcurrentPut(b *testing.B) {
	cache, err := NewBuildCache(BuildCacheConfig{
		CacheDir:   b.TempDir(),
		MaxSize:    64 << 20,
		MaxEntries: 1024,
		TTL:        time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(cache.Close)
	source := filepath.Join(b.TempDir(), "artifact.bin")
	if err := os.WriteFile(source, []byte(strings.Repeat("x", 4096)), 0o640); err != nil {
		b.Fatal(err)
	}
	keys := make([]string, 1024)
	for i := range keys {
		keys[i] = fmt.Sprintf("%064x", i+1)
	}
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			key := keys[seq.Add(1)%uint64(len(keys))]
			if err := cache.Put(key, source); err != nil {
				b.Errorf("concurrent Put: %v", err)
				return
			}
		}
	})
}

func TestBuildCachePendingReplacementRemoval(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprintf("rollback=%v", rollback), func(t *testing.T) {
			cache := newCacheForTest(t, 1<<20, 8)
			key := cacheTestKey('a')
			if err := cache.Put(key, writeCacheSource(t, []byte("old"))); err != nil {
				t.Fatal(err)
			}
			started := make(chan struct{})
			release := make(chan struct{})
			cache.beforeCopy = func() {
				close(started)
				<-release
			}
			source := writeCacheSource(t, []byte("new-artifact"))
			done := make(chan error, 1)
			go func() { done <- cache.Put(key, source) }()
			<-started
			if err := cache.ClearEntry(key); err != nil {
				t.Fatal(err)
			}
			if rollback {
				if err := os.Remove(source); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			err := <-done
			if rollback && err == nil {
				t.Fatal("failed replacement unexpectedly succeeded")
			}
			if !rollback && err != nil {
				t.Fatalf("replacement after old-entry removal: %v", err)
			}
			cache.mu.RLock()
			reserved := cache.reservedBytes
			pending := len(cache.pendingPuts)
			deltas := len(cache.pendingPutDeltas)
			current := cache.currentSize
			entries := len(cache.entries)
			cache.mu.RUnlock()
			if reserved != 0 || pending != 0 || deltas != 0 {
				t.Fatalf("reservation leaked: reserved=%d pending=%d deltas=%d", reserved, pending, deltas)
			}
			wantSize := int64(len("new-artifact"))
			wantEntries := 1
			if rollback {
				wantSize, wantEntries = 0, 0
			}
			if current != wantSize || entries != wantEntries {
				t.Fatalf("accounting after removal: size=%d entries=%d, want size=%d entries=%d", current, entries, wantSize, wantEntries)
			}
		})
	}
}

func TestBuildCachePendingReplacementReservesFullSizeAfterRemoval(t *testing.T) {
	cache := newCacheForTest(t, 100, 8)
	key := cacheTestKey('a')
	if err := cache.Put(key, writeCacheSource(t, []byte(strings.Repeat("o", 40)))); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	cache.beforeCopy = func() {
		close(started)
		<-release
	}
	done := make(chan error, 1)
	go func() {
		done <- cache.Put(key, writeCacheSource(t, []byte(strings.Repeat("n", 80))))
	}()
	<-started
	if err := cache.ClearEntry(key); err != nil {
		t.Fatal(err)
	}
	cache.mu.RLock()
	reserved, delta, current := cache.reservedBytes, cache.pendingPutDeltas[key], cache.currentSize
	cache.mu.RUnlock()
	if reserved != 80 || delta != 80 || current != 0 {
		t.Fatalf("reservation after old removal: reserved=%d delta=%d current=%d", reserved, delta, current)
	}
	if err := cache.Put(cacheTestKey('b'), writeCacheSource(t, []byte(strings.Repeat("x", 60)))); err == nil {
		t.Fatal("concurrent Put exceeded the 100-byte cap while replacement was pending")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("80-byte replacement failed: %v", err)
	}
	stats := cache.Stats()
	if stats.TotalSize != 80 || stats.Entries != 1 || stats.TotalSize > stats.MaxSize {
		t.Fatalf("replacement commit accounting = %+v", stats)
	}
	cache.mu.RLock()
	reserved = cache.reservedBytes
	cache.mu.RUnlock()
	if reserved != 0 {
		t.Fatalf("replacement leaked %d reserved bytes", reserved)
	}
}

func TestBuildCacheCloseIdempotent(t *testing.T) {
	var nilCache *BuildCache
	nilCache.Close()

	zeroCache := &BuildCache{}
	zeroCache.Close()

	cache := newCacheForTest(t, 1<<20, 8)
	cache.Close()
	cache.Close()
}

// TestBuildCachePutExtensionChangeCleansOldFileAndCloseWaits verifies that
// replacing a cache key with a different file extension removes the superseded
// file on every OS, and Close() waits for cleanupLoop to exit.
func TestBuildCachePutExtensionChangeCleansOldFileAndCloseWaits(t *testing.T) {
	cache := newCacheForTest(t, 1<<20, 8)
	key := cacheTestKey('e')

	srcDir := t.TempDir()
	srcExe := filepath.Join(srcDir, "payload.exe")
	srcDll := filepath.Join(srcDir, "payload.dll")
	if err := os.WriteFile(srcExe, []byte("exe-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcDll, []byte("dll-bytes-longer"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cache.Put(key, srcExe); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	oldPath, ok := cache.Get(key)
	if !ok || filepath.Ext(oldPath) != ".exe" {
		t.Fatalf("first Get = %q ok=%v", oldPath, ok)
	}

	if err := cache.Put(key, srcDll); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	newPath, ok := cache.Get(key)
	if !ok || filepath.Ext(newPath) != ".dll" {
		t.Fatalf("second Get = %q ok=%v", newPath, ok)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("superseded artifact %q was leaked on disk", oldPath)
	}

	cache.Close()
	select {
	case <-cache.done:
	default:
		t.Fatal("Close() returned before cleanupLoop exited")
	}
}

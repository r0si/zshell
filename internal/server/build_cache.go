package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r0si/zshell/internal/payload"
)

// BuildCacheEntry represents a cached build artifact.
type BuildCacheEntry struct {
	// Key is the hash of the build configuration
	Key string
	// OutputPath is the path to the cached artifact
	OutputPath string
	// CreatedAt is when the entry was created
	CreatedAt time.Time
	// LastAccessed is when the entry was last accessed
	LastAccessed time.Time
	// AccessCount is how many times this entry has been used
	AccessCount int64
	// Size is the size of the cached artifact in bytes
	Size int64
}

// BuildCache manages cached build artifacts.
// It uses a hash of the build configuration as the key, so that
// repeated builds with the same configuration can reuse the cached artifact.
type BuildCache struct {
	mu               sync.RWMutex
	entries          map[string]*BuildCacheEntry
	cacheDir         string
	maxSize          int64
	maxEntries       int
	currentSize      int64
	reservedBytes    int64
	pendingPuts      map[string]int64
	pendingPutDeltas map[string]int64
	beforeCopy       func()
	ttl              time.Duration
	hitCount         atomic.Int64
	missCount        atomic.Int64
	stopCh           chan struct{}
	done             chan struct{}
	stopOnce         sync.Once
}

// BuildCacheConfig holds configuration for the build cache.
type BuildCacheConfig struct {
	CacheDir   string
	MaxSize    int64         // maximum total cache size in bytes (default: 10GB)
	MaxEntries int           // maximum number of entries (default: 1000)
	TTL        time.Duration // time-to-live for cache entries (default: 7 days)
}

// DefaultBuildCacheConfig returns the default build cache configuration.
func DefaultBuildCacheConfig() BuildCacheConfig {
	return BuildCacheConfig{
		CacheDir:   filepath.Join(os.TempDir(), "zshell-build-cache"),
		MaxSize:    10 * 1024 * 1024 * 1024, // 10GB
		MaxEntries: 1000,
		TTL:        7 * 24 * time.Hour, // 7 days
	}
}

// NewBuildCache creates a new build cache with the given configuration.
func NewBuildCache(config BuildCacheConfig) (*BuildCache, error) {
	if config.CacheDir == "" {
		config = DefaultBuildCacheConfig()
	}
	if config.MaxSize <= 0 {
		config.MaxSize = DefaultBuildCacheConfig().MaxSize
	}
	if config.MaxEntries <= 0 {
		config.MaxEntries = DefaultBuildCacheConfig().MaxEntries
	}
	if config.TTL <= 0 {
		config.TTL = DefaultBuildCacheConfig().TTL
	}

	if err := os.MkdirAll(config.CacheDir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create cache directory: %w", err)
	}

	cache := &BuildCache{
		entries:          make(map[string]*BuildCacheEntry),
		cacheDir:         config.CacheDir,
		maxSize:          config.MaxSize,
		maxEntries:       config.MaxEntries,
		ttl:              config.TTL,
		pendingPuts:      make(map[string]int64),
		pendingPutDeltas: make(map[string]int64),
		stopCh:           make(chan struct{}),
		done:             make(chan struct{}),
	}
	if err := cache.loadFromDisk(); err != nil {
		slog.Warn("Failed to load build cache from disk", "error", err)
	}

	go cache.cleanupLoop()

	return cache, nil
}

var errBuildCachePutInProgress = errors.New("build cache put already in progress")

var (
	generatorFingerprintOnce  sync.Once
	generatorFingerprintValue string
)

func generatorFingerprint() string {
	generatorFingerprintOnce.Do(func() {
		path, err := os.Executable()
		if err != nil {
			generatorFingerprintValue = "unavailable"
			return
		}
		generatorFingerprintValue = fingerprintFile(path)
	})
	return generatorFingerprintValue
}

func fingerprintFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "unavailable"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(h.Sum(nil))
}

func GenerateCacheKey(cfg *payload.ImplantConfig, platform, format, goVersion, garbleVersion, upxVersion string) string {
	return generateCacheKeyWithFingerprints(cfg, platform, format, goVersion, garbleVersion, upxVersion,
		payload.SourceFingerprint(), payload.ModuleGraphFingerprint(), generatorFingerprint())
}

func generateCacheKeyWithFingerprints(cfg *payload.ImplantConfig, platform, format, goVersion, garbleVersion, upxVersion, source, moduleGraph, generator string) string {
	h := sha256.New()
	fmt.Fprintf(h, "platform=%s\nformat=%s\ngo_version=%s\ngarble_version=%s\nupx_version=%s\n", platform, format, goVersion, garbleVersion, upxVersion)
	fmt.Fprintf(h, "source=%s\nmodule_graph=%s\ngenerator=%s\n", source, moduleGraph, generator)
	if cfg == nil {
		fmt.Fprint(h, "config=<nil>\n")
	} else {
		fmt.Fprintf(h, "%#v\n", *cfg)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Get retrieves a cached build artifact if it exists and is valid.
func (c *BuildCache) Get(key string) (string, bool) {
	if !validCacheKey(key) {
		c.missCount.Add(1)
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		c.missCount.Add(1)
		return "", false
	}
	resolvedDir, dirErr := filepath.EvalSymlinks(c.cacheDir)
	if dirErr != nil {
		dirErr = fmt.Errorf("resolve cache directory: %w", dirErr)
	}
	valid := dirErr == nil && time.Since(entry.CreatedAt) <= c.ttl && c.validEntryFile(key, entry, resolvedDir)
	if !valid {
		c.removeInvalidEntryFile(entry.OutputPath)
		c.removeEntryLocked(key, entry)
		if err := c.saveToDiskLocked(); err != nil {
			slog.Warn("Failed to save build cache index", "error", err)
		}
		c.missCount.Add(1)
		return "", false
	}
	entry.LastAccessed = time.Now()
	entry.AccessCount++
	c.hitCount.Add(1)
	return entry.OutputPath, true
}

// Put stores an independent copy of a build artifact in the cache.
func (c *BuildCache) Put(key, sourcePath string) error {
	if !validCacheKey(key) {
		return fmt.Errorf("invalid build cache key: %q", key)
	}
	info, err := os.Stat(sourcePath)
	if err != nil {
		return fmt.Errorf("source file does not exist: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("source is not a regular file: %s", sourcePath)
	}

	c.mu.Lock()
	if _, ok := c.pendingPuts[key]; ok {
		c.mu.Unlock()
		return errBuildCachePutInProgress
	}
	if err := c.ensureSpaceLocked(info.Size(), key); err != nil {
		c.mu.Unlock()
		return err
	}
	oldSize := int64(0)
	if old := c.entries[key]; old != nil {
		oldSize = old.Size
	}
	if c.pendingPuts == nil {
		c.pendingPuts = make(map[string]int64)
	}
	if c.pendingPutDeltas == nil {
		c.pendingPutDeltas = make(map[string]int64)
	}
	delta := info.Size() - oldSize
	c.pendingPuts[key] = info.Size()
	c.pendingPutDeltas[key] = delta
	c.reservedBytes += delta
	c.mu.Unlock()

	temp, err := os.CreateTemp(c.cacheDir, ".tmp-"+key+"-*"+filepath.Ext(sourcePath))
	if err != nil {
		c.rollbackPutLocked(key)
		return fmt.Errorf("create cache temporary file: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Close(); err != nil {
		c.rollbackPutLocked(key)
		return fmt.Errorf("close cache temporary file: %w", err)
	}
	if c.beforeCopy != nil {
		c.beforeCopy()
	}
	if err := copyFile(sourcePath, tempPath); err != nil {
		c.rollbackPutLocked(key)
		return fmt.Errorf("failed to copy file to cache: %w", err)
	}
	if err := os.Chmod(tempPath, info.Mode().Perm()); err != nil {
		c.rollbackPutLocked(key)
		return fmt.Errorf("set cache file mode: %w", err)
	}

	destPath := filepath.Join(c.cacheDir, key+filepath.Ext(sourcePath))
	c.mu.Lock()
	old := c.entries[key]
	backupPath := ""
	if runtime.GOOS == "windows" && old != nil {
		backup, backupErr := os.CreateTemp(c.cacheDir, ".old-"+key+"-*")
		if backupErr != nil {
			c.mu.Unlock()
			c.rollbackPutLocked(key)
			return fmt.Errorf("create cache backup: %w", backupErr)
		}
		backupPath = backup.Name()
		if err := backup.Close(); err != nil {
			os.Remove(backupPath)
			c.mu.Unlock()
			c.rollbackPutLocked(key)
			return fmt.Errorf("close cache backup: %w", err)
		}
		os.Remove(backupPath)
		if err := os.Rename(old.OutputPath, backupPath); err != nil {
			os.Remove(backupPath)
			if os.IsNotExist(err) {
				backupPath = ""
			} else {
				c.mu.Unlock()
				c.rollbackPutLocked(key)
				return fmt.Errorf("backup old cache file: %w", err)
			}
		}
	}
	if err := replaceFile(tempPath, destPath); err != nil {
		if backupPath != "" {
			_ = os.Rename(backupPath, old.OutputPath)
			os.Remove(backupPath)
		}
		c.mu.Unlock()
		c.rollbackPutLocked(key)
		return fmt.Errorf("publish cache file: %w", err)
	}
	if backupPath != "" {
		_ = os.Remove(backupPath)
	} else if old != nil && old.OutputPath != "" && old.OutputPath != destPath {
		// Replacing a cache key with a different file extension on non-Windows
		// publishes to a new path; remove the superseded file so it cannot leak.
		c.removeInvalidEntryFile(old.OutputPath)
	}
	now := time.Now()
	entry := &BuildCacheEntry{Key: key, OutputPath: destPath, CreatedAt: now, LastAccessed: now, Size: info.Size()}
	c.entries[key] = entry
	if old != nil {
		c.currentSize -= old.Size
	}
	c.currentSize += info.Size()
	delete(c.pendingPuts, key)
	c.reservedBytes -= c.pendingPutDeltas[key]
	delete(c.pendingPutDeltas, key)
	if err := c.saveToDiskLocked(); err != nil {
		slog.Warn("Failed to save build cache index", "error", err)
	}
	c.mu.Unlock()
	return nil
}

func (c *BuildCache) rollbackPutLocked(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.pendingPuts[key]; ok {
		c.reservedBytes -= c.pendingPutDeltas[key]
		delete(c.pendingPuts, key)
		delete(c.pendingPutDeltas, key)
	}
}

// removeEntryLocked removes accounting for an entry while c.mu is held. If a
// replacement is pending, its reservation must grow by the removed old size so
// the pending new file remains fully reserved.
func (c *BuildCache) removeEntryLocked(key string, entry *BuildCacheEntry) {
	c.currentSize -= entry.Size
	if delta, ok := c.pendingPutDeltas[key]; ok {
		delta += entry.Size
		c.pendingPutDeltas[key] = delta
		c.reservedBytes += entry.Size
	}
	delete(c.entries, key)
}

// ensureSpaceLocked reserves capacity while c.mu is held.
func (c *BuildCache) ensureSpaceLocked(requiredSize int64, replacingKey string) error {
	oldSize := int64(0)
	if old := c.entries[replacingKey]; old != nil {
		oldSize = old.Size
	}
	projectedEntries := len(c.entries)
	for key := range c.pendingPuts {
		if _, exists := c.entries[key]; !exists {
			projectedEntries++
		}
	}
	if _, replacing := c.entries[replacingKey]; !replacing {
		if _, pending := c.pendingPuts[replacingKey]; !pending {
			projectedEntries++
		}
	}
	for c.currentSize+c.reservedBytes+requiredSize-oldSize > c.maxSize || projectedEntries > c.maxEntries {
		var oldestKey string
		var oldestTime time.Time
		for key, entry := range c.entries {
			if key == replacingKey {
				continue
			}
			if _, pending := c.pendingPuts[key]; pending {
				continue
			}
			if oldestTime.IsZero() || entry.LastAccessed.Before(oldestTime) {
				oldestTime, oldestKey = entry.LastAccessed, key
			}
		}
		if oldestKey == "" {
			return fmt.Errorf("cache is full and cannot evict any entries")
		}
		entry := c.entries[oldestKey]
		if err := os.Remove(entry.OutputPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("evict cache entry: %w", err)
		}
		c.removeEntryLocked(oldestKey, entry)
		projectedEntries--
		if err := c.saveToDiskLocked(); err != nil {
			slog.Warn("Failed to save build cache index", "error", err)
		}
	}
	return nil
}

func validCacheKey(key string) bool {
	if len(key) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}

// replaceFile publishes temp without exposing a partially written target.
func replaceFile(tempPath, targetPath string) error {
	if runtime.GOOS != "windows" {
		return os.Rename(tempPath, targetPath)
	}
	backupPath := ""
	if _, err := os.Lstat(targetPath); err == nil {
		backup, err := os.CreateTemp(filepath.Dir(targetPath), ".old-*")
		if err != nil {
			return err
		}
		backupPath = backup.Name()
		if err := backup.Close(); err != nil {
			os.Remove(backupPath)
			return err
		}
		os.Remove(backupPath)
		if err := os.Rename(targetPath, backupPath); err != nil {
			os.Remove(backupPath)
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tempPath, targetPath); err != nil {
		if backupPath != "" {
			_ = os.Rename(backupPath, targetPath)
			os.Remove(backupPath)
		}
		return err
	}
	if backupPath != "" {
		_ = os.Remove(backupPath)
	}
	return nil
}

// saveToDiskLocked atomically saves the cache index. The caller holds c.mu.
func (c *BuildCache) saveToDiskLocked() error {
	data, err := json.MarshalIndent(c.entries, "", "  ")
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(c.cacheDir, ".index-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return replaceFile(tempPath, filepath.Join(c.cacheDir, "index.json"))
}

// loadFromDisk loads only entries whose files remain regular files inside the
// resolved cache directory.
func (c *BuildCache) loadFromDisk() error {
	data, err := os.ReadFile(filepath.Join(c.cacheDir, "index.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var entries map[string]*BuildCacheEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	resolvedDir, err := filepath.EvalSymlinks(c.cacheDir)
	if err != nil {
		return err
	}
	resolvedDir, err = filepath.Abs(resolvedDir)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range entries {
		if entry == nil || !validCacheKey(key) || entry.Size < 0 || !c.validEntryFile(key, entry, resolvedDir) {
			continue
		}
		c.entries[key] = entry
		c.currentSize += entry.Size
	}
	return nil
}

func (c *BuildCache) validEntryFile(key string, entry *BuildCacheEntry, resolvedDir string) bool {
	if entry.Key != key || entry.OutputPath == "" {
		return false
	}
	path := entry.OutputPath
	if !filepath.IsAbs(path) {
		path = filepath.Join(c.cacheDir, path)
	}
	rel, err := filepath.Rel(c.cacheDir, filepath.Clean(path))
	if err != nil || pathEscapes(rel) {
		return false
	}
	// Reject links in every path component below cacheDir, not only the file.
	current := c.cacheDir
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return false
	}
	rel, err = filepath.Rel(resolvedDir, resolved)
	if err != nil || pathEscapes(rel) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() == entry.Size
}

func pathEscapes(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel)
}

// removeInvalidEntryFile unlinks only paths lexically contained in cacheDir
// whose parent components are not links. Invalid index data must never make a
// cache lookup delete an operator file outside the cache.
func (c *BuildCache) removeInvalidEntryFile(path string) {
	if path == "" {
		return
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(c.cacheDir, path)
	}
	rel, err := filepath.Rel(c.cacheDir, filepath.Clean(path))
	if err != nil || rel == "." || pathEscapes(rel) {
		return
	}
	components := strings.Split(rel, string(filepath.Separator))
	current := c.cacheDir
	for _, component := range components[:len(components)-1] {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Warn("Failed to remove invalid build cache entry", "path", path, "error", err)
	}
}

// Close stops the background expiration goroutine and waits for it to exit.
// It is safe to call multiple times and on a zero-value or nil BuildCache.
func (c *BuildCache) Close() {
	if c == nil || c.stopCh == nil {
		return
	}
	c.stopOnce.Do(func() {
		close(c.stopCh)
		if c.done != nil {
			<-c.done
		}
	})
}

// cleanupLoop periodically cleans up expired entries until Close is called.
func (c *BuildCache) cleanupLoop() {
	if c.done != nil {
		defer close(c.done)
	}
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.cleanupExpired()
		case <-c.stopCh:
			return
		}
	}
}

// cleanupExpired removes expired entries from the cache.
func (c *BuildCache) cleanupExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	changed := false
	for key, entry := range c.entries {
		if now.Sub(entry.CreatedAt) > c.ttl {
			if err := os.Remove(entry.OutputPath); err != nil && !os.IsNotExist(err) {
				slog.Warn("Failed to remove expired build cache entry", "key", key, "error", err)
			}
			c.removeEntryLocked(key, entry)
			changed = true
		}
	}
	if changed {
		if err := c.saveToDiskLocked(); err != nil {
			slog.Warn("Failed to save build cache index", "error", err)
		}
	}
}

// Stats returns cache statistics.
type BuildCacheStats struct {
	Entries    int
	TotalSize  int64
	MaxSize    int64
	MaxEntries int
	HitCount   int64
	MissCount  int64
	HitRate    float64
}

func (c *BuildCache) Stats() BuildCacheStats {
	c.mu.RLock()
	entries := len(c.entries)
	totalSize := c.currentSize
	maxSize := c.maxSize
	maxEntries := c.maxEntries
	c.mu.RUnlock()

	hits := c.hitCount.Load()
	misses := c.missCount.Load()
	total := hits + misses
	hitRate := 0.0
	if total > 0 {
		hitRate = float64(hits) / float64(total)
	}

	return BuildCacheStats{
		Entries:    entries,
		TotalSize:  totalSize,
		MaxSize:    maxSize,
		MaxEntries: maxEntries,
		HitCount:   hits,
		MissCount:  misses,
		HitRate:    hitRate,
	}
}

// Clear removes all cache entries and their files from disk.
func (c *BuildCache) Clear() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if err := os.Remove(entry.OutputPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		c.removeEntryLocked(key, entry)
	}
	c.entries = make(map[string]*BuildCacheEntry)
	c.currentSize = 0
	return c.saveToDiskLocked()
}

// ClearEntry removes a single cache entry by key.
func (c *BuildCache) ClearEntry(key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return fmt.Errorf("cache entry not found: %s", key)
	}
	if err := os.Remove(entry.OutputPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	c.removeEntryLocked(key, entry)
	return c.saveToDiskLocked()
}

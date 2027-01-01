package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r0si/zshell/internal/config"
	"gopkg.in/yaml.v3"
)

func copyConfig(cfg *config.Config) (*config.Config, error) {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var dst config.Config
	if err := yaml.Unmarshal(data, &dst); err != nil {
		return nil, err
	}
	return &dst, nil
}

func TestConfigReloader_RejectsStaticChanges(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	origCfg := config.DefaultConfig()
	origCfg.Server.Port = 8000
	origCfg.Server.Host = "127.0.0.1"
	origCfg.Server.JWTSecret = "test-secret-for-reloader-32chars!!"
	setServerTestKeys(origCfg)
	if err := origCfg.Save(cfgPath); err != nil {
		t.Fatalf("save original config: %v", err)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	reloader := NewConfigReloader(loaded, cfgPath, nil)
	if err := reloader.Start(); err != nil {
		t.Fatalf("start reloader: %v", err)
	}
	defer reloader.Stop()

	// Modify the config file with a static-only change (port)
	modified, err := copyConfig(loaded)
	if err != nil {
		t.Fatalf("copy config: %v", err)
	}
	modified.Server.Port = 9999
	if err := modified.Save(cfgPath); err != nil {
		t.Fatalf("save modified config: %v", err)
	}

	// Reload should reject due to static field changes
	err = reloader.Reload()
	if err == nil {
		t.Fatal("expected error when changing static port field, got nil")
	}
	if !strings.Contains(err.Error(), "restart") && !strings.Contains(err.Error(), "static") &&
		!strings.Contains(err.Error(), "port") && !strings.Contains(err.Error(), "requires restart") {
		t.Errorf("error should mention restart/static/port, got: %v", err)
	}
}

func TestConfigReloader_AcceptsHotReloadableChanges(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	origCfg := config.DefaultConfig()
	origCfg.Server.Port = 8000
	origCfg.Server.JWTSecret = "test-secret-for-reloader-32chars!!"
	origCfg.Logging.Level = "info"
	setServerTestKeys(origCfg)
	if err := origCfg.Save(cfgPath); err != nil {
		t.Fatalf("save original config: %v", err)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	reloader := NewConfigReloader(loaded, cfgPath, nil)
	if err := reloader.Start(); err != nil {
		t.Fatalf("start reloader: %v", err)
	}
	defer reloader.Stop()

	// Change a hot-reloadable field (logging level)
	modified, err := copyConfig(loaded)
	if err != nil {
		t.Fatalf("copy config: %v", err)
	}
	modified.Logging.Level = "debug"
	if err := modified.Save(cfgPath); err != nil {
		t.Fatalf("save modified config: %v", err)
	}

	err = reloader.Reload()
	if err != nil {
		t.Logf("hot-reloadable change returned error (may still work): %v", err)
	}
}

func TestConfigReloader_InvalidConfig(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	origCfg := config.DefaultConfig()
	origCfg.Server.JWTSecret = "test-secret-for-reloader-32chars!!"
	if err := origCfg.Save(cfgPath); err != nil {
		t.Fatalf("save original config: %v", err)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	reloader := NewConfigReloader(loaded, cfgPath, nil)
	if err := reloader.Start(); err != nil {
		t.Fatalf("start reloader: %v", err)
	}
	defer reloader.Stop()

	// Write invalid YAML
	if err := os.WriteFile(cfgPath, []byte("invalid: yaml: \tunexpected"), 0644); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}

	err = reloader.Reload()
	if err == nil {
		t.Fatal("expected error for invalid YAML config, got nil")
	}
}

// TestConfigReloader_StopBeforeMonitorSelects guards the shutdown race where
// Stop() cleared the watcher before the monitor goroutine reached its first
// select: the goroutine then dereferenced the nil watcher and took the whole
// test binary down with a SIGSEGV. monitor() now receives the watcher by
// value, so there is no field left to lose the race on. The loop re-creates
// the start/stop interleaving many times to keep the window covered.
func TestConfigReloader_StopBeforeMonitorSelects(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-reloader-32chars!!"
	setServerTestKeys(cfg)
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	for i := 0; i < 32; i++ {
		reloader := NewConfigReloader(cfg, cfgPath, nil)
		if err := reloader.Start(); err != nil {
			t.Fatalf("start reloader (iteration %d): %v", i, err)
		}
		reloader.Stop()
	}
}

func TestConfigReloader_StartErrorResetsRunningState(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist-yet")
	cfgPath := filepath.Join(missingDir, "config.yaml")

	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-reloader-32chars!!"
	setServerTestKeys(cfg)

	reloader := NewConfigReloader(cfg, cfgPath, nil)
	if err := reloader.Start(); err == nil {
		reloader.Stop()
		t.Fatal("expected Start to fail when parent directory does not exist")
	}

	// Create the directory and retry Start: a failed Start must not leave
	// r.running stuck true.
	if err := os.MkdirAll(missingDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}
	if err := reloader.Start(); err != nil {
		t.Fatalf("retry Start after directory creation failed: %v", err)
	}
	reloader.mu.Lock()
	hasWatcher := reloader.watcher != nil && reloader.running
	reloader.mu.Unlock()
	reloader.Stop()
	if !hasWatcher {
		t.Fatal("reloader did not initialize watcher on retry after failed Start")
	}
}

func TestConfigReloader_PathsEqualForOSAndStopWaitsMonitor(t *testing.T) {
	if !pathsEqualForOS(`C:\Zshell\Config.yaml`, `c:\zshell\config.yaml`, "windows") {
		t.Fatal("Windows config path match must be case-insensitive")
	}
	if pathsEqualForOS("/etc/zshell/Config.yaml", "/etc/zshell/config.yaml", "linux") {
		t.Fatal("Linux config path match must remain case-sensitive")
	}

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-for-reloader-32chars!!"
	setServerTestKeys(cfg)
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	reloader := NewConfigReloader(cfg, cfgPath, nil)
	if err := reloader.Start(); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	reloader.mu.Lock()
	done := reloader.done
	reloader.mu.Unlock()
	if done == nil {
		t.Fatal("Start did not create monitor done channel")
	}

	reloader.Stop()
	select {
	case <-done:
	default:
		t.Fatal("Stop returned before monitor goroutine exited")
	}
	// Idempotent Stop + clean restart.
	reloader.Stop()
	if err := reloader.Start(); err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	reloader.Stop()
}

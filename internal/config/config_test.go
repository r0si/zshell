package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.Port != 8000 {
		t.Errorf("expected port 8000, got %d", cfg.Server.Port)
	}
	if cfg.Server.Host != "0.0.0.0" {
		t.Errorf("expected host 0.0.0.0 (the console must be reachable from another host), got %s", cfg.Server.Host)
	}
	if !cfg.Server.TLSEnabled {
		t.Errorf("expected tls_enabled true (secure default), got %v", cfg.Server.TLSEnabled)
	}
	if !cfg.Server.RequireTLSForAuth {
		t.Errorf("expected require_tls_for_auth true (secure default), got %v", cfg.Server.RequireTLSForAuth)
	}
	if cfg.Implant.DefaultInterval != 5 {
		t.Errorf("expected interval 5, got %d", cfg.Implant.DefaultInterval)
	}
	if cfg.Implant.DefaultJitter != 20 {
		t.Errorf("expected jitter 20, got %d", cfg.Implant.DefaultJitter)
	}
	if cfg.Logging.Level != "info" {
		t.Errorf("expected level info, got %s", cfg.Logging.Level)
	}
	if cfg.Server.UpdateCheckEnabled {
		t.Errorf("expected update_check_enabled false (egress hygiene default), got %v", cfg.Server.UpdateCheckEnabled)
	}
	if cfg.Listeners.H2C.Addr != ":8081" {
		t.Errorf("expected h2c addr :8081, got %s", cfg.Listeners.H2C.Addr)
	}
	if cfg.AI.MaxConversationTurns != 0 {
		t.Errorf("expected AI max_conversation_turns 0 (unlimited), got %d", cfg.AI.MaxConversationTurns)
	}
	if cfg.AI.MaxToolRounds != 0 {
		t.Errorf("expected AI max_tool_rounds 0 (unlimited), got %d", cfg.AI.MaxToolRounds)
	}
	if cfg.AI.MaxDuplicateToolCalls != 0 {
		t.Errorf("expected AI max_duplicate_tool_calls 0 (unlimited), got %d", cfg.AI.MaxDuplicateToolCalls)
	}
}

// TestCopyFromCoversAllSections pins the hot-reload contract: every exported
// Config section must be carried by CopyFrom, otherwise InitOptimizations
// silently keeps stale values after reload.
func TestCopyFromCoversAllSections(t *testing.T) {
	src := DefaultConfig()
	src.Server.Port = 18001
	src.Implant.MinInterval = 42
	src.Roe.Enabled = true
	src.Security.RequireApproval = true
	src.Monitoring.TaskFailureRateMaxPct = 77
	src.SIEM.URL = "https://siem.example/hook"
	src.PasswordPolicy.MinLength = 20
	src.AI.Provider = "custom-test-provider"
	src.Socks.Enabled = true
	src.Integrations.Slack.Enabled = true
	src.Listeners.H2C.Addr = ":19999"
	src.TLSFingerprint.JARMEnabled = true

	dst := DefaultConfig()
	dst.CopyFrom(src)

	sv, dv := reflect.ValueOf(src).Elem(), reflect.ValueOf(dst).Elem()
	st := sv.Type()
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		if f.PkgPath != "" {
			continue // unexported (mu)
		}
		if !reflect.DeepEqual(sv.Field(i).Interface(), dv.FieldByName(f.Name).Interface()) {
			t.Errorf("CopyFrom dropped section %s", f.Name)
		}
	}
}

func TestLoadNonExistentFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg == nil {
		t.Fatal("Load() returned nil config")
	}
	if cfg.Server.Port != 8000 {
		t.Error("default port should be 8000")
	}
}

func TestLoadAndSave(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	cfg := DefaultConfig()
	cfg.Server.Port = 9090
	cfg.Server.JWTSecret = "test-secret-12345"

	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("config file was not created")
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.Server.Port != 9090 {
		t.Errorf("expected port 9090, got %d", loaded.Server.Port)
	}
}

func TestJWTAutoGeneration(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	cfg := DefaultConfig()
	if cfg.Server.JWTSecret != "" {
		t.Error("default config should not have JWT secret")
	}

	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(loaded.Server.JWTSecret) < 32 {
		t.Errorf("JWT secret too short: %d chars", len(loaded.Server.JWTSecret))
	}
}

func TestSaveConcurrentSafety(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	cfg := DefaultConfig()
	cfg.Server.JWTSecret = "test-secret-concurrent"

	done := make(chan bool, 5)
	errMu := sync.Mutex{}
	saveErrs := []error{}
	for i := 0; i < 5; i++ {
		go func() {
			err := cfg.Save(path)
			errMu.Lock()
			saveErrs = append(saveErrs, err)
			errMu.Unlock()
			done <- true
		}()
	}

	for i := 0; i < 5; i++ {
		<-done
	}

	for _, err := range saveErrs {
		if err != nil {
			t.Errorf("Save in racy goroutine: %v", err)
		}
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("config file should exist after concurrent saves")
	}
}

func TestIsWeakSecret(t *testing.T) {
	tests := []struct {
		secret string
		weak   bool
	}{
		{"", true},
		{"short", true},
		{"change_me", true},
		{"zshell_secret_key_change_this_in_production", true},
		{"REDACTED_PLACEHOLDER_REPLACE_IN_PRODUCTION", true},
		{"my_placeholder_key_goes_here", true},
		{"secret", true},
		{"password", true},
		{"a]32chars-----------------------------------", false},
		{"a]32chars-----------------------------------2", false},
	}
	for _, tt := range tests {
		if got := isWeakSecret(tt.secret); got != tt.weak {
			t.Errorf("isWeakSecret(%q) = %v, want %v", tt.secret, got, tt.weak)
		}
	}
}

func TestIsWeakDefaultPassword(t *testing.T) {
	tests := []struct {
		pass string
		weak bool
	}{
		{"", true},
		{"Admin123!", true},
		{"admin", false}, // the project default pair is deliberate, see DefaultAdminPassword
		{"password123", true},
		{"Changeme1!", true},
		{"abcdefghijkl", true},
		{"NOSMALLCASE123456", true},
		{"Xy9!kZ2@mQ7vLp4w", false},
	}
	for _, tt := range tests {
		if got := isWeakDefaultPassword(tt.pass); got != tt.weak {
			t.Errorf("isWeakDefaultPassword(%q) = %v, want %v", tt.pass, got, tt.weak)
		}
	}
}

func TestValidateRejectsWeakDefaultPassword(t *testing.T) {
	cfg := DefaultConfig()
	setValidCryptoKeys(cfg)
	cfg.Auth.DefaultPasswd = "Admin123!"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() should reject weak auth.default_password")
	}
	// The project default pair is accepted: it is the documented first-boot
	// credential and the operator's standing rule is that it never changes.
	cfg.Auth.DefaultPasswd = DefaultAdminPassword
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() should accept the project default password, got: %v", err)
	}
	cfg.Auth.DefaultPasswd = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with empty default_password should pass, got: %v", err)
	}
}

func TestShouldLogGeneratedPasswordDefaultsTrue(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.ShouldLogGeneratedPassword() {
		t.Error("ShouldLogGeneratedPassword() should default to true so the one-shot banner is usable")
	}
	off := false
	cfg.Auth.LogGeneratedPassword = &off
	if cfg.ShouldLogGeneratedPassword() {
		t.Error("ShouldLogGeneratedPassword() should honour an explicit false")
	}
	on := true
	cfg.Auth.LogGeneratedPassword = &on
	if !cfg.ShouldLogGeneratedPassword() {
		t.Error("ShouldLogGeneratedPassword() should honour an explicit true")
	}
}

func TestValidateOperatorPlane(t *testing.T) {
	newValid := func() *Config {
		cfg := DefaultConfig()
		setValidCryptoKeys(cfg)
		return cfg
	}
	cfg := newValid()
	cfg.Server.OperatorAllowedCIDRs = []string{"10.0.0.0/8", "203.0.113.7", "::1"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid operator CIDRs rejected: %v", err)
	}
	cfg.Server.OperatorAllowedCIDRs = []string{"999.1.1.1"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() should reject garbage operator CIDR")
	}
	cfg = newValid()
	cfg.Server.OperatorMTLS = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() should reject operator_mtls without TLS/CA")
	}
	cfg.Server.TLSEnabled = true
	cfg.Server.CertFile = "data/server.crt"
	cfg.Server.KeyFile = "data/server.key"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() should reject operator_mtls without CA file")
	}
	cfg.Server.OperatorClientCAFile = "data/op-ca.crt"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid operator mTLS rejected: %v", err)
	}
}

// setValidCryptoKeys fills all REQUIRED storage keys so tests exercising
// unrelated validation rules pass the required-key checks.
func setValidCryptoKeys(c *Config) {
	const key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	c.Crypto.LootKey = key
	c.Crypto.ExtC2Key = key
	c.Crypto.BackupKey = key
	c.Crypto.TotpKey = key
	c.Crypto.CsrfKey = key
}

func TestAutoGenerateJWTSecret(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	// Write config with empty JWT secret
	cfg := DefaultConfig()
	cfg.Server.JWTSecret = ""
	out, _ := yaml.Marshal(cfg)
	if err := os.WriteFile(path, out, 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Load should auto-generate
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.Server.JWTSecret == "" {
		t.Fatal("expected auto-generated JWT secret, got empty")
	}
	if len(loaded.Server.JWTSecret) != 64 { // 32 bytes hex
		t.Fatalf("expected 64-char hex secret, got %d chars", len(loaded.Server.JWTSecret))
	}
}

func TestAutoGenerateBeaconKey(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	cfg := DefaultConfig()
	cfg.Server.BeaconKey = ""
	out, _ := yaml.Marshal(cfg)
	if err := os.WriteFile(path, out, 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.Server.BeaconKey == "" {
		t.Fatal("expected auto-generated beacon key, got empty")
	}
	if len(loaded.Server.BeaconKey) != 64 { // 32 bytes hex
		t.Fatalf("expected 64-char hex beacon key, got %d chars", len(loaded.Server.BeaconKey))
	}
	if len(loaded.Server.JWTSecret) != 64 {
		t.Fatalf("JWT secret should also be generated alongside, got %d chars", len(loaded.Server.JWTSecret))
	}
}

func TestPreservesExplicitBeaconKey(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.yaml")

	cfg := DefaultConfig()
	cfg.Server.BeaconKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	out, _ := yaml.Marshal(cfg)
	if err := os.WriteFile(path, out, 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.Server.BeaconKey != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("explicit beacon key should be preserved, got %q", loaded.Server.BeaconKey)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*Config)
		wantErr bool
		errMsg  string
	}{
		{"valid defaults", func(c *Config) {}, false, ""},
		{"port too low", func(c *Config) { c.Server.Port = 0 }, true, "server.port"},
		{"invalid trusted proxy", func(c *Config) { c.Server.TrustedProxies = []string{"not-an-ip"} }, true, "trusted_proxies"},
		{"valid trusted proxy CIDR", func(c *Config) { c.Server.TrustedProxies = []string{"192.0.2.0/24", "2001:db8::1"} }, false, ""},
		{"offline threshold zero", func(c *Config) { c.Server.OfflineThreshold = 0 }, true, "offline_threshold"},
		{"session max age zero", func(c *Config) { c.Server.SessionMaxAgeHours = 0 }, true, "session_max_age"},
		{"negative session_max_concurrent", func(c *Config) { c.Auth.SessionMaxConcurrent = -1 }, true, "session_max_concurrent"},
		{"zero session_max_concurrent (unlimited)", func(c *Config) { c.Auth.SessionMaxConcurrent = 0 }, false, ""},
		{"positive session_max_concurrent", func(c *Config) { c.Auth.SessionMaxConcurrent = 5 }, false, ""},
		{"interval zero", func(c *Config) { c.Implant.DefaultInterval = 0 }, true, "default_interval"},
		{"jitter negative", func(c *Config) { c.Implant.DefaultJitter = -1 }, true, "default_jitter"},
		{"jitter over 100", func(c *Config) { c.Implant.DefaultJitter = 101 }, true, "default_jitter"},
		{"invalid log level", func(c *Config) { c.Logging.Level = "verbose" }, true, "logging.level"},
		{"login attempts zero", func(c *Config) { c.RateLimit.Login.MaxAttempts = 0 }, true, "max_attempts"},
		{"tcp enabled without addr", func(c *Config) { c.Server.TCPEnabled = true; c.Server.TCPAddr = "" }, true, "tcp_addr"},
		{"smb enabled without pipe", func(c *Config) { c.Server.SMBEnabled = true; c.Server.SMBPipe = "" }, true, "smb_pipe"},
		{"dns enabled without domain", func(c *Config) { c.Server.DNSEnabled = true; c.Server.DNSDomain = "" }, true, "dns_domain"},
		{"icmp enabled without addr", func(c *Config) { c.Server.ICMPEnabled = true; c.Server.ICMPAddr = "" }, true, "icmp_addr"},
		{"grpc enabled without addr", func(c *Config) { c.Server.GRPCEnabled = true; c.Server.GRPCAddr = "" }, true, "grpc_addr"},
		{"ssh enabled with zero port", func(c *Config) { c.Server.SSHEnabled = true; c.Server.SSHPort = 0 }, true, "ssh_port"},
		{"tls enabled without cert", func(c *Config) { c.Server.TLSEnabled = true; c.Server.CertFile = "" }, true, "cert_file"},
		{"tls enabled without key", func(c *Config) { c.Server.TLSEnabled = true; c.Server.KeyFile = "" }, true, "key_file"},
		{"api capacity zero", func(c *Config) { c.RateLimit.API.Capacity = 0 }, true, "capacity"},
		{"postgres driver rejected", func(c *Config) { c.Database.Driver = "postgres" }, true, "database.driver"},
		{"unknown database driver", func(c *Config) { c.Database.Driver = "mysql" }, true, "database.driver"},
		{"invalid socks dest", func(c *Config) { c.Socks.Enabled = true; c.Socks.AllowedDests = []string{"nocolon"} }, true, "host:port"},
		{"valid socks dest", func(c *Config) { c.Socks.Enabled = true; c.Socks.AllowedDests = []string{"10.0.0.1:443"} }, false, ""},
		{"h2c enabled without addr", func(c *Config) { c.Listeners.H2C.Enabled = true; c.Listeners.H2C.Addr = "" }, true, "h2c.addr"},
		{"negative AI max_conversation_turns", func(c *Config) { c.AI.MaxConversationTurns = -1 }, true, "max_conversation_turns"},
		{"negative AI max_tool_rounds", func(c *Config) { c.AI.MaxToolRounds = -1 }, true, "max_tool_rounds"},
		{"negative AI max_duplicate_tool_calls", func(c *Config) { c.AI.MaxDuplicateToolCalls = -1 }, true, "max_duplicate_tool_calls"},
		{"zero AI limits (unlimited)", func(c *Config) { c.AI.MaxConversationTurns = 0; c.AI.MaxToolRounds = 0; c.AI.MaxDuplicateToolCalls = 0 }, false, ""},
		{"negative AI auto cooldown", func(c *Config) { c.AI.AutoRunCooldownSeconds = -1 }, true, "auto_run_cooldown_seconds"},
		{"negative AI auto daily limit", func(c *Config) { c.AI.AutoRunDailyLimit = -1 }, true, "auto_run_daily_limit"},
		{"zero AI auto daily limit (unlimited)", func(c *Config) { c.AI.AutoRunDailyLimit = 0 }, false, ""},
		{"loot_key missing", func(c *Config) { c.Crypto.LootKey = "" }, true, "crypto.loot_key"},
		{"loot_key too short", func(c *Config) { c.Crypto.LootKey = "aabb" }, true, "crypto.loot_key"},
		{"loot_key not hex", func(c *Config) { c.Crypto.LootKey = strings.Repeat("zz", 32) }, true, "crypto.loot_key"},
		{"extc2_key missing", func(c *Config) { c.Crypto.ExtC2Key = "" }, true, "crypto.extc2_key"},
		{"extc2_key too short", func(c *Config) { c.Crypto.ExtC2Key = "aabb" }, true, "crypto.extc2_key"},
		{"extc2_key not hex", func(c *Config) { c.Crypto.ExtC2Key = strings.Repeat("zz", 32) }, true, "crypto.extc2_key"},
		{"backup_key missing", func(c *Config) { c.Crypto.BackupKey = "" }, true, "crypto.backup_key"},
		{"backup_key too short", func(c *Config) { c.Crypto.BackupKey = "aabb" }, true, "crypto.backup_key"},
		{"backup_key not hex", func(c *Config) { c.Crypto.BackupKey = strings.Repeat("zz", 32) }, true, "crypto.backup_key"},
		{"totp_key missing", func(c *Config) { c.Crypto.TotpKey = "" }, true, "crypto.totp_key"},
		{"totp_key too short", func(c *Config) { c.Crypto.TotpKey = "aabb" }, true, "crypto.totp_key"},
		{"totp_key not hex", func(c *Config) { c.Crypto.TotpKey = strings.Repeat("zz", 32) }, true, "crypto.totp_key"},
		{"csrf_key missing", func(c *Config) { c.Crypto.CsrfKey = "" }, true, "crypto.csrf_key"},
		{"csrf_key too short", func(c *Config) { c.Crypto.CsrfKey = "aabb" }, true, "crypto.csrf_key"},
		{"csrf_key not hex", func(c *Config) { c.Crypto.CsrfKey = strings.Repeat("zz", 32) }, true, "crypto.csrf_key"},
		{"crypto.key empty (legacy disabled mode is dead)", func(c *Config) { c.Crypto.Key = "" }, true, "crypto.key"},
		{"crypto.key legacy xor hex is rejected", func(c *Config) { c.Crypto.Key = strings.Repeat("ab", 32) }, true, "crypto.key"},
		{"crypto.key ecdh accepted", func(c *Config) { c.Crypto.Key = "ecdh:" }, false, ""},
		{"crypto.key ecdh with suffix accepted", func(c *Config) { c.Crypto.Key = "ecdh:anything" }, false, ""},
		{"session_cipher empty accepted", func(c *Config) { c.Crypto.SessionCipher = "" }, false, ""},
		{"session_cipher aes-gcm accepted", func(c *Config) { c.Crypto.SessionCipher = "aes-gcm" }, false, ""},
		{"session_cipher chacha20 accepted", func(c *Config) { c.Crypto.SessionCipher = "chacha20" }, false, ""},
		{"session_cipher unknown rejected", func(c *Config) { c.Crypto.SessionCipher = "rc4" }, true, "session_cipher"},
		{"ja3_profile empty accepted", func(c *Config) { c.TLSFingerprint.JA3Profile = "" }, false, ""},
		{"ja3_profile random accepted", func(c *Config) { c.TLSFingerprint.JA3Profile = "random" }, false, ""},
		{"ja3_profile chrome accepted", func(c *Config) { c.TLSFingerprint.JA3Profile = "chrome" }, false, ""},
		{"ja3_profile unknown rejected", func(c *Config) { c.TLSFingerprint.JA3Profile = "opera" }, true, "ja3_profile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			setValidCryptoKeys(cfg)
			tt.modify(cfg)
			err := cfg.Validate()
			if tt.wantErr && err == nil {
				t.Errorf("expected error containing %q, got nil", tt.errMsg)
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if tt.wantErr && err != nil && !containsStr(err.Error(), tt.errMsg) {
				t.Errorf("error %q does not contain %q", err.Error(), tt.errMsg)
			}
		})
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsSubstr(s, sub))
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// The console listener is an address, not a policy: a typo must fail at boot instead of
// leaving the operator without a console, and splitting a plane that does not exist is
// a contradiction rather than a no-op.
func TestValidateConsoleListen(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		listen  string
		wantErr string
	}{
		{"default: shared listener", true, "", ""},
		{"dedicated console address", true, "127.0.0.1:8001", ""},
		{"wildcard address", true, ":8443", ""},
		{"missing port", true, "127.0.0.1", "host:port"},
		{"non-numeric port", true, "127.0.0.1:http", "invalid port"},
		{"collides with the main port", true, "127.0.0.1:8000", "collides"},
		{"console disabled", false, "127.0.0.1:8001", "console_enabled is false"},
	}
	for _, tc := range cases {
		cfg := DefaultConfig()
		setValidCryptoKeys(cfg)
		cfg.Server.ConsoleEnabled = tc.enabled
		cfg.Server.ConsoleListen = tc.listen
		err := cfg.Validate()
		if tc.wantErr == "" {
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s: error = %v, want one mentioning %q", tc.name, err, tc.wantErr)
		}
	}
}

// Beacon admission is a load-shedding control, so its config is validated like one: a
// negative cap or a wait long enough to look like a hang must fail at boot rather than
// change the beacon plane's behaviour silently.
func TestValidateBeaconInFlight(t *testing.T) {
	cases := []struct {
		name   string
		max    int
		waitMS int
		want   string
	}{
		{"defaults", 32, 2000, ""},
		{"cap disabled", 0, 2000, ""},
		{"ceiling", BeaconMaxInFlightCeiling, 0, ""},
		{"negative cap", -1, 2000, "max_in_flight"},
		{"above ceiling", BeaconMaxInFlightCeiling + 1, 2000, "max_in_flight"},
		{"negative wait", 32, -1, "in_flight_wait_ms"},
		{"absurd wait", 32, 60001, "in_flight_wait_ms"},
	}
	for _, tc := range cases {
		cfg := DefaultConfig()
		setValidCryptoKeys(cfg)
		cfg.RateLimit.Beacon.MaxInFlight = tc.max
		cfg.RateLimit.Beacon.InFlightWaitMS = tc.waitMS
		err := cfg.Validate()
		if tc.want == "" {
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error = %v, want one mentioning %q", tc.name, err, tc.want)
		}
	}
}

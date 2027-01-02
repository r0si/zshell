package payload

import (
	"fmt"
	"sort"
	"strings"
)

// Agent modules: the build-time-selectable slices of the agent command
// surface.
//
// Every optional command lives in its own registry file under
// internal/payload/agent (task_registry_<module>.go) plus, where the
// implementation files are fully self-contained, a list of files that can be
// dropped along with it. The generator extracts the agent sources, drops the
// registry file (and any exclusively-owned files) of every excluded module,
// and injects modules_excluded.go — a generated map that lets the running
// agent answer an excluded command with an honest "module not compiled in"
// error instead of "unknown task type". Handlers that stay behind in mixed
// files are unreferenced once their registry entry is gone and the Go linker
// dead-codes them.
//
// "core" is not listed here: it is the always-compiled remainder (shell,
// file ops, config, timing, transport plumbing, session control — see
// task_registry.go / task_registry_v2.go).
type AgentModule struct {
	// Name is the stable wire name used by the generate form and the API.
	Name string
	// Title is the human-facing label (UI, docs).
	Title string
	// Description is a one-line operator-facing summary.
	Description string
	// Tasks lists every task type (canonical names and aliases) whose entry
	// point disappears when the module is excluded. It is pinned against the
	// registry file by TestAgentModuleCatalogMatchesRegistry.
	Tasks []string
	// RegistryFiles are the agent sources (normally one task_registry_*.go)
	// dropped when the module is excluded.
	RegistryFiles []string
	// ExclusiveFiles are further agent sources owned by the module whose
	// symbols nothing outside the module (and no always-compiled file)
	// references. Dropping them is safe only under that condition;
	// TestAgentModuleExclusionBuilds enforces it with a real build for every
	// module-off combination, so this list can only shrink toward truth.
	ExclusiveFiles []string
	// DependsOn names modules that must also be included (validated by
	// NormalizeAgentModules). Empty for every module today; kept so the
	// catalogue can grow without silently violating a dependency.
	DependsOn []string
	// Special marks catalogue entries that are not a task slice. The only
	// value today is SpecialTransports: the grpc/quic/wss transports, which
	// the legacy Slim flag excludes with exactly these files, stubs and go.mod
	// trims.
	Special string
}

// SpecialTransports marks the transports_advanced catalogue entry.
const SpecialTransports = "transports"

// agentModuleCatalog is the ordered catalogue (display order).
var agentModuleCatalog = []AgentModule{
	{
		Name:        "transports_advanced",
		Title:       "Advanced transports",
		Description: "gRPC, QUIC and WSS beacon transports (the legacy slim/light profile excludes exactly this module)",
		Special:     SpecialTransports,
		ExclusiveFiles: []string{
			"transport_grpc.go",
			"transport_quic.go",
			"transport_wss.go",
			"transport_mqtt.go",
		},
	},
	{
		Name:        "screen",
		Title:       "Screen and desktop",
		Description: "screenshots, streamed screen, on-screen triggers, remote input and window control",
		Tasks: []string{
			"screenshot", "screenshot_window", "screen_stream_start", "screen_stream_stop",
			"screen_trigger_start", "screen_trigger_stop", "remote_input",
			"window_list", "window_close", "screen_record_start", "screen_record_stop",
			"hidden_desktop_start", "hidden_desktop_stop",
		},
		RegistryFiles: []string{"task_registry_screen.go"},
		ExclusiveFiles: []string{
			"task_screen_trigger.go",
			"task_window.go",
			"window_windows.go",
			"task_screen_record.go",
			"task_hidden_desktop.go",
			"hidden_desktop_windows.go",
			"hidden_desktop_other.go",
		},
	},
	{
		Name:        "webrtc",
		Title:       "WebRTC live desktop",
		Description: "real-time H.264 screen streaming over WebRTC (Pion) with TURN relay and remote input over the signaling channel; requires ffmpeg on the target and a server with webrtc.enabled",
		Tasks: []string{
			"screen_webrtc_start", "screen_webrtc_stop",
		},
		RegistryFiles: []string{"task_registry_webrtc.go"},
		ExclusiveFiles: []string{
			"task_screen_webrtc.go",
			"task_screen_webrtc_clipboard.go",
			"task_screen_webrtc_keys.go",
			"task_screen_webrtc_audio.go",
			"task_screen_webrtc_webcam.go",
			"task_screen_webrtc_region.go",
			// keyword_watch_signal.go attaches the keyword-watch logic to the
			// agentWebRTCSession type (owned by task_screen_webrtc.go), so it
			// must be excluded with webrtc — a core-only build otherwise keeps
			// this file and fails with "undefined: agentWebRTCSession".
			"keyword_watch_signal.go",
		},
	},
	{
		Name:        "collection",
		Title:       "Collection",
		Description: "clipboard, keylogger, webcam/mic capture and browser/WeChat history theft",
		Tasks: []string{
			"clipboard_get", "clipboard_set", "keylogger_start", "keylogger_stop", "keylogger_dump",
			"webcam", "mic", "media_devices", "browser_history", "browser_steal", "wallet_collect", "messaging_token_collect", "client_exposure_collect", "cookie_export", "wechat_history", "qq_contacts",
			"credential_purge", "telegram_pack", "qq_key_extract", "qq_decrypt",
		},
		RegistryFiles: []string{"task_registry_collection.go"},
		ExclusiveFiles: []string{
			"task_wallet.go",
			"task_messaging_token.go",
			"task_client_exposure.go",
			"agent_webcam.go",
			"agent_media_capture.go",
			"wechat_decrypt.go",
			"wechat_key_windows.go",
			"wechat_key_other.go",
			"wechat_key_offsets.go",
			"wechat_sqlcipher.go",
			"wechat_sqlcipher_v4.go",
			"wechat4_profile.go",
			"wechat4_profile_windows.go",
			"qq_sqlcipher4.go",
			"messaging_contacts.go",
			"messaging_key_windows.go",
			"messaging_key_other.go",
			"qq_contacts.go",
			"browser_history.go",
			"wechat_history.go",
			"task_purge_creds.go",
			"purge_creds_windows.go",
			"purge_creds_other.go",
			"task_telegram_pack.go",
			"task_qq_key.go",
			"qq_key_windows.go",
			"qq_key_other.go",
		},
	},
	{
		Name:        "creds",
		Title:       "Credentials",
		Description: "credential material extraction: LSASS/katz-style dumps, DPAPI, LSA bypass, cert store, password spray, saved VPN/WiFi secrets",
		Tasks: []string{
			"creds", "mimikatz", "dpapi_masterkey", "dpapi_blob", "dpapi_browser", "lsa_bypass",
			"cert_store_list", "cred_check", "password_spray", "vpn_creds", "wifi_creds",
		},
		RegistryFiles: []string{"task_registry_creds.go"},
		ExclusiveFiles: []string{
			"task_cert_steal.go",
			"cert_steal_windows.go",
			"task_cred_check.go",
			"task_password_spray.go",
			"password_spray_windows.go",
			"password_spray_stub.go",
		},
	},
	{
		Name:        "ad",
		Title:       "Active Directory attacks",
		Description: "ADCS ESC1-8, LDAP recon, DCSync, Kerberos tickets and delegation abuse, certificate-based attacks and SharpHound collection",
		Tasks: []string{
			"adcs_find", "adcs_request", "adcs_esc1", "adcs_esc2", "adcs_esc3", "adcs_esc4",
			"adcs_esc5", "adcs_esc6", "adcs_esc7", "adcs_esc8", "adcs_full_audit",
			"ldap_users", "ldap_groups", "ldap_computers", "ldap_spn", "ldap_acl", "ldap_query",
			"dcsync", "dcsync_machine", "golden_ticket", "silver_ticket", "asreproast", "kerberoast",
			"find_delegation", "constrained_deleg", "rbcd", "bronze_bit", "adminsdholder",
			"shadow_creds", "pass_the_hash", "pass_the_ticket", "sharphound",
		},
		RegistryFiles: []string{"task_registry_ad.go"},
		ExclusiveFiles: []string{
			"task_bloodhound.go",
		},
	},
	{
		Name:        "lateral",
		Title:       "Lateral movement",
		Description: "remote execution (WMI/WinRM/PsExec/DCOM/SCF), SSH/SCP, SMB host scan, coercion attacks and the NTLM relay",
		Tasks: []string{
			"lateral", "lateral_wmi", "lateral_winrm", "lateral_psexec", "lateral_dcom",
			"lateral_scf", "lateral_list", "net", "net_scan_smb", "net_enum_hosts",
			"ssh_lateral", "ssh_keygen", "ssh_tunnel", "scp_upload",
			"coerce_printerbug", "coerce_petitpotam", "coerce_dfs",
			"relay_ntlm_start", "relay_ntlm_stop", "ntlm_help",
		},
		RegistryFiles: []string{"task_registry_lateral.go"},
		ExclusiveFiles: []string{
			"task_lateral.go",
			"task_ntlm.go",
			"lateral_scf_windows.go",
			"coerce_windows.go",
			"relay_ntlm_windows.go",
			"scanner_smb_windows.go",
			"scanner_host_enum_windows.go",
		},
	},
	{
		Name:        "injection",
		Title:       "Injection and in-memory execution",
		Description: "process injection, reflective DLL/PE loading, BOF, .NET assembly execution and process migration",
		Tasks: []string{
			"inject", "inject_methods", "list_inject_methods", "shinject", "shspawn", "spawn",
			"migrate", "bof", "bof_infection", "execute_assembly", "execute_assembly_forkrun",
			"powerpick", "peloader", "reflectdll_inject", "clr_exec_assembly", "clr_powershell",
			"kill_av",
		},
		RegistryFiles: []string{"task_registry_injection.go"},
		ExclusiveFiles: []string{
			"inject_reflectdll_windows.go",
			"ntcreatethreadex_param_windows.go",
			"ntcreatethreadex_param_windows_arm64.go",
			"task_migrate.go",
			"task_migrate_unix.go",
			"task_migrate_windows.go",
		},
	},
	{
		Name:        "evasion",
		Title:       "Evasion",
		Description: "AMSI/ETW/hardware-breakpoint bypasses, DLL-blocking and unhooking, sleep masks, ghost protocol, cleanup/wipes, kernel telemetry tampering, EDR pack and sandbox detection",
		Tasks: []string{
			"amsi_bypass", "amsi_session_bypass", "amsi_hardware_bp", "etw_bypass", "etw_ntrace_bypass",
			"etw_hardware_bp", "blockdlls", "unhook_ntdll", "protect_process",
			"cleanup", "log_wipe", "track_wipe", "self_delete",
			"set_sleep_mask", "set_sleep_mask_advanced", "run_evasion",
			"kernel_callback", "etwti", "enum_callbacks", "objcb", "imgload",
			"edr_blind", "edr_kill", "byovd_load", "ppl_check",
			"ghost_mode_status", "ghost_mode_exit", "sandbox_detect", "sandbox_detect_advanced", "sandbox_noise",
			"defender_exclude_list", "defender_exclude_add", "defender_exclude_remove",
			"driver_ioctl", "driver_unload",
		},
		RegistryFiles: []string{"task_registry_evasion.go"},
		ExclusiveFiles: []string{
			"task_sandbox_noise.go",
			"evasion_enum_callbacks_windows.go",
			"evasion_etwti_windows.go",
			"evasion_kernel_callback_windows.go",
			"evasion_objcb_windows.go",
			"edr_pack.go",
			"edr_pack_stub.go",
			"edr_pack_windows.go",
			"task_defender_exclude.go",
			"defender_exclude_windows.go",
			"defender_exclude_other.go",
			"task_driver_control.go",
			"driver_control_windows.go",
			"driver_control_other.go",
		},
	},
	{
		Name:        "tokens",
		Title:       "Token operations",
		Description: "token listing/stealing/creating, impersonation and named-pipe impersonation",
		Tasks: []string{
			"token_list_procs", "token_steal", "token_make", "token_revert", "rev2self",
			"token_whoami", "named_pipe_impersonate",
		},
		RegistryFiles: []string{"task_registry_tokens.go"},
	},
	{
		Name:        "privesc",
		Title:       "Local privilege escalation",
		Description: "privesc checks, UAC bypasses and potato-style SYSTEM escalation",
		Tasks: []string{
			"privesc_check", "elevate", "elevate_printnightmare", "uac_bypass",
			"fodhelper", "slui", "eventvwr", "computerdefaults", "juicy_potato",
		},
		RegistryFiles: []string{"task_registry_privesc.go"},
		ExclusiveFiles: []string{
			"task_privesc.go",
		},
	},
	{
		Name:        "socks_relay",
		Title:       "SOCKS and port forwarding",
		Description: "SOCKS5 pivoting, reverse/local port forwarding and tunnel routes",
		Tasks: []string{
			"socks", "rportfwd_start", "rportfwd_stop", "lportfwd_start", "lportfwd_stop",
			"tunnel_add_route", "tunnel_remove_route",
		},
		RegistryFiles: []string{"task_registry_socks.go"},
	},
	{
		Name:        "persistence",
		Title:       "Persistence",
		Description: "add/list/remove persistence (registry, scheduled task, startup)",
		Tasks: []string{
			"persistence_add", "persistence_list", "persistence_remove",
		},
		RegistryFiles: []string{"task_registry_persistence.go"},
	},
	{
		Name:        "tun",
		Title:       "TUN device",
		Description: "start/stop the fc2tun0 tunnel device (the implementation stays; the operator loses the task surface)",
		Tasks: []string{
			"tun_start", "tun_stop",
		},
		RegistryFiles: []string{"task_registry_tun.go"},
		ExclusiveFiles: []string{
			"task_tun.go",
		},
	},
	{
		Name:        "cloud",
		Title:       "Cloud and enterprise",
		Description: "cloud token theft (AWS/Azure/GCP), Entra PRT extraction and SCCM reconnaissance",
		Tasks: []string{
			"cloud_steal", "entra_prt", "sccm_recon",
		},
		RegistryFiles: []string{"task_registry_cloud.go"},
	},
	{
		Name:        "container",
		Title:       "Container operations",
		Description: "container detection and escape helpers (Docker/K8s)",
		Tasks: []string{
			"container_detect", "container_escape", "container_docker", "container_k8s",
		},
		RegistryFiles: []string{"task_registry_container.go"},
		ExclusiveFiles: []string{
			"task_container.go",
			"container_escape_linux.go",
			"container_escape_stub.go",
			"container_linux.go",
			"container_stub.go",
		},
	},
	{
		Name:        "usb",
		Title:       "USB operations",
		Description: "USB device enumeration and payload dropping (autorun)",
		Tasks: []string{
			"usb_enum", "usb_drop",
		},
		RegistryFiles: []string{"task_registry_usb.go"},
		ExclusiveFiles: []string{
			"task_usb.go",
			"usb_windows.go",
			"usb_unix.go",
		},
	},
	{
		Name:        "p2p",
		Title:       "P2P discovery",
		Description: "gossip-based peer discovery",
		Tasks: []string{
			"gossip_discover",
		},
		RegistryFiles: []string{"task_registry_p2p.go"},
	},
	{
		Name:        "runtime_modules",
		Title:       "Runtime memory modules",
		Description: "exec_module: map an operator-approved PE module inside the agent process on demand",
		Tasks: []string{
			"exec_module",
		},
		RegistryFiles: []string{"task_registry_runtime.go"},
		ExclusiveFiles: []string{
			"exec_module_windows.go",
			"exec_module_other.go",
		},
	},
	{
		Name:        "sysadmin",
		Title:       "System administration",
		Description: "service control, system proxy and hosts-file management, bounded registry listing, desktop lock/logoff/sleep/hibernate",
		Tasks: []string{
			"service_manage", "proxy_set", "proxy_clear", "hosts_get", "hosts_add", "hosts_remove",
			"reg_list", "lock_screen", "logoff", "sleep", "hibernate",
		},
		RegistryFiles: []string{"task_registry_sysadmin.go"},
		ExclusiveFiles: []string{
			"sysadmin.go",
			"sysadmin_windows.go",
			"sysadmin_other.go",
			"sysadmin_test.go",
		},
	},
	{
		Name:        "interaction",
		Title:       "Two-way operator chat",
		Description: "a topmost desktop chat window: operator messages are displayed, target user replies are returned by the next send (Windows; explicit Windows-only error elsewhere)",
		Tasks: []string{
			"remote_chat_open", "remote_chat_send", "remote_chat_close",
		},
		RegistryFiles: []string{"task_registry_interaction.go"},
		ExclusiveFiles: []string{
			"interaction.go",
			"interaction_windows.go",
			"interaction_other.go",
		},
	},
	{
		Name:        "browser_automation",
		Title:       "Browser automation",
		Description: "launch Chrome/Chromium/Edge with a dedicated temporary profile and run whitelisted Chrome DevTools Protocol commands over a loopback websocket",
		Tasks: []string{
			"browser_automation_start", "browser_automation_cmd", "browser_automation_stop",
		},
		RegistryFiles: []string{"task_registry_browser_automation.go"},
		ExclusiveFiles: []string{
			"browser_automation.go",
		},
	},
	{
		Name:        "fast_search",
		Title:       "Fast NTFS file search",
		Description: "file_fast_search: enumerate NTFS USN journal records and reconstruct paths for a glob query, falling back to file_search when the journal cannot be read",
		Tasks: []string{
			"file_fast_search",
		},
		RegistryFiles: []string{"task_registry_fast_search.go"},
		ExclusiveFiles: []string{
			"task_fast_search.go",
			"fast_search_windows.go",
			"fast_search_other.go",
		},
	},
	{
		Name:        "kernel_rootkit",
		Title:       "Kernel rootkit driver plugin",
		Description: "rootkit_* tasks driving an operator-supplied signed kernel driver (driver/rootkit): hide files/dirs/registry/processes, protect process images, driver-triggered injection; Windows x64 only",
		Tasks: []string{
			"rootkit_load", "rootkit_unload", "rootkit_status", "rootkit_hide", "rootkit_unhide",
			"rootkit_protect", "rootkit_unprotect", "rootkit_inject",
		},
		RegistryFiles: []string{"task_registry_rootkit.go"},
		ExclusiveFiles: []string{
			"task_rootkit.go",
			"rootkit_control_windows.go",
			"rootkit_control_other.go",
		},
	},
	{
		Name:        "plugin_host",
		Title:       "Resident plugin host",
		Description: "module_load/call/list/unload: keep operator-approved PE modules resident inside the agent process and call their exports on demand (Windows-only; exec_module remains the one-shot form)",
		Tasks: []string{
			"module_load", "module_call", "module_list", "module_unload",
		},
		RegistryFiles: []string{"task_registry_plugin_host.go"},
		ExclusiveFiles: []string{
			"task_module_host.go",
			"module_host_windows.go",
			"module_host_other.go",
			"mapped_exports_windows.go",
		},
	},
	{
		Name:        "stress",
		Title:       "Bounded stress testing",
		Description: "stress_test_start/stop/status: operator-driven load tests (tcp, udp, http, https, icmp, rawip) with a 300 s duration, 256 worker and 65536 pps cap; raw modes need an elevated agent",
		Tasks: []string{
			"stress_test_start", "stress_test_stop", "stress_test_status",
		},
		RegistryFiles: []string{"task_registry_stress.go"},
		ExclusiveFiles: []string{
			"task_stress.go",
			"task_stress_test.go",
		},
	},
}

// AgentModuleCatalog returns the catalogue in display order (a copy; callers
// may not mutate the package state).
func AgentModuleCatalog() []AgentModule {
	out := make([]AgentModule, len(agentModuleCatalog))
	copy(out, agentModuleCatalog)
	return out
}

// LookupAgentModule finds a catalogue entry by its wire name.
func LookupAgentModule(name string) (AgentModule, bool) {
	for _, m := range agentModuleCatalog {
		if m.Name == name {
			return m, true
		}
	}
	return AgentModule{}, false
}

// AgentModuleNames returns every module name in display order.
func AgentModuleNames() []string {
	out := make([]string, 0, len(agentModuleCatalog))
	for _, m := range agentModuleCatalog {
		out = append(out, m.Name)
	}
	return out
}

// NormalizeAgentModules resolves an operator selection ("include these
// modules"; nil or empty = everything) into the effective included set in
// catalogue order. Slim forces transports_advanced off — the light profile is
// defined as exactly that exclusion. Unknown names and unmet dependencies are
// rejected with an actionable error.
func NormalizeAgentModules(requested []string, slim bool) ([]string, error) {
	included := make(map[string]bool, len(agentModuleCatalog))
	if len(requested) == 0 {
		for _, m := range agentModuleCatalog {
			included[m.Name] = true
		}
	} else {
		for _, raw := range requested {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			if name == "core" {
				continue // core is always compiled; accepted for convenience
			}
			if _, ok := LookupAgentModule(name); !ok {
				return nil, fmt.Errorf("unknown agent module %q (available: %s)", name, strings.Join(AgentModuleNames(), ", "))
			}
			included[name] = true
		}
		// "core" alone (or nothing selectable after trimming) leaves the set
		// empty on purpose: the effective selection is a core-only build.
	}
	if slim {
		included["transports_advanced"] = false
	}
	// Dependencies (catalogue order keeps the result deterministic).
	for _, m := range agentModuleCatalog {
		if !included[m.Name] {
			continue
		}
		for _, dep := range m.DependsOn {
			if !included[dep] {
				return nil, fmt.Errorf("agent module %q requires module %q, which the selection excludes", m.Name, dep)
			}
		}
	}
	out := make([]string, 0, len(included))
	for _, m := range agentModuleCatalog {
		if included[m.Name] {
			out = append(out, m.Name)
		}
	}
	return out, nil
}

// ExcludedAgentModules returns the catalogue entries NOT in the included set,
// in display order.
func ExcludedAgentModules(included []string) []AgentModule {
	keep := make(map[string]bool, len(included))
	for _, name := range included {
		keep[name] = true
	}
	out := make([]AgentModule, 0, len(agentModuleCatalog))
	for _, m := range agentModuleCatalog {
		if !keep[m.Name] {
			out = append(out, m)
		}
	}
	return out
}

// AgentModuleExcludedTasks maps every task type bound by an excluded module to
// that module's name. It becomes the generated modules_excluded.go map inside
// the built agent.
func AgentModuleExcludedTasks(excluded []AgentModule) map[string]string {
	out := make(map[string]string)
	for _, m := range excluded {
		for _, t := range m.Tasks {
			out[t] = m.Name
		}
	}
	return out
}

// SortedExcludedTaskTypes returns the excluded task types in deterministic
// order (used by the generated source and tests).
func SortedExcludedTaskTypes(excluded []AgentModule) []string {
	out := make([]string, 0)
	for _, m := range excluded {
		out = append(out, m.Tasks...)
	}
	sort.Strings(out)
	return out
}

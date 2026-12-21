package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strings"

	"github.com/r0si/zshell/internal/db"
)

var ipv4InText = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// ipv6InText matches colon-hex groups (full, compressed, and v4-mapped
// forms). Candidates are validated with net.ParseIP; zone IDs are stripped.
var ipv6InText = regexp.MustCompile(`\b(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.]*[0-9a-fA-F]\b`)

// hostInText extracts DNS-name-like tokens for domain allow/deny matching.
var hostInText = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b`)

var roeScopedTaskTypes = map[string]bool{
	"lateral": true, "lateral_wmi": true, "lateral_winrm": true, "lateral_psexec": true,
	"lateral_dcom": true, "ssh_lateral": true, "scp_upload": true, "ssh_tunnel": true,
	"password_spray": true, "net_scan_smb": true, "net_enum_hosts": true,
	"coerce_printerbug": true, "coerce_petitpotam": true, "coerce_dfs": true,
	"relay_ntlm_start": true, "pass_the_hash": true, "usb_drop": true,
}

// roeScoped reports whether a task type falls under RoE target checks: the
// explicit network-operation set plus every dangerous type (credential
// theft, persistence, EDR antagonism, destructive ops). Destructive
// self-harm (uninstall/kill) is covered by target checks like anything else.
func roeScoped(taskType string) bool {
	return roeScopedTaskTypes[taskType] || dangerousTaskTypes[taskType]
}

var roeAlwaysAllowed = map[string]bool{
	"set_sleep": true, "help": true, "hostinfo": true,
}

// roeConfig is an immutable snapshot of the Rules-of-Engagement gate.
//
// The RoE section is hot-reloadable (diffConfig's "roe" token), and a reload
// swaps the whole struct under configMu's write lock. These checks read it on
// every task-creation path, so an unlocked read was a data race — and this is
// a security boundary: a torn read of a slice header could evaluate a target
// against a half-old/half-new allow list and let a denied IP through.
//
// The slices are shared by reference and that is safe: CopyFrom replaces the
// headers, it never writes a live backing array, so a snapshot keeps reading
// the generation it captured.
type roeConfig struct {
	enabled      bool
	deny         []string
	allow        []string
	denyDomains  []string
	allowDomains []string
}

// roeConfig reads the gate under the config read lock.
func (s *Server) roeConfig() roeConfig {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.roeConfigLocked()
}

// roeConfigLocked reads the gate. The caller MUST hold s.configMu.
func (s *Server) roeConfigLocked() roeConfig { // config-lock: caller holds the read or write lock
	if s.cfg == nil {
		return roeConfig{}
	}
	return roeConfig{
		enabled:      s.cfg.Roe.Enabled,
		deny:         s.cfg.Roe.DenyCIDRs,
		allow:        s.cfg.Roe.AllowCIDRs,
		denyDomains:  s.cfg.Roe.DenyDomains,
		allowDomains: s.cfg.Roe.AllowDomains,
	}
}

// checkRoE is the Rules-of-Engagement gate for creation paths that do not
// already hold the agent row: it resolves the row, then hands off to
// checkRoELoaded. Batch paths that loaded the agents up front call
// checkRoELoaded directly to avoid one point SELECT per agent.
func (s *Server) checkRoE(agentID, taskType, command, data, path string) error {
	if !s.roeConfig().enabled {
		return nil
	}
	if roeAlwaysAllowed[taskType] {
		return nil
	}
	var agent db.Implant
	if err := s.db.Select("id, public_ip, ip").First(&agent, "id = ?", agentID).Error; err != nil {
		// Unknown agent: no IP to check, but scoped task types still get
		// the target checks below (a zero-valued agent's empty IPs are
		// skipped by the nil-parse in checkRoELoaded).
		agent = db.Implant{}
	}
	return s.checkRoELoaded(agent, taskType, command, data, path)
}

// checkRoELoaded runs the RoE checks against an already-loaded agent row.
// The agent's IPs are checked against the CIDR lists only when present:
// empty strings parse to nil and are skipped, so a zero-valued agent (row
// not found) is equivalent to the not-found case in checkRoE.
func (s *Server) checkRoELoaded(agent db.Implant, taskType, command, data, path string) error {
	decision := evaluateRoE(s.roeConfig(), agent, taskType, command, data, path)
	if len(decision.Violations) > 0 {
		return errors.New(decision.Violations[0].Message)
	}
	return nil
}

// roeTarget is one extracted target (IP or hostname) from the task's
// free-text fields. Source records which field it came from so a preflight
// answer can point the operator at the offending argument.
type roeTarget struct {
	Kind   string `json:"kind"` // ip, domain
	Value  string `json:"value"`
	Source string `json:"source"` // command, data, path
}

// roeVerdict is the structured result of evaluating the RoE rules. The
// legacy checkRoELoaded returns the first violation's Message verbatim, so
// evaluation and enforcement share one implementation and cannot drift.
type roeVerdict struct {
	Enabled    bool                  `json:"enabled"`
	Scoped     bool                  `json:"scoped"`
	Always     bool                  `json:"always_allowed,omitempty"`
	Allowed    bool                  `json:"allowed"`
	RuleID     string                `json:"rule_id,omitempty"` // first violation rule, for preflight classification
	Message    string                `json:"message,omitempty"`
	AgentIPs   []string              `json:"agent_ips,omitempty"`
	Targets    []roeTarget           `json:"targets,omitempty"`
	Violations []roeVerdictViolation `json:"violations,omitempty"`
}

type roeVerdictViolation struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
	Target  string `json:"target"`
}

// roeTargets extracts IPs (v4 + v6) and hostnames from the three free-text
// fields, tagging each with its source field.
func roeTargets(command, data, path string) []roeTarget {
	fields := []struct{ name, text string }{{"command", command}, {"data", data}, {"path", path}}
	var out []roeTarget
	seen := make(map[string]struct{})
	for _, f := range fields {
		for _, m := range ipv4InText.FindAllString(f.text, -1) {
			if ip := net.ParseIP(m); ip != nil {
				k := "ip:" + ip.String()
				if _, ok := seen[k]; !ok {
					seen[k] = struct{}{}
					out = append(out, roeTarget{Kind: "ip", Value: ip.String(), Source: f.name})
				}
			}
		}
		for _, m := range ipv6InText.FindAllString(f.text, -1) {
			m = strings.SplitN(m, "%", 2)[0] // strip zone id
			if ip := net.ParseIP(m); ip != nil {
				k := "ip:" + ip.String()
				if _, ok := seen[k]; !ok {
					seen[k] = struct{}{}
					out = append(out, roeTarget{Kind: "ip", Value: ip.String(), Source: f.name})
				}
			}
		}
		for _, h := range hostInText.FindAllString(f.text, -1) {
			k := "domain:" + strings.ToLower(h)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, roeTarget{Kind: "domain", Value: h, Source: f.name})
			}
		}
	}
	return out
}

// roeVerdicts returns every applicable violation in the order the enforcing
// gate checks them (agent IPs first, then target IPs, then domains).
func roeVerdicts(roe roeConfig, agent db.Implant, scoped bool, targets []roeTarget) (violations []roeVerdictViolation) {
	deny := parseCIDRs(roe.deny)
	allow := parseCIDRs(roe.allow)
	denyDomains := normalizeDomains(roe.denyDomains)
	allowDomains := normalizeDomains(roe.allowDomains)
	for _, ipStr := range []string{agent.PublicIP, agent.IP} {
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil {
			continue
		}
		if cidrContains(deny, ip) {
			violations = append(violations, roeVerdictViolation{Rule: "agent_ip_denied",
				Message: fmt.Sprintf("RoE: agent IP %s is in a denied CIDR", ip), Target: ip.String()})
		}
		if len(allow) > 0 && !cidrContains(allow, ip) && scoped {
			violations = append(violations, roeVerdictViolation{Rule: "agent_ip_outside_allowlist",
				Message: fmt.Sprintf("RoE: agent IP %s is outside the allowed CIDRs", ip), Target: ip.String()})
		}
	}
	if !scoped {
		return violations
	}
	for _, t := range targets {
		if t.Kind != "ip" {
			continue
		}
		ip := net.ParseIP(t.Value)
		if ip == nil {
			continue
		}
		if cidrContains(deny, ip) {
			violations = append(violations, roeVerdictViolation{Rule: "target_ip_denied",
				Message: fmt.Sprintf("RoE: target %s is in a denied CIDR", ip), Target: t.Value})
		}
		if len(allow) > 0 && !cidrContains(allow, ip) {
			violations = append(violations, roeVerdictViolation{Rule: "target_ip_outside_allowlist",
				Message: fmt.Sprintf("RoE: target %s is outside the allowed CIDRs", ip), Target: t.Value})
		}
	}
	for _, t := range targets {
		if t.Kind != "domain" {
			continue
		}
		host := strings.ToLower(t.Value)
		for _, d := range denyDomains {
			if host == d || strings.HasSuffix(host, "."+d) {
				violations = append(violations, roeVerdictViolation{Rule: "target_domain_denied",
					Message: fmt.Sprintf("RoE: target %s matches denied domain %s", t.Value, d), Target: t.Value})
			}
		}
		if len(allowDomains) > 0 {
			matched := false
			for _, d := range allowDomains {
				if host == d || strings.HasSuffix(host, "."+d) {
					matched = true
					break
				}
			}
			if !matched {
				violations = append(violations, roeVerdictViolation{Rule: "target_domain_outside_allowlist",
					Message: fmt.Sprintf("RoE: target %s is outside the allowed domains", t.Value), Target: t.Value})
			}
		}
	}
	return violations
}

// evaluateRoE is the pure Rules-of-Engagement evaluation shared by the
// enforcement gate and the preflight preview.
func evaluateRoE(roe roeConfig, agent db.Implant, taskType, command, data, path string) roeVerdict {
	verdict := roeVerdict{Enabled: roe.enabled, Allowed: true, Scoped: roeScoped(taskType)}
	if !roe.enabled {
		return verdict
	}
	if roeAlwaysAllowed[taskType] {
		verdict.Always = true
		return verdict
	}
	for _, ipStr := range []string{agent.PublicIP, agent.IP} {
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
			verdict.AgentIPs = append(verdict.AgentIPs, ip.String())
		}
	}
	targets := roeTargets(command, data, path)
	verdict.Targets = targets
	violations := roeVerdicts(roe, agent, verdict.Scoped, targets)
	verdict.Violations = violations
	if len(violations) > 0 {
		verdict.Allowed = false
		verdict.RuleID = violations[0].Rule
		verdict.Message = violations[0].Message
	}
	return verdict
}

// normalizeDomains lower-cases and trims domain list entries, dropping
// empties and leading dots/wildcards ("*.example.com" -> "example.com").
func normalizeDomains(raw []string) []string {
	var out []string
	for _, d := range raw {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

func parseCIDRs(raw []string) []net.IPNet {
	var out []net.IPNet
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			// Bare IP: /32 for v4, /128 for v6 (appending /32 to a bare
			// IPv6 address would make it unparsable and silently drop it).
			if strings.Contains(s, ":") {
				s += "/128"
			} else {
				s += "/32"
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err == nil {
			out = append(out, *n)
		}
	}
	return out
}

func cidrContains(nets []net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) queueAutoRecon(agent db.Implant) {
	s.configMu.RLock()
	var types []string
	if s.cfg != nil {
		types = s.cfg.Server.AutoRecon
	}
	s.configMu.RUnlock()
	// server.auto_recon is hot-reloadable; CopyFrom replaces the slice
	// header under the write lock, so read it locked and iterate the
	// snapshot (the backing array is never written in place).
	if len(types) == 0 {
		return
	}
	for _, tt := range types {
		tt = strings.TrimSpace(tt)
		if tt == "" {
			continue
		}
		if _, err := s.createTask(agent.ID, tt, "", "", "", "", 0, 0, withSystemTaskMetadata("pending", "system")); err != nil {
			slog.Warn("auto-recon task skipped", "agent_id", agent.ID, "type", tt, "err", err)
		}
	}
}

package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/r0si/zshell/internal/db"
	"gorm.io/gorm"
)

// ── Shared truncation ─────────────────────────────────────────────────────

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 0 {
		return "..."
	}
	// Back off to a valid rune boundary so multi-byte UTF-8 (Chinese
	// hostnames, CJK task output) is never sliced mid-sequence — encoding/
	// json would otherwise emit U+FFFD mojibake for the tail.
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// ── Situation snapshot (injected as live system context) ──────────────────

type aiSituation struct {
	AgentsTotal     int64               `json:"agents_total"`
	AgentsOnline    int64               `json:"agents_online"`
	AgentsOffline   int64               `json:"agents_offline"`
	ElevatedOnline  int64               `json:"elevated_online"`
	StaleOnline     int64               `json:"stale_online"`
	OnlineOS        map[string]int64    `json:"online_os"`
	ListenersActive int64               `json:"listeners_active"`
	PendingApproval int64               `json:"pending_approval"`
	AIPending       int64               `json:"ai_pending_approval"`
	ActiveAlerts    int64               `json:"active_alerts"`
	Credentials     int64               `json:"credentials"`
	OperatorsOnline int                 `json:"operators_online"`
	RecentAgents    []map[string]string `json:"recent_agents"`
}

func (s *Server) collectSituation(reqCtx *aiReqCtx) aiSituation {
	out := aiSituation{OnlineOS: map[string]int64{}, RecentAgents: []map[string]string{}}
	if s.db == nil {
		return out
	}
	scoped := reqCtx != nil && reqCtx.Principal.UserID != 0
	agents := func() *gorm.DB {
		query := s.db.Model(&db.Implant{})
		if scoped {
			query = query.Where("tenant_id = ?", reqCtx.Principal.TenantID)
		}
		return query
	}
	hasPermission := func(permission string) bool {
		return !scoped || reqCtx.Principal.hasPermission(s.db, permission)
	}

	agents().Count(&out.AgentsTotal)
	agents().Where("status = ?", "online").Count(&out.AgentsOnline)
	out.AgentsOffline = out.AgentsTotal - out.AgentsOnline
	agents().Where("status = ? AND elevated = ?", "online", true).Count(&out.ElevatedOnline)
	var onlineHosts []db.Implant
	// The snapshot only counts stale online agents: project the three columns
	// implantIsStale reads instead of the full row, since this runs on every
	// AI chat request and the online set can be large.
	agents().Where("status = ?", "online").Select("status, last_seen, current_interval").Find(&onlineHosts)
	for _, a := range onlineHosts {
		if implantIsStale(a) {
			out.StaleOnline++
		}
	}
	if hasPermission(db.PermListenersRead) {
		s.aiTenantScope(s.db.Model(&db.Listener{}), reqCtx).Where("enabled = ?", true).Count(&out.ListenersActive)
	}
	if hasPermission(db.PermTasksRead) {
		tasks := s.db.Model(&db.Task{})
		if scoped {
			tenantAgents := s.db.Model(&db.Implant{}).Select("id").Where("tenant_id = ?", reqCtx.Principal.TenantID)
			tasks = tasks.Where("agent_id IN (?)", tenantAgents)
		}
		tasks.Where("status = ?", "pending_approval").Count(&out.PendingApproval)
		tasks.Where("status = ? AND created_by = ?", "pending_approval", "ai").Count(&out.AIPending)
	}
	if hasPermission(db.PermOpsecRead) {
		// Alerts carry the alerting agent's tenant, so this count must be scoped like
		// everything else here. It was global: one tenant could see how noisy another
		// tenant's estate was by asking the assistant for a summary.
		alerts := s.db.Model(&db.Alert{}).Where("status = ?", "active")
		if scoped {
			alerts = alerts.Where("tenant_id = ?", reqCtx.Principal.TenantID)
		}
		alerts.Count(&out.ActiveAlerts)
	}
	if hasPermission(db.PermCredsRead) {
		credentials := s.db.Model(&db.CredentialEntry{})
		if scoped {
			credentials = credentials.Where("tenant_id = ?", reqCtx.Principal.TenantID)
		}
		credentials.Count(&out.Credentials)
	}
	if hasPermission(db.PermUsersRead) && s.operatorSessions != nil {
		if scoped {
			out.OperatorsOnline = s.operatorSessions.ActiveOperatorCountForTenant(reqCtx.Principal.TenantID)
		} else {
			out.OperatorsOnline = s.operatorSessions.ActiveOperatorCount()
		}
	}

	type osRow struct {
		OS    string
		Count int64
	}
	var osRows []osRow
	agents().Select("os as os, count(*) as count").Where("status = ?", "online").Group("os").Scan(&osRows)
	for _, row := range osRows {
		label := row.OS
		if strings.TrimSpace(label) == "" {
			label = "unknown"
		}
		out.OnlineOS[label] = row.Count
	}

	var recent []db.Implant
	agents().Order("last_seen desc").Limit(5).Find(&recent)
	for _, a := range recent {
		out.RecentAgents = append(out.RecentAgents, map[string]string{
			"id": a.ID, "hostname": a.Hostname, "os": a.OS, "status": a.Status,
			"username": a.Username, "last_seen": a.LastSeen.Format(time.RFC3339),
		})
	}
	return out
}

// buildSituationSnapshotFor renders the live situation snapshot through the
// same tenant scoping and permission gates as the get_situation tool.
func (s *Server) buildSituationSnapshotFor(reqCtx *aiReqCtx) string {
	snap := s.collectSituation(reqCtx)
	if s.db == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("## Current situation snapshot (live)\n")
	sb.WriteString(fmt.Sprintf("- Agents: %d total, %d online, %d offline, %d elevated-online, %d stale-online\n",
		snap.AgentsTotal, snap.AgentsOnline, snap.AgentsOffline, snap.ElevatedOnline, snap.StaleOnline))
	if len(snap.OnlineOS) > 0 {
		sb.WriteString("- Online OS mix:")
		for osName, n := range snap.OnlineOS {
			sb.WriteString(fmt.Sprintf(" %s=%d", osName, n))
		}
		sb.WriteString("\n")
	}
	sb.WriteString(fmt.Sprintf("- Listeners: %d active\n", snap.ListenersActive))
	sb.WriteString(fmt.Sprintf("- Tasks pending approval: %d", snap.PendingApproval))
	if snap.AIPending > 0 {
		sb.WriteString(fmt.Sprintf(" (%d AI-proposed)", snap.AIPending))
	}
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("- Active alerts: %d · credentials in vault: %d · operators online: %d\n",
		snap.ActiveAlerts, snap.Credentials, snap.OperatorsOnline))
	if len(snap.RecentAgents) > 0 {
		sb.WriteString("- Recently seen agents:\n")
		for _, a := range snap.RecentAgents {
			sb.WriteString(fmt.Sprintf("  - %s (%s, %s, %s, %s, last_seen %s)\n",
				a["id"], a["hostname"], a["os"], a["username"], a["status"], a["last_seen"]))
		}
	}
	return sb.String()
}

// buildRecentIntentsSnapshotFor summarizes the latest operator-decided tool
// intents for one session so follow-up runs know what was already approved,
// executed, failed, or rejected without re-proposing the same action.
func (s *Server) buildRecentIntentsSnapshotFor(principal aiPrincipal, sessionID uint) string {
	if s == nil || s.db == nil || sessionID == 0 || principal.UserID == 0 || !s.db.Migrator().HasTable(&db.AIExecutionIntent{}) {
		return ""
	}
	var intents []db.AIExecutionIntent
	if err := s.db.Where("session_id = ? AND tenant_id = ? AND owner_id = ? AND status IN ?",
		sessionID, principal.TenantID, principal.UserID, []string{"executed", "failed", "rejected"}).
		Order("decided_at DESC, updated_at DESC").Limit(5).Find(&intents).Error; err != nil || len(intents) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("## Recent operator-decided tool intents\n")
	sb.WriteString("Treat these as completed operator decisions in this session; do not re-propose identical actions unless asked.\n")
	for i := len(intents) - 1; i >= 0; i-- {
		it := intents[i]
		line := fmt.Sprintf("- [%s] %s", it.Status, it.ToolName)
		if args := strings.TrimSpace(it.ArgumentsDigest); args != "" {
			line += " args=" + truncateStr(args, 140)
		}
		if res := strings.TrimSpace(it.ResultDigest); res != "" {
			line += " -> " + truncateStr(res, 220)
		}
		line += "\n"
		if sb.Len()+len(line) > 2048 {
			break
		}
		sb.WriteString(line)
	}
	return strings.TrimRight(sb.String(), "\n")
}

// buildAgentFocusSnapshotFor renders a bounded, tenant-scoped live snapshot of
// the Beacon bound to the active AI session so the model has immediate host,
// alert, and recent-task context without spending extra read-only tool turns.
func (s *Server) buildAgentFocusSnapshotFor(reqCtx *aiReqCtx, agentID string) string {
	agentID = strings.TrimSpace(agentID)
	if s == nil || s.db == nil || agentID == "" {
		return ""
	}
	scoped := reqCtx != nil && reqCtx.Principal.UserID != 0
	hasPermission := func(permission string) bool {
		return !scoped || reqCtx.Principal.hasPermission(s.db, permission)
	}
	if !hasPermission(db.PermAgentsRead) {
		return ""
	}

	var agent db.Implant
	q := s.db.Where("id = ?", agentID)
	if scoped {
		q = q.Where("tenant_id = ?", reqCtx.Principal.TenantID)
	}
	if err := q.First(&agent).Error; err != nil {
		return ""
	}

	cleanLine := func(v string, limit int) string {
		v = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(v), "\r", " "), "\n", " ")
		return truncateStr(v, limit)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("## Focused Beacon Snapshot (%s)\n", agent.ID))
	host := cleanLine(agent.Hostname, 80)
	if host == "" {
		host = "unknown"
	}
	ip := strings.TrimSpace(agent.IP)
	if pub := strings.TrimSpace(agent.PublicIP); pub != "" && pub != ip {
		if ip != "" {
			ip += " / pub " + pub
		} else {
			ip = pub
		}
	}
	if ip == "" {
		ip = "unknown"
	}
	osArch := strings.TrimSpace(agent.OS)
	if arch := strings.TrimSpace(agent.Arch); arch != "" {
		if osArch != "" {
			osArch += "/" + arch
		} else {
			osArch = arch
		}
	}
	if osArch == "" {
		osArch = "unknown"
	}
	user := cleanLine(agent.Username, 80)
	if dom := cleanLine(agent.Domain, 60); dom != "" && user != "" {
		user = dom + `\` + user
	} else if user == "" {
		user = "unknown"
	}
	priv := fmt.Sprintf("elevated=%t", agent.Elevated)
	if integ := cleanLine(agent.Integrity, 32); integ != "" {
		priv += " (" + integ + ")"
	}
	sb.WriteString(fmt.Sprintf("- Host: %s (%s) · OS: %s · User: %s · %s\n", host, ip, osArch, user, priv))

	statusLine := fmt.Sprintf("- Status: %s", agent.Status)
	if implantIsStale(agent) {
		statusLine += " (STALE)"
	}
	if !agent.LastSeen.IsZero() {
		statusLine += " · last_seen=" + agent.LastSeen.Format(time.RFC3339)
	}
	if agent.CurrentInterval > 0 || agent.CurrentJitter > 0 {
		statusLine += fmt.Sprintf(" · sleep=%ds/%d%%", agent.CurrentInterval, agent.CurrentJitter)
	}
	if hasPermission(db.PermOpsecRead) && s.db.Migrator().HasTable(&db.Alert{}) {
		var activeAlerts int64
		aq := s.db.Model(&db.Alert{}).Where("status = ?", "active")
		if scoped {
			aq = aq.Where("tenant_id = ?", reqCtx.Principal.TenantID)
		}
		if strings.TrimSpace(agent.Hostname) != "" {
			aq = aq.Where("source = ? OR source_name = ?", agent.ID, agent.Hostname)
		} else {
			aq = aq.Where("source = ?", agent.ID)
		}
		aq.Count(&activeAlerts)
		statusLine += fmt.Sprintf(" · active_alerts=%d", activeAlerts)
	}
	sb.WriteString(statusLine + "\n")

	if hasPermission(db.PermTasksRead) && s.db.Migrator().HasTable(&db.Task{}) {
		var tasks []db.Task
		if err := s.db.Where("agent_id = ?", agent.ID).Order("id DESC").Limit(5).Find(&tasks).Error; err == nil && len(tasks) > 0 {
			sb.WriteString("- Recent tasks (newest first):\n")
			for _, task := range tasks {
				line := fmt.Sprintf("  - #%d [%s/%s]", task.ID, task.Type, task.Status)
				if cmd := cleanLine(task.Command, 80); cmd != "" {
					line += " cmd=" + cmd
				}
				if errText := cleanLine(task.Error, 120); errText != "" {
					line += " err=" + errText
				} else if resText := cleanLine(redactSensitiveResultForAuxiliary(task.Type, task.Result), 140); resText != "" {
					line += " out=" + resText
				}
				line += "\n"
				if sb.Len()+len(line) > 2048 {
					break
				}
				sb.WriteString(line)
			}
		}
	}

	out := strings.TrimRight(sb.String(), "\n")
	if len(out) > 2048 {
		out = truncateStr(out, 2045)
	}
	return out
}

// ── Sensitive command guard ───────────────────────────────────────────────

var sensitiveCommandKeywords = map[string]bool{
	// Credential dumping.
	"mimikatz": true, "secretsdump": true, "dcsync": true, "kerberoast": true, "psexec": true,
	"wce": true, "bloodhound": true, "sharphound": true, "sekurlsa": true, "lsass": true,
	"sam": true, "wdigest": true, "ntdsutil": true, "comsvcs": true, "rubeus": true,
	"sharpkatz": true, "kiwi": true, "invoke mimikatz": true, "ntds": true, "shadowcopy": true,
	"procdump": true, "vssadmin": true,
	// Account and privilege changes. These are the commands a "run my shell command" tool reaches
	// for when it wants to turn access into persistence.
	"net user": true, "net localgroup": true, "net group": true, "useradd": true, "usermod": true,
	"passwd": true, "chpasswd": true, "dsadd": true, "dsmod": true,
	// Persistence and defence evasion.
	"schtasks": true, "sc create": true, "reg add": true, "bcdedit": true, "wevtutil": true,
	"auditpol": true, "new service": true, "register scheduledtask": true,
	// Impact: destructive or availability-affecting.
	"cipher": true, "format": true, "diskpart": true, "shutdown": true, "vssadmin delete": true,
	"rm rf": true, "del f": true, "rd s": true,
	// Remote-execution and LOLBin delivery shims.
	"certutil": true, "bitsadmin": true, "mshta": true, "rundll32": true, "regsvr32": true,
	"wmic": true, "msiexec": true,
}

// Phrases are matched against the NORMALISED text, so a multi-word key must be spelled the way
// normalisation leaves it: "rm -rf" has to be "rm rf", because "-" becomes a space. (A key with a
// hyphen would never match, which is how "rm -rf /var/log" slipped through.)
func sensitivePhrase(key string) bool { return len(strings.Fields(key)) > 1 }

func isSensitiveCommand(cmd string) bool {
	// Normalize: lower, replace punctuation with space, collapse spaces
	lower := strings.ToLower(cmd)
	// Strip common obfuscation: punctuation and shell separators -> space
	repl := strings.NewReplacer(";", " ", "&", " ", "|", " ", "`", " ", "$", " ", "(", " ", ")", " ", "\"", " ", "'", " ", ",", " ", ".", " ", ":", " ", "/", " ", "\\", " ", "-", " ", "_", " ")
	norm := repl.Replace(lower)
	// Remove extra spaces
	norm = strings.Join(strings.Fields(norm), " ")
	// Match on TOKENS, not substrings: the previous strings.Contains pass made "sam" match "same",
	// "sample" and "samsung", so benign commands were sent to approval - and it still missed every
	// administrative or destructive command that was not a credential dumper (net user /add,
	// schtasks /create, wevtutil cl, ...), which is exactly what the flag was meant to catch.
	tokens := make(map[string]bool)
	for _, token := range strings.Fields(norm) {
		tokens[token] = true
	}
	padded := " " + norm + " "
	for kw := range sensitiveCommandKeywords {
		if sensitivePhrase(kw) {
			if strings.Contains(padded, " "+kw+" ") {
				return true
			}
			continue
		}
		if tokens[kw] {
			return true
		}
	}
	return false
}

func canonicalJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		// Sort keys by re-marshaling via ordered map
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		ordered := make(map[string]any, len(x))
		for _, k := range keys {
			ordered[k] = canonicalJSON(x[k])
		}
		return ordered
	case []any:
		for i, e := range x {
			x[i] = canonicalJSON(e)
		}
		return x
	default:
		return v
	}
}

var (
	taskWaitMaxDuration = AITaskWaitMax
	taskPollMinInterval = AITaskPollMinInterval
)

type executeCommandArgs struct {
	AgentID       string
	Command       string
	Shell         string
	WaitForResult bool
}

func parseExecuteCommandArgs(argsJSON string) executeCommandArgs {
	var raw struct {
		AgentID       string `json:"agent_id"`
		Command       string `json:"command"`
		Shell         string `json:"shell"`
		WaitForResult *bool  `json:"wait_for_result"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &raw); err != nil {
		slog.Error("ai: failed to unmarshal execute command args", "error", err, "args", truncateString(argsJSON, 100))
	}
	out := executeCommandArgs{
		AgentID:       raw.AgentID,
		Command:       raw.Command,
		Shell:         raw.Shell,
		WaitForResult: true,
	}
	if raw.WaitForResult != nil {
		out.WaitForResult = *raw.WaitForResult
	}
	return out
}

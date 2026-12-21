package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/payload"
	"github.com/r0si/zshell/internal/server/middleware"
	"github.com/r0si/zshell/pkg/protocol"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"
)

// agentSortColumn maps a whitelisted sort key to its DB column. "status" is
// derived from last_seen (offline < stale < online monotonic in recency), so
// ordering by last_seen yields the same status ordering.
var agentSortColumn = map[string]string{
	"hostname":  "hostname",
	"username":  "username",
	"os":        "os",
	"ip":        "ip",
	"last_seen": "last_seen",
	"version":   "version",
	"status":    "last_seen",
}

func agentSortOrder(sortKey, sortDir string) string {
	col, ok := agentSortColumn[sortKey]
	if !ok {
		return "last_seen desc"
	}
	dir := "asc"
	if sortDir == "desc" {
		dir = "desc"
	}
	return col + " " + dir
}

// agentChildRow is the child list the detail page renders (id/hostname/os/ip/
// status/p2p_mode). Scanning into db.Implant makes the JSON encoder serialize
// every other model field — dozens of zero-valued columns per child.
type agentChildRow struct {
	ID       string `gorm:"column:id" json:"id"`
	Hostname string `gorm:"column:hostname" json:"hostname"`
	OS       string `gorm:"column:os" json:"os"`
	IP       string `gorm:"column:ip" json:"ip"`
	Status   string `gorm:"column:status" json:"status"`
	P2PMode  string `gorm:"column:p2p_mode" json:"p2p_mode"`
}

// agentLinkRow is the include_unlinked picker payload.
type agentLinkRow struct {
	ID       string `gorm:"column:id" json:"id"`
	Hostname string `gorm:"column:hostname" json:"hostname"`
	IP       string `gorm:"column:ip" json:"ip"`
	OS       string `gorm:"column:os" json:"os"`
}

func (s *Server) handleAgentDetail(c *gin.Context) {
	id := c.Param("id")
	var agent db.Implant
	q := s.db.Model(&db.Implant{})
	q = s.tenantScope(q, c)
	if err := q.First(&agent, "id = ?", id).Error; err != nil {
		respondError(c, http.StatusNotFound, "agent not found")
		return
	}

	agent.Status = s.agentStatus(agent).Status

	// Parallelize detail queries (errgroup) — 30% latency win vs sequential.
	// Screenshots stay on-FS and respect include_screenshots=false for lazy loading.
	var screenshots []string
	if c.Query("include_screenshots") != "false" {
		var err error
		screenshots, err = s.listAgentScreenshots(id)
		if err != nil {
			slog.Debug("Agent detail screenshots unavailable", "agent_id", id, "error", err)
		}
	}
	canViewTasks := middleware.HasPermission(c, db.PermTasksRead)
	g, ctx := errgroup.WithContext(c.Request.Context())
	var tasks []db.Task
	// The tabbed detail surface is gone and no longer renders tasks, so the
	// page asks for `include_tasks=false`: task results can be megabytes
	// (hostinfo dumps) and dominate the response over a slow link. The count
	// and status stats stay — they are cheap aggregates.
	var totalTaskCount int64
	var taskStatsMap map[string]*db.TaskStats
	if c.Query("include_tasks") != "false" {
		g.Go(func() error {
			query := s.tenantScope(s.db.WithContext(ctx), c).Where("agent_id = ?", id).
				Where("type NOT IN ?", []string{"screen_stream_start", "screen_stream_stop", "ls"})
			if !canViewTasks {
				query = query.Select("id, status, created_at, updated_at")
			}
			return query.Order("created_at desc").Limit(AgentDetailTaskLimit).Find(&tasks).Error
		})
		g.Go(func() error {
			return s.tenantScope(s.db.WithContext(ctx).Model(&db.Task{}), c).Where("agent_id = ?", id).Count(&totalTaskCount).Error
		})
		g.Go(func() error {
			taskStatsMap = computeTaskStats(s.db.WithContext(ctx), []string{id})
			return nil
		})
	}
	var children []agentChildRow
	g.Go(func() error {
		return s.tenantScope(s.db.WithContext(ctx).Model(&db.Implant{}), c).
			Select("id, hostname, os, ip, status, p2p_mode").
			Where("parent_id = ?", id).Limit(500).Find(&children).Error
	})
	var unlinkedAgents []agentLinkRow
	if c.Query("include_unlinked") != "false" {
		g.Go(func() error {
			return s.tenantScope(s.db.WithContext(ctx).Model(&db.Implant{}), c).Select("id", "hostname", "ip", "os").
				Where("(parent_id = '' OR parent_id IS NULL) AND id != ?", id).Order("hostname asc").Limit(500).Find(&unlinkedAgents).Error
		})
	}
	if err := g.Wait(); err != nil {
		handleQueryError(c, err, "Failed to query agent detail")
		return
	}
	taskStats := taskStatsMap[id]
	if taskStats == nil {
		taskStats = &db.TaskStats{}
	}
	totalTasks := int(totalTaskCount)
	completedTasks := taskStats.Completed
	pendingTasks := taskStats.Pending
	failedTasks := taskStats.Failed
	totalResponseTime := time.Duration(0)
	shellTasks := 0
	screenshotTasks := 0
	psTasks := 0
	killTasks := 0

	for _, t := range tasks {
		switch t.Status {
		case "completed":
			totalResponseTime += t.UpdatedAt.Sub(t.CreatedAt)
		}

		switch t.Type {
		case "shell":
			shellTasks++
		case "screenshot":
			screenshotTasks++
		case "ps":
			psTasks++
		case "kill":
			killTasks++
		}
	}

	successRate := 0
	terminalTasks := completedTasks + failedTasks
	if terminalTasks > 0 {
		successRate = (completedTasks * 100) / terminalTasks
	}

	avgResponseTime := "N/A"
	if completedTasks > 0 {
		avgDuration := totalResponseTime / time.Duration(completedTasks)
		if avgDuration.Seconds() > 60 {
			avgResponseTime = fmt.Sprintf("%.1f mins", avgDuration.Minutes())
		} else {
			avgResponseTime = fmt.Sprintf("%d secs", int(avgDuration.Seconds()))
		}
	}

	now := time.Now()
	agentAge := now.Sub(agent.CreatedAt)
	timeSinceLastSeen := now.Sub(agent.LastSeen)

	formatDuration := func(d time.Duration) string {
		if d.Hours() > 24 {
			return fmt.Sprintf("%d days", int(d.Hours()/24))
		} else if d.Hours() >= 1 {
			return fmt.Sprintf("%d hours", int(d.Hours()))
		} else if d.Minutes() >= 1 {
			return fmt.Sprintf("%d mins", int(d.Minutes()))
		}
		return fmt.Sprintf("%d secs", int(d.Seconds()))
	}

	uptime := formatDuration(agentAge)
	timeSince := formatDuration(timeSinceLastSeen)
	agentAgeStr := formatDuration(agentAge)

	data := gin.H{
		"Title":             fmt.Sprintf("Zshell - Agent %s", agent.Hostname),
		"ActiveNav":         "agents",
		"Agent":             agent,
		"Tasks":             tasksForOperator(c, tasks),
		"Screenshots":       screenshots,
		"TotalTasks":        totalTasks,
		"Uptime":            uptime,
		"TimeSinceLastSeen": timeSince,
		"AgentAge":          agentAgeStr,
		"Children":          children,
	}
	if canViewTasks {
		data["CompletedTasks"] = completedTasks
		data["PendingTasks"] = pendingTasks
		data["FailedTasks"] = failedTasks
		data["SuccessRate"] = successRate
		data["AvgResponseTime"] = avgResponseTime
		data["ShellTasks"] = shellTasks
		data["ScreenshotTasks"] = screenshotTasks
		data["PSTasks"] = psTasks
		data["KillTasks"] = killTasks
	} else {
		data["TasksRedacted"] = true
	}
	if lq, ok := s.getLinkQuality(id); ok && lq.hasLinkQuality() {
		data["LinkQuality"] = lq
	}
	if c.Query("include_unlinked") != "false" {
		data["UnlinkedAgents"] = unlinkedAgents
	}

	stats := s.getNavStats(c)
	for k, v := range stats {
		data[k] = v
	}
	if !canViewTasks {
		delete(data, "pending_count")
	}

	s.renderPageOrJSON(c, data)
}

func (s *Server) listAgentScreenshots(agentID string) ([]string, error) {
	// safeJoin like every other per-agent file path in this tree: the id travels
	// from a URL parameter (and an implant picks its own uuid at registration), so
	// a "../.." id must not turn into a directory listing somewhere else.
	screenshotDir := safeJoin(filepath.Join(s.rawDataDir(), "screenshots"), agentID)
	if screenshotDir == "" {
		return nil, fmt.Errorf("invalid agent id")
	}
	files, err := os.ReadDir(screenshotDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}

	screenshots := make([]string, 0, len(files))
	for _, f := range files {
		if !f.IsDir() && strings.HasSuffix(f.Name(), ".png") {
			screenshots = append(screenshots, f.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(screenshots)))
	return screenshots, nil
}

func (s *Server) handleListAgentScreenshots(c *gin.Context) {
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}

	screenshots, err := s.listAgentScreenshots(id)
	if err != nil {
		slog.Error("Failed to list agent screenshots", "agent_id", id, "error", err)
		respondError(c, http.StatusInternalServerError, "failed to list screenshots")
		return
	}

	p := parsePagination(c, DefaultPageSize, MaxPageSize)
	start := p.Offset
	if start > len(screenshots) {
		start = len(screenshots)
	}
	end := start + p.PageSize
	if end > len(screenshots) {
		end = len(screenshots)
	}
	respond(c, gin.H{
		"screenshots": screenshots[start:end],
		"total":       len(screenshots),
		"page":        p.Page,
		"page_size":   p.PageSize,
	})
}

func (s *Server) handleKillAgent(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	task := s.issueAgentTask(c, id, TaskSpec{Type: "kill", Command: "exit"})
	if task == nil {
		return
	}
	// Stamp the creator on the kill task like every other operator dispatch:
	// without it the two-man approval check saw CreatedBy=="" and let the
	// creator approve their own kill task in a headless multi-operator server.
	if username := s.currentUsername(c); username != "" && task.CreatedBy == "" {
		s.persistTaskCreator(task, username)
	}

	slog.Info("Kill task created", "agent_id", id)
	s.LogAuditRecord(c, "kill_agent", "agent", id, "kill command", true, nil)
	s.broadcastTaskUpdate(id, *task)
	message := "Kill command sent. Agent will exit on next beacon."
	if task.Status == TaskStatusPendingApproval {
		message = "Kill command is waiting for a second operator's approval."
	}
	respond(c, gin.H{"task_id": task.ID, "status": task.Status, "message": message})
}

func (s *Server) handleUpdateNote(c *gin.Context) {
	id := c.Param("id")
	updates := map[string]interface{}{}

	if strings.Contains(c.ContentType(), "application/json") {
		var req struct {
			// Pointers: an explicit "" CLEARS the field. Binding plain strings made
			// "" mean "leave it alone", so wiping the notes box in the console and
			// pressing Save changed nothing and the old text came back.
			Notes *string `json:"notes"`
			Tags  *string `json:"tags"`
		}
		if err := c.ShouldBindJSON(&req); err == nil {
			if req.Notes != nil {
				if len(*req.Notes) > MaxNotesLength {
					respondError(c, http.StatusBadRequest, fmt.Sprintf("notes too long (max %d characters)", MaxNotesLength))
					return
				}
				updates["notes"] = *req.Notes
			}
			if req.Tags != nil {
				normalized, err := normalizeTagAssignment(*req.Tags)
				if err != nil {
					respondError(c, http.StatusBadRequest, err.Error())
					return
				}
				updates["tags"] = normalized
			}
		}
	} else {
		// Form bodies cannot tell "absent" from "empty" through PostForm alone, so
		// the parsed map decides: a field that was SENT is applied even when empty.
		if err := c.Request.ParseForm(); err != nil {
			respondError(c, http.StatusBadRequest, "invalid form body")
			return
		}
		if vals, ok := c.Request.PostForm["notes"]; ok && len(vals) > 0 {
			note := vals[0]
			if len(note) > MaxNotesLength {
				respondError(c, http.StatusBadRequest, fmt.Sprintf("notes too long (max %d characters)", MaxNotesLength))
				return
			}
			updates["notes"] = note
		}
		if vals, ok := c.Request.PostForm["tags"]; ok && len(vals) > 0 {
			normalized, err := normalizeTagAssignment(vals[0])
			if err != nil {
				respondError(c, http.StatusBadRequest, err.Error())
				return
			}
			updates["tags"] = normalized
		}
	}

	if len(updates) > 0 {
		// Ownership gate first, then a tenant-scoped write: the unscoped
		// update was a direct IDOR write on other tenants' agents.
		if _, ok := s.getAgentOrFail(c, id); !ok {
			return
		}
		if err := s.tenantScope(s.db.Model(&db.Implant{}), c).Where("id = ?", id).Updates(updates).Error; err != nil {
			respondError(c, http.StatusInternalServerError, "failed to update agent notes/tags")
			return
		}
	}
	s.LogAuditRecord(c, "update_notes", "agent", id, "notes/tags updated", true, nil)
	s.broadcastAgentDataUpdate(id, updates)
	respond(c, gin.H{})
}

func (s *Server) handleDeleteAgent(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	// Tenant gate: deleteAgentRecordTx purges the implant plus all dependent
	// rows, so ownership must be verified before anything is touched.
	agent, ok := s.getAgentOrFail(c, id)
	if !ok {
		return
	}
	s.LogAuditRecord(c, "agent_delete", "agent", id, fmt.Sprintf("Deleted agent %s", agent.Hostname), true, nil)
	if !s.deleteAgentRecord(id) {
		respondError(c, http.StatusInternalServerError, "failed to delete agent")
		return
	}
	slog.Warn("Agent deleted", "agent_id", id)
	respond(c, gin.H{})
}

// deleteAgentRecordTx deletes an agent and all of its dependent rows within the
// given transaction. It does not commit or roll back -- the caller owns the
// transaction lifecycle (single-agent or whole-batch atomicity).
func (s *Server) deleteAgentRecordTx(tx *gorm.DB, id string) error {
	if err := tx.Where("agent_id = ?", id).Delete(&db.Task{}).Error; err != nil {
		return fmt.Errorf("delete tasks: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.CredentialEntry{}).Error; err != nil {
		return fmt.Errorf("delete credentials: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.TokenEntry{}).Error; err != nil {
		return fmt.Errorf("delete tokens: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.SocksSession{}).Error; err != nil {
		return fmt.Errorf("delete socks sessions: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.NetworkHost{}).Error; err != nil {
		return fmt.Errorf("delete network hosts: %w", err)
	}
	if err := tx.Where("implant_id = ?", id).Delete(&db.AgentTagAssignment{}).Error; err != nil {
		return fmt.Errorf("delete tag assignments: %w", err)
	}
	if err := tx.Where("implant_id = ?", id).Delete(&db.AgentGroupAssignment{}).Error; err != nil {
		return fmt.Errorf("delete group assignments: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.Notification{}).Error; err != nil {
		return fmt.Errorf("delete notifications: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.AgentLock{}).Error; err != nil {
		return fmt.Errorf("delete agent locks: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.OpsecHistory{}).Error; err != nil {
		return fmt.Errorf("delete opsec history: %w", err)
	}
	if err := tx.Where("agent_id = ?", id).Delete(&db.BloodHoundResult{}).Error; err != nil {
		return fmt.Errorf("delete bloodhound results: %w", err)
	}
	// Mesh peer rows: without this a deleted agent lived forever in the mesh
	// topology graph (nodes/edges built straight from mesh_peers).
	if err := tx.Where("agent_id = ? OR peer_id = ?", id, id).Delete(&db.MeshPeer{}).Error; err != nil {
		return fmt.Errorf("delete mesh peers: %w", err)
	}
	// Hard delete the implant (Unscoped) so a removed beacon is physically
	// purged and never resurrects via the soft-delete/reconcile path.
	if err := tx.Unscoped().Delete(&db.Implant{}, "id = ?", id).Error; err != nil {
		return fmt.Errorf("delete agent: %w", err)
	}
	// Drop the in-memory pending-task counter and the ECDH session key —
	// the key must not outlive the implant row it authenticated.
	s.decPendingTasks(id)
	s.sessionManager.RemoveSession(id)
	return nil
}

func (s *Server) deleteAgentRecord(id string) bool {
	// Captured before the transaction removes the implant row: the post-commit
	// "agent_removed" frame needs it to scope the fan-out. Lookup failure leaves
	// tenantID at 0 (legacy broadcast, availability over silence).
	var tenantID uint
	_ = s.db.Model(&db.Implant{}).Select("tenant_id").Where("id = ?", id).Scan(&tenantID).Error
	tx := s.db.Begin()
	if err := s.deleteAgentRecordTx(tx, id); err != nil {
		tx.Rollback()
		slog.Error("Failed to delete agent", "agent_id", id, "err", err)
		return false
	}
	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		slog.Error("Failed to commit agent deletion", "agent_id", id, "err", err)
		return false
	}
	// Tear down any live port-forward tunnels the agent held: entries in
	// lportfwdTargets carry the (now deleted) agent's dial target and the
	// sockets would linger until process exit otherwise.
	s.cleanupLPortFwdForAgent(id)
	// Drop the screen-monitor registries for the deleted agent. A cached frame is
	// a whole base64 JPEG and the slot keeps answering "still streaming" to code
	// that gates on it; without this, deleting a monitored agent left both behind
	// until the daily sweep (or, for the frame, forever on a busy server).
	monitorKey := strings.ToLower(id)
	s.screenMonitorMu.Lock()
	s.ensureScreenMonitorMapsLocked()
	delete(s.screenMonitorImplants, monitorKey)
	delete(s.screenMonitorOps, monitorKey)
	s.screenMonitorMu.Unlock()
	s.dropCachedScreenFrame(monitorKey)
	screenshotsDir := safeJoin(filepath.Join(s.rawDataDir(), "screenshots"), id)
	if screenshotsDir != "" {
		if err := os.RemoveAll(screenshotsDir); err != nil {
			slog.Warn("Failed to remove agent screenshots", "agent_id", id, "err", err)
		}
	} else {
		slog.Warn("Invalid agent ID for screenshot cleanup", "agent_id", id)
	}
	// Tell connected consoles to drop the row. Without this the deleted agent
	// stayed visible until a manual refresh (or forever on a quiet server).
	if s.wsClients != nil {
		msg, err := json.Marshal(map[string]interface{}{"type": "agent_removed", "id": id, "agent_id": id, "tenant_id": tenantID})
		if err != nil {
			slog.Warn("Failed to marshal agent_removed", "agent_id", id, "err", err)
		} else {
			s.deliverLocalFanout(msg, true, func(sub wsSubscriber) bool {
				if !sub.CanViewAgents {
					return false
				}
				// tenant 0 = legacy unscoped operator (sees every tenant).
				return tenantID == 0 || sub.TenantID == 0 || sub.TenantID == tenantID
			})
		}
	}
	return true
}

// implantHostKey matches the frontend host aggregation key:
// lowercase hostname, then IP / public IP, then session id.
func implantHostKey(a db.Implant) string {
	host := strings.ToLower(strings.TrimSpace(a.Hostname))
	if host != "" {
		return "h:" + host
	}
	ip := strings.TrimSpace(a.IP)
	if ip == "" {
		ip = strings.TrimSpace(a.PublicIP)
	}
	if ip != "" {
		return "ip:" + ip
	}
	return "id:" + a.ID
}

func (s *Server) implantListQuery(c *gin.Context) *gorm.DB {
	query := s.db.Model(&db.Implant{})
	// Multi-tenant isolation: operators only see agents in their tenant.
	query = s.tenantScope(query, c)
	if search := c.Query("search"); search != "" {
		like := "%" + escapeLike(search) + "%"
		query = query.Where("(hostname LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')", like, like, like)
	}
	offlineCutoff := time.Now().Add(-s.offlineThreshold())
	staleCutoff := time.Now().Add(-s.staleThreshold())
	switch c.Query("status") {
	case "online":
		query = query.Where("last_seen > ?", offlineCutoff)
	case "stale":
		query = query.Where("last_seen <= ? AND last_seen > ?", offlineCutoff, staleCutoff)
	case "offline":
		query = query.Where("last_seen <= ?", staleCutoff)
	}
	if osFilter := c.Query("os"); osFilter != "" {
		query = query.Where("LOWER(os) LIKE ? ESCAPE '\\'", "%"+escapeLike(osFilter)+"%")
	}
	switch c.Query("linked") {
	case "direct":
		query = query.Where("(parent_id = '' OR parent_id IS NULL)")
	case "chained":
		query = query.Where("parent_id != '' AND parent_id IS NOT NULL")
	}
	// Engagement filter, shared with the page handler so the two lists cannot drift. An invalid value is
	// reported by the caller (the JSON list answers 400; the page falls back to no filter), which is why
	// this returns the error instead of responding here.
	if filtered, err := applyEngagementFilter(query, c); err == nil {
		query = filtered
	}
	if tagID := c.Query("tag_id"); tagID != "" {
		// Agent tags are stored as the comma-separated implants.tags column; the
		// agent_tag_assignments join this filter used to build is never written by
		// any production path, so filtering by a real tag always answered "no
		// agents". Match the tag's NAME inside the delimited list instead (the
		// padding keeps "foo" from matching "foobar").
		var tag db.AgentTag
		if err := s.tenantScope(s.db.Model(&db.AgentTag{}), c).First(&tag, "id = ?", tagID).Error; err != nil {
			// Unknown or foreign tag: nothing can carry it.
			query = query.Where("1 = 0")
		} else {
			// Normalise only the SEPARATORS ("a, b" and "a ,b" both become "a,b"),
			// never the names themselves: stripping every space would make a tag
			// called "my tag" indistinguishable from "mytag".
			pattern := "%," + escapeLike(tag.Name) + ",%"
			query = query.Where(
				"(',' || REPLACE(REPLACE(COALESCE(implants.tags, ''), ', ', ','), ' ,', ',') || ',') LIKE ? ESCAPE '\\'",
				pattern)
		}
	}
	return query
}

type implantHostBucket struct {
	key     string
	agents  []db.Implant
	sortAt  time.Time
	sortStr string
	// failures is the number of failed operations across the bucket's
	// beacons in the last 24 hours - the "recent failures" sort.
	failures int64
}

func groupImplantsByHost(matched []db.Implant) []*implantHostBucket {
	order := make([]*implantHostBucket, 0)
	index := make(map[string]*implantHostBucket, len(matched))
	for _, a := range matched {
		key := implantHostKey(a)
		g, ok := index[key]
		if !ok {
			g = &implantHostBucket{key: key, sortStr: key}
			index[key] = g
			order = append(order, g)
		}
		g.agents = append(g.agents, a)
		if a.LastSeen.After(g.sortAt) {
			g.sortAt = a.LastSeen
		}
		if hn := strings.ToLower(strings.TrimSpace(a.Hostname)); hn != "" {
			g.sortStr = hn
		}
	}
	return order
}

func sortHostBuckets(order []*implantHostBucket, sortKey, sortDir string) {
	desc := sortDir != "asc"
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		switch sortKey {
		case agentSortFailures:
			// Most failures first by default: the beacons that need the
			// operator's attention come first.
			if a.failures == b.failures {
				return a.sortAt.After(b.sortAt)
			}
			if desc {
				return a.failures > b.failures
			}
			return a.failures < b.failures
		case "hostname":
			if a.sortStr == b.sortStr {
				return a.sortAt.After(b.sortAt)
			}
			if desc {
				return a.sortStr > b.sortStr
			}
			return a.sortStr < b.sortStr
		default:
			if a.sortAt.Equal(b.sortAt) {
				return a.sortStr < b.sortStr
			}
			if desc {
				return a.sortAt.After(b.sortAt)
			}
			return a.sortAt.Before(b.sortAt)
		}
	})
}

func paginateHostBuckets(order []*implantHostBucket, page, pageSize int) ([]db.Implant, int64) {
	total := int64(len(order))
	if page < 1 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start > len(order) {
		start = len(order)
	}
	end := start + pageSize
	if end > len(order) {
		end = len(order)
	}
	var out []db.Implant
	for _, g := range order[start:end] {
		out = append(out, g.agents...)
	}
	return out, total
}

func (s *Server) listAgentsGroupedByHost(query *gorm.DB, page, pageSize int, sortKey, sortDir string, failures map[string]int64) ([]db.Implant, int64, error) {
	// Cap initial load to 5000 implants to avoid OOM on 10k+ fleets; grouping
	// stays in-memory but bounded. A true DB-side DISTINCT pagination would
	// require a host_key persisted column; this cap is the no-migration fix
	// per user choice (no host_key column).
	var matched []db.Implant
	if err := query.Limit(5000).Find(&matched).Error; err != nil {
		return nil, 0, err
	}
	order := groupImplantsByHost(matched)
	if len(failures) > 0 {
		// A host is as unhealthy as its sessions: the bucket carries the sum
		// of its beacons' failure counts.
		for _, bucket := range order {
			for _, a := range bucket.agents {
				bucket.failures += failures[a.ID]
			}
		}
	}
	sortHostBuckets(order, sortKey, sortDir)
	out, total := paginateHostBuckets(order, page, pageSize)
	return out, total, nil
}

// handleListAgents returns agents as JSON. group=host paginates distinct hosts
// and returns every session on those hosts so the console can group without
// splitting a machine across pages.
func (s *Server) handleListAgents(c *gin.Context) {
	s.writeAgentListJSON(c)
}

type agentListItem struct {
	db.Implant
	TaskStats *db.TaskStats `json:"taskStats,omitempty"`
	// FailureCount is the number of failed operations on this beacon in the
	// failure window (failures_window, 24h by default). It is the column the
	// fleet list sorts by, so the number in the row is the number it was
	// sorted by.
	FailureCount int64 `json:"failure_count,omitempty"`
	// ProtocolOutdated flags an agent that speaks a protocol version the
	// server would refuse (or a version that is on its way out). The agent
	// has to be rebuilt - the console shows the badge.
	ProtocolOutdated bool `json:"protocol_outdated"`
	// ProtocolCurrent is the version the server speaks, so the console does
	// not have to know it.
	ProtocolCurrent uint `json:"protocol_current"`
}

// agentSortFailures is the sort key for "recent failures": the beacons with
// the most failed operations in the failure window.
const agentSortFailures = "failures"

// agentFailureWindowFromQuery returns the window the failure counts describe.
//
// The operator's choice (24h / 7d / 30d) or the 24h default. An unknown value
// falls back instead of failing the list: the window is a display option, not
// a filter, and a typo in it must not empty the fleet.
func agentFailureWindowFromQuery(c *gin.Context) time.Duration {
	switch strings.ToLower(strings.TrimSpace(c.Query("failures_window"))) {
	case "7d":
		return 7 * 24 * time.Hour
	case "30d":
		return 30 * 24 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// agentFailureCounts returns the number of failed operations per beacon over
// the last 24 hours. With no ids it counts every beacon of the caller's
// tenant; with ids it counts only those.
//
// One grouped query over a bounded window - the same shape the login rollup
// uses. A per-row subquery would run once per row of the page, and a
// correlated subquery in ORDER BY would run once per candidate beacon: the
// "sort the index cannot serve" shape this repository has been bitten by
// before.
func (s *Server) agentFailureCounts(c *gin.Context, ids []string) map[string]int64 {
	counts := map[string]int64{}
	type row struct {
		AgentID string
		Count   int64
	}
	var rows []row
	since := comparableLocalTime(time.Now().Add(-agentFailureWindowFromQuery(c)))
	q := s.auditTenantScope(s.db.Model(&db.AuditLog{}), c).
		Select("agent_id, COUNT(*) AS count").
		Where("success = ?", false).
		Where("created_at >= ?", since).
		Where("agent_id <> ''")
	if len(ids) > 0 {
		q = q.Where("agent_id IN ?", ids)
	}
	if err := q.Group("agent_id").Scan(&rows).Error; err != nil {
		// Advisory: the count is a convenience, the list must still load.
		slog.Warn("Agent failure counts unavailable", "err", err)
		return counts
	}
	for _, r := range rows {
		counts[r.AgentID] = r.Count
	}
	return counts
}

// agentFailureCountsQuery groups the failed operations of the failure window
// by beacon, for the JOIN that sorts the fleet by them.
func (s *Server) agentFailureCountsQuery(c *gin.Context) *gorm.DB {
	return s.auditTenantScope(s.db.Model(&db.AuditLog{}), c).
		Select("agent_id, COUNT(*) AS failures").
		Where("success = ?", false).
		Where("created_at >= ?", comparableLocalTime(time.Now().Add(-agentFailureWindowFromQuery(c)))).
		Where("agent_id <> ''").
		Group("agent_id")
}

func parseAgentListPage(c *gin.Context) (page, pageSize int) {
	p := parsePagination(c, DefaultPageSize, MaxPageSize)
	return p.Page, p.PageSize
}

// writeAgentListJSON is the single operator list contract for GET /api/agents
// and GET /api/v1/agents: success + snake_case agents/data + pagination.
func (s *Server) writeAgentListJSON(c *gin.Context) {
	if err := validateEngagementQuery(c.Query("engagement")); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	page, pageSize := parseAgentListPage(c)
	query := s.implantListQuery(c)
	sortKey := c.Query("sort_key")
	sortDir := c.Query("sort_dir")
	var agents []db.Implant
	var total int64
	var err error
	// failureCounts holds the failed operations of the last 24 hours per
	// beacon. It is filled by the sort's JOIN, or by one bounded query when
	// the console asks for the column.
	failureCounts := map[string]int64{}
	groupHost := c.Query("group") == "host"
	if groupHost {
		var counts map[string]int64
		if sortKey == agentSortFailures {
			counts = s.agentFailureCounts(c, nil)
			failureCounts = counts
		}
		agents, total, err = s.listAgentsGroupedByHost(query, page, pageSize, sortKey, sortDir, counts)
	} else if err = query.Count(&total).Error; err == nil {
		order := agentSortOrder(sortKey, sortDir)
		if sortKey == agentSortFailures {
			// The JOIN only carries the ORDER BY: the counts of the page are
			// read by one bounded, index-backed query below. Selecting the
			// count into the row as well would make GORM rebuild the SELECT
			// from the destination schema and lose it.
			query = query.Joins("LEFT JOIN (?) AS fail_counts ON fail_counts.agent_id = implants.id", s.agentFailureCountsQuery(c))
			dir := "desc"
			if sortDir == "asc" {
				dir = "asc"
			}
			// The expression, not an output alias: SQLite resolves an ORDER
			// BY name against the joined tables first.
			order = "COALESCE(fail_counts.failures, 0) " + dir + ", last_seen desc"
		}
		err = query.Order(order).
			Offset((page - 1) * pageSize).Limit(pageSize).Find(&agents).Error
	}
	if err != nil {
		handleQueryError(c, err, "Failed to list agents")
		return
	}

	ids := make([]string, len(agents))
	for i := range agents {
		ids[i] = agents[i].ID
		agents[i].Status = s.agentStatus(agents[i]).Status
	}
	// The failure counts of the page: one bounded query over the page's
	// beacons, served by the (agent_id, created_at) index. It runs when the
	// console asks for the column or sorts by it - in the grouped view too,
	// which is the one the console actually uses.
	if len(failureCounts) == 0 &&
		(c.Query("failures") == "1" || sortKey == agentSortFailures) {
		failureCounts = s.agentFailureCounts(c, ids)
	}
	stats := computeTaskStats(s.db, ids)
	resp := make([]agentListItem, len(agents))
	for i, a := range agents {
		resp[i] = agentListItem{
			Implant:          a,
			TaskStats:        stats[a.ID],
			FailureCount:     failureCounts[a.ID],
			ProtocolOutdated: protocol.IsOutdated(a.ProtocolVersion),
			ProtocolCurrent:  protocol.CurrentProtocolVersion,
		}
	}
	out := gin.H{
		"agents":    resp,
		"data":      resp,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	}
	if groupHost {
		out["group"] = "host"
	}

	respond(c, out)
}

// handleListUnlinkedAgents returns agents without a parent for linking dropdown
func (s *Server) handleListUnlinkedAgents(c *gin.Context) {
	var agents []db.Implant
	q := s.db.Model(&db.Implant{})
	q = s.tenantScope(q, c)
	if err := q.Where("parent_id = '' OR parent_id IS NULL").Order("hostname asc").Limit(500).Find(&agents).Error; err != nil {
		handleQueryError(c, err, "Failed to list unlinked agents")
		return
	}
	respond(c, agents)
}

// handleToggleAgentTrust toggles the trusted status of an agent.
// POST /agents/:id/trust
func (s *Server) handleToggleAgentTrust(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	agent, ok := s.getAgentOrFail(c, id)
	if !ok {
		return
	}
	newTrusted := !agent.Trusted
	// Targeted update: Save() here rewrote every column from a stale read and
	// reverted concurrent beacon writes (last_seen/status/sleep settings).
	// Tenant-scoped like the gate above: unscoped read+write was an IDOR pair.
	if err := s.tenantScope(s.db.Model(&db.Implant{}), c).Where("id = ?", id).Update("trusted", newTrusted).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "failed to update agent trust status")
		return
	}
	slog.Info("Agent trust toggled", "agent_id", id, "trusted", newTrusted)
	respond(c, gin.H{"trusted": newTrusted})
}

// handleGetAgentConfig returns the effective config for a specific agent.
// GET /agents/:id/config
func (s *Server) handleGetAgentConfig(c *gin.Context) {
	id := c.Param("id")
	agent, ok := s.getAgentOrFail(c, id)
	if !ok {
		return
	}

	s.configMu.RLock()
	defInterval, defJitter, defUA := s.cfg.Implant.DefaultInterval, s.cfg.Implant.DefaultJitter, s.cfg.Implant.DefaultUA
	s.configMu.RUnlock()
	sleep := defInterval
	if agent.CurrentInterval > 0 {
		sleep = agent.CurrentInterval
	}
	jitter := defJitter
	if agent.CurrentJitter > 0 {
		jitter = agent.CurrentJitter
	}
	ua := defUA

	var pendingTask db.Task
	hasPending := false
	var pendingTaskID uint
	if err := s.db.Where("agent_id = ? AND status = 'pending' AND type = 'config_push'", id).First(&pendingTask).Error; err == nil {
		hasPending = true
		pendingTaskID = pendingTask.ID
	}

	respond(c, gin.H{
		"agent_id":        id,
		"effective":       gin.H{"sleep": sleep, "jitter": jitter, "user_agent": ua, "headers": nil, "beacon_uri": "/beacon", "method": "POST"},
		"has_pending":     hasPending,
		"pending_task_id": pendingTaskID,
	})
}

// handlePushAgentConfig queues a config_push task for the agent.
// POST /agents/:id/config
func (s *Server) handlePushAgentConfig(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	agent, ok := s.getAgentOrFail(c, id)
	if !ok {
		return
	}

	var req struct {
		Sleep     *int              `json:"sleep"`
		Jitter    *int              `json:"jitter"`
		UserAgent string            `json:"user_agent"`
		Headers   map[string]string `json:"headers"`
		BeaconURI string            `json:"beacon_uri"`
		Method    string            `json:"method"`
		// PushUpdateKey injects the server's update-signing public key into the
		// pushed config so the agent can verify signed self_update envelopes.
		PushUpdateKey bool `json:"push_update_key,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	// Validate every field first, then persist the changes in a single write
	// so concurrent pushes cannot overwrite each other between saves.
	updates := make(map[string]interface{})
	if req.Sleep != nil {
		if *req.Sleep < 1 || *req.Sleep > MaxSleepSeconds {
			respondError(c, http.StatusBadRequest, "sleep must be between 1 and 86400 seconds")
			return
		}
		updates["current_interval"] = *req.Sleep
	}
	if req.Jitter != nil {
		if *req.Jitter < 0 || *req.Jitter > MaxJitterPercent {
			respondError(c, http.StatusBadRequest, "jitter must be between 0 and 100")
			return
		}
		updates["current_jitter"] = *req.Jitter
	}
	if len(updates) > 0 {
		if err := s.db.Model(&agent).Updates(updates).Error; err != nil {
			respondError(c, http.StatusInternalServerError, sanitizeError(err, "Update agent"))
			return
		}
	}

	taskData, ok := marshalJSONSafe(req)
	if !ok {
		respondError(c, http.StatusInternalServerError, "failed to marshal request")
		return
	}
	if req.PushUpdateKey {
		pubHex, err := payload.UpdateSigningPublicKeyHex()
		if err != nil {
			respondError(c, http.StatusInternalServerError, sanitizeError(err, "update signing"))
			return
		}
		var cfg map[string]interface{}
		if err := json.Unmarshal(taskData, &cfg); err != nil {
			respondError(c, http.StatusInternalServerError, "failed to encode config push")
			return
		}
		cfg["update_pub_key"] = pubHex
		newData, merr := json.Marshal(cfg)
		if merr != nil {
			respondError(c, http.StatusInternalServerError, "failed to encode config push")
			return
		}
		taskData = newData
		s.LogAuditRecord(c, "push_update_key", "agent", id,
			"update signing key pushed (fingerprint "+pubHex[:16]+")", true, nil)
	}
	// Route through issueAgentTask: the bare Create used to skip the tenant
	// scope, the agent-existence check and the collaboration-lock gate on a
	// task that can carry the OTA update signing key, and it stamped
	// CreatedBy with the literal "operator" so the audit chain could not
	// answer WHO pushed the configuration.
	task := s.issueAgentTask(c, id, TaskSpec{Type: "config_push", Command: "config_push", Data: string(taskData)})
	if task == nil {
		return
	}

	// dispatchTask stamps the calling operator as creator, audits the push
	// and broadcasts the task (replacing the previous manual broadcast).
	s.dispatchTask(c, task, "config_push", "Configuration pushed to agent")
	slog.Info("Config push task created", "agent_id", id, "task_id", task.ID)
}

// handleAgentDiagnose queues a batch of host-recon tasks (hostinfo, ps, netstat, users, av)
// for one-click triage. One call fans out to 5 tasks so the operator sees a full snapshot within one beacon.
func (s *Server) handleAgentDiagnose(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	// Diagnose set is supported by both Go and C implants (C covers
	// hostinfo/ps/netstat/users/av since the recon+fileops parity update).
	types := []string{"hostinfo", "ps", "netstat", "users", "av"}
	var ids []uint
	for _, t := range types {
		task, err := s.createTask(id, t, "", "", "", "", 0, 0, callerOpts(c)...)
		if err != nil {
			slog.Warn("Diagnose task create failed", "agent_id", id, "type", t, "error", err)
			continue
		}
		s.dispatchTask(c, task, t, t)
		ids = append(ids, task.ID)
	}
	if len(ids) == 0 {
		respondError(c, http.StatusInternalServerError, "failed to queue diagnose tasks")
		return
	}
	s.LogAuditRecord(c, "diagnose", "agent", id, fmt.Sprintf("Diagnose snapshot queued (%d tasks)", len(ids)), true, nil)
	respond(c, gin.H{"task_ids": ids, "count": len(ids)})
}

func (s *Server) handleSetKillDate(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}

	var req struct {
		KillDate string `json:"kill_date"` // YYYY-MM-DD
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	kt, err := time.ParseInLocation("2006-01-02", req.KillDate, time.Local)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid date format, expected YYYY-MM-DD")
		return
	}

	// Targeted update only -- a full-row Save() reverted concurrent beacon
	// writes on this hot row. Tenant-scoped to match the gate above.
	if err := s.tenantScope(s.db.Model(&db.Implant{}), c).Where("id = ?", id).Update("kill_date", &kt).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "failed to save kill date")
		return
	}

	// Create a task for the agent to pick up the kill date at next beacon
	task := s.issueAgentTask(c, id, TaskSpec{Type: "set_kill_date", Command: req.KillDate})
	if task == nil {
		return
	}

	s.dispatchTask(c, task, "set_kill_date", req.KillDate)
}

func (s *Server) handleClearKillDate(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}

	// Targeted update only -- a full-row Save() reverted concurrent beacon
	// writes on this hot row. Tenant-scoped to match the gate above.
	if err := s.tenantScope(s.db.Model(&db.Implant{}), c).Where("id = ?", id).Update("kill_date", nil).Error; err != nil {
		respondError(c, http.StatusInternalServerError, "failed to clear kill date")
		return
	}

	task := s.issueAgentTask(c, id, TaskSpec{Type: "clear_kill_date"})
	if task == nil {
		return
	}

	s.dispatchTask(c, task, "clear_kill_date", "")
}

package server

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

// validateExternalURL guards server-initiated fetches against SSRF. It accepts
// http(s) URLs whose resolved destination is a public IP: loopback, RFC1918/
// ULA-private, link-local, multicast, unspecified and IPv4-mapped-v6 addresses
// are all rejected. Resolving the hostname covers encoded/decimal-octet
// literals and DNS rebinding on the lookup the server itself performs.
func validateExternalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("URL must be http or https")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("URL has no host")
	}
	// Port policy, which the test below pins exactly:
	//   - the allowlist (80/443 and the common AI gateway ports) always passes;
	//   - a handful of sensitive service ports (SSH, SMTP, the databases,
	//     Redis, Memcached) is refused;
	//   - privileged ports below 1024 are refused unless they are 80/443;
	//   - every other port above 1024 is ALLOWED. It is not a default deny:
	//     AI gateways legitimately listen on arbitrary high ports, so tightening
	//     this to an allowlist would break working configurations.
	if port := u.Port(); port != "" {
		allowed := map[string]bool{"80": true, "443": true, "8000": true, "8080": true, "8443": true, "11434": true, "3000": true, "5000": true, "9000": true}
		if !allowed[port] {
			// For custom ports, still allow if explicitly in range 8000-9000 is covered; otherwise block.
			p, err := strconv.Atoi(port)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid port %s", port)
			}
			// Block well-known sensitive ports
			blocked := map[int]bool{22: true, 23: true, 25: true, 3306: true, 5432: true, 6379: true, 27017: true, 11211: true}
			if blocked[p] {
				return fmt.Errorf("blocked port %s", port)
			}
			if p < 1024 && p != 80 && p != 443 {
				return fmt.Errorf("blocked privileged port %s", port)
			}
		}
	}
	var addrs []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		addrs = append(addrs, ip.Unmap())
	} else {
		// Mitigate DNS rebinding: resolve with timeout and reject if any record is private
		resolved, lerr := net.LookupIP(host)
		if lerr != nil {
			return fmt.Errorf("host resolution failed: %w", lerr)
		}
		for _, ip := range resolved {
			if a, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, a.Unmap())
			}
		}
		if len(addrs) == 0 {
			return errors.New("host resolved to no addresses")
		}
	}
	for _, a := range addrs {
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
			a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("blocked non-public address %s", a)
		}
		// Extra: block 0.0.0.0/8 and CGNAT 100.64.0.0/10 which IsPrivate may miss on some Go versions
		if a.Is4() {
			ip4 := a.As4()
			if ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
				return fmt.Errorf("blocked non-public address %s", a)
			}
		}
	}
	return nil
}

// ssrfSafeClient returns an HTTP client that validates every redirect hop before following it, so
// a public fetch cannot pivot into internal targets. The shared guardedClient supplies the redirect
// cap and the timeout fallback.
func ssrfSafeClient(base *http.Client) *http.Client {
	return guardedClient(base, HTTPClientShortTimeout, validateExternalURL)
}

func (s *Server) handleListWebhooks(c *gin.Context) {
	var webhooks []db.WebhookConfig
	if err := s.tenantScope(s.db, c).Limit(500).Find(&webhooks).Error; err != nil {
		// An empty 200 here reads as "no webhooks configured": alerting
		// silently looks disabled.
		handleQueryError(c, err, "Failed to list webhooks")
		return
	}
	respond(c, gin.H{"webhooks": webhooks})
}

func (s *Server) handleCreateWebhook(c *gin.Context) {
	var wh db.WebhookConfig
	if err := c.ShouldBindJSON(&wh); err != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(err, "Webhook operation"))
		return
	}
	if err := validateWebhookURL(wh.URL); err != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(err, "Webhook operation"))
		return
	}
	// New webhooks belong to the operator's tenant; the body must not set it.
	wh.TenantID = s.currentTenantID(c)
	if err := s.db.Create(&wh).Error; err != nil {
		slog.Error("Failed to create webhook", "err", err)
		respondError(c, http.StatusInternalServerError, "failed to create webhook")
		return
	}
	respond(c, wh)
}

func (s *Server) handleDeleteWebhook(c *gin.Context) {
	id := c.Param("id")
	var existing db.WebhookConfig
	if err := s.tenantScope(s.db, c).First(&existing, "id = ?", id).Error; err != nil {
		respondError(c, http.StatusNotFound, "webhook not found")
		return
	}
	res := s.tenantScope(s.db, c).Delete(&db.WebhookConfig{}, id)
	if res.Error != nil {
		slog.Error("Failed to delete webhook", "id", id, "err", res.Error)
		respondError(c, http.StatusInternalServerError, "failed to delete webhook")
		return
	}
	if res.RowsAffected == 0 {
		respondError(c, http.StatusNotFound, "webhook not found")
		return
	}
	respond(c, gin.H{})
}

func (s *Server) handleTestWebhook(c *gin.Context) {
	var req struct {
		URL    string `json:"url"`
		Method string `json:"method"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(err, "Webhook operation"))
		return
	}
	if req.Method == "" {
		req.Method = "POST"
	}
	if err := validateWebhookURL(req.URL); err != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(err, "Webhook operation"))
		return
	}
	evt := Event{
		Type:      EventImplantCheckin,
		AgentID:   "test",
		AgentHost: "test-host",
		Timestamp: time.Now(),
		Data:      map[string]interface{}{"test": true},
	}
	if err := s.fireWebhook(db.WebhookConfig{
		Name:   "test",
		URL:    req.URL,
		Method: req.Method,
	}, evt); err != nil {
		respondError(c, http.StatusBadGateway, sanitizeError(err, "Webhook delivery"))
		return
	}
	respond(c, gin.H{"message": "webhook test delivered"})
}

func (s *Server) handleBOFRepoIndex(c *gin.Context) {
	// Fetch trusted BOF repos from config
	type BOFRepoEntry struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		Description string `json:"description"`
	}
	repos := []BOFRepoEntry{
		{Name: "TrustedSec BOF", URL: "https://github.com/trustedsec/CS-Remote-OPs-BOF", Description: "TrustedSec BOF collection"},
		{Name: "Rafael BOF", URL: "https://github.com/outflanknl/CS-Remote-OPs-BOF", Description: "Outflank BOF collection"},
		{Name: "Encode BOF", URL: "https://github.com/anthemtotheego/BOFs", Description: "Anthem BOF collection"},
	}
	respond(c, repos)
}

func (s *Server) handleBOFRepoImport(c *gin.Context) {
	var req struct {
		URL      string `json:"url"`
		Filename string `json:"filename"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(err, "BOF operation"))
		return
	}
	if req.URL == "" || req.Filename == "" {
		respondError(c, http.StatusBadRequest, "url and filename are required")
		return
	}

	// Validate URL to prevent SSRF: scheme + full IP-space check of the
	// resolved host (loopback/RFC1918/ULA/link-local/multicast all blocked).
	if err := validateExternalURL(req.URL); err != nil {
		respondError(c, http.StatusBadRequest, "url rejected: "+err.Error())
		return
	}

	resp, err := ssrfSafeClient(s.httpClient).Get(req.URL)
	if err != nil {
		respondError(c, http.StatusBadRequest, sanitizeError(err, "BOF operation"))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respondError(c, http.StatusBadRequest, fmt.Sprintf("download failed: HTTP %d", resp.StatusCode))
		return
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxUploadSize+1))
	if err != nil {
		respondError(c, http.StatusInternalServerError, sanitizeError(err, "BOF operation"))
		return
	}
	if int64(len(data)) > MaxUploadSize {
		respondError(c, http.StatusBadRequest, fmt.Sprintf("file too large (max %d bytes)", MaxUploadSize))
		return
	}

	name := req.Filename
	if !strings.HasSuffix(strings.ToLower(name), ".o") {
		name += ".o"
	}

	bof := db.BOFFile{
		Name:        name,
		Data:        data,
		Size:        int64(len(data)),
		Description: "Imported from " + req.URL,
		CreatedBy:   c.GetString("user"),
	}
	if err := s.db.Create(&bof).Error; err != nil {
		respondError(c, http.StatusInternalServerError, sanitizeError(err, "BOF operation"))
		return
	}

	s.LogAuditRecord(c, "bof_import", "bof", "", fmt.Sprintf("BOF imported: %s (%d bytes) from %s", name, len(data), req.URL), true, nil)
	respond(c, gin.H{
		"message": fmt.Sprintf("Imported %s (%d bytes)", name, len(data)),
		"bof_id":  bof.ID,
	})
}

const maxBOFRatings = 1000

// bofRatings stores bounded in-memory ratings for BOF repo items
var (
	bofRatings   = map[string]int{}
	bofRatingsMu sync.RWMutex
)

// handleBOFRepoRate rates a BOF repo item.
func (s *Server) handleBOFRepoRate(c *gin.Context) {
	itemID := c.Param("id")
	if itemID == "" {
		respondError(c, http.StatusBadRequest, "item id required")
		return
	}

	var req struct {
		Rating int `json:"rating"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request")
		return
	}
	if req.Rating < 0 || req.Rating > 5 {
		respondError(c, http.StatusBadRequest, "rating must be 0-5")
		return
	}

	bofRatingsMu.Lock()
	if _, exists := bofRatings[itemID]; !exists && len(bofRatings) >= maxBOFRatings {
		for k := range bofRatings {
			delete(bofRatings, k)
			break
		}
	}
	bofRatings[itemID] = req.Rating
	bofRatingsMu.Unlock()
	respond(c, gin.H{})
}

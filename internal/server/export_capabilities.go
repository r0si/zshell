package server

import (
	"github.com/gin-gonic/gin"
)

// Export capabilities: the download surface described in a form a client can read.
//
// Both exports grew parameters over a series of rounds - time bounds, engagement, format, column selection - and the
// only way to discover them was the OpenAPI document or the source. A UI that wants to build the download form, or a
// script that wants to validate its own arguments, can ask instead.
//
// The values are DERIVED from the code that enforces them (`ExportTaskLimit`, `exportFields`, the audit byte cap)
// rather than written out here, and a test pins that: a capabilities document that drifts from the behaviour is
// worse than none, because it is trusted.
//
// GET /api/exports/capabilities

// exportCapabilities is one endpoint described.
type exportCapabilities struct {
	Path       string   `json:"path"`
	Formats    []string `json:"formats"`
	Parameters []string `json:"parameters"`
	// MaxRows is the row cap the handler enforces (0 = unbounded).
	MaxRows int `json:"max_rows,omitempty"`
	// MaxBytes is the byte cap a buffered export enforces (0 = none).
	MaxBytes int64 `json:"max_bytes,omitempty"`
	// Fields are the selectable columns, when the endpoint supports projection.
	Fields []string `json:"fields,omitempty"`
	// Presets maps a preset name to the columns it expands to (empty slice = all).
	Presets map[string][]string `json:"presets,omitempty"`
	// Headers are the response headers that carry meaning beyond the body.
	Headers []string `json:"headers,omitempty"`
	// SupportsRanges reports whether the response honours a Range header.
	SupportsRanges bool `json:"supports_ranges,omitempty"`
	// Notes carry the constraints a client cannot infer, such as why projection is absent.
	Notes []string `json:"notes,omitempty"`
}

// handleExportCapabilities answers what the download endpoints accept.
func (s *Server) handleExportCapabilities(c *gin.Context) {
	taskFields := make([]string, 0, len(exportFields))
	for _, field := range exportFields {
		taskFields = append(taskFields, field.name)
	}

	respond(c, gin.H{
		"task_export": exportCapabilities{
			Path:       "/tasks/export",
			Formats:    []string{"json"},
			Parameters: []string{"limit", "since", "until", "engagement", "format", "fields"},
			MaxRows:    ExportTaskLimit,
			Fields:     taskFields,
			Presets: map[string][]string{
				"minimal": exportMinimalFields,
				"default": nil,
				"full":    nil,
			},
			Headers: []string{"ETag", "Content-Disposition", "X-Task-Export-Truncated"},
			Notes: []string{
				"the export answers JSON only; the CSV rendering was removed, so there is one document shape to keep correct",
				"a preset must be the whole fields value; mixing one with column names is a 400",
			},
		},
		"audit_export": exportCapabilities{
			Path:       "/audit/export",
			Formats:    []string{"ndjson", "json"},
			Parameters: []string{"limit", "since_id", "since", "until", "user", "action", "match", "result", "agent_id", "format"},
			MaxRows:    200000,
			MaxBytes:   int64(auditExportMaxBytes),
			Headers: []string{
				"ETag", "Content-Disposition", "X-Audit-Export-Rows", "X-Audit-Export-Filtered",
				"X-Audit-Export-Truncated", "Warning",
			},
			Notes: []string{
				"no column projection: offline verification needs every field the entry hash covers, so a projected export would look verifiable while being unverifiable",
				"any time, user, action or agent filter makes the rows a selection rather than a contiguous chain; the response says so in X-Audit-Export-Filtered and a Warning header",
			},
		},
		"task_output_download": exportCapabilities{
			Path:           "/tasks/:taskId/output",
			Formats:        []string{"text/plain"},
			Parameters:     []string{"taskId"},
			Headers:        []string{"X-Task-Status", "X-Task-Final", "Accept-Ranges", "Content-Range"},
			SupportsRanges: true,
			Notes: []string{
				"a failed task still downloads, with the error appended to the output",
				"nothing to download is a 404 rather than a zero-byte file",
			},
		},
		// The diagnostics surface: endpoints that answer "what would happen" and execute nothing. They were added over
		// several rounds and were only discoverable by reading the spec, which is the same problem the export half of
		// this document exists to solve.
		"diagnostics": []gin.H{
			{
				"path":         "/api/notification-routes/preview",
				"method":       "POST",
				"answers":      "would this notification reach anyone, and which route rejects it",
				"body":         []string{"title", "severity"},
				"side_effects": false,
				"notes":        []string{"persists and delivers nothing; only successful previews are audited"},
			},
			{
				"path":         "/api/stats/tasks/failures",
				"method":       "GET",
				"answers":      "why tasks failed, grouped by reason, type or agent",
				"body":         []string{},
				"side_effects": false,
				"notes": []string{
					"reason codes are first-match and unmatched errors are collected as 'other' with an example",
					"a 5000-row sample reports truncated: true rather than implying a complete picture",
				},
			},
			{
				"path":         "/api/stats/failures/signatures",
				"method":       "GET",
				"answers":      "what SHAPE of failure dominates, across tasks and notifications",
				"body":         []string{},
				"side_effects": false,
				"notes": []string{
					"one row per normalised shape (paths, ids and digits collapsed), so four 401s read as one problem",
					"task signatures come from the window; notification signatures come from counters since process start",
				},
			}, {
				// The one entry in this list that DOES something outside: it sends a real message. A client that offers a
				// "run all diagnostics" button must not include it, which is why `side_effects` is stated on every entry
				// rather than implied by the absence of a note.
				"path":         "/api/notification-routes/:id/test",
				"method":       "POST",
				"answers":      "does this route actually deliver, right now",
				"body":         []string{},
				"side_effects": true,
				"notes": []string{
					"DELIVERS A REAL MESSAGE to the configured target; not a dry run",
					"rate-limited per route (10s, Retry-After on 429); a disabled route is 409",
					"the reason for a failure is in the response, not only the status",
				},
			},
			// The read-only questions added after this section was written. Same list, because a second list of "answers something and
			// changes nothing" is exactly how one of them goes stale while the other stays right.
			{
				"path":         "/api/generate/toolchain",
				"method":       "GET",
				"answers":      "can this server build a payload at all - go, the cache and the agent tree, checked as the server's own user",
				"side_effects": false,
				"notes":        []string{"a shell where go works proves nothing about the service account, which is why this runs in-process"},
			},
			{
				"path":         "/api/stats/builds/failures",
				"method":       "GET",
				"answers":      "why builds failed, grouped by cause - an environment problem or a code problem",
				"side_effects": false,
				"notes":        []string{"classified with the same helper that produces error_hint for one build, so the two cannot disagree"},
			},
		},
		// The clearing endpoints are deliberately NOT in the list above: every diagnostic answers a question, while these
		// change what the report will say next. Keeping them apart means a client can offer "run all diagnostics" and a
		// separate, deliberate "clear the counters" action.
		"maintenance": []gin.H{
			{
				"path":    "/api/notification-routes/stats/reset",
				"method":  "POST",
				"clears":  "notification delivery counters",
				"audited": "notification_stats_reset",
				"params":  []string{"id (optional)"},
			},
			{
				"path":    "/api/automation/action-stats/reset",
				"method":  "POST",
				"clears":  "automation rule action counters",
				"audited": "automation_action_stats_reset",
			},
			{
				// Not a counter reset, but the same thing from a client's point of view: it changes what the reports will say
				// next. Listed here rather than under diagnostics because it dispatches work.
				"path":    "/tasks/rerun-by-signature",
				"method":  "POST",
				"clears":  "re-dispatches the failed tasks that share one failure shape (bounded to 100)",
				"audited": "tasks_rerun_by_signature",
				"params":  []string{"signature (required)", "since", "limit"},
			},
		}, "diagnostic_rate_limit": gin.H{
			"requests":       diagnosticRateLimitRequests,
			"window_seconds": int(diagnosticRateLimitWindow.Seconds()),
			"scope":          "per client IP, on the diagnostics endpoints only",
			"notes": []string{
				"the diagnostics family is throttled separately from the write endpoints it shares a permission with",
				"a 429 carries Retry-After",
			},
		},
		// A filtered export looks exactly like an unfiltered one, so both downloads name the filters that shaped them. Published
		// here because a client should not have to reverse-engineer a header name from a changelog.
		"exposure": gin.H{
			"task_export_scope_header":  taskExportScopeHeader,
			"export_scope_header":       exportScopeHeader,
			"audit_export_scope_header": auditExportScopeHeader,
			"export_scope_note": "X-Export-Scope is set alongside every specific scope header, including the failure-shape and " +
				"duration downloads, because those are not task exports; both names always carry the same value",
			"scope_format": "name=value;name=value (sorted by name), or \"all\" when nothing was filtered - " +
				"so a file carries its own scope and a filtered sample cannot be read as the whole picture",
			"task_export_truncated_header":  "X-Task-Export-Truncated",
			"audit_export_truncated_header": "X-Audit-Export-Truncated",
			"audit_export_filtered_header":  "X-Audit-Export-Filtered",
		},
		// Four different objects here are called a "signature". Each response that reports one says which, and the strings are
		// published so a client can compare against them instead of matching on prose it copied from a release note.
		"signature_kinds": gin.H{
			"audit":   auditSignatureKind,
			"failure": failureSignatureKind,
			"note": "keyed audit rows are signed; legacy audit rows are an unkeyed hash and the failure shape is " +
				"not cryptographic at all, so neither should be described as authenticated",
		},
		"limits": gin.H{
			"task_export_rows":   ExportTaskLimit,
			"audit_export_rows":  200000,
			"audit_export_bytes": int64(auditExportMaxBytes),
			"stats_sample_rows":  taskDurationSampleLimit,
		},
	})
}

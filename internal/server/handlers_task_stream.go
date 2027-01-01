package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

// Task stream constants. The stream is a watch, not a queue: one operator follows
// one task, so a one-second poll of a single row is cheaper and far simpler than
// wiring a second fan-out path next to the console WebSocket.
var (
	taskStreamInterval = time.Second
	// taskStreamMaxWatch bounds one request. A client that wants longer reopens;
	// an abandoned connection is caught by the request context first.
	taskStreamMaxWatch = 10 * time.Minute
)

// taskStreamPayload is the subset a watcher needs: enough to render progress and the
// terminal result, with the same field names as GET /tasks/:taskId so a client parses
// both responses with one shape.
func taskStreamPayload(task db.Task) gin.H {
	payload := gin.H{
		"id":     task.ID,
		"status": task.Status,
		"type":   task.Type,
		"error":  task.Error,
		"result": task.Result,
		"agent":  task.AgentID,
	}
	if !task.UpdatedAt.IsZero() {
		payload["updated"] = task.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	if task.RetryCount > 0 {
		payload["retry_count"] = task.RetryCount
	}
	if task.Status == "failed" && strings.TrimSpace(task.Error) != "" {
		payload["failure_reason"] = classifyFailure(task.Error)
	}
	return payload
}

// taskStreamTerminal reports whether no further change can arrive for this task.
func taskStreamTerminal(status string) bool {
	switch status {
	case "completed", "failed", "blocked", "rejected", "cancelled", "expired":
		return true
	}
	return false
}

// handleTaskStream streams one task's state as Server-Sent Events.
//
// The automation contract used to be "poll GET /tasks/{id} until it stops changing",
// which every script re-implements with its own interval and its own idea of when to
// give up. Sliver's gRPC stream is the reason its tooling composes; this is the same
// idea expressed as SSE, which needs no client library and dies with the connection.
//
// Frames: `event: task` with the payload above, sent on every change (the first frame
// is immediate, so a client does not wait a full interval for the initial state), then
// one `event: end` frame carrying the terminal status before the stream closes.
func (s *Server) handleTaskStream(c *gin.Context) {
	taskID, err := strconv.ParseUint(c.Param("taskId"), 10, 64)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid task id")
		return
	}

	// Same visibility rules as GET /tasks/:taskId: tenant scope first, then the
	// legacy tenant-0 fallback gated on agent visibility.
	load := func() (db.Task, bool) {
		var task db.Task
		if err := s.tenantScope(s.db.Preload("Agent"), c).First(&task, taskID).Error; err == nil {
			return task, true
		}
		var fallback db.Task
		if err := s.db.Preload("Agent").First(&fallback, taskID).Error; err != nil {
			return db.Task{}, false
		}
		if !s.agentVisible(c, fallback.AgentID) {
			return db.Task{}, false
		}
		return fallback, true
	}

	task, ok := load()
	if !ok {
		respondError(c, http.StatusNotFound, "task not found")
		return
	}
	if !canReadTaskDetails(c, task.Type) {
		respondError(c, http.StatusForbidden, "tasks.read required")
		return
	}

	// Clear http.Server.WriteTimeout so long-running SSE task watches are not
	// severed at 60s before taskStreamMaxWatch (10m) elapses.
	clearHTTPWriteDeadline(c.Writer)

	// SSE headers: no caching, no proxy buffering, and an explicit event-stream type
	// so a browser or EventSource client works without special handling.
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		respondError(c, http.StatusInternalServerError, "streaming is not supported by this connection")
		return
	}

	emit := func(event string, payload gin.H) bool {
		body, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", event, body); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	sent := ""
	send := func(task db.Task) bool {
		payload := taskStreamPayload(task)
		encoded, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if string(encoded) == sent {
			return true
		}
		sent = string(encoded)
		return emit("task", payload)
	}

	if !send(task) {
		return
	}
	if taskStreamTerminal(task.Status) {
		emit("end", gin.H{"id": task.ID, "status": task.Status})
		return
	}

	ticker := time.NewTicker(taskStreamInterval)
	defer ticker.Stop()
	deadline := time.NewTimer(taskStreamMaxWatch)
	defer deadline.Stop()
	for {
		select {
		case <-c.Request.Context().Done():
			return
		case <-deadline.C:
			emit("end", gin.H{"id": task.ID, "status": task.Status, "reason": "watch window elapsed"})
			return
		case <-ticker.C:
			current, found := load()
			if !found {
				// Deleted mid-watch: close rather than stream an empty shape.
				emit("end", gin.H{"id": taskID, "status": "gone"})
				return
			}
			if !send(current) {
				return
			}
			if taskStreamTerminal(current.Status) {
				emit("end", gin.H{"id": current.ID, "status": current.Status})
				return
			}
		}
	}
}

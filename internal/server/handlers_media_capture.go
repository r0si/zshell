package server

// Camera and microphone capture endpoints for the optional "collection" module:
//
//   POST /agents/:id/media_devices   enumerate cameras and microphones
//   POST /agents/:id/webcam          capture one still JPEG (device_index)
//   POST /agents/:id/mic             record a bounded WAV (device_index,duration)
//
// Validation happens before issueAgentTask so malformed requests leave no task
// row. The existing p2Body/p2Int/p2Str helpers accept both JSON and form bodies
// and reject non-integer values instead of silently clamping them.

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/pkg/protocol"
)

const (
	mediaMaxDeviceIndex     = 15
	mediaMaxCaptureDuration = 60
	mediaDefaultCaptureDur  = 5
	mediaMaxDeviceNameBytes = 256
)

// mediaCaptureDevice validates the optional device selector shared by webcam
// and mic. It returns the validated index (nil means "agent default"), the
// cleaned device-name hint, and ok=false when the request is malformed.
func mediaCaptureDevice(body map[string]any) (*int, string, bool) {
	index, present, err := p2Int(body, "device_index", 0, mediaMaxDeviceIndex)
	if err != nil {
		return nil, "", false
	}
	var name string
	if raw, exists := body["device"]; exists {
		typed, ok := raw.(string)
		if !ok {
			return nil, "", false
		}
		name = strings.TrimSpace(typed)
		if len(name) > mediaMaxDeviceNameBytes || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00\r\n") {
			return nil, "", false
		}
	}
	if present {
		return &index, name, true
	}
	return nil, name, true
}

// jsonMediaCaptureCommand encodes the structured command the agent parses.
// Empty fields are omitted, so the all-defaults request becomes "{}".
func jsonMediaCaptureCommand(index *int, device string, duration int) string {
	payload := struct {
		DeviceIndex *int   `json:"device_index,omitempty"`
		Device      string `json:"device,omitempty"`
		Duration    int    `json:"duration,omitempty"`
	}{DeviceIndex: index, Device: device, Duration: duration}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

// handleAgentMediaDevices queues media_devices for the target. An optional
// "kind" of all, cameras or microphones is accepted; the agent always returns
// both lists because one ffmpeg probe enumerates both on Windows/macOS.
func (s *Server) handleAgentMediaDevices(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	body := p2Body(c)
	kind := ""
	if raw, exists := body["kind"]; exists {
		typed, ok := raw.(string)
		if !ok {
			respondError(c, http.StatusBadRequest, "kind must be all, cameras or microphones")
			return
		}
		kind = strings.ToLower(strings.TrimSpace(typed))
	}
	if kind != "" && kind != "all" && kind != "cameras" && kind != "microphones" {
		respondError(c, http.StatusBadRequest, "kind must be all, cameras or microphones")
		return
	}
	agentID := c.Param("id")
	if _, ok := s.getAgentOrFail(c, agentID); !ok {
		return
	}
	s.p2Dispatch(c, agentID, TaskSpec{Type: protocol.TaskTypeMediaDevices})
}

// handleAgentWebcam queues one still-frame capture. device_index is the
// position in the list returned by POST /agents/:id/media_devices. A "device"
// hint is accepted for direct/legacy callers and passed verbatim as one argv
// element (never through a shell).
func (s *Server) handleAgentWebcam(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	index, device, ok := mediaCaptureDevice(p2Body(c))
	if !ok {
		respondError(c, http.StatusBadRequest, "device_index must be an integer between 0 and 15; device must be a string up to 256 bytes without control characters")
		return
	}
	agentID := c.Param("id")
	if _, ok := s.getAgentOrFail(c, agentID); !ok {
		return
	}
	s.p2Dispatch(c, agentID, TaskSpec{Type: protocol.TaskTypeWebcam, Command: jsonMediaCaptureCommand(index, device, 0)})
}

// handleAgentMic queues a timed microphone recording as PCM WAV. duration is
// 1..60 seconds (default 5); the agent enforces the same bound and caps the
// output at 4 MiB.
func (s *Server) handleAgentMic(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	body := p2Body(c)
	duration, present, err := p2Int(body, "duration", 1, mediaMaxCaptureDuration)
	if err != nil {
		respondError(c, http.StatusBadRequest, "duration must be an integer between 1 and 60 seconds")
		return
	}
	if !present {
		duration = mediaDefaultCaptureDur
	}
	index, device, ok := mediaCaptureDevice(body)
	if !ok {
		respondError(c, http.StatusBadRequest, "device_index must be an integer between 0 and 15; device must be a string up to 256 bytes without control characters")
		return
	}
	agentID := c.Param("id")
	if _, ok := s.getAgentOrFail(c, agentID); !ok {
		return
	}
	s.p2Dispatch(c, agentID, TaskSpec{Type: protocol.TaskTypeMic, Command: jsonMediaCaptureCommand(index, device, duration)})
}

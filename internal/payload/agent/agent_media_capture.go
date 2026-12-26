//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Camera and microphone capture helpers for the optional "collection" module.
// Everything here is self-contained so the collection module still compiles
// when the separate "webrtc" and "screen" modules are excluded.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	mediaMaxDeviceIndex       = 15
	mediaMaxDurationSeconds   = 60
	mediaDefaultDuration      = 5
	mediaMaxOutputBytes       = 4 << 20
	mediaDefaultAudioRate     = 16000
	mediaDeviceListTimeout    = 10 * time.Second
	mediaCameraCaptureTimeout = 25 * time.Second
)

// mediaDeviceInfo is one selectable capture source. Index is the value the
// capture endpoint expects in device_index; Name is shown to the operator.
type mediaDeviceInfo struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
}

// mediaDeviceList is the plain JSON result of the media_devices task.
type mediaDeviceList struct {
	Cameras     []mediaDeviceInfo `json:"cameras"`
	Microphones []mediaDeviceInfo `json:"microphones"`
}

// mediaCaptureRequest is the structured task command produced by the media
// endpoints. A legacy plain command string is still accepted separately.
type mediaCaptureRequest struct {
	DeviceIndex *int   `json:"device_index,omitempty"`
	Device      string `json:"device,omitempty"`
	Duration    int    `json:"duration,omitempty"`
}

// parseMediaCaptureRequest parses a JSON command strictly, rejecting unknown
// fields and out-of-range selectors before ffmpeg is ever started.
func parseMediaCaptureRequest(command string) (mediaCaptureRequest, bool, error) {
	var req mediaCaptureRequest
	trimmed := strings.TrimSpace(command)
	if !strings.HasPrefix(trimmed, "{") {
		return req, false, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, true, fmt.Errorf("invalid capture options: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return req, true, errors.New("invalid capture options: trailing data after JSON object")
	}
	if req.DeviceIndex != nil && (*req.DeviceIndex < 0 || *req.DeviceIndex > mediaMaxDeviceIndex) {
		return req, true, fmt.Errorf("device_index must be 0-%d", mediaMaxDeviceIndex)
	}
	if len(req.Device) > 256 || strings.ContainsAny(req.Device, "\x00\r\n") {
		return req, true, errors.New("device name is invalid or too long")
	}
	if req.Duration < 0 || req.Duration > mediaMaxDurationSeconds {
		return req, true, fmt.Errorf("duration must be 1-%d seconds", mediaMaxDurationSeconds)
	}
	return req, true, nil
}

// boundedOutput collects at most limit bytes while still reporting every
// write as successful, so noisy child processes cannot pin memory.
type boundedOutput struct {
	buf   []byte
	limit int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := b.limit - len(b.buf); remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		b.buf = append(b.buf, p...)
	}
	return n, nil
}

// findMediaFFmpeg mirrors the capture binary lookup in one place: explicit
// environment override, PATH, then ffmpeg.exe beside the agent on Windows.
func findMediaFFmpeg() string {
	if p := strings.TrimSpace(os.Getenv("FORGEC2_FFMPEG")); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("ffmpeg"); err == nil {
		return p
	}
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("ffmpeg.exe"); err == nil {
			return p
		}
		if exe, err := os.Executable(); err == nil {
			p := filepath.Join(filepath.Dir(exe), "ffmpeg.exe")
			if st, statErr := os.Stat(p); statErr == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

// parseMediaDSHowDevices extracts DirectShow camera and microphone names.
// ffmpeg prints one quoted name per device plus an "@device..." alias line,
// which is ignored.
func parseMediaDSHowDevices(output string) (cameras, microphones []string) {
	seen := map[string]bool{}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimRight(rawLine, "\r\t ")
		kind := ""
		switch {
		case strings.HasSuffix(line, "(video)"):
			kind = "camera"
		case strings.HasSuffix(line, "(audio)"):
			kind = "microphone"
		default:
			continue
		}
		start := strings.Index(line, "\"")
		end := strings.LastIndex(line, "\"")
		if start < 0 || end <= start {
			continue
		}
		name := strings.TrimSpace(line[start+1 : end])
		if name == "" || strings.HasPrefix(name, "@device") {
			continue
		}
		key := kind + "\x00" + name
		if seen[key] {
			continue
		}
		seen[key] = true
		if kind == "camera" {
			cameras = append(cameras, name)
		} else if !isLikelyLoopbackMicrophone(name) {
			microphones = append(microphones, name)
		}
	}
	return cameras, microphones
}

// isLikelyLoopbackMicrophone filters virtual "Stereo Mix" style endpoints out
// of the microphone list; they carry speaker output, not room audio.
func isLikelyLoopbackMicrophone(name string) bool {
	lower := strings.ToLower(name)
	for _, hint := range []string{"stereo mix", "立体声混音", "what u hear", "wave out mix", "virtual-audio-capturer", "virtual audio cable", "vb-audio cable", "blackhole", "loopback"} {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// parseMediaAVFoundationDevices reads the "[N] Name" entries in ffmpeg's
// AVFoundation device listing, keeping video and audio sections separate.
func parseMediaAVFoundationDevices(output string) (cameras, microphones []mediaDeviceInfo) {
	section := ""
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		if strings.Contains(lower, "video devices") {
			section = "video"
			continue
		}
		if strings.Contains(lower, "audio devices") {
			section = "audio"
			continue
		}
		if section == "" {
			continue
		}
		// Strip optional "[AVFoundation ... @ 0x...]" logger prefix if present.
		rest := line
		if strings.HasPrefix(rest, "[") {
			if closeLog := strings.Index(rest, "]"); closeLog > 0 && strings.Contains(strings.ToLower(rest[:closeLog]), "avfoundation") {
				rest = strings.TrimSpace(rest[closeLog+1:])
			}
		}
		if !strings.HasPrefix(rest, "[") {
			continue
		}
		rb := strings.Index(rest, "]")
		if rb <= 1 {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(rest[1:rb]))
		if err != nil || n < 0 {
			continue
		}
		name := strings.TrimSpace(rest[rb+1:])
		if name == "" {
			continue
		}
		info := mediaDeviceInfo{Index: n, Name: name}
		if section == "video" {
			cameras = append(cameras, info)
		} else if !isLikelyLoopbackMicrophone(name) {
			microphones = append(microphones, info)
		}
	}
	sort.Slice(cameras, func(i, j int) bool { return cameras[i].Index < cameras[j].Index })
	sort.Slice(microphones, func(i, j int) bool { return microphones[i].Index < microphones[j].Index })
	return cameras, microphones
}

// indexMediaDevices numbers the enumerated devices 0..15. Index is always the
// position in the list returned to the operator, never a platform-native id.
func indexMediaDevices(names []string) []mediaDeviceInfo {
	limit := len(names)
	if limit > mediaMaxDeviceIndex+1 {
		limit = mediaMaxDeviceIndex + 1
	}
	out := make([]mediaDeviceInfo, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, mediaDeviceInfo{Index: i, Name: names[i]})
	}
	return out
}

func mediaListOutput(ctx context.Context, ffmpeg string, args ...string) string {
	cmd := exec.CommandContext(ctx, ffmpeg, args...)
	out := &boundedOutput{limit: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = out
	_ = cmd.Run()
	return string(out.buf)
}

// listMediaDevicesFor runs ffmpeg's device discovery (or reads the Linux video
// nodes). Linux audio exposes the ALSA/Pulse/PipeWire "default" PCM because
// enumerating sound-server sources is not portable across those stacks.
func listMediaDevicesFor(goos, ffmpeg string) (cameras, microphones []mediaDeviceInfo, err error) {
	if goos == "linux" {
		paths, globErr := filepath.Glob("/dev/video*")
		if globErr != nil {
			return []mediaDeviceInfo{}, []mediaDeviceInfo{}, fmt.Errorf("list video devices: %v", globErr)
		}
		sort.Strings(paths)
		return indexMediaDevices(paths), []mediaDeviceInfo{{Index: 0, Name: "default"}}, nil
	}
	if ffmpeg == "" {
		return []mediaDeviceInfo{}, []mediaDeviceInfo{}, errors.New("ffmpeg not found on PATH, beside the agent, or FORGEC2_FFMPEG")
	}
	ctx, cancel := context.WithTimeout(context.Background(), mediaDeviceListTimeout)
	defer cancel()
	switch goos {
	case "windows":
		out := mediaListOutput(ctx, ffmpeg, "-hide_banner", "-list_devices", "true", "-f", "dshow", "-i", "dummy")
		cams, mics := parseMediaDSHowDevices(out)
		return indexMediaDevices(cams), indexMediaDevices(mics), nil
	case "darwin":
		out := mediaListOutput(ctx, ffmpeg, "-hide_banner", "-f", "avfoundation", "-list_devices", "true", "-i", "")
		cams, mics := parseMediaAVFoundationDevices(out)
		if len(cams) == 0 && len(mics) == 0 && ctx.Err() != nil {
			return []mediaDeviceInfo{}, []mediaDeviceInfo{}, fmt.Errorf("ffmpeg device listing timed out: %v", ctx.Err())
		}
		return cams, mics, nil
	default:
		return []mediaDeviceInfo{}, []mediaDeviceInfo{}, fmt.Errorf("unsupported platform %s", goos)
	}
}

func enumerateMediaDevices() (mediaDeviceList, error) {
	cams, mics, err := listMediaDevicesFor(runtime.GOOS, findMediaFFmpeg())
	if err != nil {
		return mediaDeviceList{Cameras: []mediaDeviceInfo{}, Microphones: []mediaDeviceInfo{}}, err
	}
	if cams == nil {
		cams = []mediaDeviceInfo{}
	}
	if mics == nil {
		mics = []mediaDeviceInfo{}
	}
	return mediaDeviceList{Cameras: cams, Microphones: mics}, nil
}

func selectIndexedMediaDevice(devices []mediaDeviceInfo, index int, kind string) (mediaDeviceInfo, error) {
	if len(devices) == 0 {
		return mediaDeviceInfo{}, fmt.Errorf("no %s device found", kind)
	}
	if index < 0 || index >= len(devices) {
		return mediaDeviceInfo{}, fmt.Errorf("%s device %d is not available (%d device(s) found)", kind, index, len(devices))
	}
	return devices[index], nil
}

// mediaDeviceSelector converts an enumerated device to the selector ffmpeg
// expects: the display name for DirectShow/ALSA, or the native numerical
// index for AVFoundation.
func mediaDeviceSelector(goos string, d mediaDeviceInfo) string {
	if goos == "darwin" {
		return strconv.Itoa(d.Index)
	}
	return d.Name
}

// resolveMediaDeviceFor converts a structured request (or legacy plain hint)
// into one concrete ffmpeg input selector. device_index is the position in the
// enumerated list returned to the console.
func resolveMediaDeviceFor(goos, ffmpeg, kind string, req mediaCaptureRequest) (string, error) {
	if hint := strings.TrimSpace(req.Device); hint != "" {
		return hint, nil
	}
	cams, mics, err := listMediaDevicesFor(goos, ffmpeg)
	if err != nil {
		return "", err
	}
	var devices []mediaDeviceInfo
	if kind == "camera" {
		if goos == "linux" && len(cams) == 0 {
			return "", errors.New("no camera device found (looked for /dev/video*)")
		}
		devices = cams
	} else {
		devices = mics
	}
	if req.DeviceIndex == nil {
		if len(devices) == 0 {
			return "", fmt.Errorf("no %s device found", kind)
		}
		return mediaDeviceSelector(goos, devices[0]), nil
	}
	selected, err := selectIndexedMediaDevice(devices, *req.DeviceIndex, kind)
	if err != nil {
		return "", err
	}
	return mediaDeviceSelector(goos, selected), nil
}

func resolveMediaDevice(kind string, req mediaCaptureRequest) (string, error) {
	return resolveMediaDeviceFor(runtime.GOOS, findMediaFFmpeg(), kind, req)
}

// buildMediaFFmpegArgs builds camera still-frame or bounded microphone WAV
// capture arguments. No shell is involved; the device name is one argument.
func buildMediaFFmpegArgs(kind, goos, device, output string, duration int) ([]string, error) {
	device = strings.TrimSpace(device)
	if device == "" {
		return nil, errors.New("empty capture device")
	}
	if output == "" {
		return nil, errors.New("empty output path")
	}
	args := []string{"-hide_banner", "-loglevel", "error", "-nostdin"}
	switch kind {
	case "camera":
		switch goos {
		case "windows":
			args = append(args, "-f", "dshow", "-i", "video="+device)
		case "linux":
			args = append(args, "-f", "v4l2", "-i", device)
		case "darwin":
			selector := device
			if !strings.Contains(selector, ":") {
				selector += ":none"
			}
			args = append(args, "-f", "avfoundation", "-framerate", "30", "-i", selector)
		default:
			return nil, fmt.Errorf("unsupported platform %s", goos)
		}
		args = append(args, "-frames:v", "1", "-an", "-y", output)
		return args, nil
	case "microphone":
		if duration < 1 || duration > mediaMaxDurationSeconds {
			return nil, fmt.Errorf("duration must be 1-%d seconds", mediaMaxDurationSeconds)
		}
		switch goos {
		case "windows":
			args = append(args, "-f", "dshow", "-i", "audio="+device)
		case "linux":
			args = append(args, "-f", "alsa", "-i", device)
		case "darwin":
			selector := device
			if !strings.HasPrefix(selector, ":") {
				selector = ":" + selector
			}
			args = append(args, "-f", "avfoundation", "-i", selector)
		default:
			return nil, fmt.Errorf("unsupported platform %s", goos)
		}
		args = append(args, "-t", strconv.Itoa(duration), "-vn", "-ac", "1",
			"-ar", strconv.Itoa(mediaDefaultAudioRate), "-c:a", "pcm_s16le", "-f", "wav", "-y", output)
		return args, nil
	default:
		return nil, fmt.Errorf("unsupported capture kind %q", kind)
	}
}

func mediaErrorText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1600 {
		cut := 1600
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// runMediaFFmpeg runs one bounded ffmpeg capture and reports its stderr when
// it fails. The context kills a hung device open so a task worker never sticks.
func runMediaFFmpeg(args []string, label string, timeout time.Duration) error {
	ffmpeg := findMediaFFmpeg()
	if ffmpeg == "" {
		return fmt.Errorf("%s: ffmpeg not found on PATH, beside the agent, or FORGEC2_FFMPEG (set FORGEC2_FFMPEG to its full path)", label)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ffmpeg, args...)
	stderr := &boundedOutput{limit: 8 << 10}
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("%s: ffmpeg timed out after %s", label, timeout)
		}
		msg := mediaErrorText(string(stderr.buf))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s: ffmpeg failed: %s", label, msg)
	}
	return nil
}

// readMediaCaptureFile bounds the output before reading it into memory and
// into the task result.
func readMediaCaptureFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, errors.New("capture produced no output (is the selected device attached and not in use?)")
	}
	if st.Size() > mediaMaxOutputBytes {
		return nil, fmt.Errorf("capture output is too large (%d bytes, max %d)", st.Size(), mediaMaxOutputBytes)
	}
	return os.ReadFile(path)
}

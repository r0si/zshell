//go:build linux || windows || darwin
// +build linux windows darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMediaCaptureRequest(t *testing.T) {
	req, structured, err := parseMediaCaptureRequest(`{"device_index":2,"duration":5}`)
	if err != nil || !structured || req.DeviceIndex == nil || *req.DeviceIndex != 2 || req.Duration != 5 {
		t.Fatalf("structured parse: req=%+v structured=%v err=%v", req, structured, err)
	}
	// device_index 0 must survive as an explicit zero.
	req, _, err = parseMediaCaptureRequest(`{"device_index":0}`)
	if err != nil || req.DeviceIndex == nil || *req.DeviceIndex != 0 {
		t.Fatalf("index 0 parse: req=%+v err=%v", req, err)
	}
	if req, structured, err = parseMediaCaptureRequest(`{"device":"OBS Virtual Camera"}`); err != nil || req.Device != "OBS Virtual Camera" {
		t.Fatalf("device hint parse: req=%+v structured=%v err=%v", req, structured, err)
	}
	if req, structured, err = parseMediaCaptureRequest(""); err != nil || structured || req.Device != "" {
		t.Fatalf("empty command: req=%+v structured=%v err=%v", req, structured, err)
	}
	if req, structured, err = parseMediaCaptureRequest("ASUS FHD webcam"); err != nil || structured || req.Device != "" {
		t.Fatalf("plain hint is handled by handleWebcam/Mic, not this parser: req=%+v structured=%v err=%v", req, structured, err)
	}

	for _, bad := range []string{
		`{"device_index":-1}`,
		`{"device_index":16}`,
		`{"device_index":1.5}`,
		`{"device_index":"1"}`,
		`{"device_index":true}`,
		`{"duration":-1}`,
		`{"duration":61}`,
		`{"duration":1.5}`,
		`{"unknown":true}`,
		`{"device":"bad` + "\n" + `name"}`,
		`{"device":"` + strings.Repeat("x", 257) + `"}`,
		`{"device_index":0} trailing`,
		`{"device_index":0}{"device_index":1}`,
		`{not json}`,
	} {
		if _, structured, err := parseMediaCaptureRequest(bad); !structured || err == nil {
			t.Errorf("invalid json %q accepted: structured=%v err=%v", bad, structured, err)
		}
	}
}

func TestParseMicCommand(t *testing.T) {
	cases := []struct {
		command  string
		duration int
		device   string
		index    int
		hasIndex bool
		wantErr  bool
	}{
		{command: `{"device_index":1,"duration":12}`, duration: 12, index: 1, hasIndex: true},
		{command: `{"device_index":0}`, duration: 5, index: 0, hasIndex: true},
		{command: `{}`, duration: 5},
		{command: "", duration: 5},
		{command: "10", duration: 10},
		{command: " 7 ", duration: 7},
		{command: "3 Studio Mic (USB)", duration: 3, device: "Studio Mic (USB)"},
		{command: "Microphone (Realtek(R) Audio)", duration: 5, device: "Microphone (Realtek(R) Audio)"},
		{command: `{"device":"Studio Mic"}`, duration: 5, device: "Studio Mic"},
		{command: "0", wantErr: true},
		{command: "61", wantErr: true},
		{command: "-3", wantErr: true},
		{command: `{"duration":0}`, duration: 5},
		{command: `{"duration":61}`, wantErr: true},
		{command: `{"unknown":1}`, wantErr: true},
		{command: "{bad", wantErr: true},
	}
	for _, tc := range cases {
		req, err := parseMicCommand(tc.command)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseMicCommand(%q) accepted; want error", tc.command)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseMicCommand(%q) err=%v", tc.command, err)
			continue
		}
		if req.Duration != tc.duration || req.Device != tc.device {
			t.Errorf("parseMicCommand(%q) = duration %d device %q; want %d %q", tc.command, req.Duration, req.Device, tc.duration, tc.device)
		}
		if tc.hasIndex {
			if req.DeviceIndex == nil || *req.DeviceIndex != tc.index {
				t.Errorf("parseMicCommand(%q) index=%v; want %d", tc.command, req.DeviceIndex, tc.index)
			}
		} else if req.DeviceIndex != nil {
			t.Errorf("parseMicCommand(%q) unexpected index %d", tc.command, *req.DeviceIndex)
		}
	}
}

func TestParseMediaDSHowDevicesFiltersAndIndexes(t *testing.T) {
	// Real ffmpeg 8.1.1 output shape on Windows: quoted names with a trailing
	// "(video)"/"(audio)" marker, @device_pnp alias lines, a non-ASCII friendly
	// name with symbols, and virtual loopback endpoints to filter out.
	const sample = "[dshow @ 0x1] \"ASUS FHD webcam\" (video)\n" +
		"[dshow @ 0x1]   Alternative name \"@device_pnp_\\\\?\\usb#vid_3277\"\n" +
		"[dshow @ 0x1]   Alternative name \"@device_pnp_\\\\?\\usb#vid_0000\"\n" +
		"[dshow @ 0x1] \"OBS Virtual Camera\" (video)\n" +
		"[dshow @ 0x1] \"麦克风阵列 (适用于数字麦克风的英特尔® 智音技术)\" (audio)\n" +
		"[dshow @ 0x1] \"Microphone (Realtek(R) Audio)\" (audio)\n" +
		"[dshow @ 0x1] \"立体声混音 (Realtek(R) Audio)\" (audio)\n" +
		"[dshow @ 0x1] \"Stereo Mix (Realtek(R) Audio)\" (audio)\n" +
		"[dshow @ 0x1] \"ASUS FHD webcam\" (video)\n" +
		"[dshow @ 0x1] \"q\" (audio) junk\n" +
		"noise line without a marker\n" +
		"\"unterminated (video)\n"
	cams, mics := parseMediaDSHowDevices(sample)
	if len(cams) != 2 || cams[0] != "ASUS FHD webcam" || cams[1] != "OBS Virtual Camera" {
		t.Fatalf("cameras = %#v", cams)
	}
	if len(mics) != 2 || mics[0] != "麦克风阵列 (适用于数字麦克风的英特尔® 智音技术)" || mics[1] != "Microphone (Realtek(R) Audio)" {
		t.Fatalf("microphones = %#v", mics)
	}
	if got := indexMediaDevices(cams); len(got) != 2 || got[0].Index != 0 || got[1].Index != 1 || got[1].Name != "OBS Virtual Camera" {
		t.Fatalf("indexed cameras = %+v", got)
	}
	if names, _ := parseMediaDSHowDevices(""); len(names) != 0 {
		t.Fatalf("empty output parsed as %v", names)
	}
}

func TestIndexMediaDevicesCapsAtSixteen(t *testing.T) {
	names := make([]string, 20)
	for i := range names {
		names[i] = "dev"
	}
	indexed := indexMediaDevices(names)
	if len(indexed) != mediaMaxDeviceIndex+1 || indexed[15].Index != 15 {
		t.Fatalf("indexed count=%d last=%+v", len(indexed), indexed[len(indexed)-1])
	}
}

func TestParseMediaAVFoundationDevices(t *testing.T) {
	const sample = "AVFoundation video devices:\n" +
		"[0] FaceTime HD Camera\n" +
		"[1] OBS Virtual Camera\n" +
		"AVFoundation audio devices:\n" +
		"[0] Built-in Microphone\n" +
		"[2] Studio Mic (USB)\n" +
		"[3] BlackHole Loopback\n" +
		"garbage [4] Before section\n"
	cams, mics := parseMediaAVFoundationDevices(sample)
	if len(cams) != 2 || cams[0].Index != 0 || cams[1].Name != "OBS Virtual Camera" {
		t.Fatalf("avfoundation cameras = %+v", cams)
	}
	if len(mics) != 2 || mics[0].Index != 0 || mics[1].Index != 2 || mics[1].Name != "Studio Mic (USB)" {
		t.Fatalf("avfoundation microphones = %+v", mics)
	}
	// AVFoundation selectors use the native index, not the list position.
	if got := mediaDeviceSelector("darwin", mics[1]); got != "2" {
		t.Fatalf("darwin selector=%q want 2", got)
	}
	if got := mediaDeviceSelector("windows", mediaDeviceInfo{Index: 0, Name: "ASUS FHD webcam"}); got != "ASUS FHD webcam" {
		t.Fatalf("windows selector=%q", got)
	}
}

func TestResolveMediaDeviceFor(t *testing.T) {
	// darwin with no ffmpeg cannot enumerate -> actionable error (not a silent
	// empty selector).
	if _, err := resolveMediaDeviceFor("darwin", "", "camera", mediaCaptureRequest{}); err == nil {
		t.Fatal("expected error when ffmpeg is unavailable for enumeration")
	}
	// Explicit device hints bypass enumeration (legacy compatibility).
	if got, err := resolveMediaDeviceFor("darwin", "", "microphone", mediaCaptureRequest{Device: "2"}); err != nil || got != "2" {
		t.Fatalf("explicit hint: got=%q err=%v", got, err)
	}
	if got, err := resolveMediaDeviceFor("windows", "", "camera", mediaCaptureRequest{Device: " ASUS FHD webcam "}); err != nil || got != "ASUS FHD webcam" {
		t.Fatalf("windows explicit hint: got=%q err=%v", got, err)
	}
}

func TestSelectIndexedMediaDevice(t *testing.T) {
	devices := []mediaDeviceInfo{{Index: 0, Name: "a"}, {Index: 2, Name: "b"}}
	if dev, err := selectIndexedMediaDevice(devices, 1, "camera"); err != nil || dev.Name != "b" {
		t.Fatalf("positional select: dev=%+v err=%v", dev, err)
	}
	if _, err := selectIndexedMediaDevice(devices, 2, "camera"); err == nil {
		t.Fatal("out-of-range list position must be rejected even when a native index equals it")
	}
	if _, err := selectIndexedMediaDevice(nil, 0, "microphone"); err == nil || !strings.Contains(err.Error(), "no microphone device found") {
		t.Fatalf("empty list error=%v", err)
	}
}

func TestBuildMediaFFmpegArgs(t *testing.T) {
	cam, err := buildMediaFFmpegArgs("camera", "windows", "ASUS FHD webcam", `C:\Temp\fc2-webcam.jpg`, 0)
	if err != nil {
		t.Fatalf("windows camera: %v", err)
	}
	joined := strings.Join(cam, "\x00")
	if !strings.Contains(joined, "-f\x00dshow\x00-i\x00video=ASUS FHD webcam") || !containsArgPair(cam, "-frames:v", "1") {
		t.Fatalf("windows camera args = %#v", cam)
	}
	// The device name must be a single argv element, never split on spaces.
	camDeviceArg := false
	for _, a := range cam {
		if a == "video=ASUS FHD webcam" {
			camDeviceArg = true
		}
	}
	if !camDeviceArg {
		t.Fatalf("device argument was split: %#v", cam)
	}
	mic, err := buildMediaFFmpegArgs("microphone", "windows", "麦克风阵列 (适用于数字麦克风的英特尔® 智音技术)", `C:\Temp\fc2-mic.wav`, 7)
	if err != nil {
		t.Fatalf("windows microphone: %v", err)
	}
	if !containsArgPair(mic, "-t", "7") || !containsArgPair(mic, "-ar", "16000") || !containsArgPair(mic, "-ac", "1") ||
		!containsArgPair(mic, "-c:a", "pcm_s16le") || !containsArgPair(mic, "-f", "wav") || !containsArgPair(mic, "-vn", "") {
		t.Fatalf("windows microphone args = %#v", mic)
	}
	micDeviceArg := false
	for _, a := range mic {
		if strings.Contains(a, "麦克风阵列") {
			micDeviceArg = true
			if a != "audio=麦克风阵列 (适用于数字麦克风的英特尔® 智音技术)" {
				t.Fatalf("microphone name mangled: %q", a)
			}
		}
	}
	if !micDeviceArg {
		t.Fatalf("microphone name missing: %#v", mic)
	}

	linuxCam, err := buildMediaFFmpegArgs("camera", "linux", "/dev/video0", "/tmp/cam.jpg", 0)
	if err != nil || !containsArgPair(linuxCam, "-i", "/dev/video0") || !containsArgPair(linuxCam, "-f", "v4l2") {
		t.Fatalf("linux camera args=%#v err=%v", linuxCam, err)
	}
	linuxMic, err := buildMediaFFmpegArgs("microphone", "linux", "default", "/tmp/mic.wav", 60)
	if err != nil || !containsArgPair(linuxMic, "-f", "alsa") || !containsArgPair(linuxMic, "-i", "default") || !containsArgPair(linuxMic, "-t", "60") {
		t.Fatalf("linux microphone args=%#v err=%v", linuxMic, err)
	}
	macCam, err := buildMediaFFmpegArgs("camera", "darwin", "0", "/tmp/cam.jpg", 0)
	if err != nil || !containsArgPair(macCam, "-i", "0:none") {
		t.Fatalf("darwin camera args=%#v err=%v", macCam, err)
	}
	macMic, err := buildMediaFFmpegArgs("microphone", "darwin", "2", "/tmp/mic.wav", 3)
	if err != nil || !containsArgPair(macMic, "-i", ":2") {
		t.Fatalf("darwin microphone args=%#v err=%v", macMic, err)
	}

	for _, bad := range []struct {
		kind, device, out string
		duration          int
	}{
		{"camera", "", "out.jpg", 0},
		{"camera", "cam", "", 0},
		{"microphone", "mic", "out.wav", 0},
		{"microphone", "mic", "out.wav", 61},
		{"microphone", "mic", "out.wav", -1},
		{"web", "x", "out", 0},
		{"camera", "cam", "out.jpg", 0},
	} {
		if bad.kind == "camera" && bad.device == "cam" && bad.out == "out.jpg" {
			continue // valid control row
		}
		if _, err := buildMediaFFmpegArgs(bad.kind, "windows", bad.device, bad.out, bad.duration); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
	if _, err := buildMediaFFmpegArgs("camera", "plan9", "cam", "out.jpg", 0); err == nil {
		t.Error("unsupported OS must be rejected")
	}
}

func TestRunMediaFFmpegReportsMissingBinary(t *testing.T) {
	// An explicit override pointing at a nonexistent file is ignored and PATH
	// is searched; PATH is cleared for this subprocess environment so the
	// assertion is deterministic even when the host has ffmpeg installed.
	t.Setenv("FORGEC2_FFMPEG", filepath.Join(t.TempDir(), "missing-ffmpeg"))
	t.Setenv("PATH", "")
	if got := findMediaFFmpeg(); got != "" {
		t.Skipf("ffmpeg binary found outside PATH (beside the test binary): %q", got)
	}
	err := runMediaFFmpeg([]string{"-version"}, "webcam", mediaCameraCaptureTimeout)
	if err == nil || !strings.Contains(err.Error(), "ffmpeg not found") {
		t.Fatalf("missing-ffmpeg error=%v", err)
	}
}

func TestReadMediaCaptureFileBoundsOutput(t *testing.T) {
	dir := t.TempDir()
	if _, err := readMediaCaptureFile(filepath.Join(dir, "missing.jpg")); err == nil {
		t.Fatal("missing file must fail")
	}
	empty := filepath.Join(dir, "empty.wav")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMediaCaptureFile(empty); err == nil {
		t.Fatal("empty capture output must fail")
	}
	small := filepath.Join(dir, "ok.jpg")
	payload := []byte("\xff\xd8\xff\xe0test")
	if err := os.WriteFile(small, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readMediaCaptureFile(small); err != nil || string(got) != string(payload) {
		t.Fatalf("small output: got=%q err=%v", got, err)
	}
	large := filepath.Join(dir, "large.wav")
	if err := os.WriteFile(large, make([]byte, mediaMaxOutputBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMediaCaptureFile(large); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized output error=%v", err)
	}
}

func TestHandleMediaDevicesReturnsJSONAndTaskType(t *testing.T) {
	// Enumerating the real machine is environment-dependent; the result must
	// always be plain JSON (never base64) with non-nil arrays so the console
	// can parse an empty host, and the task type must be echoed even on error.
	task := Task{Type: "media_devices"}
	res := &TaskResult{}
	handleMediaDevices(task, res)
	if res.Encoding != "" {
		t.Fatalf("media_devices must not set an encoding, got %q", res.Encoding)
	}
	if res.Error == "" {
		if res.Type != "media_devices" {
			t.Fatalf("result type=%q", res.Type)
		}
		var list mediaDeviceList
		if err := json.Unmarshal([]byte(res.Output), &list); err != nil {
			t.Fatalf("media_devices output is not JSON: %v (%q)", err, res.Output)
		}
		if list.Cameras == nil || list.Microphones == nil {
			t.Fatalf("nil lists in media_devices output: %s", res.Output)
		}
	} else if !strings.Contains(res.Error, "ffmpeg") && !strings.Contains(res.Error, "devices") {
		t.Fatalf("unexpected media_devices error: %s", res.Error)
	}
}

func TestHandleWebcamAndMicRejectInvalidOptionsBeforeCapture(t *testing.T) {
	for _, cmd := range []string{`{"device_index":99}`, `{"unknown":1}`, `{bad`, `{"duration":0}`} {
		res := &TaskResult{}
		handleWebcam(Task{Type: "webcam", Command: cmd}, res)
		if res.Error == "" || !strings.HasPrefix(res.Error, "webcam: ") {
			t.Errorf("handleWebcam(%q) error=%q", cmd, res.Error)
		}
		if res.Output != "" || res.Encoding != "" {
			t.Errorf("handleWebcam(%q) produced output on invalid options", cmd)
		}
	}
	for _, cmd := range []string{`{"duration":61}`, `{"device_index":16}`, `{"unknown":1}`, `{bad`, "0", "0 device-ignored", "61", "-5"} {
		res := &TaskResult{}
		handleMic(Task{Type: "mic", Command: cmd}, res)
		if res.Error == "" || !strings.HasPrefix(res.Error, "mic: ") {
			t.Errorf("handleMic(%q) error=%q", cmd, res.Error)
		}
		if res.Output != "" || res.Encoding != "" {
			t.Errorf("handleMic(%q) produced output on invalid options", cmd)
		}
	}
}

func containsArgPair(args []string, key, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			if value == "" {
				return true
			}
			if args[i+1] == value {
				return true
			}
		}
	}
	return false
}

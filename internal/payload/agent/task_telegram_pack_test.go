package main

// Tests for the P3 telegram_pack parser, tdata candidates and zip archiving.

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTelegramPackParseOptions(t *testing.T) {
	opts, err := parseTelegramPackOptions("")
	if err != nil || opts.MaxBytes != telegramPackDefaultMaxBytes || opts.ExplicitPath != "" || !opts.Exfil {
		t.Fatalf("empty options = %+v, %v", opts, err)
	}
	opts, err = parseTelegramPackOptions("max=2097152")
	if err != nil || opts.MaxBytes != 2097152 || !opts.Exfil {
		t.Fatalf("max option = %+v, %v", opts, err)
	}
	opts, err = parseTelegramPackOptions("max=2097152,keep")
	if err != nil || opts.MaxBytes != 2097152 || opts.Exfil {
		t.Fatalf("keep option = %+v, %v", opts, err)
	}
	opts, err = parseTelegramPackOptions("exfil=0")
	if err != nil || opts.Exfil {
		t.Fatalf("exfil=0 option = %+v, %v", opts, err)
	}
	opts, err = parseTelegramPackOptions("exfil=1")
	if err != nil || !opts.Exfil {
		t.Fatalf("exfil=1 option = %+v, %v", opts, err)
	}
	if _, err := parseTelegramPackOptions("exfil=maybe"); err == nil {
		t.Fatal("exfil with an unknown value must be refused")
	}
	if _, err := parseTelegramPackOptions("max=10"); err == nil {
		t.Fatal("max below 1 MiB must be refused")
	}
	opts, err = parseTelegramPackOptions(`C:\Users\Alice\AppData\Roaming\Telegram Desktop\tdata`)
	if err != nil || opts.ExplicitPath == "" {
		t.Fatalf("explicit path = %+v, %v", opts, err)
	}
	if _, err := parseTelegramPackOptions("a\nb"); err == nil {
		t.Fatal("control characters in path must be refused")
	}
}

// TestTelegramPackStreamUploadChunks chains queued upload results: exact chunk
// size, contiguous raw offsets, archive basename, base64 payload that reassembles
// to the archive bytes, and per-chunk MAC links that mirror the server chain.
func TestTelegramPackStreamUploadChunks(t *testing.T) {
	isolatePendingResults(t)
	origReg := RegSecretStr
	origKey := fileChainKeyDerived
	defer func() {
		RegSecretStr = origReg
		fileChainKeyDerived = origKey
	}()
	regKey := make([]byte, 32)
	for i := range regKey {
		regKey[i] = byte(i + 1)
	}
	RegSecretStr = base64.StdEncoding.EncodeToString(regKey)
	fileChainKeyDerived = nil

	var archive bytes.Buffer // filled below with deterministic bytes
	archive.WriteString("MZ-telegram-pack-archive-")
	for i := 0; i < telegramPackUploadChunk*2+1234; i++ {
		archive.WriteByte(byte(i % 251))
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "tdata-9001.zip")
	if err := os.WriteFile(path, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	const taskID = uint(91001)
	chunkChain.Lock()
	delete(chunkChain.prevByTask, taskID)
	chunkChain.Unlock()
	defer func() {
		chunkChain.Lock()
		delete(chunkChain.prevByTask, taskID)
		chunkChain.Unlock()
	}()

	queued, total, err := telegramPackStreamUpload(Task{ID: taskID, Type: "telegram_pack"}, path, time.Now().Add(5*time.Second))
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if total != 3 || queued != 3 {
		t.Fatalf("total=%d queued=%d, want 3/3", total, queued)
	}
	pendingMu.Lock()
	got := append([]TaskResult(nil), pendingResults...)
	pendingResults = nil
	pendingMu.Unlock()
	if len(got) != 3 {
		t.Fatalf("queued results = %d, want 3", len(got))
	}
	var assembled []byte
	var prev []byte = make([]byte, 32)
	wantChunk := int64(telegramPackUploadChunk)
	chainKey := fileChainKey()
	for i, r := range got {
		if r.TaskID != taskID || r.Type != "upload" || r.Encoding != "base64" || r.Filename != "tdata-9001.zip" {
			t.Fatalf("chunk %d framing = %+v", i, r)
		}
		data, derr := base64.StdEncoding.DecodeString(r.Output)
		if derr != nil {
			t.Fatalf("chunk %d base64: %v", i, derr)
		}
		if r.Offset != int64(len(assembled)) {
			t.Fatalf("chunk %d offset=%d, want %d", i, r.Offset, len(assembled))
		}
		if i < 2 && int64(len(data)) != wantChunk {
			t.Fatalf("chunk %d len=%d, want full chunk %d", i, len(data), wantChunk)
		}
		if r.Size != int64(len(data)) {
			t.Fatalf("chunk %d size=%d, want %d", i, r.Size, len(data))
		}
		wantMAC := fileChunkMAC(chainKey, prev, data)
		if r.MAC != fmt.Sprintf("%x", wantMAC) || !hmac.Equal([]byte(r.MAC), []byte(fmt.Sprintf("%x", wantMAC))) {
			t.Fatalf("chunk %d MAC mismatch", i)
		}
		if r.ResultID == "" {
			t.Fatalf("chunk %d has no result id", i)
		}
		prev = wantMAC
		assembled = append(assembled, data...)
	}
	if !bytes.Equal(assembled, archive.Bytes()) {
		t.Fatalf("assembled %d bytes differ from archive %d bytes", len(assembled), archive.Len())
	}
}

func TestTelegramPackCandidatesPerOS(t *testing.T) {
	home := `/home/alice`
	getenv := func(string) string { return "" }
	win := telegramTDataCandidates("windows", getenv, `C:\Users\Alice`)
	if len(win) == 0 {
		t.Fatal("windows candidates empty")
	}
	found := false
	for _, c := range win {
		if c == `C:\Users\Alice\AppData\Roaming\Telegram Desktop\tdata` {
			found = true
		}
	}
	if !found {
		t.Fatalf("windows candidates missing the roaming tdata: %v", win)
	}
	linux := telegramTDataCandidates("linux", getenv, home)
	if len(linux) == 0 || linux[0] != "/home/alice/.local/share/TelegramDesktop/tdata" {
		t.Fatalf("linux candidates = %v", linux)
	}
}

func TestTelegramPackZipArchiveAndBounds(t *testing.T) {
	src := filepath.Join(t.TempDir(), "tdata")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "key_datas"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "settingss"), []byte("abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	res, err := packTelegramTData(src, outDir, 1024*1024)
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	if res.Entries != 2 || res.Unreadable != 0 || res.Truncated || res.Size <= 0 {
		t.Fatalf("pack result = %+v", res)
	}
	zr, err := zip.OpenReader(res.ArchivePath)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()
	if len(zr.File) != 2 {
		t.Fatalf("zip entries = %d, want 2", len(zr.File))
	}
	// The zip must contain the files under tdata/ and be valid.
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	if !names["tdata/key_datas"] || !names["tdata/settingss"] {
		t.Fatalf("unexpected zip names: %v", names)
	}
	// A tight byte budget must stop early and mark the archive truncated.
	small, err := packTelegramTData(src, t.TempDir(), 12)
	if err != nil {
		t.Fatalf("tight pack: %v", err)
	}
	if !small.Truncated {
		t.Fatalf("tight budget should truncate: %+v", small)
	}
}

func TestTelegramPackLocateMissingIsError(t *testing.T) {
	opts := telegramPackOptions{ExplicitPath: filepath.Join(t.TempDir(), "does-not-exist"), MaxBytes: 1024 * 1024}
	if _, err := locateTelegramTData(opts); err == nil {
		t.Fatal("missing explicit tdata path must be an error, not an empty pack")
	}
	// The JSON envelope keeps the source and entry counts for the operator.
	res := telegramPackResult{Source: `C:\x\tdata`, ArchivePath: `C:\Temp\a.zip`, Entries: 3, Size: 99}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), "\"entries\":3") {
		t.Fatalf("unexpected json: %s", b)
	}
}

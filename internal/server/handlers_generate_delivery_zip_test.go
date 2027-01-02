package server

// Tests for POST /generate/delivery format=zip: a readable ZIP archive that
// carries a ZIP-icon shortcut plus the operator's hidden executable.

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/r0si/zshell/internal/db"
)

type deliveryZipResponse struct {
	Filename string `json:"filename"`
	Mime     string `json:"mime"`
	Data     string `json:"data"`
	Size     int    `json:"size"`
}

func TestGenerateDeliveryZIPFormat(t *testing.T) {
	s := mustTenantServer(t)
	seedMissingAPIAdmin(t, s)

	payloadBytes := []byte("MZ-zip-wrapped-payload")
	body, err := json.Marshal(map[string]string{
		"format":   "ZIP",
		"filename": "Report.pdf.exe",
		"data_b64": base64.StdEncoding.EncodeToString(payloadBytes),
		"lnk_name": "Report.zip.lnk",
	})
	if err != nil {
		t.Fatal(err)
	}
	c, w := genJSONCtx(http.MethodPost, "/generate/delivery", string(body))
	s.handleGenerateDelivery(c)
	if w.Code != http.StatusOK {
		t.Fatalf("zip delivery status=%d body=%s", w.Code, w.Body.String())
	}
	var resp deliveryZipResponse
	unmarshalData(t, w.Body.Bytes(), &resp)
	if resp.Filename != "Report.zip" || resp.Mime != "application/zip" {
		t.Fatalf("unexpected zip wrapper metadata: %+v", resp)
	}
	zipBytes, derr := base64.StdEncoding.DecodeString(resp.Data)
	if derr != nil || len(zipBytes) != resp.Size || len(zipBytes) == 0 {
		t.Fatalf("zip data size mismatch: decoded=%d declared=%d err=%v", len(zipBytes), resp.Size, derr)
	}
	zr, zerr := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if zerr != nil {
		t.Fatalf("delivery is not a readable zip: %v", zerr)
	}
	if len(zr.File) != 2 || zr.File[0].Name != "Report.zip.lnk" || zr.File[1].Name != "Report.pdf.exe" {
		t.Fatalf("zip members unexpected: %d", len(zr.File))
	}
	members := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, oerr := f.Open()
		if oerr != nil {
			t.Fatalf("open %s: %v", f.Name, oerr)
		}
		var buf bytes.Buffer
		if _, cerr := buf.ReadFrom(rc); cerr != nil {
			t.Fatalf("read %s: %v", f.Name, cerr)
		}
		_ = rc.Close()
		members[f.Name] = buf.Bytes()
	}
	if !bytes.Equal(members["Report.pdf.exe"], payloadBytes) {
		t.Fatalf("payload round-trip differs: %q", members["Report.pdf.exe"])
	}
	if lnk := members["Report.zip.lnk"]; len(lnk) < 0x4C || lnk[0] != 0x4C ||
		binary.LittleEndian.Uint32(lnk[20:24])&0x40 == 0 ||
		!bytes.Contains(lnk, []byte("z\x00i\x00p\x00f\x00l\x00d\x00r\x00.\x00d\x00l\x00l")) {
		t.Fatalf("shortcut member is not a ZIP-icon lnk (len=%d)", len(lnk))
	}
	var audited int64
	if err := s.db.Model(&db.AuditLog{}).Where("action = ?", "generate_delivery").Count(&audited).Error; err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if audited != 1 {
		t.Fatalf("generate_delivery audit rows = %d, want 1", audited)
	}

	// Defaults when filename/lnk_name are omitted: Report.zip.lnk + Report.pdf.exe.
	// Empty data_b64 keeps the builder's default placeholder bytes (same as
	// every other wrapper format).
	c, w = genJSONCtx(http.MethodPost, "/generate/delivery", `{"format":"zip"}`)
	s.handleGenerateDelivery(c)
	if w.Code != http.StatusOK {
		t.Fatalf("default zip delivery status=%d body=%s", w.Code, w.Body.String())
	}
	var def deliveryZipResponse
	unmarshalData(t, w.Body.Bytes(), &def)
	defBytes, _ := base64.StdEncoding.DecodeString(def.Data)
	dzr, derr := zip.NewReader(bytes.NewReader(defBytes), int64(len(defBytes)))
	if derr != nil || len(dzr.File) != 2 {
		t.Fatalf("default zip wrapper unreadable: files=%d err=%v", len(dzr.File), derr)
	}
	if dzr.File[0].Name != "Report.zip.lnk" || dzr.File[1].Name != "Report.pdf.exe" {
		t.Fatalf("default zip member names = %q, %q", dzr.File[0].Name, dzr.File[1].Name)
	}
}

func TestGenerateDeliveryZIPRejections(t *testing.T) {
	s := mustTenantServer(t)
	seedMissingAPIAdmin(t, s)

	good := base64.StdEncoding.EncodeToString([]byte("MZ"))
	bad := []string{
		// invalid base64
		`{"format":"zip","data_b64":"@@@"}`,
		// path separator in the exe name
		`{"format":"zip","data_b64":"` + good + `","filename":"sub/Report.exe"}`,
		// backslash + traversal in the shortcut name
		`{"format":"zip","data_b64":"` + good + `","lnk_name":"..\\Report.zip.lnk"}`,
		// newline in the shortcut name
		`{"format":"zip","data_b64":"` + good + `","lnk_name":"Report.zip.lnk\n"}`,
		// identical member names
		`{"format":"zip","data_b64":"` + good + `","filename":"same.exe","lnk_name":"same.exe"}`,
	}
	for _, body := range bad {
		c, w := genJSONCtx(http.MethodPost, "/generate/delivery", body)
		s.handleGenerateDelivery(c)
		if w.Code != http.StatusBadRequest {
			t.Errorf("zip delivery body %q: status=%d, want 400; resp=%s", body, w.Code, w.Body.String())
		}
	}
	var audited int64
	if err := s.db.Model(&db.AuditLog{}).Where("action = ?", "generate_delivery").Count(&audited).Error; err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if audited != 0 {
		t.Fatalf("rejected zip wrapper requests wrote %d audit rows, want 0", audited)
	}
}

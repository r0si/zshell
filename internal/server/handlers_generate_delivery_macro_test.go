package server

// Tests for POST /generate/delivery format=docm/xlsm: macro-enabled Office
// documents whose VBA project downloads and launches the operator's payload URL.

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/r0si/zshell/internal/db"
)

func TestGenerateDeliveryMacroDocuments(t *testing.T) {
	s := mustTenantServer(t)
	seedMissingAPIAdmin(t, s)

	cases := []struct {
		format, wantName, wantMime, vbaPath string
	}{
		{"docm", "document.docm", "application/vnd.ms-word.document.macroEnabled.12", "word/vbaProject.bin"},
		{"xlsm", "workbook.xlsm", "application/vnd.ms-excel.sheet.macroEnabled.12", "xl/vbaProject.bin"},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			body, err := json.Marshal(map[string]string{
				"format":   tc.format,
				"url":      "https://example.com/payloads/update.exe",
				"filename": "update.exe",
				"title":    "Q3 Invoice",
			})
			if err != nil {
				t.Fatal(err)
			}
			c, w := genJSONCtx(http.MethodPost, "/generate/delivery", string(body))
			s.handleGenerateDelivery(c)
			if w.Code != http.StatusOK {
				t.Fatalf("macro delivery status=%d body=%s", w.Code, w.Body.String())
			}
			var resp deliveryZipResponse
			unmarshalData(t, w.Body.Bytes(), &resp)
			if resp.Filename != tc.wantName || resp.Mime != tc.wantMime {
				t.Fatalf("unexpected macro metadata: %+v", resp)
			}
			raw, derr := base64.StdEncoding.DecodeString(resp.Data)
			if derr != nil || len(raw) != resp.Size || len(raw) == 0 {
				t.Fatalf("macro data size mismatch: decoded=%d declared=%d err=%v", len(raw), resp.Size, derr)
			}
			zr, zerr := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
			if zerr != nil {
				t.Fatalf("macro delivery is not a readable zip: %v", zerr)
			}
			found := false
			for _, f := range zr.File {
				if f.Name == tc.vbaPath {
					found = true
				}
			}
			if !found {
				t.Fatalf("macro package missing %s", tc.vbaPath)
			}
		})
	}
	var audited int64
	if err := s.db.Model(&db.AuditLog{}).Where("action = ?", "generate_delivery").Count(&audited).Error; err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if audited != 2 {
		t.Fatalf("generate_delivery audit rows = %d, want 2", audited)
	}
}

func TestGenerateDeliveryMacroDefaultsAndAliases(t *testing.T) {
	s := mustTenantServer(t)
	seedMissingAPIAdmin(t, s)

	// Empty filename defaults to update.exe; "word" is a docm alias.
	c, w := genJSONCtx(http.MethodPost, "/generate/delivery",
		`{"format":"word","url":"https://example.com/payloads/update.exe"}`)
	s.handleGenerateDelivery(c)
	if w.Code != http.StatusOK {
		t.Fatalf("word alias status=%d body=%s", w.Code, w.Body.String())
	}
	var resp deliveryZipResponse
	unmarshalData(t, w.Body.Bytes(), &resp)
	if resp.Filename != "document.docm" {
		t.Fatalf("word alias filename = %q", resp.Filename)
	}
}

func TestGenerateDeliveryMacroRejections(t *testing.T) {
	s := mustTenantServer(t)
	seedMissingAPIAdmin(t, s)

	bad := []string{
		`{"format":"docm"}`,
		`{"format":"docm","url":"ftp://example.com/a.exe"}`,
		`{"format":"docm","url":"https://example.com/a.exe","filename":"a\nb.exe"}`,
		`{"format":"xlsm","url":"https://example.com/a.exe","filename":"a?.exe"}`,
		`{"format":"docm","url":"https://example.com/a.exe","title":"line1\nline2"}`,
		`{"format":"pptm","url":"https://example.com/a.exe"}`,
	}
	for _, body := range bad {
		c, w := genJSONCtx(http.MethodPost, "/generate/delivery", body)
		s.handleGenerateDelivery(c)
		if w.Code != http.StatusBadRequest {
			t.Errorf("macro delivery body %q: status=%d, want 400; resp=%s", body, w.Code, w.Body.String())
		}
	}
	var audited int64
	if err := s.db.Model(&db.AuditLog{}).Where("action = ?", "generate_delivery").Count(&audited).Error; err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if audited != 0 {
		t.Fatalf("rejected macro requests wrote %d audit rows, want 0", audited)
	}
	// The error message names the new formats.
	c, w := genJSONCtx(http.MethodPost, "/generate/delivery", `{"format":"pptm","url":"https://example.com/a.exe"}`)
	s.handleGenerateDelivery(c)
	if !strings.Contains(w.Body.String(), "docm") || !strings.Contains(w.Body.String(), "xlsm") {
		t.Fatalf("format error does not mention docm/xlsm: %s", w.Body.String())
	}
}

//go:build linux || windows || darwin
// +build linux windows darwin

package main

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// sqlcipherFixture builds a SQLCipher 3 file by hand, so the format work can be
// tested without a WeChat install. Layout per page: [salt on page 0] body
// reserved, where the reserved tail's first 16 bytes are the CBC IV and the last
// 32 bytes hold an HMAC over "body + padding" (HMAC-SHA1, 12 bytes unused).
// sqliteHeader is what a decrypted database must start with.
const sqliteHeader = "SQLite format 3\x00"

type sqlcipherFixture struct {
	path  string
	plain [][]byte
}

func makeSQLCipherFixture(t *testing.T, key []byte, pages int) sqlcipherFixture {
	t.Helper()
	salt := make([]byte, sqlSaltLen)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	encKey, macKey := sqlcipherKeys(key, salt)
	block, err := aes.NewCipher(encKey)
	if err != nil {
		t.Fatal(err)
	}

	var out []byte
	var plainPages [][]byte
	for p := 0; p < pages; p++ {
		bodyLen := sqlPageSize - sqlReserveLen
		if p == 0 {
			bodyLen -= sqlSaltLen // the salt occupies the head of page 0
		}
		body := make([]byte, bodyLen)
		if _, err := rand.Read(body); err != nil {
			t.Fatal(err)
		}
		plainPages = append(plainPages, body)

		reserved := make([]byte, sqlReserveLen)
		if _, err := rand.Read(reserved[:aes.BlockSize]); err != nil {
			t.Fatal(err)
		}
		iv := reserved[:aes.BlockSize]
		ct := cbcEncryptForTest(block, body, iv)

		page := make([]byte, 0, sqlPageSize)
		if p == 0 {
			page = append(page, salt...)
		}
		page = append(page, ct...)
		page = append(page, reserved...)
		if len(page) != sqlPageSize {
			t.Fatalf("page %d built %d bytes, want %d", p, len(page), sqlPageSize)
		}

		// The MAC covers the page body plus a 4-byte page number, and is stored
		// in the last 32 bytes of the page (20-byte digest + 12 unused).
		bodyStart := 0
		if p == 0 {
			bodyStart = sqlSaltLen
		}
		mac := hmac.New(sha1.New, macKey)
		mac.Write(page[bodyStart : sqlPageSize-32])
		mac.Write([]byte{1, 0, 0, 0})
		copy(page[sqlPageSize-32:sqlPageSize-12], mac.Sum(nil))
		out = append(out, page...)
	}

	fixture := sqlcipherFixture{path: filepath.Join(t.TempDir(), "fixture.db"), plain: plainPages}
	if err := os.WriteFile(fixture.path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func cbcEncryptForTest(block interface {
	BlockSize() int
	Encrypt(dst, src []byte)
}, src, iv []byte) []byte {
	bs := block.BlockSize()
	ct := make([]byte, len(src))
	prev := append([]byte{}, iv...)
	tmp := make([]byte, bs)
	for i := 0; i < len(src); i += bs {
		for j := 0; j < bs; j++ {
			tmp[j] = src[i+j] ^ prev[j]
		}
		block.Encrypt(ct[i:i+bs], tmp)
		copy(prev, ct[i:i+bs])
	}
	return ct
}

func TestSQLCipherKeyVerification(t *testing.T) {
	key := make([]byte, sqlKeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	fixture := makeSQLCipherFixture(t, key, 2)

	if !weChatKeyVerifies(key, fixture.path) {
		t.Fatal("the correct key must verify the fixture")
	}
	if weChatKeyVerifies(make([]byte, sqlKeyLen), fixture.path) {
		t.Fatal("a wrong key must not verify")
	}
}

func TestSQLCipherDecryptRestoresPages(t *testing.T) {
	key := make([]byte, sqlKeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	fixture := makeSQLCipherFixture(t, key, 3)

	dst := filepath.Join(t.TempDir(), "plain.db")
	if err := weChatDecryptDatabase(key, fixture.path, dst); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:16]) != sqliteHeader {
		t.Fatalf("header = %q", got[:16])
	}
	if len(got) != 16+3*sqlPageSize-sqlSaltLen {
		t.Fatalf("decrypted size = %d", len(got))
	}

	// Page 0 carries the header, so its body starts after it in the output.
	offset := 16
	for p, want := range fixture.plain {
		bodyLen := len(want)
		gotBody := got[offset : offset+bodyLen]
		if string(gotBody) != string(want) {
			t.Fatalf("page %d body mismatch", p)
		}
		offset += bodyLen + sqlReserveLen
	}
}

// buildSQLCipherWALFrame encodes one SQLCipher 3 WAL frame the same way the
// client does: the page is AES-256-CBC encrypted with the database's page key
// and an IV in the reserved tail, then authenticated with HMAC-SHA1 over the
// encrypted body+IV and the little-endian page number.
func buildSQLCipherWALFrame(t *testing.T, key, salt []byte, pgno, dbsize uint32, salt1, salt2 uint32, plainPage []byte) []byte {
	t.Helper()
	if len(plainPage) != sqlPageSize {
		t.Fatalf("page size %d", len(plainPage))
	}
	encKey, macKey := sqlcipherKeys(key, salt)
	block, err := aes.NewCipher(encKey)
	if err != nil {
		t.Fatal(err)
	}
	start := 0
	if pgno == 1 {
		start = sqlSaltLen
	}
	tail := sqlPageSize - sqlReserveLen
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	ct := cbcEncryptForTest(block, plainPage[start:tail], iv)
	frame := make([]byte, sqlPageSize)
	if pgno == 1 {
		copy(frame[:sqlSaltLen], plainPage[:sqlSaltLen])
	}
	copy(frame[start:tail], ct)
	copy(frame[tail:tail+aes.BlockSize], iv)

	// HMAC-SHA1 covers ciphertext + IV, then the page number in little-endian.
	// The 20-byte digest lands in bytes [pageSize-32, pageSize-12).
	mac := hmac.New(sha1.New, macKey)
	mac.Write(frame[start : sqlPageSize-32])
	var pg [4]byte
	binary.LittleEndian.PutUint32(pg[:], pgno)
	mac.Write(pg[:])
	copy(frame[sqlPageSize-32:sqlPageSize-12], mac.Sum(nil))

	hdr := make([]byte, wechatWALFrameHdrLen)
	binary.BigEndian.PutUint32(hdr[0:4], pgno)
	binary.BigEndian.PutUint32(hdr[4:8], dbsize)
	binary.BigEndian.PutUint32(hdr[8:12], salt1)
	binary.BigEndian.PutUint32(hdr[12:16], salt2)
	return append(hdr, frame...)
}

// A freshly added contact may live only in <db>-wal until WeChat checkpoints
// the main file. The decryptor must merge committed, authenticated frames, and
// stop at a tampered frame instead of feeding garbage pages to SQLite.
func TestSQLCipherDecryptMergesCommittedWALFrames(t *testing.T) {
	key := make([]byte, sqlKeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	// Two-page main file: page 1 is the SQLite header page, page 2 a data page.
	salt := make([]byte, sqlSaltLen)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	encKey, macKey := sqlcipherKeys(key, salt)
	block, err := aes.NewCipher(encKey)
	if err != nil {
		t.Fatal(err)
	}
	plainPages := make([][]byte, 2)
	plainPages[0] = make([]byte, sqlPageSize)
	copy(plainPages[0], sqliteHeader)
	plainPages[0][16] = 0x10 // page type marker in the header
	plainPages[1] = make([]byte, sqlPageSize)
	copy(plainPages[1], "old-data-page")
	var mainFile []byte
	for p, plain := range plainPages {
		start := 0
		if p == 0 {
			start = sqlSaltLen
		}
		reserved := make([]byte, sqlReserveLen)
		if _, err := rand.Read(reserved[:aes.BlockSize]); err != nil {
			t.Fatal(err)
		}
		ct := cbcEncryptForTest(block, plain[start:sqlPageSize-sqlReserveLen], reserved[:aes.BlockSize])
		page := make([]byte, sqlPageSize)
		if p == 0 {
			copy(page[:sqlSaltLen], salt)
		}
		copy(page[start:sqlPageSize-sqlReserveLen], ct)
		copy(page[sqlPageSize-sqlReserveLen:], reserved)
		if p == 0 {
			mac := hmac.New(sha1.New, macKey)
			mac.Write(page[sqlSaltLen : sqlPageSize-32])
			mac.Write([]byte{1, 0, 0, 0})
			copy(page[sqlPageSize-32:sqlPageSize-12], mac.Sum(nil))
		}
		mainFile = append(mainFile, page...)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "MicroMsg.db")
	if err := os.WriteFile(src, mainFile, 0o600); err != nil {
		t.Fatal(err)
	}
	// WAL: a committed new page 2 (dbsize=2), followed by an uncommitted frame
	// that must not be applied, and a tampered committed frame that must stop
	// replay before it.
	newPage := make([]byte, sqlPageSize)
	copy(newPage, "new-data-page")
	a, b := uint32(0x11223344), uint32(0x55667788)
	wal := make([]byte, wechatWALHeaderLen)
	binary.BigEndian.PutUint32(wal[0:4], wechatWALMagicLE)
	binary.BigEndian.PutUint32(wal[4:8], 1000000)
	binary.BigEndian.PutUint32(wal[8:12], sqlPageSize)
	binary.BigEndian.PutUint32(wal[16:20], a)
	binary.BigEndian.PutUint32(wal[20:24], b)
	wal = append(wal, buildSQLCipherWALFrame(t, key, salt, 2, 2, a, b, newPage)...)
	// Uncommitted frame: dbsize 0 replaces nothing; its page says "uncommitted".
	uncommitted := make([]byte, sqlPageSize)
	copy(uncommitted, "uncommitted-page")
	wal = append(wal, buildSQLCipherWALFrame(t, key, salt, 3, 0, a, b, uncommitted)...)
	if err := os.WriteFile(src+"-wal", wal, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "plain.db")
	if err := weChatDecryptDatabase(key, src, dst); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2*sqlPageSize {
		t.Fatalf("merged size = %d, want 2 pages (uncommitted frame adds nothing)", len(got))
	}
	if string(got[sqlPageSize:sqlPageSize+13]) != "new-data-page" {
		t.Fatalf("committed WAL page not applied: %q", got[sqlPageSize:sqlPageSize+13])
	}
	if string(got[:16]) != sqliteHeader {
		t.Fatalf("header = %q", got[:16])
	}

	// Tampering with one ciphertext byte of the committed frame must make the
	// decryptor reject that WAL and return the unmodified main pages.
	tampered := filepath.Join(dir, "tampered.db")
	if err := os.WriteFile(tampered, mainFile, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), wal...)
	bad[wechatWALHeaderLen+wechatWALFrameHdrLen+100] ^= 0xff
	if err := os.WriteFile(tampered+"-wal", bad, 0o600); err != nil {
		t.Fatal(err)
	}
	dstBad := filepath.Join(dir, "plain-bad.db")
	if err := weChatDecryptDatabase(key, tampered, dstBad); err != nil {
		t.Fatalf("decrypt tampered: %v", err)
	}
	gotBad, _ := os.ReadFile(dstBad)
	if len(gotBad) != 2*sqlPageSize || string(gotBad[sqlPageSize:sqlPageSize+13]) != "old-data-page" {
		t.Fatalf("tampered WAL must be ignored, got page2=%q", gotBad[sqlPageSize:min(len(gotBad), sqlPageSize+13)])
	}
}

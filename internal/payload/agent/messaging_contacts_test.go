//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Unit coverage for the WeChat 4.x and NTQQ (QQ 9.x) decrypted contact path.
// Fixtures are built in pure Go (SQLCipher 4 page layout from the public
// reverse-engineering format) so CI never needs a live IM client.

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

// buildWx4Fixture encrypts plaintext pages in the WeChat 4.x / WCDB layout:
// [salt on page 1][ciphertext up to 4016][IV 16][HMAC-SHA512 64].
func buildWx4Fixture(t *testing.T, key []byte, plain []byte, pages int) []byte {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	macKey := weChatV4MACKey(key, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 0, pages*sqlV4PageSize)
	for p := 0; p < pages; p++ {
		plainPage := make([]byte, sqlV4PageSize)
		if p*sqlV4PageSize < len(plain) {
			copy(plainPage, plain[p*sqlV4PageSize:])
		}
		page := make([]byte, sqlV4PageSize)
		ctStart := 0
		if p == 0 {
			ctStart = sqlV4SaltSize
		}
		ctEnd := sqlV4PageSize - sqlV4ReserveLen
		if p == 0 {
			copy(page[:sqlV4SaltSize], salt)
		}
		iv := make([]byte, aes.BlockSize)
		for i := range iv {
			iv[i] = byte(p*17 + i + 1)
		}
		ct := cbcEncryptForTest(block, plainPage[ctStart:ctEnd], iv)
		copy(page[ctStart:ctEnd], ct)
		copy(page[ctEnd:ctEnd+aes.BlockSize], iv)
		mac := hmac.New(sha512.New, macKey)
		mac.Write(page[ctStart : ctEnd+aes.BlockSize])
		var pg [4]byte
		binary.LittleEndian.PutUint32(pg[:], uint32(p+1))
		mac.Write(pg[:])
		copy(page[sqlV4PageSize-sha512.Size:], mac.Sum(nil))
		out = append(out, page...)
	}
	return out
}

func TestWeChat4DecryptsAndVerifiesWCDBFixture(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*5 + 11)
	}
	plain := make([]byte, 2*sqlV4PageSize)
	for i := range plain {
		plain[i] = byte(i%251 + 1)
	}
	enc := buildWx4Fixture(t, key, plain, 2)
	if !weChatKeyVerifiesV4(key, enc[:sqlV4PageSize]) {
		t.Fatal("correct key did not verify the fixture")
	}
	wrong := make([]byte, 32)
	wrong[0] = key[0] ^ 0xff
	if weChatKeyVerifiesV4(wrong, enc[:sqlV4PageSize]) {
		t.Fatal("wrong key verified")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "contact.db")
	dst := filepath.Join(dir, "contact.plain.db")
	if err := os.WriteFile(src, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := weChatDecryptDatabaseV4(key, src, dst); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	got, _ := os.ReadFile(dst)
	if len(got) != len(plain) {
		t.Fatalf("size = %d, want %d", len(got), len(plain))
	}
	if string(got[:16]) != "SQLite format 3\x00" {
		t.Fatalf("header = %q", got[:16])
	}
	for p := 0; p < 2; p++ {
		a := plain[p*sqlV4PageSize : (p+1)*sqlV4PageSize]
		b := got[p*sqlV4PageSize : (p+1)*sqlV4PageSize]
		start := 0
		if p == 0 {
			start = 16
		}
		if string(a[start:4016]) != string(b[start:4016]) {
			t.Fatalf("page %d usable region mismatch", p+1)
		}
		for _, v := range b[4016:] {
			if v != 0 {
				t.Fatalf("page %d reserved tail not zeroed", p+1)
			}
		}
	}
	if err := weChatDecryptDatabaseV4(wrong, src, filepath.Join(dir, "wrong.db")); err == nil {
		t.Fatal("wrong key decrypt must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "wrong.db")); !os.IsNotExist(err) {
		t.Fatal("wrong key left a plaintext file behind")
	}
}

// buildNTQQFixture writes pages with the NTQQ container: 1024-byte private
// header, per-database salt at +1024, PBKDF2-HMAC-SHA512(pass, salt, 4000, 32),
// page 1 ciphertext after the salt, IV at page end minus reserve, reserve 48.
func buildNTQQFixture(t *testing.T, pass []byte, plain []byte, pages int) []byte {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	key := pbkdf2.Key(pass, salt, qqNTKDFIter, qqNTKeyLen, sha512.New)
	return buildNTQQFixtureWithKey(t, salt, key, plain, pages)
}

// buildNTQQFixtureWithKey builds the same container for a caller-supplied raw
// 32-byte page key (current NTQQ builds) and database salt.
func buildNTQQFixtureWithKey(t *testing.T, salt, key, plain []byte, pages int) []byte {
	t.Helper()
	if len(salt) != qqNTSaltLen || len(key) != qqNTKeyLen {
		t.Fatalf("salt/key lengths = %d/%d, want %d/%d", len(salt), len(key), qqNTSaltLen, qqNTKeyLen)
	}
	header := make([]byte, 1024)
	copy(header, "SQLite header 3\x00")
	header[16], header[17] = 0x10, 0x00
	header[18], header[19] = 0x10, 0x00 // page size 4096
	copy(header[32:], "QQ_NT DB")
	copy(header[0xb1:], "1.1.0.1")
	copy(header[0xba:], "HMAC_SHA1")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte{}, header...)
	for p := 0; p < pages; p++ {
		plainPage := make([]byte, qqNTPageSize)
		if p*qqNTPageSize < len(plain) {
			copy(plainPage, plain[p*qqNTPageSize:])
		}
		reserve := qqNTReserveForTest("HMAC_SHA1")
		ctEnd := qqNTPageSize - reserve
		page := make([]byte, qqNTPageSize)
		ctStart := 0
		if p == 0 {
			ctStart = 16
			copy(page[:16], salt)
		}
		iv := make([]byte, aes.BlockSize)
		for i := range iv {
			iv[i] = byte(p*29 + i + 3)
		}
		ct := cbcEncryptForTest(block, plainPage[ctStart:ctEnd], iv)
		copy(page[ctStart:ctEnd], ct)
		copy(page[ctEnd:ctEnd+aes.BlockSize], iv)
		// HMAC over ciphertext+IV with page number, keyed by the fast KDF.
		macKey := pbkdf2.Key(key, xorMaskSalt(salt), 2, qqNTKeyLen, sha512.New)
		mac := hmac.New(sha1.New, macKey)
		mac.Write(page[ctStart : ctEnd+aes.BlockSize])
		var pg [4]byte
		binary.LittleEndian.PutUint32(pg[:], uint32(p+1))
		mac.Write(pg[:])
		copy(page[ctEnd+aes.BlockSize:], mac.Sum(nil))
		out = append(out, page...)
	}
	return out
}

func qqNTReserveForTest(hmacName string) int {
	if hmacName == "HMAC_SHA512" {
		return 80
	}
	return 48
}

func TestNTQQDecryptsFixtureAndRejectsWrongPassphrase(t *testing.T) {
	pass := []byte("Ab3xYz91QwEr7kLm")
	plain := make([]byte, 2*qqNTPageSize)
	plain[0] = 0x0d // page 1 b-tree type (leaf table)
	binary.BigEndian.PutUint16(plain[16:18], uint16(qqNTPageSize))
	for i := 100; i < len(plain); i++ {
		plain[i] = byte(i % 247)
	}
	enc := buildNTQQFixture(t, pass, plain, 2)
	p, err := qqNTCipherParamsFor(enc)
	if err != nil {
		t.Fatal(err)
	}
	if p.HeaderSize != 1024 || p.HMAC != "HMAC_SHA1" || p.Reserve != 48 || p.KDFIter != 4000 {
		t.Fatalf("params = %+v", p)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "profile_info.db")
	if err := os.WriteFile(path, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if !qqNTQQVerifyPassphrase(path, pass) {
		t.Fatal("correct passphrase did not verify")
	}
	if qqNTQQVerifyPassphrase(path, []byte("wrong-passphrase")) {
		t.Fatal("wrong passphrase verified")
	}
	out, _, err := qqNTQQOpen(path, pass)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(out[:16]) != "SQLite format 3\x00" || len(out) != len(plain) {
		t.Fatalf("plaintext header/size wrong: %q len=%d", out[:16], len(out))
	}
	for pg := 0; pg < 2; pg++ {
		a := plain[pg*qqNTPageSize : (pg+1)*qqNTPageSize]
		b := out[pg*qqNTPageSize : (pg+1)*qqNTPageSize]
		start := 0
		if pg == 0 {
			start = 16
		}
		if string(a[start:4048]) != string(b[start:4048]) {
			t.Fatalf("page %d usable region mismatch", pg+1)
		}
		for _, v := range b[4048:] {
			if v != 0 {
				t.Fatalf("page %d tail not zeroed", pg+1)
			}
		}
	}
	if _, _, err := qqNTQQOpen(path, []byte("wrong-passphrase")); err == nil {
		t.Fatal("wrong passphrase opened the database")
	}
}

func TestNTQQNumericTableContactsMergesProfileInfo(t *testing.T) {
	plainPath := filepath.Join(t.TempDir(), "profile_info.db")
	db, err := sql.Open("sqlite", plainPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE buddy_list ("1000" TEXT, "1001" TEXT, "1002" INTEGER, "25007" INTEGER)`,
		`INSERT INTO buddy_list VALUES ('u_a', '', 10001, NULL)`,
		`CREATE TABLE profile_info_v6 ("1001" TEXT, "1002" INTEGER, "20002" TEXT, "20009" TEXT, "20011" TEXT)`,
		`INSERT INTO profile_info_v6 ("1001", "1002", "20002", "20009", "20011") VALUES ('qid_10001', 10001, 'Alice昵称', '老同学', '签名')`,
		`INSERT INTO profile_info_v6 ("1001", "1002", "20002", "20009", "20011") VALUES (NULL, 10002, 'Bob', '', '')`,
		`INSERT INTO profile_info_v6 ("1001", "1002", "20002", "20009", "20011") VALUES ('stranger', 10003, '路人', '', '')`,
		`INSERT INTO buddy_list VALUES ('u_b', '', 10004, NULL)`,
		`CREATE TABLE group_detail_info_ver1 ("60001" INTEGER, "60007" TEXT, "60026" TEXT)`,
		`INSERT INTO group_detail_info_ver1 ("60001", "60007", "60026") VALUES (20001, '项目群', '客户群备注')`,
		`INSERT INTO group_detail_info_ver1 ("60001", "60007", "60026") VALUES (20002, '不是我的群', '')`,
		`CREATE TABLE group_list ("60001" INTEGER, "60007" TEXT, "60026" TEXT)`,
		`INSERT INTO group_list VALUES (20001, '', '')`,
		`CREATE TABLE group_member3 ("60001" INTEGER, "1002" INTEGER, "20002" TEXT, "64003" TEXT, "64010" INTEGER, "64016" INTEGER)`,
		`INSERT INTO group_member3 VALUES (20001, 10001, '群内甲', '群名片', 1, 0)`,
		`INSERT INTO group_member3 VALUES (20001, 10003, '群内乙', '', 0, 0)`,
		`INSERT INTO group_member3 VALUES (20001, 10002, '已退群', '', 0, 1)`,
		`INSERT INTO group_member3 VALUES (20001, NULL, NULL, NULL, 0, 0)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	_ = db.Close()
	contacts := qqNTQQReadDBContacts(plainPath, "profile_info.db")
	if len(contacts) != 5 {
		t.Fatalf("contacts = %+v, want 2 friends + 1 group + 2 active members", contacts)
	}
	by := map[string]qqContact{}
	for _, c := range contacts {
		by[c.Kind+":"+c.UIN] = c
	}
	if c := by["friend:10001"]; c.Nickname != "Alice昵称" || c.Remark != "老同学" || c.Alias != "qid_10001" {
		t.Fatalf("friend 10001 = %+v", c)
	}
	if c, ok := by["friend:10002"]; ok {
		t.Fatalf("a profile cache entry that is not in buddy_list became a friend: %+v", c)
	}
	if c, ok := by["friend:10003"]; ok {
		t.Fatalf("a stranger from profile_info_v6 became a friend: %+v", c)
	}
	if c := by["friend:10004"]; c.UIN != "10004" || c.Nickname != "" {
		t.Fatalf("buddy without profile row = %+v", c)
	}
	if c := by["group:20001"]; c.Nickname != "项目群" || c.Remark != "客户群备注" {
		t.Fatalf("group 20001 = %+v", c)
	}
	if c, ok := by["group:20002"]; ok {
		t.Fatalf("a cached group_detail_info row that is not in group_list became a joined group: %+v", c)
	}
	if c, ok := by["group_member:10002"]; ok {
		t.Fatalf("a quit member was exported: %+v", c)
	}
	var members []qqContact
	for _, c := range contacts {
		if c.Kind == "group_member" && c.Group == "20001" {
			members = append(members, c)
		}
	}
	if len(members) != 2 {
		t.Fatalf("active members = %+v, want 2", members)
	}
	seenMember := false
	for _, c := range members {
		if c.UIN == "10001" {
			seenMember = true
			if c.Nickname != "群内甲" || c.Remark != "群名片" || c.Admin != "1" {
				t.Fatalf("member 10001 = %+v", c)
			}
		}
	}
	if !seenMember {
		t.Fatalf("an account that is both a friend and a group member was dropped from members: %+v", members)
	}
}

func TestNTQQOpenWithRawKey(t *testing.T) {
	salt := make([]byte, qqNTSaltLen)
	key := make([]byte, qqNTKeyLen)
	for i := range salt {
		salt[i] = byte(i*7 + 1)
	}
	for i := range key {
		key[i] = byte(i*13 + 5)
	}
	plain := make([]byte, 2*qqNTPageSize)
	plain[0] = 0x0d
	binary.BigEndian.PutUint16(plain[16:18], uint16(qqNTPageSize))
	for i := 100; i < len(plain); i++ {
		plain[i] = byte(i % 239)
	}
	enc := buildNTQQFixtureWithKey(t, salt, key, plain, 2)
	path := filepath.Join(t.TempDir(), "profile_info.db")
	if err := os.WriteFile(path, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := qqNTSaltHex(path); got != hex.EncodeToString(salt) {
		t.Fatalf("salt hex = %q, want %x", got, salt)
	}
	out, _, err := qqNTQQOpenWithKey(path, key)
	if err != nil {
		t.Fatalf("raw key open: %v", err)
	}
	if string(out[:16]) != "SQLite format 3\x00" || len(out) != len(plain) {
		t.Fatalf("plaintext header/size wrong: %q len=%d", out[:16], len(out))
	}
	for pg := 0; pg < 2; pg++ {
		a := plain[pg*qqNTPageSize : (pg+1)*qqNTPageSize]
		b := out[pg*qqNTPageSize : (pg+1)*qqNTPageSize]
		start := 0
		if pg == 0 {
			start = qqNTSaltLen
		}
		if string(a[start:4048]) != string(b[start:4048]) {
			t.Fatalf("page %d usable region mismatch", pg+1)
		}
	}
	wrong := append([]byte(nil), key...)
	wrong[0] ^= 0xff
	if _, _, err := qqNTQQOpenWithKey(path, wrong); err == nil {
		t.Fatal("wrong raw key opened the database")
	}
	// A legacy passphrase must not be mistaken for a raw key.
	if _, _, err := qqNTQQOpenWithKey(path, []byte("Ab3xYz91QwEr7kLm")); err == nil {
		t.Fatal("short passphrase opened a raw-key database")
	}
}

func TestWeChat4PathHelpersAndContactFields(t *testing.T) {
	root := filepath.Join(t.TempDir(), "xwechat_files")
	acc := filepath.Join(root, "wxid_self_1a2b")
	contact := filepath.Join(acc, "db_storage", "contact", "contact.db")
	if !isWeChatV4Path(contact) || wechat4RootFor(contact) != root {
		t.Fatalf("v4 path classification failed: %q root=%q", contact, wechat4RootFor(contact))
	}
	if !strings.HasPrefix(wechatAccountOf(contact), "wxid_self_1a2b") {
		t.Fatalf("account = %q", wechatAccountOf(contact))
	}
	other := filepath.Join(root, "wxid_other_9z8y", "db_storage", "contact", "contact.db")
	if wechatCacheNameV4(contact) == wechatCacheNameV4(other) {
		t.Fatal("cache names collide across accounts")
	}
	if got := wechat4ContactDBs([]string{contact, other, filepath.Join(acc, "db_storage", "contact", "contact_fts.db")}); len(got) != 2 {
		t.Fatalf("contact DB list = %v", got)
	}
	if isWeChatV4Path(filepath.Join("WeChat Files", "wxid_old", "Msg", "MicroMsg.db")) {
		t.Fatal("a legacy 3.x path was classified as 4.x")
	}

	plain := filepath.Join(t.TempDir(), "contact.db")
	db, err := sql.Open("sqlite", plain)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, local_type INTEGER, alias TEXT, remark TEXT, nick_name TEXT, description TEXT)`,
		`INSERT INTO contact (username, local_type, alias, remark, nick_name, description) VALUES ('wxid_a', 3, 'alice_wx', '客户A', '爱丽丝', '签名')`,
		`INSERT INTO contact (username, local_type, alias, remark, nick_name, description) VALUES ('wxid_b', 3, '', '老同学', 'Bob', '')`,
		`INSERT INTO contact (username, local_type, alias, remark, nick_name, description) VALUES ('1234@chatroom', 2, '', '家人群', 'Family', '')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	contacts := queryWeChatContacts(db)
	if len(contacts) != 3 {
		t.Fatalf("contacts = %+v", contacts)
	}
	by := map[string]wechatContact{}
	for _, c := range contacts {
		by[c.Wxid] = c
	}
	if c := by["wxid_a"]; c.Alias != "alice_wx" || c.Remark != "客户A" || c.Nickname != "爱丽丝" || c.Description != "签名" || c.Type != 3 {
		t.Fatalf("wxid_a = %+v", c)
	}
	if c := by["wxid_b"]; c.Alias != "wxid_b" {
		t.Fatalf("missing alias must show wxid: %+v", c)
	}
	if c := by["1234@chatroom"]; c.Kind != "group" || c.Alias != "" {
		t.Fatalf("chatroom = %+v", c)
	}
}

func TestExportWeChat4ContactsWithInjectedKeys(t *testing.T) {
	// End-to-end envelope: a synthetic encrypted 4.x contact.db under
	// xwechat_files/<account>/db_storage/contact, with the key extractor
	// replaced by the test's known key.
	root := t.TempDir()
	accDir := filepath.Join(root, "xwechat_files", "wxid_self_1a2b", "db_storage", "contact")
	if err := os.MkdirAll(accDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// WCDB plaintext reserves 80 bytes at the end of every page (reserved byte
	// at header offset 20), so the two-page fixture is built by hand rather
	// than via modernc/sqlite (which has no reserved-bytes pragma here).
	plain := buildWx4PlaintextContactDB(t)
	pages := len(plain) / sqlV4PageSize
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 0x41)
	}
	enc := buildWx4Fixture(t, key, plain, pages)
	saltHex := hex.EncodeToString(enc[:16])
	contactDB := filepath.Join(accDir, "contact.db")
	if err := os.WriteFile(contactDB, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := wechat4KeyExtractor
	wechat4KeyExtractor = func(roots []string) (map[string][]byte, error) {
		return map[string][]byte{saltHex: key}, nil
	}
	defer func() { wechat4KeyExtractor = orig }()
	out := exportWeChat4Contacts([]string{contactDB})
	if !strings.Contains(out, "# decrypted_dbs=1 of 1 (WeChat 4.x)") {
		t.Fatalf("missing decrypt report:\n%s", out)
	}
	var got wechatContact
	found := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &got); err == nil {
				found = true
			}
		}
	}
	if !found || got.Wxid != "wxid_c1" || got.Alias != "custom_wx" || got.Remark != "备注C" || got.Account == "" {
		t.Fatalf("contact row wrong (found=%v): %+v\n%s", found, got, out)
	}
	// The plaintext copy (and its per-run directory) must be gone after the
	// export returns.
	if entries, _ := os.ReadDir(weChatCacheDir()); len(entries) != 0 {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "v4-") {
				t.Fatalf("plaintext cache dir left behind: %s", e.Name())
			}
		}
	}
}

// sqliteVarint encodes a non-negative integer in SQLite's varint format.
func sqliteVarint(v uint64) []byte {
	var tmp [9]byte
	n := 8
	tmp[8] = byte(v & 0x7f)
	v >>= 7
	for v > 0 {
		n--
		tmp[n] = byte(v&0x7f) | 0x80
		v >>= 7
	}
	return append([]byte(nil), tmp[n:]...)
}

// sqliteRecord builds one record with TEXT and small INTEGER values (all
// values here fit the header's 1-byte serial-type limit).
func sqliteRecord(vals []any) []byte {
	var types, body []byte
	for _, v := range vals {
		switch x := v.(type) {
		case nil:
			types = append(types, sqliteVarint(0)...)
		case string:
			// Text serial types above 57 bytes need a multi-byte varint.
			types = append(types, sqliteVarint(uint64(13+2*len(x)))...)
			body = append(body, x...)
		case int:
			switch {
			case x >= -128 && x <= 127:
				types = append(types, sqliteVarint(1)...)
				body = append(body, byte(int8(x)))
			case x >= -32768 && x <= 32767:
				types = append(types, sqliteVarint(2)...)
				var b [2]byte
				binary.BigEndian.PutUint16(b[:], uint16(int16(x)))
				body = append(body, b[:]...)
			default:
				types = append(types, sqliteVarint(4)...)
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], uint32(int32(x)))
				body = append(body, b[:]...)
			}
		default:
			panic("unsupported record value")
		}
	}
	header := append(sqliteVarint(uint64(len(types)+1)), types...)
	return append(header, body...)
}

// buildWx4PlaintextContactDB returns a two-page SQLite file with reserved=80
// per page: page 1 is the sqlite_schema leaf at offset 100, page 2 the contact
// table leaf. WCDB/WeChat 4.x uses exactly this reserved layout.
func buildWx4PlaintextContactDB(t *testing.T) []byte {
	t.Helper()
	const pageSize = 4096
	const usable = pageSize - 80
	out := make([]byte, 2*pageSize)
	p1 := out[:pageSize]
	copy(p1, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(p1[16:18], pageSize)
	p1[18], p1[19] = 1, 1
	p1[20] = 80 // reserved bytes per page (WCDB)
	p1[21], p1[22], p1[23] = 64, 32, 32
	binary.BigEndian.PutUint32(p1[24:28], 1) // change counter
	binary.BigEndian.PutUint32(p1[28:32], 2) // db size in pages
	binary.BigEndian.PutUint32(p1[40:44], 1) // schema cookie
	binary.BigEndian.PutUint32(p1[44:48], 4) // schema format
	binary.BigEndian.PutUint32(p1[56:60], 1) // UTF-8
	binary.BigEndian.PutUint32(p1[92:96], 1) // version-valid-for
	binary.BigEndian.PutUint32(p1[96:100], 3046000)

	ddl := "CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, local_type INTEGER, alias TEXT, remark TEXT, nick_name TEXT, description TEXT)"
	schemaRec := sqliteRecord([]any{"table", "contact", "contact", 2, ddl})
	rowRec := sqliteRecord([]any{nil, "wxid_c1", 3, "custom_wx", "备注C", "昵称C", "签名C"})

	// writeLeaf lays one cell at the end of the usable page area. The b-tree
	// header sits at headerOffset (100 on page 1, 0 on page 2).
	writeLeaf := func(page []byte, headerOffset int, rec []byte, rowid int) {
		cell := append(sqliteVarint(uint64(len(rec))), sqliteVarint(uint64(rowid))...)
		cell = append(cell, rec...)
		start := usable - len(cell)
		start &= ^1
		hdr := page[headerOffset : headerOffset+8]
		hdr[0] = 0x0d // leaf table b-tree
		binary.BigEndian.PutUint16(hdr[1:3], 0)
		binary.BigEndian.PutUint16(hdr[3:5], 1)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(start))
		hdr[7] = 0
		binary.BigEndian.PutUint16(page[headerOffset+8:headerOffset+10], uint16(start))
		copy(page[start:], cell)
	}
	writeLeaf(p1, 100, schemaRec, 1)
	writeLeaf(out[pageSize:], 0, rowRec, 1)
	return out
}

// buildNTQQPlaintextContactDB returns a three-page SQLite file with
// reserved=48 per page (matching NTQQ's HMAC_SHA1 SQLCipher page trailer):
// page 1 is sqlite_schema, page 2 is buddy_list, and page 3 is profile_info_v6.
// modernc/sqlite always creates reserved=0 databases whose leaf cells sit in
// the last 48 bytes of each page and would be overwritten by the IV+HMAC tail.
func buildNTQQPlaintextContactDB(t *testing.T) []byte {
	t.Helper()
	const pageSize = qqNTPageSize
	const reserve = 48
	const usable = pageSize - reserve
	out := make([]byte, 3*pageSize)
	p1 := out[:pageSize]
	copy(p1, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(p1[16:18], pageSize)
	p1[18], p1[19] = 1, 1
	p1[20] = reserve // reserved bytes per page (NTQQ HMAC_SHA1)
	p1[21], p1[22], p1[23] = 64, 32, 32
	binary.BigEndian.PutUint32(p1[24:28], 1) // change counter
	binary.BigEndian.PutUint32(p1[28:32], 3) // db size in pages
	binary.BigEndian.PutUint32(p1[40:44], 1) // schema cookie
	binary.BigEndian.PutUint32(p1[44:48], 4) // schema format
	binary.BigEndian.PutUint32(p1[56:60], 1) // UTF-8
	binary.BigEndian.PutUint32(p1[92:96], 1) // version-valid-for
	binary.BigEndian.PutUint32(p1[96:100], 3046000)

	ddlBuddy := `CREATE TABLE buddy_list ("1000" TEXT, "1001" TEXT, "1002" INTEGER, "25007" INTEGER)`
	ddlProf := `CREATE TABLE profile_info_v6 ("1001" TEXT, "1002" INTEGER, "20002" TEXT, "20009" TEXT, "20011" TEXT)`
	schemaRecs := [][]byte{
		sqliteRecord([]any{"table", "buddy_list", "buddy_list", 2, ddlBuddy}),
		sqliteRecord([]any{"table", "profile_info_v6", "profile_info_v6", 3, ddlProf}),
	}
	buddyRec := sqliteRecord([]any{"u_a", "", 10001, nil})
	profRec := sqliteRecord([]any{"qid_10001", 10001, "Alice昵称", "老同学", "签名"})

	writeLeafRows := func(page []byte, headerOffset int, recs [][]byte) {
		pos := usable
		ptrs := make([]uint16, len(recs))
		for i, rec := range recs {
			cell := append(sqliteVarint(uint64(len(rec))), sqliteVarint(uint64(i+1))...)
			cell = append(cell, rec...)
			pos -= len(cell)
			pos &^= 1
			copy(page[pos:], cell)
			ptrs[i] = uint16(pos)
		}
		hdr := page[headerOffset : headerOffset+8]
		hdr[0] = 0x0d // leaf table b-tree
		binary.BigEndian.PutUint16(hdr[1:3], 0)
		binary.BigEndian.PutUint16(hdr[3:5], uint16(len(recs)))
		binary.BigEndian.PutUint16(hdr[5:7], uint16(pos))
		hdr[7] = 0
		for i, ptr := range ptrs {
			binary.BigEndian.PutUint16(page[headerOffset+8+2*i:headerOffset+10+2*i], ptr)
		}
	}
	writeLeafRows(p1, 100, schemaRecs)
	writeLeafRows(out[pageSize:2*pageSize], 0, [][]byte{buddyRec})
	writeLeafRows(out[2*pageSize:3*pageSize], 0, [][]byte{profRec})
	return out
}

func TestNTQQExportReportsMissingPassphrase(t *testing.T) {
	errTestNoClient := errors.New("QQ.exe is not running")
	root := t.TempDir()
	ntDB := filepath.Join(root, "10001", "nt_qq", "nt_db")
	if err := os.MkdirAll(ntDB, 0o755); err != nil {
		t.Fatal(err)
	}
	enc := buildNTQQFixture(t, []byte("Ab3xYz91QwEr7kLm"), make([]byte, qqNTPageSize), 1)
	if err := os.WriteFile(filepath.Join(ntDB, "profile_info.db"), enc, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := qqNTKeyExtractor
	qqNTKeyExtractor = func(containers []string) (qqNTKeys, error) {
		return qqNTKeys{}, errTestNoClient
	}
	defer func() { qqNTKeyExtractor = orig }()
	out := exportQQContactsDecrypted([]string{root})
	if !strings.Contains(out, "# decrypt_error:") || !strings.Contains(out, "# ntqq_decrypt:") {
		t.Fatalf("report must name the key failure:\n%s", out)
	}
	if !strings.Contains(out, "# total_contacts=0") {
		t.Fatalf("missing total line:\n%s", out)
	}
}

// The decrypted export must open each database with the raw key recovered for
// its salt, emit JSON Lines before the diagnostic comments, and keep the
// envelope inside the server's result budget.
func TestNTQQExportDecryptsWithRawKeys(t *testing.T) {
	root := t.TempDir()
	ntDB := filepath.Join(root, "10001", "nt_qq", "nt_db")
	if err := os.MkdirAll(ntDB, 0o755); err != nil {
		t.Fatal(err)
	}
	plain := buildNTQQPlaintextContactDB(t)
	salt := make([]byte, qqNTSaltLen)
	key := make([]byte, qqNTKeyLen)
	for i := range salt {
		salt[i] = byte(i*11 + 3)
	}
	for i := range key {
		key[i] = byte(i*17 + 7)
	}
	pages := (len(plain) + qqNTPageSize - 1) / qqNTPageSize
	enc := buildNTQQFixtureWithKey(t, salt, key, plain, pages)
	if err := os.WriteFile(filepath.Join(ntDB, "profile_info.db"), enc, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := qqNTKeyExtractor
	qqNTKeyExtractor = func(containers []string) (qqNTKeys, error) {
		return qqNTKeys{RawKeys: map[string][]byte{hex.EncodeToString(salt): key}}, nil
	}
	defer func() { qqNTKeyExtractor = orig }()

	out := exportQQContactsDecrypted([]string{root})
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) == 0 || lines[0] != "=== qq contacts ===" {
		t.Fatalf("missing envelope header:\n%s", out)
	}
	var rows []qqContact
	var diag []string
	for _, line := range lines[1:] {
		switch {
		case strings.HasPrefix(line, "{"):
			if len(diag) > 0 {
				t.Fatalf("JSON row emitted after diagnostic lines: %q\n%s", line, out)
			}
			var c qqContact
			if err := json.Unmarshal([]byte(line), &c); err != nil {
				t.Fatalf("bad JSON row %q: %v", line, err)
			}
			rows = append(rows, c)
		case strings.HasPrefix(line, "#"):
			diag = append(diag, line)
		}
	}
	if len(rows) != 1 || rows[0].UIN != "10001" || rows[0].Nickname != "Alice昵称" || rows[0].Remark != "老同学" || rows[0].Kind != "friend" {
		t.Fatalf("rows = %+v, want the one friend enriched from profile_info_v6\n%s", rows, out)
	}
	joined := strings.Join(diag, "\n")
	for _, want := range []string{"# total_contacts=1", "# ntqq_keys: 1 raw page key(s)", "# ntqq_decrypt: 1 ok, 0 failed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("diagnostics missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(joined, "decrypt_error") {
		t.Fatalf("successful raw-key export reported a decrypt error:\n%s", out)
	}
}

// A host that has both WeChat 4.x and legacy 3.x data must get one envelope:
// all JSON rows first (deduped by wxid), then the diagnostic comments, with
// "# total_contacts" equal to the rows actually emitted.
func TestExportWeChatContacts4MergesLegacyRowsBeforeDiagnostics(t *testing.T) {
	root := t.TempDir()
	accDir := filepath.Join(root, "xwechat_files", "wxid_self_1a2b", "db_storage", "contact")
	if err := os.MkdirAll(accDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 4.x encrypted database: one contact wxid_c1.
	plain4 := buildWx4PlaintextContactDB(t)
	pages := len(plain4) / sqlV4PageSize
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 0x51)
	}
	enc := buildWx4Fixture(t, key, plain4, pages)
	saltHex := hex.EncodeToString(enc[:16])
	v4DB := filepath.Join(accDir, "contact.db")
	if err := os.WriteFile(v4DB, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := wechat4KeyExtractor
	wechat4KeyExtractor = func(roots []string) (map[string][]byte, error) {
		return map[string][]byte{saltHex: key}, nil
	}
	defer func() { wechat4KeyExtractor = orig }()

	// Legacy 3.x plaintext database: one duplicate (wxid_c1, must be dropped in
	// favour of the 4.x row) and one unique wxid_l1.
	legacyDir := filepath.Join(t.TempDir(), "WeChat Files", "wxid_old", "Msg")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyDB := filepath.Join(legacyDir, "MicroMsg.db")
	db, err := sql.Open("sqlite", legacyDB)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE rcontact (username TEXT, alias TEXT, nick_name TEXT, remark TEXT, type INTEGER)`,
		`CREATE TABLE MSG (StrTalker TEXT)`,
		`INSERT INTO rcontact VALUES ('wxid_c1','dup','dup','',0)`,
		`INSERT INTO rcontact VALUES ('wxid_l1','legacy_wx','老李','李师傅',0)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			t.Fatalf("exec %q: %v", stmt, err)
		}
	}
	db.Close()

	out := exportWeChatContacts4From([]string{legacyDB, v4DB}, []string{root})
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) == 0 || lines[0] != "=== wechat contacts ===" {
		t.Fatalf("missing envelope header:\n%s", out)
	}
	var rows []wechatContact
	var diag []string
	for _, line := range lines[1:] {
		switch {
		case strings.HasPrefix(line, "{"):
			if len(diag) > 0 {
				t.Fatalf("JSON row %q emitted after diagnostic lines %v\n%s", line, diag, out)
			}
			var c wechatContact
			if err := json.Unmarshal([]byte(line), &c); err != nil {
				t.Fatalf("bad JSON row %q: %v", line, err)
			}
			rows = append(rows, c)
		case strings.HasPrefix(line, "#"):
			diag = append(diag, line)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2 (wxid_c1 deduped + wxid_l1): %+v\n%s", len(rows), rows, out)
	}
	sawLegacy, sawTotal := false, false
	for _, d := range diag {
		if d == "# total_contacts=2" {
			sawTotal = true
		}
		if strings.Contains(d, "decrypted_dbs=") || strings.Contains(d, "decrypt_error") {
			sawLegacy = true
		}
	}
	if !sawTotal {
		t.Fatalf("missing/recomputed total_contacts:\n%s", out)
	}
	if !sawLegacy {
		t.Fatalf("missing v4 decrypt diagnostics:\n%s", out)
	}
	for _, r := range rows {
		if r.Wxid == "wxid_c1" && r.Remark != "备注C" {
			t.Fatalf("4.x row should win the dedupe, got %+v", r)
		}
		if r.Wxid == "wxid_l1" && r.Nickname != "老李" {
			t.Fatalf("legacy row lost fields: %+v", r)
		}
	}
}

//go:build linux || windows || darwin
// +build linux windows darwin

package main

// WeChat 4.x (Weixin.exe / xwechat_files) and NTQQ (QQ 9.x) decrypted contact
// collection. Both clients encrypt every database with SQLCipher; the keys are
// recovered from the logged-in process and verified against the real file
// before anything is decrypted (see messaging_key_*.go, qq_sqlcipher4.go,
// wechat_sqlcipher_v4.go). Plaintext copies are created only in a private temp
// directory and are deleted as soon as the task finishes.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Key extractors are variables so tests can substitute deterministic fixtures
// instead of attaching to a live IM client.
var (
	wechat4KeyExtractor = wechat4ExtractKeys
	qqNTKeyExtractor    = qqNTQQExtractPassphrases
)

// ── WeChat 4.x ────────────────────────────────────────────────────────────

// splitWeChat4Files partitions database paths into legacy/plain candidates and
// WeChat 4.x profile databases (xwechat_files/<account>/db_storage/...).
func splitWeChat4Files(files []string) (legacy []string, v4 []string) {
	for _, f := range files {
		if isWeChatV4Path(f) {
			v4 = append(v4, f)
		} else {
			legacy = append(legacy, f)
		}
	}
	return legacy, v4
}

// wechat4DecryptAll decrypts WeChat 4.x databases. Legacy 3.x shards (not under
// an xwechat_files/<account>/db_storage tree) are left to the existing SQLCipher
// 3 path in wechatDecryptAll.
func wechat4DecryptAll(files []string) wechatDecrypted {
	result := wechatDecrypted{paths: make(map[string]string, len(files))}
	roots := wechat4RootsFromFiles(files)
	if len(roots) == 0 {
		return result
	}
	keys, err := wechat4KeyExtractor(roots)
	if err != nil {
		result.reason = err.Error()
		return result
	}
	// One task can hold several accounts whose db_storage/contact/contact.db
	// files have the same relative path; the account directory name is part of
	// the cache name. Each run gets its own directory so concurrent collections
	// cannot delete each other's plaintext copies.
	if err := os.MkdirAll(weChatCacheDir(), 0o700); err != nil {
		result.reason = "cannot create the decryption cache: " + err.Error()
		return result
	}
	dir, err := os.MkdirTemp(weChatCacheDir(), "v4-")
	if err != nil {
		result.reason = "cannot create the decryption cache: " + err.Error()
		return result
	}
	result.dir = dir
	for _, src := range files {
		salt := wechat4SaltOfFile(src)
		key := keys[salt]
		if len(key) == 0 {
			result.skipped = append(result.skipped, filepath.Base(src))
			continue
		}
		dst := filepath.Join(dir, wechatCacheNameV4(src))
		if err := weChatDecryptDatabaseV4(key, src, dst); err != nil {
			result.skipped = append(result.skipped, filepath.Base(src))
			continue
		}
		result.paths[src] = dst
	}
	return result
}

// wechat4ContactDBs lists the 4.x contact databases (db_storage/contact/contact.db
// and contact_fts.db is skipped) among the discovered database files.
func wechat4ContactDBs(files []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, f := range files {
		if !isWeChatV4Path(f) {
			continue
		}
		if !strings.EqualFold(filepath.Base(f), "contact.db") ||
			!strings.EqualFold(filepath.Base(filepath.Dir(f)), "contact") {
			continue
		}
		key := strings.ToLower(filepath.Clean(f))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// wechatAccountOf extracts the owning account directory name from a database
// path: <root>/xwechat_files/<account>/db_storage/... or <container>/<account>/Msg/...
func wechatAccountOf(path string) string {
	norm := filepath.ToSlash(filepath.Clean(path))
	lower := strings.ToLower(norm)
	if idx := strings.Index(lower, "/xwechat_files/"); idx >= 0 {
		rest := norm[idx+len("/xwechat_files/"):]
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			return rest[:slash]
		}
	}
	dir := filepath.Dir(path)
	if strings.EqualFold(filepath.Base(dir), "Msg") {
		dir = filepath.Dir(dir)
	}
	base := filepath.Base(dir)
	if strings.EqualFold(filepath.Base(filepath.Dir(dir)), "WeChat Files") {
		return base
	}
	return ""
}

// exportWeChat4Contacts decrypts the WeChat 4.x contact databases and returns
// JSON Lines plus diagnostic comments in the same envelope as the 3.x export.
func exportWeChat4Contacts(files []string) string {
	var sb strings.Builder
	sb.WriteString("=== wechat contacts ===\n")
	contactFiles := wechat4ContactDBs(files)
	if len(contactFiles) == 0 {
		sb.WriteString("(no WeChat 4.x contact database found)\n")
		fmt.Fprintf(&sb, "# total_contacts=0\n")
		return sb.String()
	}
	decrypted := wechat4DecryptAll(contactFiles)
	defer decrypted.cleanup()
	seen := make(map[string]bool)
	total := 0
	for _, src := range contactFiles {
		dst, ok := decrypted.paths[src]
		if !ok {
			continue
		}
		db, cleanup, err := openWeChatDB(dst)
		if err != nil {
			continue
		}
		contacts := queryWeChatContacts(db)
		cleanup()
		account := wechatAccountOf(src)
		for _, c := range contacts {
			key := strings.ToLower(c.Wxid)
			if seen[key] {
				continue
			}
			seen[key] = true
			c.Account = account
			line, err := json.Marshal(c)
			if err != nil {
				continue
			}
			sb.WriteString(string(line))
			sb.WriteString("\n")
			total++
		}
	}
	if total == 0 {
		sb.WriteString("(no readable contacts found)\n")
	}
	fmt.Fprintf(&sb, "# total_contacts=%d\n", total)
	if decrypted.reason != "" {
		fmt.Fprintf(&sb, "# decrypt_error: %s\n", decrypted.reason)
		fmt.Fprintf(&sb, "# encrypted_dbs=%d\n", len(contactFiles))
		return sb.String()
	}
	fmt.Fprintf(&sb, "# decrypted_dbs=%d of %d (WeChat 4.x)\n", len(decrypted.paths), len(contactFiles))
	if remaining := wechatEncryptedRemaining(contactFiles, decrypted); len(remaining) > 0 {
		fmt.Fprintf(&sb, "# encrypted_dbs=%d\n", len(remaining))
		fmt.Fprintf(&sb, "# encrypted: %s\n", strings.Join(remaining, "; "))
	}
	return sb.String()
}

// ── NTQQ (QQ 9.x) ─────────────────────────────────────────────────────────

// qqNTQQReadDBContacts reads contact rows from one decrypted NTQQ database.
// NTQQ tables use numeric column names (1002 uin, 20002 nickname, 20009 remark,
// 20011 signature, 1001 QID, 60001 group code, 60007 group name, 60026 group
// remark) instead of the text column names legacy clients used; text-named
// tables fall back to the shared qqTableContacts reader.
func qqNTQQReadDBContacts(dbPath, base string) []qqContact {
	db, cleanup, err := qqOpenDB(dbPath)
	if err != nil {
		return nil
	}
	defer cleanup()
	// Merge rows of the same QQ number across tables: buddy_list only carries
	// the QID, profile_info_v6 carries nickname/remark. profile_info_v6 is read
	// first so its richer row seeds the entry.
	byKey := make(map[string]qqContact)
	var order []string
	merge := func(rows []qqContact) {
		for _, c := range rows {
			key := c.Kind + ":" + c.UIN
			cur, ok := byKey[key]
			if !ok {
				byKey[key] = c
				order = append(order, key)
				continue
			}
			if cur.Nickname == "" {
				cur.Nickname = c.Nickname
			}
			if cur.Remark == "" {
				cur.Remark = c.Remark
			}
			if cur.Alias == "" {
				cur.Alias = c.Alias
			}
			if cur.Source == "" {
				cur.Source = c.Source
			}
			byKey[key] = cur
		}
	}
	tables := qqTableNames(db)
	sort.SliceStable(tables, func(i, j int) bool {
		rank := func(name string) int {
			lower := strings.ToLower(name)
			switch {
			case strings.Contains(lower, "profile_info_v6"):
				return 0
			case strings.Contains(lower, "group_detail_info"):
				return 1
			case strings.Contains(lower, "buddy_list"), strings.Contains(lower, "group_list"):
				return 2
			}
			return 3
		}
		return rank(tables[i]) < rank(tables[j])
	})
	for _, table := range tables {
		lower := strings.ToLower(table)
		if !strings.Contains(lower, "buddy_list") && !strings.Contains(lower, "profile_info_v6") &&
			!strings.Contains(lower, "group_detail_info") && !strings.Contains(lower, "group_list") {
			continue
		}
		cols, colErr := qqTableColumns(db, table)
		if colErr != nil {
			continue
		}
		if n, ok := qqNumericTableContacts(db, table, cols, base); ok {
			merge(n)
			continue
		}
		if kind, ok := qqContactTableName(table); ok {
			merge(qqTableContacts(db, table, kind, base+"/"+table))
		}
	}
	out := make([]qqContact, 0, len(order))
	for _, key := range order {
		out = append(out, byKey[key])
	}
	return out
}

// qqNumericTableContacts reads an NTQQ table whose columns are numeric field
// ids. It returns ok=false when the table has no numeric uin/group-code column
// (the caller then tries the legacy text-column reader).
func qqNumericTableContacts(db *sql.DB, table string, cols map[string]string, base string) ([]qqContact, bool) {
	lower := strings.ToLower(table)
	isGroup := strings.Contains(lower, "group")
	pick := func(candidates ...string) string {
		for _, c := range candidates {
			if c == "" {
				continue
			}
			if _, ok := cols[c]; ok {
				return c
			}
		}
		return ""
	}
	var uin, nick, remark, alias string
	if isGroup {
		uin = pick("60001", "groupcode", "group_code", "groupuin", "group_id")
		nick = pick("60007", "groupname", "group_name")
		remark = pick("60026", "remark", "memo")
	} else {
		uin = pick("1002", "uin", "uin_str", "uid")
		nick = pick("20002", "nickname", "nick", "nick_name")
		remark = pick("20009", "20010", "remark", "remark_name", "memo")
		alias = pick("1001", "qid", "alias", "alias_name")
	}
	// A numeric field id must exist. A table with only a text name column is
	// left to the legacy reader.
	if uin == "" || !isNumericColumnName(uin) {
		return nil, false
	}
	expr := func(name string) string {
		if name == "" {
			return "''"
		}
		return `IFNULL(CAST("` + name + `" AS TEXT),'')`
	}
	// #nosec G201 -- identifiers come from PRAGMA table_info of this file, never
	// from request input, and are quoted by quoteSQLiteIdent.
	query := fmt.Sprintf(`SELECT %s, %s, %s, %s FROM %s LIMIT %d`,
		expr(uin), expr(nick), expr(remark), expr(alias), quoteSQLiteIdent(table), qqMaxRowsPerTable)
	rows, err := db.Query(query)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	kind := "friend"
	if isGroup {
		kind = "group"
	}
	var out []qqContact
	for rows.Next() {
		var number, nickVal, remarkVal, aliasVal string
		if rows.Scan(&number, &nickVal, &remarkVal, &aliasVal) != nil {
			continue
		}
		number = strings.TrimSpace(number)
		if number == "" || !isDigits(number) {
			continue
		}
		out = append(out, qqContact{
			UIN:      number,
			Nickname: strings.TrimSpace(nickVal),
			Remark:   strings.TrimSpace(remarkVal),
			Alias:    strings.TrimSpace(aliasVal),
			Kind:     kind,
			Source:   base + "/" + table,
		})
	}
	return out, true
}

func isNumericColumnName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// exportQQContactsDecrypted decrypts the NTQQ databases of every discovered
// account with the passphrase recovered from the running QQ process, then
// returns the contact rows in the same JSON Lines envelope as exportQQContacts.
func exportQQContactsDecrypted(containers []string) string {
	var sb strings.Builder
	sb.WriteString("=== qq contacts ===\n")
	files := qqAccountDBs(containers)
	if len(files) == 0 {
		sb.WriteString("(QQ contact data not found or not on Windows)\n")
		if len(containers) > 0 {
			fmt.Fprintf(&sb, "# probed: %s\n", strings.Join(containers, "; "))
		}
		return sb.String()
	}
	// Only encrypted databases need the live process. Plaintext databases are
	// read directly, so a profile that is already decrypted still works while
	// QQ is closed.
	encryptedCount := 0
	for _, path := range files {
		if kind, _, _ := qqContainerInfo(path); kind != qqContainerPlain {
			encryptedCount++
		}
	}
	var passphrases [][]byte
	var keyErr error
	if encryptedCount > 0 {
		passphrases, keyErr = qqNTKeyExtractor(containers)
	}
	seen := make(map[string]struct{})
	total := 0
	okCount, failCount := 0, 0
	tmpDir := ""
	defer func() {
		if tmpDir != "" {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	writeContacts := func(contacts []qqContact) {
		for _, c := range contacts {
			key := c.Kind + ":" + c.UIN
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			line, marshalErr := json.Marshal(c)
			if marshalErr != nil {
				continue
			}
			sb.WriteString(string(line))
			sb.WriteString("\n")
			total++
		}
	}
	for _, path := range files {
		kind, _, _ := qqContainerInfo(path)
		switch kind {
		case qqContainerPlain:
			writeContacts(qqNTQQReadDBContacts(path, filepath.Base(path)))
		case qqContainerNTQQ:
			if keyErr != nil || len(passphrases) == 0 {
				failCount++
				continue
			}
			// Several accounts may carry different passphrases; try every
			// verified candidate until one opens this database.
			var plain []byte
			var openErr error
			opened := false
			for _, pass := range passphrases {
				plain, _, openErr = qqNTQQOpen(path, pass)
				if openErr == nil {
					opened = true
					break
				}
			}
			if !opened {
				failCount++
				continue
			}
			if tmpDir == "" {
				if err := os.MkdirAll(weChatCacheDir(), 0o700); err != nil {
					failCount++
					break
				}
				tmpDir, openErr = os.MkdirTemp(weChatCacheDir(), "qqnt-")
				if openErr != nil {
					failCount++
					break
				}
			}
			dbPath := filepath.Join(tmpDir, filepath.Base(path)+".plain.sqlite")
			if writeErr := os.WriteFile(dbPath, plain, 0o600); writeErr != nil {
				failCount++
				continue
			}
			okCount++
			writeContacts(qqNTQQReadDBContacts(dbPath, filepath.Base(path)))
			_ = os.Remove(dbPath)
		default:
			failCount++
		}
	}
	if total == 0 {
		sb.WriteString("(no readable contacts found)\n")
	}
	fmt.Fprintf(&sb, "# total_contacts=%d\n", total)
	fmt.Fprintf(&sb, "# ntqq_decrypt: %d ok, %d failed\n", okCount, failCount)
	if keyErr != nil {
		fmt.Fprintf(&sb, "# decrypt_error: %s\n", keyErr.Error())
	}
	return sb.String()
}

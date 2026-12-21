//go:build windows
// +build windows

package main

// Windows implementation of credential_purge. Saved logins are removed from:
//   - chrome: every profile's "Login Data" SQLite file (rows deleted, not the file)
//   - 360:    360 Secure Browser / 360 Chrome Chromium "Login Data" profiles
//   - sogou:  Sogou Explorer Chromium "Login Data" profiles
//   - ie:     WinINet saved credentials under HKCU\...\Internet Explorer\IntelliForm Values
//   - qq / skype / telegram: reported honestly as having no enumerated saved-login
//     store here (their session material is handled by the dedicated tasks;
//     chat history is never touched by a purge).
// Cookies, history and chat databases are never opened by this file.

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
	_ "modernc.org/sqlite"
)

// purgeTargetCredsPlatform runs the per-target table for one validated target.
func purgeTargetCredsPlatform(target string) (removed, failed, before int, notes string, err error) {
	homes := purgeUserHomes("windows", os.Getenv)
	switch target {
	case "chrome":
		return purgeChromiumTarget(homes, "chrome")
	case "360":
		return purgeChromiumTarget(homes, "360")
	case "sogou":
		return purgeChromiumTarget(homes, "sogou")
	case "ie":
		return purgeWinInetCreds()
	}
	return 0, 0, 0, "no saved-login store located for this target", nil
}

// chromiumLoginDataFiles returns the "Login Data" candidate files of a home
// directory for a Chromium-family target. The pure path table lives in
// task_purge_creds.go so the parser tests compile on every host.

// purgeChromiumTarget deletes saved login rows from every profile of one
// Chromium-family target and reports how many rows were removed.
func purgeChromiumTarget(homes []string, target string) (removed, failed, before int, notes string, err error) {
	filesSeen := 0
	for _, home := range homes {
		for _, path := range chromiumLoginDataFiles(home, target) {
			if _, statErr := os.Stat(path); statErr != nil {
				continue
			}
			filesSeen++
			b, r, f, e := purgeOneLoginData(path)
			before += b
			removed += r
			failed += f
			if e != nil {
				failed++
				if notes == "" {
					notes = e.Error()
				} else {
					notes += "; " + e.Error()
				}
			}
		}
	}
	if filesSeen == 0 {
		return 0, 0, 0, "no Login Data profiles found for this target", nil
	}
	return removed, failed, before, fmt.Sprintf("%d Login Data profile(s) scanned; %d saved login(s) removed; %s cookies and history untouched", filesSeen, removed, target), nil
}

// purgeOneLoginData removes saved login rows from one SQLite Login Data file.
// It returns the before count, rows removed, failures and any real error.
func purgeOneLoginData(path string) (before, removed, failed int, err error) {
	if fi, statErr := os.Stat(path); statErr != nil {
		return 0, 0, 0, fmt.Errorf("stat %s: %v", filepath.Base(path), statErr)
	} else if fi.Size() < 32 {
		return 0, 0, 0, nil
	}
	db, openErr := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=rw")
	if openErr != nil {
		return 0, 0, 0, fmt.Errorf("%s: %v", filepath.Base(path), openErr)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// A client holding the database (Chrome running) yields a locked error;
	// report it honestly instead of pretending the login was removed.
	if err := db.QueryRow("SELECT COUNT(*) FROM logins").Scan(&before); err != nil {
		return 0, 0, 0, fmt.Errorf("%s: unable to read logins table (client open or unknown schema): %v", filepath.Base(path), err)
	}
	// Delete only rows that carry a saved username/password (or are blacklisted
	// "never save" placeholders); the table has no other purpose in Chrome.
	res, delErr := db.Exec("DELETE FROM logins WHERE length(password_value) > 0 OR length(username_value) > 0")
	if delErr != nil {
		return before, 0, 0, fmt.Errorf("%s: delete logins failed: %v", filepath.Base(path), delErr)
	}
	affected, _ := res.RowsAffected()
	if affected > 0 {
		// VACUUM clears the freed pages so the encrypted blobs do not linger.
		_, _ = db.Exec("VACUUM")
	}
	return before, int(affected), 0, nil
}

// purgeWinInetCreds removes saved WinINet autocomplete/credential values from
// the current user's registry hive. Other users' hives are not loaded here.
func purgeWinInetCreds() (removed, failed, before int, notes string, err error) {
	const keyPath = `Software\Microsoft\Internet Explorer\IntelliForm Values`
	k, openErr := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.READ|registry.SET_VALUE)
	if openErr != nil {
		if openErr == registry.ErrNotExist {
			return 0, 0, 0, "no saved WinINet credentials found", nil
		}
		return 0, 0, 0, "", fmt.Errorf("wininet credential store: %v", openErr)
	}
	defer k.Close()
	names, listErr := k.ReadValueNames(-1)
	if listErr != nil {
		return 0, 0, 0, "", fmt.Errorf("wininet credential store: %v", listErr)
	}
	before = len(names)
	for _, name := range names {
		if delErr := k.DeleteValue(name); delErr != nil {
			failed++
			continue
		}
		removed++
	}
	return removed, failed, before, "WinINet saved credential values removed", nil
}

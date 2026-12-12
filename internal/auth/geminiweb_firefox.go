package auth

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
	"strings"
	"time"
)

// ImportFirefoxCookies finds the most recently active Firefox profile's cookies.sqlite,
// copies it to a private 0700 temp directory so an open Firefox browser never blocks,
// extracts Google/Gemini cookies using python3/python/sqlite3 if present on host, and
// delegates to ImportCookies (which auto-expands /u/{N}/ multi-account slots).
func (m *GeminiWebManager) ImportFirefoxCookies(ctx context.Context, profileHint string) ([]GeminiWebAccountSummary, error) {
	dbPath, profName, err := findFirefoxCookieDB(profileHint)
	if err != nil {
		return nil, err
	}
	rawJSON, err := readFirefoxGoogleCookiesJSON(ctx, dbPath)
	if err != nil {
		return nil, err
	}
	return m.ImportCookies(ctx, rawJSON, "firefox", fmt.Sprintf("Firefox (%s)", profName), true)
}

func firefoxProfileRoots() []string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" && home != "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		if appData == "" {
			return nil
		}
		return []string{filepath.Join(appData, "Mozilla", "Firefox", "Profiles")}
	case "darwin":
		if home == "" {
			return nil
		}
		return []string{filepath.Join(home, "Library", "Application Support", "Firefox", "Profiles")}
	default:
		if home == "" {
			return nil
		}
		return []string{
			filepath.Join(home, ".mozilla", "firefox"),
			filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
			filepath.Join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
		}
	}
}

func findFirefoxCookieDB(profileHint string) (string, string, error) {
	type candidate struct {
		dbPath  string
		name    string
		modTime int64
	}
	var cands []candidate
	for _, root := range firefoxProfileRoots() {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if profileHint != "" && !strings.Contains(strings.ToLower(e.Name()), strings.ToLower(profileHint)) {
				continue
			}
			db := filepath.Join(root, e.Name(), "cookies.sqlite")
			info, err := os.Stat(db)
			if err != nil || info.IsDir() {
				continue
			}
			cands = append(cands, candidate{
				dbPath:  db,
				name:    e.Name(),
				modTime: info.ModTime().UnixNano(),
			})
		}
	}
	if len(cands) == 0 {
		return "", "", errors.New("no Firefox cookies.sqlite found; sign in to gemini.google.com in Firefox or paste Cookie JSON instead")
	}
	sort.Slice(cands, func(i, j int) bool {
		return cands[i].modTime > cands[j].modTime
	})
	return cands[0].dbPath, cands[0].name, nil
}

func readFirefoxGoogleCookiesJSON(ctx context.Context, dbPath string) ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "agy-gw-ff-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	for _, suffix := range []string{"", "-wal", "-shm"} {
		src := dbPath + suffix
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(tmpDir, "cookies.sqlite"+suffix)
		if err := copyFilePrivate(src, dst); err != nil && suffix == "" {
			return nil, fmt.Errorf("copy Firefox cookies.sqlite: %w", err)
		}
	}
	tmpDB := filepath.Join(tmpDir, "cookies.sqlite")
	tmpWAL := filepath.Join(tmpDir, "cookies.sqlite-wal")

	// Try zero-dependency pure-Go SQLite + WAL reader first.
	if cookies, err := readFirefoxGoogleCookiesPureGo(tmpDB, tmpWAL); err == nil && len(cookies) > 0 {
		if raw, merr := json.Marshal(cookies); merr == nil {
			return raw, nil
		}
	}

	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Prefer python3/python/py (stdlib sqlite3 handles WAL cleanly without extra binary deps).
	pyScript := `import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
rows = con.execute("SELECT name, value, host, path, isSecure, isHttpOnly, expiry FROM moz_cookies WHERE host LIKE '%google.com'").fetchall()
print(json.dumps([{"name": r[0], "value": r[1], "domain": r[2], "path": r[3] or "/", "secure": bool(r[4]), "httpOnly": bool(r[5]), "expirationDate": float(r[6] or 0)} for r in rows]))`

	type runner struct {
		bin  string
		args []string
	}
	var runners []runner
	for _, py := range []string{"python3", "python"} {
		if p, err := exec.LookPath(py); err == nil {
			runners = append(runners, runner{bin: p, args: []string{"-c", pyScript, tmpDB}})
		}
	}
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("py"); err == nil {
			runners = append(runners, runner{bin: p, args: []string{"-3", "-c", pyScript, tmpDB}})
		}
	}

	for _, run := range runners {
		out, err := exec.CommandContext(rCtx, run.bin, run.args...).Output()
		if err == nil && len(strings.TrimSpace(string(out))) > 2 {
			var parsed []GeminiWebCookie
			if json.Unmarshal(out, &parsed) == nil && len(parsed) > 0 {
				return out, nil
			}
		}
	}

	if sq, err := exec.LookPath("sqlite3"); err == nil {
		out, err := exec.CommandContext(rCtx, sq, "-json", tmpDB,
			`SELECT name, value, host AS domain, COALESCE(NULLIF(path,''),'/') AS path, isSecure AS secure, isHttpOnly AS httpOnly, COALESCE(expiry,0) AS expirationDate FROM moz_cookies WHERE host LIKE '%google.com';`).Output()
		if err == nil && len(strings.TrimSpace(string(out))) > 2 {
			return out, nil
		}
	}

	return nil, errors.New("could not read Firefox cookies.sqlite automatically (python3/sqlite3 CLI not found); please paste Cookie JSON instead")
}

func copyFilePrivate(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

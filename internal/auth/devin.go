package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// devin.go — Devin (Cognition) credential resolution.
//
// Cognition does not sell raw SWE inference API access; the inference backend
// (server.codeium.com) authenticates with a `devin-session-token$...` token
// that first-party clients (Devin Desktop, Devin CLI, IDE extension) mint
// through their own sign-in. agy-byom therefore does not re-implement an
// OAuth flow: signing in means detecting an existing first-party login on
// this machine, or pasting a token the user copied from one.
//
// Resolution priority (mirrors the Kiro chain):
//  1. apiKey saved on the provider entry (manual paste through Studio/CLI)
//  2. agy-byom's own saved sign-in file (<configDir>/devin/devin-auth-token.json)
//  3. Devin CLI credentials (~/.config/devin/credentials.toml and platform variants)
//  4. Devin Desktop globalStorage state.vscdb (plus its -wal sibling)
//
// The token string is distinctive enough (`devin-session-token$` + base64url
// payload) that scanning raw file bytes is reliable regardless of container
// format — TOML, SQLite pages or the SQLite WAL, which is where fresh writes
// land before checkpointing. Files are re-read on every resolution so tokens
// rotated by the source application are picked up transparently.

const devinTokenPrefix = "devin-session-token$"

var devinTokenRe = regexp.MustCompile(`devin-session-token\$[A-Za-z0-9._~\-]+`)

// DevinAuth is a resolved credential set for one upstream call.
type DevinAuth struct {
	Token  string `json:"-"`
	Source string `json:"source"` // "provider-key" | "signin" | "devin-cli" | "devin-desktop"
	Path   string `json:"path,omitempty"`
}

// Header applies the upstream authentication headers.
func (a DevinAuth) Header(h http.Header) {
	h.Set("X-Api-Key", a.Token)
}

type devinSavedToken struct {
	Token   string `json:"token"`
	Source  string `json:"source"`
	SavedAt string `json:"savedAt"`
}

var (
	devinAccountMu   sync.Mutex
	devinAccountPath = ""
	devinHTTPMu      sync.Mutex
	devinHTTP        = &http.Client{Timeout: 30 * time.Second}
)

// SetDevinTransport routes auth-probe HTTP through the gateway's proxy-aware transport.
func SetDevinTransport(rt http.RoundTripper) {
	devinHTTPMu.Lock()
	devinHTTP = &http.Client{Timeout: 30 * time.Second, Transport: rt}
	devinHTTPMu.Unlock()
}

func devinClient() *http.Client {
	devinHTTPMu.Lock()
	defer devinHTTPMu.Unlock()
	return devinHTTP
}

// SetDevinAccountPath overrides where the saved sign-in token is stored.
func SetDevinAccountPath(p string) {
	devinAccountMu.Lock()
	devinAccountPath = p
	devinAccountMu.Unlock()
}

// DevinAccountPath returns the active saved-token path.
func DevinAccountPath() string {
	devinAccountMu.Lock()
	defer devinAccountMu.Unlock()
	if devinAccountPath != "" {
		return devinAccountPath
	}
	return defaultDevinAccountPath()
}

func defaultDevinAccountPath() string {
	if dir := strings.TrimSpace(os.Getenv("AGY_BYOM_CONFIG_DIR")); dir != "" {
		return filepath.Join(dir, "devin", "devin-auth-token.json")
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return filepath.Join(".", "devin-auth-token.json")
	}
	return filepath.Join(dir, "agy-byom", "devin", "devin-auth-token.json")
}

// scanDevinToken extracts the first plausible session token from raw bytes.
func scanDevinToken(b []byte) string {
	loc := devinTokenRe.FindIndex(b)
	if loc == nil {
		return ""
	}
	tok := string(b[loc[0]:loc[1]])
	// sanity: real tokens carry a JWT payload after the prefix
	if len(tok) < len(devinTokenPrefix)+20 {
		return ""
	}
	return tok
}

// devinDesktopStatePaths returns per-OS candidate locations of Devin Desktop's
// state.vscdb (and its WAL sibling, where fresh writes live).
func devinDesktopStatePaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var bases []string
	switch runtime.GOOS {
	case "windows":
		if ad := os.Getenv("APPDATA"); ad != "" {
			bases = append(bases, filepath.Join(ad, "devin"))
		}
		bases = append(bases, filepath.Join(home, "AppData", "Roaming", "devin"))
	case "darwin":
		bases = append(bases, filepath.Join(home, "Library", "Application Support", "devin"))
	default:
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			bases = append(bases, filepath.Join(xdg, "devin"))
		}
		bases = append(bases, filepath.Join(home, ".config", "devin"))
	}
	var out []string
	for _, b := range bases {
		out = append(out,
			filepath.Join(b, "User", "globalStorage", "state.vscdb-wal"),
			filepath.Join(b, "User", "globalStorage", "state.vscdb"),
		)
	}
	return out
}

// devinCLICredentialPaths returns candidate locations of the Devin CLI's
// credentials.toml.
func devinCLICredentialPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []string
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		out = append(out, filepath.Join(xdg, "devin", "credentials.toml"))
	}
	out = append(out, filepath.Join(home, ".config", "devin", "credentials.toml"))
	if runtime.GOOS == "windows" {
		if ad := os.Getenv("APPDATA"); ad != "" {
			out = append(out, filepath.Join(ad, "devin", "credentials.toml"))
		}
	}
	if runtime.GOOS == "darwin" {
		out = append(out, filepath.Join(home, "Library", "Application Support", "devin", "credentials.toml"))
	}
	return out
}

// devinScanFile reads at most a bounded prefix of path and scans it for a token.
func devinScanFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	// state.vscdb is small (a few MB) but cap the scan so a giant WAL or
	// corrupt file never blows memory; tokens sit in the auth row, which is
	// written early and rarely moves.
	buf := make([]byte, 16*1024*1024)
	// ReadFull because a single Read can short-read large state files; tokens
	// missed that way silently break resolution. EOF/UnexpectedEOF just mean
	// the file is smaller than the cap, which is fine.
	n, _ := io.ReadFull(f, buf)
	if n == 0 {
		return ""
	}
	return scanDevinToken(buf[:n])
}

// DevinSource describes one credential source's state for the sign-in UI.
type DevinSource struct {
	Kind  string `json:"kind"`  // devin-cli | devin-desktop
	Path  string `json:"path"`  // file that yielded the token (or would)
	Found bool   `json:"found"` // a token is present right now
}

// DevinDetect reports which first-party credential sources exist on this
// machine, without validating the tokens upstream.
func DevinDetect() []DevinSource {
	var out []DevinSource
	seenCLI := false
	for _, p := range devinCLICredentialPaths() {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			out = append(out, DevinSource{Kind: "devin-cli", Path: p, Found: devinScanFile(p) != ""})
			seenCLI = true
			break
		}
	}
	if !seenCLI {
		paths := devinCLICredentialPaths()
		p := ""
		if len(paths) > 0 {
			p = paths[0]
		}
		out = append(out, DevinSource{Kind: "devin-cli", Path: p, Found: false})
	}
	for _, p := range devinDesktopStatePaths() {
		if strings.HasSuffix(p, "-wal") {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			out = append(out, DevinSource{Kind: "devin-desktop", Path: p, Found: devinScanFirstMatch(p) != ""})
			return out
		}
	}
	out = append(out, DevinSource{Kind: "devin-desktop", Path: "", Found: false})
	return out
}

// devinScanFirstMatch scans the main state file first, then the WAL.
func devinScanFirstMatch(mainPath string) string {
	if tok := devinScanFile(mainPath); tok != "" {
		return tok
	}
	return devinScanFile(mainPath + "-wal")
}

// resolveDevinFromFiles walks the external credential sources in priority order.
func resolveDevinFromFiles() *DevinAuth {
	for _, p := range devinCLICredentialPaths() {
		if tok := devinScanFile(p); tok != "" {
			return &DevinAuth{Token: tok, Source: "devin-cli", Path: p}
		}
	}
	for _, p := range devinDesktopStatePaths() {
		if tok := devinScanFile(p); tok != "" {
			clean := strings.TrimSuffix(p, "-wal")
			return &DevinAuth{Token: tok, Source: "devin-desktop", Path: clean}
		}
	}
	return nil
}

func readDevinSaved() *devinSavedToken {
	b, err := os.ReadFile(DevinAccountPath())
	if err != nil {
		return nil
	}
	var sv devinSavedToken
	if json.Unmarshal(b, &sv) != nil || sv.Token == "" {
		return nil
	}
	return &sv
}

// SaveDevinToken persists a validated token as agy-byom's own sign-in credential.
func SaveDevinToken(token, source string) error {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, devinTokenPrefix) {
		return fmt.Errorf("not a devin session token (expected prefix %q)", devinTokenPrefix)
	}
	sv := devinSavedToken{Token: token, Source: source, SavedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	b, err := json.Marshal(sv)
	if err != nil {
		return err
	}
	path := DevinAccountPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0o600)
}

// SignOutDevin removes agy-byom's saved sign-in token. External sources
// (CLI/Desktop files) are never touched.
func SignOutDevin() error {
	err := os.Remove(DevinAccountPath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// DevinSignedIn reports whether any credential source currently yields a token.
func DevinSignedIn() bool {
	if readDevinSaved() != nil {
		return true
	}
	return resolveDevinFromFiles() != nil
}

// DevinAuthFor resolves the credential for one upstream call. apiKey is the
// provider entry's own key (manual paste); empty means rely on detected
// sources. Files are re-scanned every time — cheap at these sizes — so token
// rotation by Devin Desktop/CLI is picked up without any watcher.
func DevinAuthFor(_ context.Context, apiKey string) (DevinAuth, error) {
	if tok := strings.TrimSpace(apiKey); tok != "" {
		return DevinAuth{Token: tok, Source: "provider-key"}, nil
	}
	if sv := readDevinSaved(); sv != nil {
		src := sv.Source
		if src == "" {
			src = "signin"
		}
		return DevinAuth{Token: sv.Token, Source: src}, nil
	}
	if a := resolveDevinFromFiles(); a != nil {
		return *a, nil
	}
	return DevinAuth{}, fmt.Errorf("Devin isn't signed in: no session token found — sign in to Devin Desktop or the Devin CLI (devin login), or paste a token in BYOM Studio")
}

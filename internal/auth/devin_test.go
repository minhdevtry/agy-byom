package auth

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// isolateDevinEnv points every credential-search root at empty temp dirs so
// tests never see the host machine's real Devin Desktop/CLI sign-ins.
func isolateDevinEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("APPDATA", filepath.Join(home, "appdata"))
}

// withDevinHome isolates the saved-token path into a temp dir.
func withDevinHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "devin", "devin-auth-token.json")
	SetDevinAccountPath(p)
	t.Cleanup(func() { SetDevinAccountPath("") })
	return p
}

func devinTestToken() string {
	// shape-plausible token: prefix + >20 chars of base64url payload
	return "devin-session-token$eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig123"
}

func TestScanDevinToken(t *testing.T) {
	tok := devinTestToken()
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"toml", []byte("token = \"" + tok + "\"\n"), tok},
		{"sqlite noise", append(append([]byte{0x00, 0x53, 0x51, 0x4c}, []byte(tok)...), 0x00, 0xFF), tok},
		{"json", []byte(`{"windsurfAuthStatus":"{\"token\":\"` + tok + `\"}"}`), tok},
		{"missing", []byte("nothing here"), ""},
		{"too short", []byte("devin-session-token$abc"), ""},
		{"empty", nil, ""},
	}
	for _, tc := range cases {
		if got := scanDevinToken(tc.in); got != tc.want {
			t.Errorf("%s: scanDevinToken = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDevinAuthForProviderKeyWins(t *testing.T) {
	withDevinHome(t)
	a, err := DevinAuthFor(context.Background(), "devin-session-token$manualkey0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "provider-key" {
		t.Errorf("source = %q, want provider-key", a.Source)
	}
}

func TestDevinSaveAndResolveRoundtrip(t *testing.T) {
	isolateDevinEnv(t)
	p := withDevinHome(t)
	tok := devinTestToken()
	if err := SaveDevinToken(tok, "paste"); err != nil {
		t.Fatal(err)
	}
	// file permissions are restrictive
	if runtime.GOOS != "windows" {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			t.Errorf("perm = %o, want owner-only", st.Mode().Perm())
		}
	}
	a, err := DevinAuthFor(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Token != tok || a.Source != "paste" {
		t.Errorf("resolved = %+v — saved token should keep its original source", a)
	}
	// sign out removes it; resolution then falls through to the error
	if err := SignOutDevin(); err != nil {
		t.Fatal(err)
	}
	if _, err := DevinAuthFor(context.Background(), ""); err == nil {
		t.Error("expected error after sign-out (no external sources in test env)")
	}
}

func TestSaveDevinTokenRejectsNonToken(t *testing.T) {
	withDevinHome(t)
	if err := SaveDevinToken("sk-not-a-devin-token", "paste"); err == nil {
		t.Error("expected rejection of non-devin token")
	}
}

func TestDevinDetectWithCLIFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	if strings.EqualFold(os.Getenv("OS"), "Windows_NT") {
		t.Setenv("APPDATA", filepath.Join(home, "appdata"))
	}
	cliDir := filepath.Join(home, "xdg", "devin")
	if err := os.MkdirAll(cliDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tok := devinTestToken()
	if err := os.WriteFile(filepath.Join(cliDir, "credentials.toml"), []byte("[auth]\ntoken = \""+tok+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sources := DevinDetect()
	var cli *DevinSource
	for i := range sources {
		if sources[i].Kind == "devin-cli" {
			cli = &sources[i]
		}
	}
	if cli == nil {
		t.Fatal("no devin-cli source reported")
	}
	// on linux the xdg path is authoritative; on other platforms the first
	// existing credentials.toml wins — either way it must be found.
	if !cli.Found {
		t.Errorf("cli source not detected: %+v", cli)
	}
}

func TestDevinTokenPreviewMasks(t *testing.T) {
	tok := devinTestToken()
	pv := devinTokenPreview(tok)
	if pv == tok {
		t.Error("preview must not equal the full token")
	}
	if !strings.HasPrefix(pv, "devin-session-token$") {
		t.Errorf("preview lost the recognizable prefix: %q", pv)
	}
	if !strings.HasSuffix(pv, tok[len(tok)-4:]) {
		t.Errorf("preview should keep the last 4 chars: %q", pv)
	}
}

func TestDevinSignInScanFindsNothing(t *testing.T) {
	isolateDevinEnv(t)
	withDevinHome(t)
	validate := func(ctx context.Context, token string) error { return nil }
	si := NewDevinSignIn(validate)
	st, err := si.Start()
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "scanning" {
		t.Fatalf("state = %q, want scanning", st.State)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st = si.Status()
		if st.State == "awaiting_token" {
			return // expected resting state
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("never reached awaiting_token; last = %+v", si.Status())
}

func TestDevinSignInSubmitTokenValidatesAndSaves(t *testing.T) {
	isolateDevinEnv(t)
	p := withDevinHome(t)
	_ = p
	tok := devinTestToken()
	var gotToken string
	validate := func(ctx context.Context, token string) error {
		gotToken = token
		return nil
	}
	si := NewDevinSignIn(validate)
	st, err := si.SubmitToken("  " + tok + "  ") // whitespace tolerated
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "validating" {
		t.Fatalf("state = %q, want validating", st.State)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st = si.Status()
		if st.State == "done" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.State != "done" {
		t.Fatalf("state = %q, want done; %+v", st.State, st)
	}
	if gotToken != tok {
		t.Errorf("validator saw %q, want trimmed %q", gotToken, tok)
	}
	if !st.SignedIn {
		t.Error("status should report signed in after paste adopt")
	}
	if st.TokenPreview == "" {
		t.Error("expected a masked token preview in status")
	}
	// resolution must now yield the pasted token
	a, err := DevinAuthFor(context.Background(), "")
	if err != nil || a.Token != tok {
		t.Errorf("resolution after paste = %+v, %v", a, err)
	}
}

func TestDevinSignInRejectsBadTokenShape(t *testing.T) {
	withDevinHome(t)
	si := NewDevinSignIn(nil)
	if _, err := si.SubmitToken("sk-live-whatever"); err == nil {
		t.Error("expected shape rejection")
	}
}

func TestDevinSignInValidationFailure(t *testing.T) {
	withDevinHome(t)
	validate := func(ctx context.Context, token string) error {
		return context.DeadlineExceeded
	}
	si := NewDevinSignIn(validate)
	if _, err := si.SubmitToken(devinTestToken()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := si.Status()
		if st.State == "failed" {
			if !strings.Contains(st.Error, "validation failed") {
				t.Errorf("error = %q", st.Error)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("never failed; last = %+v", si.Status())
}

func TestDevinSignInCancelNoDeadlock(t *testing.T) {
	withDevinHome(t)
	si := NewDevinSignIn(nil)
	done := make(chan struct{})
	go func() {
		si.Cancel()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Cancel deadlocked")
	}
}

package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func workbuddyJSON(data any, code int, status int) []byte {
	b, _ := json.Marshal(map[string]any{"code": code, "data": data})
	return b
}

func setupWorkBuddyTest(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	SetWorkBuddyAccountPath(filepath.Join(dir, "workbuddy", "workbuddy-auth-token.json"))
	SetWorkBuddyOriginForTest(srv.URL)
	SetWorkBuddyTransport(nil)
	SetWorkBuddyLoginTimingForTest(2*time.Second, 20*time.Millisecond)
	ResetWorkBuddyCatalogForTest()
	ResetWorkBuddyCreditsForTest()
	t.Cleanup(func() {
		SetWorkBuddyOriginForTest("")
		SetWorkBuddyLoginTimingForTest(0, 0)
		_ = SignOutWorkBuddy()
		ResetWorkBuddyCatalogForTest()
		ResetWorkBuddyCreditsForTest()
	})
	return srv
}

func writeWorkBuddySession(t *testing.T, sess WorkBuddySession) {
	t.Helper()
	if err := saveWorkBuddySession(sess); err != nil {
		t.Fatal(err)
	}
	clearWorkBuddyAuthCache()
}

func liveSession() WorkBuddySession {
	return WorkBuddySession{
		Type: "oauth", Origin: WorkBuddyOrigin, Access: "ACCESS", Refresh: "REFRESH",
		Expires: time.Now().Add(time.Hour).UnixMilli(), Domain: "www.workbuddy.ai", UserID: "user-1",
	}
}

func TestWorkBuddyLoginPendingThenSuccess(t *testing.T) {
	var tokenPolls, accountPolls atomic.Int32
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" || !strings.Contains(r.Header.Get("User-Agent"), "CLI/unknown WorkBuddy/5.8.4") {
			t.Errorf("missing compatibility user-agent: %q", r.Header.Get("User-Agent"))
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/plugin/auth/state":
			if r.URL.Query().Get("platform") != "workbuddy-ai" {
				t.Errorf("platform = %q", r.URL.Query().Get("platform"))
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://www.workbuddy.ai/login?state=s", "state": "s"}, 0, 200))
		case r.URL.Path == "/v2/plugin/auth/token":
			if tokenPolls.Add(1) == 1 {
				_, _ = w.Write(workbuddyJSON(nil, 11217, 200))
				return
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
		case r.URL.Path == "/v2/plugin/login/account":
			if r.Header.Get("Authorization") != "Bearer NEW_ACCESS" {
				t.Errorf("account poll auth = %q", r.Header.Get("Authorization"))
			}
			if accountPolls.Add(1) == 1 {
				_, _ = w.Write(workbuddyJSON(nil, 12151, 200))
				return
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"uid": "user-1", "enterpriseId": "tenant-1"}, 0, 200))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	var opened string
	sess, err := WorkBuddyLogin(context.Background(), func(u string) error { opened = u; return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Access != "NEW_ACCESS" || sess.UserID != "user-1" || sess.EnterpriseID != "tenant-1" {
		t.Fatalf("session = %+v", sess)
	}
	if opened != "https://www.workbuddy.ai/login?state=s" {
		t.Fatalf("opened %q", opened)
	}
	info, err := os.Stat(WorkBuddyAccountPath())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("token mode %o", info.Mode().Perm())
	}
}

func TestWorkBuddyLoginRejectsUntrustedURL(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://attacker.example/login", "state": "secret"}, 0, 200))
	})
	_, err := WorkBuddyLogin(context.Background(), func(string) error { return nil }, nil)
	if err == nil || !strings.Contains(err.Error(), "untrusted login URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestWorkBuddyLoginCancelAndTimeout(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/plugin/auth/state" {
			_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://www.workbuddy.ai/login", "state": "pending"}, 0, 200))
			return
		}
		_, _ = w.Write(workbuddyJSON(nil, 11217, 200))
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	if _, err := WorkBuddyLogin(ctx, func(string) error { return nil }, nil); err == nil {
		t.Fatal("expected cancel")
	}

	SetWorkBuddyLoginTimingForTest(40*time.Millisecond, 10*time.Millisecond)
	if _, err := WorkBuddyLogin(context.Background(), func(string) error { return nil }, nil); err == nil {
		t.Fatal("expected timeout")
	}
}

func TestWorkBuddyRefreshAndAuthHeaders(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/plugin/auth/token/refresh" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.Header.Get("X-Refresh-Token") != "REFRESH" || r.Header.Get("X-Auth-Refresh-Source") != "plugin" {
			t.Errorf("refresh headers missing")
		}
		_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
	})
	sess := liveSession()
	sess.Expires = time.Now().Add(30 * time.Second).UnixMilli()
	writeWorkBuddySession(t, sess)
	got, err := WorkBuddyAuthFor(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Access != "NEW_ACCESS" || got.Refresh != "NEW_REFRESH" || got.UserID != "user-1" {
		t.Fatalf("refreshed = %+v", got)
	}
	h, err := WorkBuddyAccountHeaders(got)
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("X-Product") != "SaaS" || h.Get("X-Requested-With") != "XMLHttpRequest" || h.Get("X-User-Id") != "user-1" {
		t.Fatalf("headers = %v", h)
	}
}

func TestWorkBuddyErrorsDoNotEchoSecrets(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":11212,"msg":"SECRET_TOKEN"}`)
	})
	writeWorkBuddySession(t, liveSession())
	_, _, err := DiscoverWorkBuddyModels(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agy-byom/internal/auth"
)

func TestWorkBuddyStatusJSON(t *testing.T) {
	cliEnv(t)
	stdout, _, err := runCLI(t, func() error { return cmdWorkBuddy([]string{"status", "--json"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, `"signedIn": false`) && !strings.Contains(stdout, `"signedIn":false`) {
		t.Fatalf("status json = %s", stdout)
	}
}

func TestWorkBuddyHelpForms(t *testing.T) {
	cliEnv(t)
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {}} {
		stdout, _, err := runCLI(t, func() error { return cmdWorkBuddy(args) })
		if err != nil {
			t.Fatalf("workbuddy %v: %v", args, err)
		}
		if !strings.Contains(stdout, "Usage: agy-byom workbuddy") {
			t.Fatalf("workbuddy %v did not print usage: %s", args, stdout)
		}
	}
}

func TestWorkBuddyJSONErrorsStayJSONAndNonZero(t *testing.T) {
	cliEnv(t)
	stdout, stderr, err := runCLI(t, func() error { return cmdWorkBuddy([]string{"nope", "--json"}) })
	if !errors.Is(err, errSilent) {
		t.Fatalf("want errSilent so the process exits non-zero, got %v (stdout=%s stderr=%s)", err, stdout, stderr)
	}
	if stderr != "" {
		t.Fatalf("json error must keep stderr clean, got %q", stderr)
	}
	var doc map[string]any
	if jerr := json.Unmarshal([]byte(stdout), &doc); jerr != nil {
		t.Fatalf("json error = %s (%v)", stdout, jerr)
	}
	if ok, _ := doc["ok"].(bool); ok {
		t.Fatalf("json error reported ok: %s", stdout)
	}
}

func TestWorkBuddyLoginJSONExposesURLWithoutTokens(t *testing.T) {
	cliEnv(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/plugin/auth/state":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{
				"authUrl": "https://www.workbuddy.ai/login?state=s", "state": "s",
			}})
		case r.URL.Path == "/v2/plugin/auth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{
				"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai",
			}})
		case r.URL.Path == "/v2/plugin/login/account":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"uid": "user-1"}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	auth.SetWorkBuddyOriginForTest(upstream.URL)
	auth.SetWorkBuddyLoginTimingForTest(2*time.Second, 20*time.Millisecond)
	prevOpen := openWorkBuddyBrowser
	openWorkBuddyBrowser = func(string) error { return nil }
	t.Cleanup(func() {
		openWorkBuddyBrowser = prevOpen
		auth.SetWorkBuddyOriginForTest("")
		auth.SetWorkBuddyLoginTimingForTest(0, 0)
		_ = auth.SignOutWorkBuddy()
	})

	stdout, stderr, err := runCLI(t, func() error { return cmdWorkBuddy([]string{"login", "--json"}) })
	if err != nil {
		t.Fatalf("login --json: %v stdout=%s stderr=%s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "https://www.workbuddy.ai/login?state=s") {
		t.Fatalf("login --json hid the login URL: %s", stdout)
	}
	if strings.Contains(stdout, "NEW_ACCESS") || strings.Contains(stdout, "NEW_REFRESH") || strings.Contains(stderr, "NEW_ACCESS") || strings.Contains(stderr, "NEW_REFRESH") {
		t.Fatalf("login --json printed tokens: stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, `"signedIn": true`) && !strings.Contains(stdout, `"signedIn":true`) {
		t.Fatalf("login --json missing success object: %s", stdout)
	}
}

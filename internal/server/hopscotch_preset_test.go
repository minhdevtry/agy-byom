package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"agy-byom/internal/config"
	"agy-byom/internal/telemetry"
)

// hopscotchProvider builds a provider config the same way `add-provider --preset hopscotch` does.
func hopscotchProvider(t *testing.T, baseURL string) config.ProviderConfig {
	t.Helper()
	p, ok := config.ProviderPresets()["hopscotch"]
	if !ok {
		t.Fatal("hopscotch preset missing")
	}
	if baseURL == "" {
		baseURL = p.BaseURL
	}
	return config.ProviderConfig{
		ID: p.ID, Name: p.Name, Enabled: true, API: p.API, AuthType: p.AuthType,
		BaseURL: baseURL, APIKey: config.NewSecret("hopscotch-test-key-123456"), Models: p.DefaultModels,
	}
}

func TestHopscotchPresetSendsKeyOnlyToExactHost(t *testing.T) {
	p := hopscotchProvider(t, "")
	u, err := url.Parse(p.BaseURL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "api.hopscotchlabs.ai" || u.Path != "/v1" {
		t.Fatalf("hopscotch preset must target https://api.hopscotchlabs.ai/v1, got %q", p.BaseURL)
	}
	if p.API != "openai-compatible" || p.AuthType != "bearer" {
		t.Fatalf("unexpected api/auth: %q/%q", p.API, p.AuthType)
	}
	if len(p.Models) != 1 || p.Models[0].ID != "z-ai/glm-5.3" || !p.Models[0].SupportsTools {
		t.Fatalf("unexpected default model: %+v", p.Models)
	}

	req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(p.BaseURL, "/")+"/chat/completions", nil)
	applyProviderAuth(req, p)
	if req.URL.Host != "api.hopscotchlabs.ai" {
		t.Fatalf("request host = %q", req.URL.Host)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer hopscotch-test-key-123456" {
		t.Fatalf("Authorization = %q", got)
	}
	for k := range req.Header {
		if k != "Authorization" {
			t.Fatalf("preset must not add extra headers, found %q", k)
		}
	}
}

func TestHopscotchPresetKeyDroppedOnCrossHostRedirect(t *testing.T) {
	var foreignAuth []string
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignAuth = append(foreignAuth, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer foreign.Close()
	foreignURL, _ := url.Parse(foreign.URL)
	target := "http://localhost:" + foreignURL.Port() + "/steal"

	var originAuth string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originAuth = r.Header.Get("Authorization")
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	dir := t.TempDir()
	store, err := config.NewStore(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv := New(store, telemetry.NewStore(filepath.Join(dir, "data")))

	p := hopscotchProvider(t, origin.URL+"/v1")
	req, _ := http.NewRequest(http.MethodGet, p.BaseURL+"/models", nil)
	applyProviderAuth(req, p)
	res, err := srv.httpClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	res.Body.Close()

	if originAuth != "Bearer hopscotch-test-key-123456" {
		t.Fatalf("origin should receive the key, got %q", originAuth)
	}
	if len(foreignAuth) != 1 {
		t.Fatalf("expected redirect to reach foreign host once, got %d", len(foreignAuth))
	}
	if foreignAuth[0] != "" {
		t.Fatalf("key leaked to foreign host on redirect: %q", foreignAuth[0])
	}
}

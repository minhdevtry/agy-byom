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

// bf16Provider builds a provider config the same way `add-provider --preset bf16` does.
func bf16Provider(t *testing.T, baseURL string) config.ProviderConfig {
	t.Helper()
	p, ok := config.ProviderPresets()["bf16"]
	if !ok {
		t.Fatal("bf16 preset missing")
	}
	if baseURL == "" {
		baseURL = p.BaseURL
	}
	return config.ProviderConfig{
		ID: p.ID, Name: p.Name, Enabled: true, API: p.API, AuthType: p.AuthType,
		BaseURL: baseURL, APIKey: config.NewSecret("bf16-test-key-123456"), Models: p.DefaultModels,
	}
}

func TestBF16PresetSendsKeyOnlyToExactHost(t *testing.T) {
	p := bf16Provider(t, "")
	u, err := url.Parse(p.BaseURL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "api.bf16.ai" || u.Path != "/v1" {
		t.Fatalf("bf16 preset must target https://api.bf16.ai/v1, got %q", p.BaseURL)
	}
	if p.API != "openai-compatible" || p.AuthType != "bearer" {
		t.Fatalf("unexpected api/auth: %q/%q", p.API, p.AuthType)
	}
	if len(p.Models) != 1 || p.Models[0].ID != "deepseek/deepseek-v4.1-flash-uncensored" ||
		!p.Models[0].SupportsTools || !p.Models[0].Reasoning ||
		p.Models[0].ContextWindow != 1048576 || p.Models[0].MaxTokens != 131072 {
		t.Fatalf("unexpected default model: %+v", p.Models)
	}

	req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(p.BaseURL, "/")+"/chat/completions", nil)
	applyProviderAuth(req, p)
	if req.URL.Host != "api.bf16.ai" {
		t.Fatalf("request host = %q", req.URL.Host)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer bf16-test-key-123456" {
		t.Fatalf("Authorization = %q", got)
	}
	for k := range req.Header {
		if k != "Authorization" {
			t.Fatalf("preset must not add extra headers, found %q", k)
		}
	}
}

func TestBF16PresetKeyDroppedOnCrossHostRedirect(t *testing.T) {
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

	p := bf16Provider(t, origin.URL+"/v1")
	req, _ := http.NewRequest(http.MethodGet, p.BaseURL+"/models", nil)
	applyProviderAuth(req, p)
	res, err := srv.httpClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	res.Body.Close()

	if originAuth != "Bearer bf16-test-key-123456" {
		t.Fatalf("origin should receive the key, got %q", originAuth)
	}
	if len(foreignAuth) != 1 {
		t.Fatalf("expected redirect to reach foreign host once, got %d", len(foreignAuth))
	}
	if foreignAuth[0] != "" {
		t.Fatalf("key leaked to foreign host on redirect: %q", foreignAuth[0])
	}
}

func TestBF16DiscoveryParsesModelsPayload(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"id":"deepseek/deepseek-v4.1-flash-uncensored","name":"DeepSeek V4.1 Flash 1214 (Uncensored)","context_window":1048576,"max_output_tokens":131072,"input_modalities":["text","image"],"supported_parameters":["tools","reasoning","reasoning_effort"]},
			{"id":"zai-org/glm-5.3-uncensored","name":"GLM-5.3 Flagship (Uncensored)","context_window":1048576,"max_output_tokens":131072,"input_modalities":["text"],"supported_parameters":["tools","reasoning","reasoning_effort"]}
		]}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	store, err := config.NewStore(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.Get()
	cfg.Server.AllowInsecureLAN = true
	srv := New(store, telemetry.NewStore(filepath.Join(dir, "data")))

	p := bf16Provider(t, upstream.URL+"/v1")
	_, models, err := srv.discoverProviderModels(t.Context(), cfg, p)
	if err != nil {
		t.Fatalf("discoverProviderModels: %v", err)
	}
	if len(models) != 2 {
		t.Fatalf("got %d models, want 2: %+v", len(models), models)
	}
	byID := map[string]discoveredModel{}
	for _, m := range models {
		byID[m.ID] = m
	}
	ds := byID["deepseek/deepseek-v4.1-flash-uncensored"]
	if ds.ContextWindow != 1048576 || ds.MaxTokens != 131072 {
		t.Fatalf("deepseek limits = %d/%d, want 1048576/131072", ds.ContextWindow, ds.MaxTokens)
	}
	if ds.Reasoning == nil || !*ds.Reasoning || ds.SupportsTools == nil || !*ds.SupportsTools {
		t.Fatalf("deepseek flags = reasoning:%v tools:%v", ds.Reasoning, ds.SupportsTools)
	}
	if strings.Join(ds.Inputs, ",") != "text,image" {
		t.Fatalf("deepseek inputs = %v, want [text image]", ds.Inputs)
	}
	glm := byID["zai-org/glm-5.3-uncensored"]
	if strings.Join(glm.Inputs, ",") != "text" {
		t.Fatalf("glm inputs = %v, want [text]", glm.Inputs)
	}
}

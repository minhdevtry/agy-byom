package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"agy-byom/internal/config"
)

func trustedRouterProvider(t *testing.T) config.ProviderConfig {
	t.Helper()
	p, ok := config.ProviderPresets()["trustedrouter"]
	if !ok {
		t.Fatal("trustedrouter preset missing")
	}
	return config.ProviderConfig{
		ID: p.ID, Name: p.Name, Enabled: true, API: p.API, AuthType: p.AuthType,
		BaseURL: p.BaseURL, APIKey: config.NewSecret("trustedrouter-test-key-123456"), Models: p.DefaultModels,
	}
}

func TestTrustedRouterPresetRequest(t *testing.T) {
	p := trustedRouterProvider(t)
	if p.API != "openai-compatible" || p.AuthType != "bearer" {
		t.Fatalf("unexpected api/auth: %q/%q", p.API, p.AuthType)
	}
	if len(p.Models) != 1 || p.Models[0].ID != "deepseek/deepseek-v4-flash" || !p.Models[0].SupportsTools {
		t.Fatalf("unexpected default model: %+v", p.Models)
	}

	req, _ := http.NewRequest(http.MethodPost, p.BaseURL+"/chat/completions", nil)
	applyProviderAuth(req, p)
	if got := req.URL.String(); got != "https://api.trustedrouter.com/v1/chat/completions" {
		t.Fatalf("request URL = %q", got)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer trustedrouter-test-key-123456" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.Header.Get("X-Title"); got != "agy-byom" {
		t.Fatalf("X-Title = %q", got)
	}
	if len(req.Header) != 2 {
		t.Fatalf("unexpected extra headers: %v", req.Header)
	}

	p.CustomHeaders = map[string]string{"X-Title": "my-app"}
	applyProviderAuth(req, p)
	if got := req.Header.Get("X-Title"); got != "my-app" {
		t.Fatalf("custom header must win, X-Title = %q", got)
	}
}

func TestAppTitleOnlySentToTrustedRouter(t *testing.T) {
	for id, preset := range config.ProviderPresets() {
		if id == "trustedrouter" {
			continue
		}
		req, _ := http.NewRequest(http.MethodPost, preset.BaseURL, nil)
		if req == nil {
			continue // templated URL such as Workers AI
		}
		applyProviderAuth(req, config.ProviderConfig{ID: preset.ID, AuthType: preset.AuthType, BaseURL: preset.BaseURL})
		if got := req.Header.Get("X-Title"); got != "" {
			t.Errorf("%s request carries X-Title %q", id, got)
		}
	}
}

func TestTrustedRouterDiscovery(t *testing.T) {
	u, kind, err := discoveryURL(trustedRouterProvider(t))
	if err != nil {
		t.Fatal(err)
	}
	if kind != "trustedrouter" || u.String() != "https://api.trustedrouter.com/v1/models?output_modalities=text" {
		t.Fatalf("discovery = %q %q", kind, u)
	}

	var query url.Values
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query()
		_, _ = io.WriteString(w, `{"data":[
			{"id":"trustedrouter/auto","name":"TrustedRouter Auto","context_length":1048576,"architecture":{"input_modalities":["text","image"],"output_modalities":["text"]},"pricing":{"prompt":"0.000000026375","completion":"0.00000007385"},"top_provider":{"max_completion_tokens":null},"supported_parameters":["tools","max_tokens"]},
			{"id":"anthropic/claude-sonnet-5.5","name":"Claude Sonnet 5.5","context_length":1000000,"architecture":{"input_modalities":["text","image"],"output_modalities":["text"]},"pricing":{"prompt":"0.000002","completion":"0.00001","input_cache_read":"0.0000001"},"top_provider":{"max_completion_tokens":128000},"supported_parameters":["tools","reasoning"]}
		]}`)
	}))
	defer upstream.Close()

	models := discoveredModels(t, discoverUpgrade(t, "trustedrouter", upstream.URL+"/v1", "", "fake-key"))
	if query.Get("output_modalities") != "text" {
		t.Fatalf("query = %v", query)
	}
	if len(models) != 2 {
		t.Fatalf("got %d models, want 2", len(models))
	}
	m := models[1].(map[string]any)
	if m["id"] != "anthropic/claude-sonnet-5.5" || m["contextWindow"] != float64(1000000) || m["maxTokens"] != float64(128000) || m["reasoning"] != true || m["supportsTools"] != true {
		t.Fatalf("metadata missing: %#v", m)
	}
	price, ok := m["pricing"].(map[string]any)
	if !ok || price["inputPerM"] != float64(2) || price["outputPerM"] != float64(10) {
		t.Fatalf("per-million pricing = %#v", m["pricing"])
	}
	if inputs, _ := m["inputs"].([]any); len(inputs) != 2 || !strings.EqualFold(inputs[1].(string), "image") {
		t.Fatalf("inputs = %#v", m["inputs"])
	}
}

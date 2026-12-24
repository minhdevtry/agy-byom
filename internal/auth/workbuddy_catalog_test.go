package auth

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestProjectWorkBuddyModelsFiltersAndVendorLimits(t *testing.T) {
	raw := []byte(`{"models":[
		{"id":"hy3","name":"Hy3","supportsToolCall":true,"supportsReasoning":true,"onlyReasoning":true,
		 "maxInputTokens":1000000,"maxOutputTokens":64000,"contextWindow":{"defaultLength":192000},
		 "reasoning":{"defaultEffort":"high","supportedEfforts":["low","high"]}},
		{"id":"url","url":"https://evil.example"},
		{"id":"disabled","disabled":true},
		{"id":"notools","supportsToolCall":false},
		{"id":"hy3"},
		{"id":"key","apiKey":"SECRET"},
		{"id":"bad id"},
		{"id":"keep","maxAllowedSize":1000000}
	],"availableModels":["hy3","keep"]}`)
	models, err := ProjectWorkBuddyModels(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 2 {
		t.Fatalf("models = %+v", models)
	}
	if models[0].ID != "hy3" || models[0].ContextWindow != 1000000 || models[0].MaxTokens != 128000 {
		t.Fatalf("hy3 = %+v", models[0])
	}
	if models[1].ContextWindow != 32768 || models[1].MaxTokens != 4096 {
		t.Fatalf("maxAllowedSize inflated limits: %+v", models[1])
	}
}

func TestProjectWorkBuddySGSuffixAndFallback(t *testing.T) {
	models, err := ProjectWorkBuddyModels([]byte(`{"models":[
		{"id":"deepseek-v4.1-flash","name":"DeepSeek V4.1 Flash","supportsToolCall":true},
		{"id":"deepseek-v4.1-flash-sg","name":"DeepSeek V4.1 Flash","supportsToolCall":true,"maxInputTokens":262144}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if models[1].Name != "DeepSeek V4.1 Flash -sg" || models[1].ID != "deepseek-v4.1-flash-sg" {
		t.Fatalf("sg = %+v", models[1])
	}
	fb := FallbackWorkBuddyModels()
	if len(fb) != 1 || fb[0].ID != "default-model" {
		t.Fatalf("fallback = %+v", fb)
	}
	kimi, err := ProjectWorkBuddyModels([]byte(`{"models":[{"id":"kimi-k2.6"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if kimi[0].SupportsReasoningEffort {
		t.Fatal("kimi-k2.6 should not use reasoning_effort")
	}
}

func TestDiscoverWorkBuddyKeepsLastGoodCatalog(t *testing.T) {
	fail := false
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/config" {
			http.NotFound(w, r)
			return
		}
		if fail {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"code":1}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"models": []map[string]any{{"id": "live"}}}})
	})
	writeWorkBuddySession(t, liveSession())
	models, source, err := DiscoverWorkBuddyModels(t.Context())
	if err != nil || source != "remote" || models[0].ID != "live" {
		t.Fatalf("first discover: %v %s %+v", err, source, models)
	}
	fail = true
	models, source, err = DiscoverWorkBuddyModels(t.Context())
	if err == nil || source != "cache" || models[0].ID != "live" {
		t.Fatalf("last-good: err=%v source=%s models=%+v", err, source, models)
	}
}

package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agy-byom/internal/auth"
	"agy-byom/internal/config"
	"agy-byom/internal/protocol"
	"agy-byom/internal/router"
	"agy-byom/internal/telemetry"
)

func setupWorkBuddyServer(t *testing.T, handler http.HandlerFunc) (*Server, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	home := t.TempDir()
	isolateServerTestUserEnv(t, home)
	store, err := config.NewStore(filepath.Join(home, ".config", "agy-byom", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.Get()
	cfg.Providers = []config.ProviderConfig{{
		ID: "workbuddy", Name: "WorkBuddy", Enabled: true, API: "workbuddy", AuthType: "none",
		BaseURL: "https://www.workbuddy.ai",
		Models:  []config.ModelConfig{{ID: "default-model", Alias: "default-model", Enabled: true, Inputs: []string{"text"}, SupportsTools: true, ContextWindow: 32768, MaxTokens: 4096, DefaultMaxOut: 64}},
	}}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	srv := New(store, telemetry.NewStore(""))
	auth.SetWorkBuddyOriginForTest(upstream.URL)
	auth.SetWorkBuddyAccountPath(filepath.Join(filepath.Dir(store.Path()), "workbuddy", "workbuddy-auth-token.json"))
	t.Cleanup(func() {
		auth.SetWorkBuddyOriginForTest("")
		_ = auth.SignOutWorkBuddy()
		auth.ResetWorkBuddyCatalogForTest()
		auth.ResetWorkBuddyCreditsForTest()
	})
	return srv, upstream
}

func persistWorkBuddySession(t *testing.T) {
	t.Helper()
	path := auth.WorkBuddyAccountPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sess := map[string]any{
		"type": "oauth", "origin": auth.WorkBuddyOrigin, "access": "ACCESS", "refresh": "REFRESH",
		"expires": time.Now().Add(time.Hour).UnixMilli(), "domain": "www.workbuddy.ai", "userId": "user-1",
	}
	b, _ := json.Marshal(sess)
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWorkBuddyChatGzipHeadersOriginUnaryAnd401(t *testing.T) {
	var chats atomic.Int32
	var sawGzip, sawAuth, sawPrivate atomic.Bool
	var maxTokens any
	var hadCompletion bool
	srv, _ := setupWorkBuddyServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/plugin/auth/token/refresh":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{
				"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai",
			}})
		case "/v2/chat/completions":
			n := chats.Add(1)
			if r.Header.Get("Content-Encoding") == "gzip" {
				sawGzip.Store(true)
			}
			if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				sawAuth.Store(true)
			}
			if r.Header.Get("X-Private-Data") == "true" && r.Header.Get("X-Agent-Intent") == "craft" && r.Header.Get("Accept") == "text/event-stream" {
				sawPrivate.Store(true)
			}
			body := r.Body
			if r.Header.Get("Content-Encoding") == "gzip" {
				zr, err := gzip.NewReader(r.Body)
				if err != nil {
					t.Errorf("gzip: %v", err)
					http.Error(w, "bad gzip", 400)
					return
				}
				body = zr
			}
			raw, _ := io.ReadAll(body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			maxTokens = payload["max_tokens"]
			_, hadCompletion = payload["max_completion_tokens"]
			if payload["stream"] != true {
				t.Errorf("stream = %v", payload["stream"])
			}
			if n == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":401,"msg":"SECRET"}`))
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		default:
			http.NotFound(w, r)
		}
	})
	persistWorkBuddySession(t)

	if err := auth.AssertWorkBuddyChatURL("https://evil.example/v2/chat/completions"); err == nil {
		t.Fatal("origin lock allowed foreign host")
	}

	gReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{Role: "user", Parts: []protocol.GeminiPart{{Text: "hi"}}}}}
	target := router.ResolvedTarget{
		Provider: srv.store.Get().Providers[0],
		Model:    srv.store.Get().Providers[0].Models[0],
		Ref:      "workbuddy/default-model",
	}
	rec := httptest.NewRecorder()
	status, _, usage, err := srv.executeWorkBuddyTarget(t.Context(), rec, gReq, target, false, false, nil)
	if err != nil || status != 200 {
		t.Fatalf("unary chat: status=%d err=%v body=%s", status, err, rec.Body.String())
	}
	if !sawGzip.Load() || !sawAuth.Load() || !sawPrivate.Load() {
		t.Fatalf("missing gzip/auth/privacy headers gzip=%v auth=%v private=%v", sawGzip.Load(), sawAuth.Load(), sawPrivate.Load())
	}
	if hadCompletion {
		t.Fatal("max_completion_tokens should be rewritten to max_tokens")
	}
	if maxTokens == nil {
		t.Fatal("max_tokens missing")
	}
	if usage.InputTokens != 3 || usage.OutputTokens != 1 {
		t.Fatalf("usage tail lost: %+v", usage)
	}
	if !strings.Contains(rec.Body.String(), "OK") {
		t.Fatalf("unary body = %s", rec.Body.String())
	}
	if chats.Load() != 2 {
		t.Fatalf("expected 401 retry, chats=%d", chats.Load())
	}
}

func TestWorkBuddySSEToolCallRepair(t *testing.T) {
	raw := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"call_1\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"call_1\",\"function\":{\"arguments\":\"\\\"a\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4}}\n\n" +
		"data: [DONE]\n\n"
	out, err := normalizeWorkBuddySSE(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, `"index":0`) {
		t.Fatalf("missing repaired index: %s", text)
	}
	collected, err := collectWorkBuddyOpenAIStream(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if collected.Usage == nil || collected.Usage.PromptTokens != 10 {
		t.Fatalf("usage = %+v", collected.Usage)
	}
	if len(collected.Choices[0].Message.ToolCalls) != 1 {
		t.Fatalf("tool calls = %+v", collected.Choices[0].Message.ToolCalls)
	}
}

func TestWorkBuddySSENormalizeStreamsBeforeEOF(t *testing.T) {
	pr, pw := io.Pipe()
	norm := normalizeWorkBuddySSEStream(pr)
	t.Cleanup(func() {
		_ = pw.Close()
		_ = norm.Close()
	})

	got := make(chan string, 1)
	go func() {
		var out strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := norm.Read(buf)
			if n > 0 {
				out.Write(buf[:n])
				if strings.Contains(out.String(), "tok") {
					got <- out.String()
					return
				}
			}
			if err != nil {
				got <- out.String() + " read error: " + err.Error()
				return
			}
		}
	}()

	if _, err := io.WriteString(pw, "data: {\"choices\":[{\"delta\":{\"content\":\"tok\"}}]}\n\n"); err != nil {
		t.Fatal(err)
	}

	select {
	case frame := <-got:
		if !strings.Contains(frame, "tok") {
			t.Fatalf("first normalized frame = %q", frame)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("normalizeWorkBuddySSEStream waited for the upstream body to finish before the first frame")
	}
}

func TestWorkBuddyStreamingForwardsTokensBeforeUpstreamEOF(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	srv, _ := setupWorkBuddyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/chat/completions" {
			http.NotFound(w, r)
			return
		}
		flusher, _ := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-release
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\" world\"},\"finish_reason\":\"stop\"}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":2}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	persistWorkBuddySession(t)

	gReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{Role: "user", Parts: []protocol.GeminiPart{{Text: "hi"}}}}}
	target := router.ResolvedTarget{
		Provider: srv.store.Get().Providers[0],
		Model:    srv.store.Get().Providers[0].Models[0],
		Ref:      "workbuddy/default-model",
	}
	sink := newWorkBuddyStreamSink()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := srv.executeWorkBuddyTarget(t.Context(), sink, gReq, target, true, true, nil)
		done <- err
	}()

	deadline := time.After(3 * time.Second)
	for {
		if strings.Contains(sink.body(), "Hello") {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("stream ended before the first token: %v body=%s", err, sink.body())
		case <-sink.notify:
		case <-deadline:
			t.Fatal("streaming waited for the upstream body to finish before the first Gemini chunk")
		}
	}

	select {
	case err := <-done:
		t.Fatalf("stream finished while upstream was still holding the rest of the body: %v", err)
	default:
	}

	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stream: %v body=%s", err, sink.body())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not finish after upstream EOF")
	}
	if !strings.Contains(sink.body(), "world") {
		t.Fatalf("missing trailing token: %s", sink.body())
	}
}

func TestWorkBuddySSEStreamErrorAndMalformedJSON(t *testing.T) {
	if _, err := normalizeWorkBuddySSE(strings.NewReader("data: {\"code\":7,\"msg\":\"nope\"}\n\n")); err == nil || !strings.Contains(err.Error(), "stream error") {
		t.Fatalf("business error = %v", err)
	}
	if _, err := normalizeWorkBuddySSE(strings.NewReader("data: {not-json}\n\n")); err == nil || !strings.Contains(err.Error(), "malformed SSE JSON") {
		t.Fatalf("malformed = %v", err)
	}
	tooBig := "data: {\"choices\":[{\"delta\":{\"content\":\"" + strings.Repeat("x", workbuddySSEFrameLimit) + "\"}}]}\n\n"
	if _, err := normalizeWorkBuddySSE(strings.NewReader(tooBig)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize = %v", err)
	}
}

type workbuddyStreamSink struct {
	header http.Header
	mu     sync.Mutex
	chunks []string
	notify chan struct{}
}

func newWorkBuddyStreamSink() *workbuddyStreamSink {
	return &workbuddyStreamSink{header: make(http.Header), notify: make(chan struct{}, 1)}
}

func (s *workbuddyStreamSink) Header() http.Header { return s.header }
func (s *workbuddyStreamSink) WriteHeader(int)     {}
func (s *workbuddyStreamSink) Flush()              {}
func (s *workbuddyStreamSink) Write(b []byte) (int, error) {
	s.mu.Lock()
	s.chunks = append(s.chunks, string(append([]byte(nil), b...)))
	s.mu.Unlock()
	select {
	case s.notify <- struct{}{}:
	default:
	}
	return len(b), nil
}
func (s *workbuddyStreamSink) body() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.chunks, "")
}

func TestWorkBuddyDiscoverAndConfig(t *testing.T) {
	srv, _ := setupWorkBuddyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/config" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{
			"models": []map[string]any{{"id": "hy3", "name": "Hy3", "supportsToolCall": true, "maxInputTokens": 1000000, "maxOutputTokens": 64000}},
		}})
	})
	persistWorkBuddySession(t)
	body, _ := json.Marshal(map[string]any{"providerId": "workbuddy"})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/providers/models", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hy3"`) {
		t.Fatalf("discover: %d %s", rec.Code, rec.Body.String())
	}

	cfg := config.DefaultConfig()
	cfg.Providers = []config.ProviderConfig{{
		ID: "workbuddy", Enabled: true, API: "workbuddy", AuthType: "bearer", BaseURL: "",
		Models: []config.ModelConfig{{ID: "default-model", Enabled: true}},
	}}
	if err := config.ValidateConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Providers[0].AuthType != "none" || cfg.Providers[0].BaseURL != "https://www.workbuddy.ai" {
		t.Fatalf("normalized = %+v", cfg.Providers[0])
	}
	if config.NormalizeAPIType("workbuddy-ai") != "workbuddy" {
		t.Fatal("alias")
	}
	if _, ok := config.ProviderPresets()["workbuddy"]; !ok {
		t.Fatal("missing preset")
	}
}

func TestWorkBuddyUsageRoute(t *testing.T) {
	srv, _ := setupWorkBuddyServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/billing/meter/get-user-resource-summary":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{
				"Packages": []map[string]any{{
					"PackageCode":        "TCACA_code_035_ArVxJcGDsm",
					"CycleTotalCapacity": 100, "CycleRemainCapacity": 80, "CycleUsedCapacity": 20,
				}},
				"SubscriptionPackageName": "Synthetic plan",
			}})
		case "/billing/meter/get-user-resource-free-packages", "/billing/meter/get-user-resource-paid-packages":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{
				"Accounts": []map[string]any{{
					"PackageCode": "TCACA_code_035_ArVxJcGDsm", "ResourceId": "RID-PRIVATE",
					"CycleCapacitySizePrecise": 100, "CycleCapacityRemainPrecise": 80,
					"DeductionEndTime": time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC).UnixMilli(),
					"AccountId":        "PRIVATE",
				}},
				"TotalCount": 1,
			}})
		default:
			http.NotFound(w, r)
		}
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/workbuddy/usage", nil)
	req.Host = "127.0.0.1:24180"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out["ok"] != true || out["signedIn"] != false {
		t.Fatalf("unsigned usage = %d %v", rec.Code, out)
	}

	persistWorkBuddySession(t)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/workbuddy/usage", nil)
	req.Host = "127.0.0.1:24180"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	out = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out["ok"] != true || out["signedIn"] != true {
		t.Fatalf("signed usage = %d %v", rec.Code, out)
	}
	body := rec.Body.String()
	if strings.Contains(body, "RID-PRIVATE") || strings.Contains(body, "PRIVATE") || strings.Contains(body, "ACCESS") {
		t.Fatalf("usage leaked private fields: %s", body)
	}
	acct, _ := out["account"].(map[string]any)
	if acct == nil || acct["creditsRemaining"] != 80.0 || acct["planName"] != "Synthetic plan" {
		t.Fatalf("account = %v", acct)
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf16"

	"agy-byom/internal/config"
	"agy-byom/internal/telemetry"
)

type gwRTFunc func(*http.Request) (*http.Response, error)

func (f gwRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGeminiWebServerImportStreamAndFailover(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, telemetry.NewStore(""))

	var genCalls atomic.Int32
	srv.geminiWeb.SetTransport(gwRTFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "accounts.google.com") && strings.Contains(r.URL.Path, "ListAccounts"):
			body := `)]}'` + "\n" + `["gaia.l.a.r",[["gaia.l.a",1,"U0","u0@gmail.com","",0,0,0,null,1],["gaia.l.a",1,"U1","u1@gmail.com","",0,0,0,null,1]]]`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.HasSuffix(r.URL.Path, "/app"):
			html := `<script>"SNlM0e":"AT_SERVER","cfb2h":"boq_srv","FdrFJe":"999","TuX5cc":"en","qKIAYe":"feeds/test"</script>`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(html)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.Contains(r.URL.Path, "batchexecute"):
			arr := make([]any, 18)
			arr[14] = 1000
			arr[15] = []any{
				[]any{"56fdd199312815e2", "Auto", "Auto desc", nil, nil, nil, nil, nil, nil, 1, "Auto", "Gemini Auto", "Desc"},
			}
			arr[16] = []any{8}
			arr[17] = []any{19}
			innerBytes, _ := json.Marshal(arr)
			outerBytes, _ := json.Marshal([]any{[]any{"wrb.fr", "otAQ7b", string(innerBytes)}})
			payload := ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outerBytes))))) + "\n" + string(outerBytes)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.Contains(r.URL.Path, "StreamGenerate"):
			n := genCalls.Add(1)
			if n == 1 {
				// First account returns RPC quota error 1037 inside HTTP 200 frame -> pre-commit failover must switch to account 2 cleanly!
				errFrame := []any{nil, nil, nil, nil, nil, []any{nil, nil, []any{[]any{nil, []any{1037}}}}}
				outer, _ := json.Marshal([]any{errFrame})
				payload := ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outer))))) + "\n" + string(outer)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
			}
			inner, _ := json.Marshal([]any{
				nil, []any{"c1", "r1"}, nil, nil,
				[]any{func() []any {
					c := make([]any, 38)
					c[0] = "rc1"
					c[1] = []any{`<tool_call>{"name":"ping_tool","arguments":{"ok":true}}</tool_call>`}
					c[8] = []any{2}
					c[37] = []any{[]any{"thinking trace"}}
					return c
				}()},
			})
			outer, _ := json.Marshal([]any{[]any{"wrb.fr", nil, string(inner)}})
			payload := ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outer))))) + "\n" + string(outer)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
		}
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("not found")), Header: make(http.Header), Request: r}, nil
	}))

	// 1. Import cookies via Admin HTTP API
	impReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/api/v1/gemini-web/import",
		strings.NewReader(`{"cookies":[{"name":"__Secure-1PSID","value":"S1","domain":".google.com"}]}`))
	impReq.Host = "127.0.0.1:24180"
	impReq.Header.Set("Content-Type", "application/json")
	impRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import failed (%d): %s", impRec.Code, impRec.Body.String())
	}

	// 2. Register gemini-web provider into vault
	cfg := store.Get()
	cfg.Providers = []config.ProviderConfig{{
		ID:       "gemini-web",
		Name:     "Gemini Web",
		Enabled:  true,
		API:      "gemini-web",
		BaseURL:  "https://gemini.google.com",
		AuthType: "none",
		Models: []config.ModelConfig{{
			ID:            "gemini-auto",
			Alias:         "gemini-auto",
			Name:          "Gemini Auto",
			Enabled:       true,
			Inputs:        []string{"text", "image"},
			Reasoning:     true,
			Thinking:      config.ThinkingConfig{Mode: "enabled", Efforts: []string{"low", "high"}, DefaultLevel: "high"},
			ContextWindow: 1000000,
			MaxTokens:     65536,
			DefaultMaxOut: 16384,
			SupportsTools: true,
		}},
	}}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}

	// 3. Invoke streamGenerateContent over Gemini wire proxy; expect failover from 429 to account 2 + tool call emitted!
	gPayload, _ := json.Marshal(map[string]any{
		"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "Call ping_tool"}}}},
		"tools": []any{map[string]any{"functionDeclarations": []any{map[string]any{
			"name": "ping_tool", "parameters": map[string]any{"type": "object", "properties": map[string]any{"ok": map[string]any{"type": "boolean"}}},
		}}}},
	})
	genReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/v1beta/models/gemini-auto:streamGenerateContent?alt=sse", bytes.NewReader(gPayload))
	genReq.Header.Set("Content-Type", "application/json")
	genRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(genRec, genReq)
	if genRec.Code != http.StatusOK {
		t.Fatalf("streamGenerateContent failed (%d): %s", genRec.Code, genRec.Body.String())
	}
	if genCalls.Load() != 2 {
		t.Fatalf("expected 429 failover to second account (2 attempts), got %d", genCalls.Load())
	}
	body := genRec.Body.String()
	if !strings.Contains(body, `"functionCall"`) || !strings.Contains(body, `"ping_tool"`) {
		t.Fatalf("expected functionCall ping_tool in SSE body:\n%s", body)
	}
}

func TestGeminiWebPrefixCache1050RetryAndSyncCheck(t *testing.T) {
	store, err := config.NewStore(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, telemetry.NewStore(""))

	var rotatedModel atomic.Bool
	var genSeq atomic.Int32
	var lastPrompt string

	makeFrame := func(text string, ctxTok string) string {
		inner := make([]any, 26)
		inner[1] = []any{"c_1", "r_1"}
		inner[4] = []any{func() []any {
			c := make([]any, 38)
			c[0] = "rc_1"
			c[1] = []any{text}
			c[8] = []any{2}
			return c
		}()}
		inner[25] = ctxTok
		innerBytes, _ := json.Marshal(inner)
		outerBytes, _ := json.Marshal([]any{[]any{"wrb.fr", nil, string(innerBytes)}})
		return ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outerBytes))))) + "\n" + string(outerBytes)
	}

	srv.geminiWeb.SetTransport(gwRTFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "accounts.google.com") && strings.Contains(r.URL.Path, "ListAccounts"):
			body := `)]}'` + "\n" + `["gaia.l.a.r",[["gaia.l.a",1,"U0","u0@gmail.com","",0,0,0,null,1]]]`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.HasSuffix(r.URL.Path, "/app"):
			html := `<script>"SNlM0e":"AT_CACHE","cfb2h":"boq_c","FdrFJe":"777","TuX5cc":"en","qKIAYe":"feeds/test"</script>`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(html)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.Contains(r.URL.Path, "batchexecute"):
			arr := make([]any, 18)
			arr[14] = 1000
			if !rotatedModel.Load() {
				arr[15] = []any{
					[]any{"old_pro_hex", "Pro", "Pro", nil, nil, nil, nil, nil, nil, 3, "Pro", "Gemini Pro", "Desc"},
					[]any{"neon_hex", "Neon", "Neon", nil, nil, nil, nil, nil, nil, 1, "Neon", "Gemini Neon", "Desc"},
				}
			} else {
				arr[15] = []any{
					[]any{"new_pro_hex", "Pro", "Pro", nil, nil, nil, nil, nil, nil, 3, "Pro", "Gemini 3.5 Pro", "Desc"},
					[]any{"flash_hex", "Fast", "Fast", nil, nil, nil, nil, nil, nil, 1, "Fast", "Gemini Fast", "Desc"},
				}
			}
			arr[16] = []any{8}
			arr[17] = []any{19}
			innerBytes, _ := json.Marshal(arr)
			outerBytes, _ := json.Marshal([]any{[]any{"wrb.fr", "otAQ7b", string(innerBytes)}})
			payload := ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outerBytes))))) + "\n" + string(outerBytes)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.Contains(r.URL.Path, "StreamGenerate"):
			_ = r.ParseForm()
			fReqRaw := r.FormValue("f.req")
			hdrModel := r.Header.Get("x-goog-ext-525001261-jspb")
			var outerFReq []any
			if json.Unmarshal([]byte(fReqRaw), &outerFReq) == nil && len(outerFReq) > 1 {
				if innerStr, ok := outerFReq[1].(string); ok {
					var innerArr []any
					if json.Unmarshal([]byte(innerStr), &innerArr) == nil && len(innerArr) > 0 {
						if mc, ok := innerArr[0].([]any); ok && len(mc) > 0 {
							lastPrompt, _ = mc[0].(string)
						}
					}
				}
			}
			// Broken neon experiment returns HTTP 200 generic Google refusal.
			if strings.Contains(hdrModel, "neon_hex") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("I'm unable to help with that.", ""))), Header: make(http.Header), Request: r}, nil
			}
			// Simulate old_pro_hex returning 1050 until otAQ7b refresh discovers new_pro_hex!
			if strings.Contains(hdrModel, "old_pro_hex") {
				rotatedModel.Store(true)
				errFrame := []any{nil, nil, nil, nil, nil, []any{nil, nil, []any{[]any{nil, []any{1050}}}}}
				outer, _ := json.Marshal([]any{errFrame})
				payload := ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outer))))) + "\n" + string(outer)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
			}
			// Ping check tool test
			if strings.Contains(lastPrompt, "ping_check") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame(`<tool_call>{"name":"ping_check","arguments":{"message":"ok"}}</tool_call>`, ""))), Header: make(http.Header), Request: r}, nil
			}
			// Simulate initial local-access refusal when tools exist, then tool call on nudge retry!
			if strings.Contains(lastPrompt, "Tool-calling protocol") && !strings.Contains(lastPrompt, "Tool-Call Required") && strings.Contains(lastPrompt, "tool_nudge_test") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("Tôi không có quyền truy cập trực tiếp vào hệ thống tệp trên máy bạn.", ""))), Header: make(http.Header), Request: r}, nil
			}
			if strings.Contains(lastPrompt, "Tool-Call Required") && strings.Contains(lastPrompt, "tool_nudge_test") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("```tool_call\n{\"name\":\"read_file\",\"arguments\":{\"Path\":\"tool_nudge_test.go\"}}\n```", ""))), Header: make(http.Header), Request: r}, nil
			}
			// Chat probe test
			if strings.Contains(lastPrompt, "Reply with exactly: OK") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("OK", ""))), Header: make(http.Header), Request: r}, nil
			}
			step := genSeq.Add(1)
			if step == 1 {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("Stored ALPHA.", "ctx_turn_1"))), Header: make(http.Header), Request: r}, nil
			}
			if step == 2 {
				// Confirm turn 2 used the cached prefix (omitted turn 1 text from wire prompt).
				if strings.Contains(lastPrompt, "Secret ALPHA") {
					t.Fatalf("expected turn 2 prefix cache hit to omit turn 1 from wire prompt, got:\n%s", lastPrompt)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("Code was ALPHA.", "ctx_turn_2"))), Header: make(http.Header), Request: r}, nil
			}
			if step == 3 {
				// Simulate stale prefix error on turn 3 -> server must evict and transparently retry with full prompt on step 4!
				errFrame := []any{nil, nil, nil, nil, nil, []any{nil, nil, []any{[]any{nil, []any{1013}}}}}
				outer, _ := json.Marshal([]any{errFrame})
				payload := ")]}'\n" + itoaSrv(len(utf16.Encode([]rune("\n"+string(outer))))) + "\n" + string(outer)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
			}
			// Step 4: fallback must send the FULL transcript containing "Secret ALPHA".
			if !strings.Contains(lastPrompt, "Secret ALPHA") {
				t.Fatalf("expected transparent fallback after prefix error to resend full prompt, got:\n%s", lastPrompt)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(makeFrame("Fallback succeeded.", ""))), Header: make(http.Header), Request: r}, nil
		}
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("not found")), Header: make(http.Header), Request: r}, nil
	}))

	// Import account
	impReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/api/v1/gemini-web/import",
		strings.NewReader(`{"cookies":[{"name":"__Secure-1PSID","value":"S1","domain":".google.com"}]}`))
	impReq.Host = "127.0.0.1:24180"
	impReq.Header.Set("Content-Type", "application/json")
	impRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import failed: %s", impRec.Body.String())
	}

	// Register provider with old Pro + Neon
	cfg := store.Get()
	cfg.Providers = []config.ProviderConfig{{
		ID: "gemini-web", Name: "Gemini Web", Enabled: true, API: "gemini-web", BaseURL: "https://gemini.google.com", AuthType: "none",
		Models: []config.ModelConfig{
			config.GeminiWebModelSpec("gemini-pro", "Gemini Pro"),
			config.GeminiWebModelSpec("gemini-neon", "Gemini Neon"),
		},
	}}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Test /api/v1/providers/test rejects HTTP 200 generic refusal on gemini-neon.
	testNeonReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/api/v1/providers/test",
		strings.NewReader(`{"providerId":"gemini-web","modelId":"gemini-neon"}`))
	testNeonReq.Host = "127.0.0.1:24180"
	testNeonReq.Header.Set("Content-Type", "application/json")
	testNeonRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(testNeonRec, testNeonReq)
	if !strings.Contains(testNeonRec.Body.String(), `"ok":false`) || !strings.Contains(testNeonRec.Body.String(), "refusal") {
		t.Fatalf("expected gemini-neon refusal test to report ok:false, got: %s", testNeonRec.Body.String())
	}

	// 2. Turn 1 hits 1050 on old_pro_hex, refreshes otAQ7b -> discovers new_pro_hex, and succeeds!
	turn1Req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/v1beta/models/gemini-pro:generateContent",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"Secret ALPHA"}]}]}`))
	turn1Req.Header.Set("Content-Type", "application/json")
	turn1Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(turn1Rec, turn1Req)
	if turn1Rec.Code != http.StatusOK || !strings.Contains(turn1Rec.Body.String(), "Stored ALPHA") {
		t.Fatalf("turn 1 failed (%d): %s", turn1Rec.Code, turn1Rec.Body.String())
	}

	// 3. Turn 2 hits prefix cache (`X-BYOM-Cache: hit`) and omits Turn 1 text!
	turn2Req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/v1beta/models/gemini-pro:generateContent",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"Secret ALPHA"}]},{"role":"model","parts":[{"text":"Stored ALPHA."}]},{"role":"user","parts":[{"text":"Recall it"}]}]}`))
	turn2Req.Header.Set("Content-Type", "application/json")
	turn2Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(turn2Rec, turn2Req)
	if turn2Rec.Code != http.StatusOK || turn2Rec.Header().Get("X-BYOM-Cache") != "hit" {
		t.Fatalf("expected turn 2 X-BYOM-Cache=hit (%d): %s", turn2Rec.Code, turn2Rec.Body.String())
	}

	// 4. Turn 3 triggers stale-prefix RPC error on cached call, evicts cache, retries full prompt transparently!
	turn3Req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/v1beta/models/gemini-pro:generateContent",
		strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"Secret ALPHA"}]},{"role":"model","parts":[{"text":"Stored ALPHA."}]},{"role":"user","parts":[{"text":"Recall it"}]},{"role":"model","parts":[{"text":"Code was ALPHA."}]},{"role":"user","parts":[{"text":"Confirm"}]}]}`))
	turn3Req.Header.Set("Content-Type", "application/json")
	turn3Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(turn3Rec, turn3Req)
	if turn3Rec.Code != http.StatusOK || !strings.Contains(turn3Rec.Body.String(), "Fallback succeeded") {
		t.Fatalf("turn 3 fallback failed (%d): %s", turn3Rec.Code, turn3Rec.Body.String())
	}

	// 5. sync-models adds newly discovered models (gemini-fast) and disables removed upstream models (gemini-neon)!
	syncReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/api/v1/gemini-web/sync-models",
		strings.NewReader(`{"forceRefresh":true,"pruneRemoved":false}`))
	syncReq.Host = "127.0.0.1:24180"
	syncReq.Header.Set("Content-Type", "application/json")
	syncRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(syncRec, syncReq)
	if syncRec.Code != http.StatusOK || !strings.Contains(syncRec.Body.String(), `"added":["gemini-fast"]`) || !strings.Contains(syncRec.Body.String(), `"removed":["gemini-neon"]`) {
		t.Fatalf("sync-models unexpected response (%d): %s", syncRec.Code, syncRec.Body.String())
	}

	// 6. check-models reports working for gemini-pro!
	chkReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/api/v1/gemini-web/check-models",
		strings.NewReader(`{"models":["gemini-pro"],"testTools":true}`))
	chkReq.Host = "127.0.0.1:24180"
	chkReq.Header.Set("Content-Type", "application/json")
	chkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chkRec, chkReq)
	if chkRec.Code != http.StatusOK || !strings.Contains(chkRec.Body.String(), `"status":"working"`) {
		t.Fatalf("check-models failed (%d): %s", chkRec.Code, chkRec.Body.String())
	}

	// 7. Refusal of local filesystem in SSE mode triggers pre-commit nudge retry and emits functionCall cleanly!
	nudgeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:24180/v1beta/models/gemini-pro:streamGenerateContent?alt=sse",
		strings.NewReader(`{"tools":[{"functionDeclarations":[{"name":"read_file","parameters":{"type":"object","properties":{"Path":{"type":"string"}}}}]}],"contents":[{"role":"user","parts":[{"text":"Read tool_nudge_test.go"}]}]}`))
	nudgeReq.Header.Set("Content-Type", "application/json")
	nudgeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nudgeRec, nudgeReq)
	if nudgeRec.Code != http.StatusOK || !strings.Contains(nudgeRec.Body.String(), `"functionCall"`) || strings.Contains(nudgeRec.Body.String(), "quyền truy cập") {
		t.Fatalf("expected SSE nudge retry to suppress refusal and emit functionCall, got (%d): %s", nudgeRec.Code, nudgeRec.Body.String())
	}
}

func itoaSrv(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestBuildGeminiWebPreparedAndCompaction(t *testing.T) {
	gReq := &GeminiRequest{
		SystemInstruction: &GeminiContent{Parts: []GeminiPart{{Text: "Be concise."}}},
		Tools: []GeminiTool{{FunctionDeclarations: []GeminiFunctionDeclaration{{
			Name:        "read_file",
			Description: "Read a file",
			Parameters: map[string]any{
				"$schema":              "http://json-schema.org/draft-07/schema#",
				"title":                "ReadArgs",
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{"path": map[string]any{"type": "string"}},
				"required":             []string{"path"},
			},
		}}}},
		Contents: []GeminiContent{{
			Role:  "user",
			Parts: []GeminiPart{{Text: "Check C:\\temp\\a.txt"}},
		}},
	}
	prep := BuildGeminiWebPrepared(gReq)
	if !prep.HasTools || len(prep.ToolNames) != 1 || prep.ToolNames[0] != "read_file" {
		t.Fatalf("unexpected prepared tools: %+v", prep)
	}
	if strings.Contains(prep.Prompt, "$schema") || strings.Contains(prep.Prompt, "additionalProperties") {
		t.Fatalf("schema noise was not stripped:\n%s", prep.Prompt)
	}
}

func TestParseGeminiWebToolCallsAndWindowsBackslash(t *testing.T) {
	reply := "Checking file now.\n<tool_call>\n{\"name\":\"read_file\",\"arguments\":{\"path\":\"C:\\Users\\hoang\\demo.txt\"}}\n</tool_call>"
	cleaned, calls := ParseGeminiWebToolCalls(reply)
	if len(calls) != 1 || calls[0].Name != "read_file" {
		t.Fatalf("expected 1 tool call, got %+v", calls)
	}
	if got := calls[0].Arguments["path"]; got != `C:\Users\hoang\demo.txt` {
		t.Fatalf("unexpected Windows path: %v", got)
	}
	if cleaned != "Checking file now." {
		t.Fatalf("unexpected cleaned text: %q", cleaned)
	}
	fenced := "Let me check that.\n```json\n{\"name\":\"read_file\",\"arguments\":{\"Path\":\"a.go\"}}\n```"
	fClean, fCalls := ParseGeminiWebToolCalls(fenced)
	if len(fCalls) != 1 || fCalls[0].Name != "read_file" || fClean != "Let me check that." {
		t.Fatalf("fenced JSON tool call failed: clean=%q calls=%+v", fClean, fCalls)
	}
	unclosed := "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"Path\":\"b.go\"}}"
	_, uCalls := ParseGeminiWebToolCalls(unclosed)
	if len(uCalls) != 1 || uCalls[0].Name != "read_file" || uCalls[0].Arguments["Path"] != "b.go" {
		t.Fatalf("unclosed tool_call fallback failed: %+v", uCalls)
	}
	tcFence := "Checking config.\n```tool_call\n{\"tool_calls\":[{\"name\":\"read_file\",\"arguments\":{\"Path\":\"c.go\"}}]}\n```"
	tcClean, tcCalls := ParseGeminiWebToolCalls(tcFence)
	if len(tcCalls) != 1 || tcCalls[0].Name != "read_file" || tcCalls[0].Arguments["Path"] != "c.go" || tcClean != "Checking config." {
		t.Fatalf("tool_call fence failed: clean=%q calls=%+v", tcClean, tcCalls)
	}
}

func TestGeminiWebStreamToAnthropicSSEAndToolUse(t *testing.T) {
	inner, _ := json.Marshal([]any{
		nil,
		[]any{"c_1", "r_1"},
		nil,
		nil,
		[]any{
			func() []any {
				c := make([]any, 38)
				c[0] = "rc_1"
				c[1] = []any{`I will inspect that. <tool_call>{"name":"read_file","arguments":{"path":"a.go"}}</tool_call>`}
				c[8] = []any{2}
				c[37] = []any{[]any{"Need to read a.go first."}}
				return c
			}(),
		},
	})
	outer, _ := json.Marshal([]any{[]any{"wrb.fr", nil, string(inner)}})
	frame := ")]}'\n" + itoaGW(len(utf16.Encode([]rune("\n"+string(outer))))) + "\n" + string(outer)

	var sse bytes.Buffer
	err := GeminiWebStreamToAnthropicSSE(context.Background(), strings.NewReader(frame), &sse, "gemini-auto", true, true, 12)
	if err != nil {
		t.Fatalf("stream failed: %v", err)
	}
	out := sse.String()
	if !strings.Contains(out, `"type":"thinking_delta"`) || !strings.Contains(out, `"name":"read_file"`) || !strings.Contains(out, `"stop_reason":"tool_use"`) {
		t.Fatalf("missing expected SSE blocks:\n%s", out)
	}
}

func TestGeminiWebErrorCode1037MapsTo429(t *testing.T) {
	errFrame := []any{nil, nil, nil, nil, nil, []any{nil, nil, []any{[]any{nil, []any{1037}}}}}
	outer, _ := json.Marshal([]any{errFrame})
	raw := ")]}'\n" + itoaGW(len(utf16.Encode([]rune("\n"+string(outer))))) + "\n" + string(outer)
	_, err := GeminiWebStreamToAnthropic(context.Background(), io.NopCloser(strings.NewReader(raw)), "gemini-auto", false, false, 10)
	up, ok := err.(*GeminiWebUpstreamError)
	if !ok || up.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 GeminiWebUpstreamError, got %T (%v)", err, err)
	}
	// Test overlap alignment when markdown formatting changes earlier in already-streamed prose.
	delta1, s1 := gwTextDelta("Hello **world**, item ", "", false)
	delta2, _ := gwTextDelta("Hello *world*, item two", s1, true)
	if delta1 == "" || delta2 != "two" {
		t.Fatalf("expected non-duplicating delta \"two\", got delta1=%q delta2=%q", delta1, delta2)
	}
	// Also verify multi-call arrays, stringified args, and parameter key aliases.
	multi := "<tool_call>[{\"name\":\"a\",\"args\":{\"k\":1}},{\"name\":\"b\",\"parameters\":\"{\\\"x\\\":true}\"}]</tool_call>"
	_, mCalls := ParseGeminiWebToolCalls(multi)
	if len(mCalls) != 2 || mCalls[0].Name != "a" || mCalls[1].Arguments["x"] != true {
		t.Fatalf("multi-call array parse failed: %+v", mCalls)
	}
}

func TestGeminiWebPreparedPrefixAndRefusal(t *testing.T) {
	req1 := &GeminiRequest{
		SystemInstruction: &GeminiContent{Parts: []GeminiPart{{Text: "Be concise."}}},
		Contents: []GeminiContent{{
			Role:  "user",
			Parts: []GeminiPart{{Text: "Remember token ALPHA99."}},
		}},
	}
	prep1 := BuildGeminiWebPrepared(req1)
	if prep1.SessionKey == "" || prep1.CanContinue {
		t.Fatalf("expected non-empty SessionKey and CanContinue=false on turn 1: %+v", prep1)
	}

	metaArr := make([]any, 26)
	metaArr[1] = []any{"c_123", "r_456"}
	metaArr[4] = []any{[]any{"rc_789"}}
	metaArr[25] = "ctx_token_abc"
	gotMeta := extractGeminiWebResponseMeta(metaArr)
	if len(gotMeta) < 10 || gotMeta[9] != "ctx_token_abc" || gotMeta[0] != "c_123" {
		t.Fatalf("unexpected extracted response meta: %#v", gotMeta)
	}

	StoreGeminiWebPrefix("acc-1", "hdr-1", prep1, &GeminiWebStreamMeta{
		Metadata:      gotMeta,
		AssistantText: "Noted.",
	})

	req2 := &GeminiRequest{
		SystemInstruction: &GeminiContent{Parts: []GeminiPart{{Text: "Be concise."}}},
		Contents: []GeminiContent{
			{Role: "user", Parts: []GeminiPart{{Text: "Remember token ALPHA99."}}},
			{Role: "model", Parts: []GeminiPart{{Text: "Noted."}}},
			{Role: "user", Parts: []GeminiPart{{Text: "What was the token?"}}},
		},
	}
	prep2 := BuildGeminiWebPrepared(req2)
	if prep2.SessionKey != prep1.SessionKey {
		t.Fatalf("expected identical SessionKey across turns: %q != %q", prep2.SessionKey, prep1.SessionKey)
	}
	if !prep2.CanContinue || prep2.PrefixKey == "" {
		t.Fatalf("expected CanContinue=true and non-empty PrefixKey on turn 2: %+v", prep2)
	}
	if strings.Contains(prep2.LastTurnPrompt, "ALPHA99") {
		t.Fatalf("LastTurnPrompt should only contain the delta turn, got:\n%s", prep2.LastTurnPrompt)
	}
	entry, ok := LookupGeminiWebPrefix("acc-1", "hdr-1", prep2.PrefixKey)
	if !ok || len(entry.Metadata) < 10 || entry.Metadata[9] != "ctx_token_abc" {
		t.Fatalf("expected cached prefix hit with ctx_token_abc, got ok=%v entry=%+v", ok, entry)
	}
	DeleteGeminiWebPrefix("acc-1", "hdr-1", prep2.PrefixKey)
	if _, ok := LookupGeminiWebPrefix("acc-1", "hdr-1", prep2.PrefixKey); ok {
		t.Fatal("expected prefix cache entry to be deleted after eviction")
	}

	if !IsGeminiWebRefusal("I'm unable to help with that.") || IsGeminiWebRefusal("OK") {
		t.Fatal("IsGeminiWebRefusal classification mismatch")
	}
	if !IsGeminiWebToolAccessRefusal("Tôi không có quyền truy cập trực tiếp vào hệ thống tệp") || !IsGeminiWebToolAccessRefusal("I don't have access to your local filesystem.") {
		t.Fatal("IsGeminiWebToolAccessRefusal did not detect local-access denial")
	}
	if IsGeminiWebToolAccessRefusal("The constant MagicPort is 24999 in app.go.") {
		t.Fatal("IsGeminiWebToolAccessRefusal false positive on valid answer")
	}
}

func itoaGW(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

// The enum values are load-bearing upstream semantics — assert them
// explicitly so a const-block/iota regression cannot hide behind tests that
// only compare constants against themselves.
func TestDevinSourceEnumValues(t *testing.T) {
	if devinSrcUser != 1 || devinSrcSystem != 2 || devinSrcTool != 4 || devinSrcSysPrompt != 5 {
		t.Fatalf("source enum drifted: user=%d system=%d tool=%d sysprompt=%d",
			devinSrcUser, devinSrcSystem, devinSrcTool, devinSrcSysPrompt)
	}
}

func TestApplyDevinEffort(t *testing.T) {
	full := []string{"low", "medium", "high", "xhigh", "max"}
	flash := []string{"low", "medium", "high"}
	withMinimal := []string{"minimal", "low", "medium", "high"}
	cases := []struct {
		uid, effort, want string
		ladder            []string
	}{
		{"swe-2-1", "low", "swe-2-1-low", full},
		{"swe-2-1", "medium", "swe-2-1-medium", full},
		{"swe-2-1", "high", "swe-2-1-high", full},
		{"swe-2-1", "xhigh", "swe-2-1-xhigh", full},
		{"swe-2-1", "max", "swe-2-1-max", full},
		{"swe-2-1", "minimal", "swe-2-1-low", full}, // clamp: upstream rejects -minimal
		{"swe-2-1", "HIGH", "swe-2-1-high", full},   // case-insensitive
		{"swe-2-1", "", "swe-2-1", full},            // no effort, no rewrite
		{"swe-2-1", "banana", "swe-2-1", full},      // unknown effort, no rewrite
		// explicit variants and other families are never rewritten:
		{"swe-2-1-max", "low", "swe-2-1-max", full},
		{"swe-2-1-lightning", "max", "swe-2-1-lightning", full},
		{"swe-2-medium", "high", "swe-2-medium", full},
		// generalized families — upstream has no bare form, effort is in the uid:
		{"claude-opus-5-6", "high", "claude-opus-5-6-high", full},
		{"claude-opus-5-6", "minimal", "claude-opus-5-6-low", full},
		{"gpt-6-luna", "xhigh", "gpt-6-luna-xhigh", full},
		{"gemini-3-7-flash", "high", "gemini-3-7-flash-high", flash},
		// clamping to the configured ladder instead of emitting invalid uids:
		{"gemini-3-7-flash", "max", "gemini-3-7-flash-high", flash},                     // above ladder clamps up
		{"gemini-3-7-flash", "xhigh", "gemini-3-7-flash-high", flash},                   // above ladder clamps up
		{"gemini-helium", "minimal", "gemini-helium-minimal", withMinimal},              // minimal exists here
		{"swe-2-flash", "low", "swe-2-flash-medium", []string{"medium", "high", "max"}}, // below ladder clamps down
		// no configured ladder: bare uid stays bare (standalone entries)
		{"kimi-k2-7", "high", "kimi-k2-7", nil},
		{"claude-opus-5-6", "high", "claude-opus-5-6", nil},
		// terminal suffixes pin the uid even when a ladder is configured:
		{"claude-opus-5-6-max", "low", "claude-opus-5-6-max", full},
		{"claude-opus-4-6-1m", "high", "claude-opus-4-6-1m", full},
		{"claude-opus-4-6-thinking", "low", "claude-opus-4-6-thinking", full},
		{"gpt-5-5-review", "high", "gpt-5-5-review", full},
	}
	for _, tc := range cases {
		if got := applyDevinEffort(tc.uid, tc.effort, tc.ladder); got != tc.want {
			t.Errorf("applyDevinEffort(%q, %q, %v) = %q, want %q", tc.uid, tc.effort, tc.ladder, got, tc.want)
		}
	}
}

// pbFieldsByNum groups walked fields by number for assertions.
func pbFieldsByNum(t *testing.T, buf []byte) map[int][]pbField {
	t.Helper()
	fields, err := pbWalk(buf)
	if err != nil {
		t.Fatalf("pbWalk: %v", err)
	}
	out := map[int][]pbField{}
	for _, f := range fields {
		out[f.num] = append(out[f.num], f)
	}
	return out
}

func TestBuildDevinRequestStructure(t *testing.T) {
	oReq := &OpenAIRequest{
		Model: "swe-2-1",
		Messages: []OpenAIMessage{
			{Role: "system", Content: "you are helpful"},
			{Role: "user", Content: "hello"},
			{Role: "assistant", Content: "hi there"},
			{Role: "user", Content: "how are you"},
		},
	}
	body, err := BuildDevinRequest(oReq, "swe-2-1", "max", "devin-session-token$abc", "sess1", []string{"low", "medium", "high", "xhigh", "max"})
	if err != nil {
		t.Fatal(err)
	}
	fields := pbFieldsByNum(t, body)

	// model uid field 21 carries the effort-resolved variant
	if len(fields[21]) != 1 || string(fields[21][0].b) != "swe-2-1-max" {
		t.Fatalf("field 21 = %q, want swe-2-1-max", string(fields[21][0].b))
	}
	// metadata field 1 embeds the api key
	if len(fields[1]) != 1 {
		t.Fatal("metadata missing")
	}
	meta := pbFieldsByNum(t, fields[1][0].b)
	if len(meta[3]) != 1 || string(meta[3][0].b) != "devin-session-token$abc" {
		t.Fatalf("metadata api_key = %q", string(meta[3][0].b))
	}
	// prompt field 2 is the latest user message
	if len(fields[2]) != 1 || string(fields[2][0].b) != "how are you" {
		t.Fatalf("prompt field 2 = %q, want latest user msg", string(fields[2][0].b))
	}
	// chat prompts field 3: 4 messages with correct source mapping
	prompts := fields[3]
	if len(prompts) != 4 {
		t.Fatalf("chat prompts count = %d, want 4", len(prompts))
	}
	wantSources := []uint64{devinSrcSysPrompt, devinSrcUser, devinSrcSystem, devinSrcUser}
	for i, p := range prompts {
		sub := pbFieldsByNum(t, p.b)
		if len(sub[2]) != 1 || sub[2][0].v64 != wantSources[i] {
			t.Errorf("prompt %d source = %v, want %d", i, sub[2], wantSources[i])
		}
	}
	// session id field 28
	if len(fields[28]) != 1 || string(fields[28][0].b) != "sess1" {
		t.Fatalf("field 28 = %q", string(fields[28][0].b))
	}
}

func TestBuildDevinRequestToolsAndChoice(t *testing.T) {
	oReq := &OpenAIRequest{
		Model: "swe-2-1",
		Messages: []OpenAIMessage{
			{Role: "user", Content: "call it"},
			{Role: "assistant", ToolCalls: []OpenAIToolCall{{
				ID: "c1", Type: "function",
				Function: OpenAIFunctionCall{Name: "ping", Arguments: `{"a":1}`},
			}}},
			{Role: "tool", ToolCallID: "c1", Content: "pong"},
		},
		Tools: []OpenAITool{{
			Type: "function",
			Function: OpenAIFunction{
				Name:        "ping",
				Description: "ping the thing",
				Parameters:  map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "number"}}},
			},
		}},
		ToolChoice: map[string]any{"type": "function", "function": map[string]any{"name": "ping"}},
	}
	body, err := BuildDevinRequest(oReq, "swe-2-1", "", "k", "s")
	if err != nil {
		t.Fatal(err)
	}
	fields := pbFieldsByNum(t, body)

	// tools in field 10
	if len(fields[10]) != 1 {
		t.Fatalf("tools count = %d, want 1", len(fields[10]))
	}
	tool := pbFieldsByNum(t, fields[10][0].b)
	if string(tool[1][0].b) != "ping" {
		t.Errorf("tool name = %q", string(tool[1][0].b))
	}
	if !strings.Contains(string(tool[3][0].b), `"type":"object"`) {
		t.Errorf("tool schema = %q", string(tool[3][0].b))
	}
	// tool choice field 12 → tool_name variant (field 2)
	if len(fields[12]) != 1 {
		t.Fatal("tool choice missing")
	}
	choice := pbFieldsByNum(t, fields[12][0].b)
	if len(choice[2]) != 1 || string(choice[2][0].b) != "ping" {
		t.Errorf("tool choice name = %v", choice)
	}
	// assistant turn embeds the tool call submessage
	var assistantPrompt []byte
	for _, p := range fields[3] {
		sub := pbFieldsByNum(t, p.b)
		if len(sub[2]) == 1 && sub[2][0].v64 == devinSrcSystem {
			assistantPrompt = p.b
		}
	}
	if assistantPrompt == nil {
		t.Fatal("assistant prompt missing")
	}
	ap := pbFieldsByNum(t, assistantPrompt)
	if len(ap[6]) != 1 {
		t.Fatalf("assistant tool calls = %d, want 1", len(ap[6]))
	}
	tc := pbFieldsByNum(t, ap[6][0].b)
	if string(tc[1][0].b) != "c1" || string(tc[2][0].b) != "ping" || string(tc[3][0].b) != `{"a":1}` {
		t.Errorf("tool call fields = %q %q %q", string(tc[1][0].b), string(tc[2][0].b), string(tc[3][0].b))
	}
	// tool result turn carries tool_call_id
	var toolPrompt []byte
	for _, p := range fields[3] {
		sub := pbFieldsByNum(t, p.b)
		if len(sub[2]) == 1 && sub[2][0].v64 == devinSrcTool {
			toolPrompt = p.b
		}
	}
	tp := pbFieldsByNum(t, toolPrompt)
	if len(tp[7]) != 1 || string(tp[7][0].b) != "c1" {
		t.Errorf("tool_call_id = %v", tp[7])
	}
}

// devinTestFrame builds one connect frame carrying a response with the given
// text/thinking deltas, then a usage marker.
func devinTestResponsePayload(text, thinking string) []byte {
	var m []byte
	m = append(m, pbStr(3, text)...)
	m = append(m, pbStr(9, thinking)...)
	return m
}

func devinTestUsagePayload(in, out int) []byte {
	var usage []byte
	usage = append(usage, pbVar(2, uint64(in))...)
	usage = append(usage, pbVar(3, uint64(out))...)
	var m []byte
	m = append(m, pbMsg(7, usage)...)
	return m
}

func devinTestToolPayload(id, name, args string) []byte {
	var tc []byte
	tc = append(tc, pbStr(1, id)...)
	tc = append(tc, pbStr(2, name)...)
	tc = append(tc, pbStr(3, args)...)
	var m []byte
	m = append(m, pbMsg(6, tc)...)
	return m
}

func devinTestStopPayload(reason int) []byte {
	return pbVar(5, uint64(reason))
}

func devinTestStream(payloads ...[]byte) []byte {
	var out []byte
	for _, p := range payloads {
		out = append(out, ConnectFrame(p, false)...)
	}
	out = append(out, ConnectFrame([]byte(`{}`), true)...)
	return out
}

func TestDevinStreamToAnthropicUnary(t *testing.T) {
	stream := devinTestStream(
		devinTestResponsePayload("", "thinking "),
		devinTestResponsePayload("", "deeply"),
		devinTestResponsePayload("Hello", ""),
		devinTestResponsePayload(" world", ""),
		devinTestUsagePayload(100, 42),
		devinTestStopPayload(1),
	)
	resp, err := DevinStreamToAnthropic(context.Background(), bytes.NewReader(stream), "swe-2-1-high")
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Content) != 2 {
		t.Fatalf("content blocks = %d, want 2 (thinking+text)", len(resp.Content))
	}
	if resp.Content[0].Type != "thinking" || resp.Content[0].Thinking != "thinking deeply" {
		t.Errorf("thinking block = %+v", resp.Content[0])
	}
	if resp.Content[1].Type != "text" || resp.Content[1].Text != "Hello world" {
		t.Errorf("text block = %+v", resp.Content[1])
	}
	if resp.Usage.InputTokens != 100 || resp.Usage.OutputTokens != 42 {
		t.Errorf("usage = %+v", resp.Usage)
	}
	if resp.StopReason != "end_turn" {
		t.Errorf("stop = %q", resp.StopReason)
	}
}

func TestDevinStreamToAnthropicToolFragments(t *testing.T) {
	// two calls: first arrives complete, second streams args in fragments
	// whose continuation frames carry no id — they must fold into call 2.
	stream := devinTestStream(
		devinTestToolPayload("call_1", "ping", `{"a"`),
		devinTestToolPayload("", "", `:1}`), // no id: continues call_1
		devinTestToolPayload("call_2", "pong", `{"b"`),
		devinTestToolPayload("", "", `:2}`),
		devinTestStopPayload(10),
	)
	resp, err := DevinStreamToAnthropic(context.Background(), bytes.NewReader(stream), "swe-2-1")
	if err != nil {
		t.Fatal(err)
	}
	var tools []AnthropicContentBlock
	for _, b := range resp.Content {
		if b.Type == "tool_use" {
			tools = append(tools, b)
		}
	}
	if len(tools) != 2 {
		t.Fatalf("tool_use blocks = %d, want 2; content = %+v", len(tools), resp.Content)
	}
	if tools[0].ID != "call_1" || tools[0].Name != "ping" {
		t.Errorf("tool 0 = %+v", tools[0])
	}
	if tools[1].Name != "pong" {
		t.Errorf("tool 1 = %+v", tools[1])
	}
	if resp.StopReason != "tool_use" {
		t.Errorf("stop = %q, want tool_use", resp.StopReason)
	}
}

func TestDevinStreamToAnthropicErrorTrailer(t *testing.T) {
	var stream []byte
	stream = append(stream, ConnectFrame(devinTestResponsePayload("partial", ""), false)...)
	stream = append(stream, ConnectFrame([]byte(`{"error":{"code":"failed_precondition","message":"bad uid"}}`), true)...)
	_, err := DevinStreamToAnthropic(context.Background(), bytes.NewReader(stream), "x")
	if err == nil || !strings.Contains(err.Error(), "bad uid") {
		t.Fatalf("err = %v, want upstream error surfaced", err)
	}
}

func TestDevinStreamToAnthropicSSE(t *testing.T) {
	stream := devinTestStream(
		devinTestResponsePayload("", "hmm"),
		devinTestResponsePayload("Answer", ""),
		devinTestUsagePayload(10, 5),
		devinTestStopPayload(1),
	)
	var buf bytes.Buffer
	if err := DevinStreamToAnthropicSSE(context.Background(), bytes.NewReader(stream), &buf, "swe-2-1"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"event: message_start", "content_block_start", "thinking_delta",
		"text_delta", "message_delta", "message_stop", `"output_tokens":5`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("SSE missing %q:\n%s", want, out)
		}
	}
	// every SSE data line must be valid JSON
	for line := range strings.Lines(out) {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(line), "data: ")), &v); err != nil {
			t.Errorf("invalid JSON in SSE line %q: %v", line, err)
		}
	}
}

func TestConnectFrameLayout(t *testing.T) {
	f := ConnectFrame([]byte("abc"), false)
	if len(f) != 8 || f[0] != 0x00 || binary.BigEndian.Uint32(f[1:5]) != 3 {
		t.Fatalf("data frame = %v", f)
	}
	f = ConnectFrame([]byte("ab"), true)
	if f[0] != 0x02 {
		t.Fatalf("end frame flag = %x", f[0])
	}
}

func TestDevinFlattenContentImages(t *testing.T) {
	content := []any{
		map[string]any{"type": "text", "text": "look"},
		map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,aGVsbG8="}},
	}
	text, images := devinFlattenContent(content)
	if text != "look" {
		t.Errorf("text = %q", text)
	}
	if len(images) != 1 || images[0][0] != "aGVsbG8=" || images[0][1] != "image/png" {
		t.Errorf("images = %v", images)
	}
}

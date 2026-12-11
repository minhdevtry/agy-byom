package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestGoogleToolCallExtraGatesOnCompatFlag(t *testing.T) {
	if got := googleToolCallExtra("sig-native", false); got != nil {
		t.Fatalf("disabled flag must not emit extra_content, got %+v", got)
	}
}

func TestGoogleToolCallExtraForwardsNativeSignature(t *testing.T) {
	got := googleToolCallExtra("sig-native", true)
	if got == nil || got.Google == nil {
		t.Fatalf("enabled flag must emit extra_content")
	}
	if got.Google.ThoughtSignature != "sig-native" {
		t.Fatalf("native signature must be forwarded verbatim, got %q", got.Google.ThoughtSignature)
	}
}

func TestGoogleToolCallExtraRewritesNonNativeSignature(t *testing.T) {
	sigs := []string{PlaceholderThoughtSignature, "", "   "}
	for _, sig := range sigs {
		got := googleToolCallExtra(sig, true)
		if got == nil || got.Google == nil {
			t.Fatalf("sig %q: enabled flag must emit extra_content", sig)
		}
		if got.Google.ThoughtSignature != rawPlaceholderThoughtSignature {
			t.Fatalf("sig %q: expected skip-validation sentinel, got %q", sig, got.Google.ThoughtSignature)
		}
	}
}

func TestThoughtSignatureForGeminiPart(t *testing.T) {
	if got := thoughtSignatureForGeminiPart(nil); got != PlaceholderThoughtSignature {
		t.Fatalf("nil extra must yield placeholder, got %q", got)
	}
	empty := &OpenAIToolCallExtra{}
	if got := thoughtSignatureForGeminiPart(empty); got != PlaceholderThoughtSignature {
		t.Fatalf("empty extra must yield placeholder, got %q", got)
	}
	google := &OpenAIGoogleExtra{ThoughtSignature: "sig-native"}
	native := &OpenAIToolCallExtra{Google: google}
	if got := thoughtSignatureForGeminiPart(native); got != "sig-native" {
		t.Fatalf("native signature must win, got %q", got)
	}
}

func toolCallWithoutID(name string) OpenAIToolCall {
	tc := OpenAIToolCall{}
	tc.Type = "function"
	tc.Function = OpenAIFunctionCall{Name: name, Arguments: "{}"}
	return tc
}

func unaryWithToolCalls(calls ...OpenAIToolCall) *OpenAIResponse {
	message := &OpenAIRespMsg{}
	message.Role = "assistant"
	message.ToolCalls = calls
	choice := OpenAIChoice{Index: 0, Message: message, FinishReason: "tool_calls"}
	resp := &OpenAIResponse{ID: "resp_test", Model: "model-a"}
	resp.Choices = []OpenAIChoice{choice}
	return resp
}

// TestOpenAIUnaryToGeminiAssignsDeterministicToolID covers the tool-protocol fix:
// an upstream that returns a tool call without an id used to propagate an empty
// id, and the following turn failed with "tool call id not found".
func TestOpenAIUnaryToGeminiAssignsDeterministicToolID(t *testing.T) {
	call := toolCallWithoutID("lookup")
	resp := unaryWithToolCalls(call)
	got, _ := OpenAIUnaryToGemini(resp, "model-a")
	if len(got.Candidates) != 1 || got.Candidates[0].Content == nil {
		t.Fatalf("unexpected candidate shape: %+v", got.Candidates)
	}
	var fn *GeminiFunctionCall
	for _, part := range got.Candidates[0].Content.Parts {
		if part.FunctionCall != nil {
			fn = part.FunctionCall
		}
	}
	if fn == nil {
		t.Fatal("tool call was not translated into a functionCall part")
	}
	if strings.TrimSpace(fn.ID) == "" {
		t.Fatal("empty tool call id must be replaced by a deterministic id")
	}
	if fn.ID != deterministicToolID(0, 0, 0, "lookup") {
		t.Fatalf("deterministic id mismatch: got %q", fn.ID)
	}
}

// TestOpenAIUnaryToGeminiForwardsExtraContentSignature covers the thought-signature
// fix: the provider-native signature must reach the Gemini part verbatim.
func TestOpenAIUnaryToGeminiForwardsExtraContentSignature(t *testing.T) {
	google := &OpenAIGoogleExtra{ThoughtSignature: "sig-native"}
	call := toolCallWithoutID("lookup")
	call.ID = "call_abc"
	call.ExtraContent = &OpenAIToolCallExtra{Google: google}
	resp := unaryWithToolCalls(call)
	got, _ := OpenAIUnaryToGemini(resp, "model-a")
	var found *GeminiPart
	for i := range got.Candidates[0].Content.Parts {
		if got.Candidates[0].Content.Parts[i].FunctionCall != nil {
			found = &got.Candidates[0].Content.Parts[i]
		}
	}
	if found == nil {
		t.Fatal("tool call was not translated into a functionCall part")
	}
	if found.ThoughtSignature != "sig-native" {
		t.Fatalf("native signature must be preserved, got %q", found.ThoughtSignature)
	}
	if found.FunctionCall.ID != "call_abc" {
		t.Fatalf("explicit id must be preserved, got %q", found.FunctionCall.ID)
	}
}

func TestOpenAIUnaryToGeminiSynthesizesPlaceholderSignature(t *testing.T) {
	call := toolCallWithoutID("lookup")
	resp := unaryWithToolCalls(call)
	got, _ := OpenAIUnaryToGemini(resp, "model-a")
	for _, part := range got.Candidates[0].Content.Parts {
		if part.FunctionCall != nil && part.ThoughtSignature != PlaceholderThoughtSignature {
			t.Fatalf("a part without extra_content must carry the placeholder, got %q", part.ThoughtSignature)
		}
	}
}

func sseLine(t *testing.T, ev OpenAIResponse) string {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal stream event: %v", err)
	}
	return "data: " + string(raw) + "\n\n"
}

// TestStreamOpenAIToGeminiAssignsDeterministicToolIDAndSignature covers the
// streaming half of both fixes: a delta carrying neither an id nor a native
// signature must still emit a routable id and a valid placeholder signature.
func TestStreamOpenAIToGeminiAssignsDeterministicToolIDAndSignature(t *testing.T) {
	idx := 0
	call := toolCallWithoutID("lookup")
	call.Index = &idx

	delta := &OpenAIRespMsg{Content: ""}
	delta.Role = "assistant"
	delta.ToolCalls = []OpenAIToolCall{call}
	choice := OpenAIChoice{Index: 0, Delta: delta, FinishReason: "tool_calls"}
	event := OpenAIResponse{ID: "resp_stream", Model: "model-a"}
	event.Choices = []OpenAIChoice{choice}

	stream := sseLine(t, event) + "data: [DONE]\n\n"
	var emitted []*GeminiResponse
	emit := func(chunk *GeminiResponse) error {
		emitted = append(emitted, chunk)
		return nil
	}
	if _, err := StreamOpenAIToGemini(strings.NewReader(stream), "model-a", emit); err != nil {
		t.Fatalf("stream translate: %v", err)
	}

	var fn *GeminiFunctionCall
	var sig string
	for _, chunk := range emitted {
		if len(chunk.Candidates) == 0 || chunk.Candidates[0].Content == nil {
			continue
		}
		for _, part := range chunk.Candidates[0].Content.Parts {
			if part.FunctionCall != nil {
				fn = part.FunctionCall
				sig = part.ThoughtSignature
			}
		}
	}
	if fn == nil {
		t.Fatal("streamed tool call was not emitted")
	}
	if strings.TrimSpace(fn.ID) == "" {
		t.Fatal("streamed tool call must carry a deterministic id")
	}
	if sig != PlaceholderThoughtSignature {
		t.Fatalf("streamed part must carry a valid signature, got %q", sig)
	}
}

func TestStreamOpenAIToGeminiForwardsNativeSignature(t *testing.T) {
	idx := 0
	google := &OpenAIGoogleExtra{ThoughtSignature: "sig-stream-native"}
	call := toolCallWithoutID("lookup")
	call.Index = &idx
	call.ID = "call_stream_1"
	call.ExtraContent = &OpenAIToolCallExtra{Google: google}

	delta := &OpenAIRespMsg{}
	delta.Role = "assistant"
	delta.ToolCalls = []OpenAIToolCall{call}
	choice := OpenAIChoice{Index: 0, Delta: delta, FinishReason: "tool_calls"}
	event := OpenAIResponse{ID: "resp_stream", Model: "model-a"}
	event.Choices = []OpenAIChoice{choice}

	stream := sseLine(t, event) + "data: [DONE]\n\n"
	var fn *GeminiFunctionCall
	var sig string
	emit := func(chunk *GeminiResponse) error {
		if len(chunk.Candidates) == 0 || chunk.Candidates[0].Content == nil {
			return nil
		}
		for _, part := range chunk.Candidates[0].Content.Parts {
			if part.FunctionCall != nil {
				fn = part.FunctionCall
				sig = part.ThoughtSignature
			}
		}
		return nil
	}
	if _, err := StreamOpenAIToGemini(strings.NewReader(stream), "model-a", emit); err != nil {
		t.Fatalf("stream translate: %v", err)
	}
	if fn == nil {
		t.Fatal("streamed tool call was not emitted")
	}
	if fn.ID != "call_stream_1" {
		t.Fatalf("explicit streamed id must be preserved, got %q", fn.ID)
	}
	if sig != "sig-stream-native" {
		t.Fatalf("native streamed signature must be preserved, got %q", sig)
	}
}

func assistantWithToolCall(id, name string) OpenAIMessage {
	call := OpenAIToolCall{ID: id, Type: "function"}
	call.Function = OpenAIFunctionCall{Name: name}
	msg := OpenAIMessage{Role: "assistant"}
	msg.ToolCalls = []OpenAIToolCall{call}
	return msg
}

func toolReply(id, content string) OpenAIMessage {
	return OpenAIMessage{Role: "tool", ToolCallID: id, Content: content}
}

// TestSanitizeOpenAIMessagesDemotesDuplicateToolReply covers the duplicated
// tool-result fix: two replies for the same tool_call.id used to be forwarded,
// and the upstream rejected the request with "tool call id not found".
func TestSanitizeOpenAIMessagesDemotesDuplicateToolReply(t *testing.T) {
	messages := []OpenAIMessage{assistantWithToolCall("call_1", "lookup")}
	messages = append(messages, toolReply("call_1", "first"))
	messages = append(messages, toolReply("call_1", "duplicate"))

	out := sanitizeOpenAIMessages(messages)
	if len(out) != 3 {
		t.Fatalf("expected the same message count, got %d", len(out))
	}
	if out[1].Role != "tool" {
		t.Fatalf("first reply must stay a tool message, got %q", out[1].Role)
	}
	if out[2].Role != "user" {
		t.Fatalf("duplicate reply must be demoted to a user message, got %q", out[2].Role)
	}
	text, _ := out[2].Content.(string)
	if !strings.HasPrefix(text, "[Earlier tool result]") {
		t.Fatalf("demoted reply must be marked as an earlier tool result, got %q", text)
	}
}

func TestSanitizeOpenAIMessagesDemotesDanglingToolReply(t *testing.T) {
	messages := []OpenAIMessage{toolReply("call_missing", "orphan")}
	out := sanitizeOpenAIMessages(messages)
	if len(out) != 1 {
		t.Fatalf("expected the same message count, got %d", len(out))
	}
	if out[0].Role != "user" {
		t.Fatalf("orphan reply must be demoted, got %q", out[0].Role)
	}
}

func TestSanitizeOpenAIMessagesKeepsLastTurnPairing(t *testing.T) {
	messages := []OpenAIMessage{assistantWithToolCall("call_a", "lookup")}
	messages = append(messages, toolReply("call_a", "ok"))
	messages = append(messages, assistantWithToolCall("call_b", "lookup"))
	messages = append(messages, toolReply("call_b", "ok"))

	out := sanitizeOpenAIMessages(messages)
	if len(out) != 4 {
		t.Fatalf("expected the same message count, got %d", len(out))
	}
	for _, i := range []int{1, 3} {
		if out[i].Role != "tool" {
			t.Fatalf("reply %d must stay a tool message, got %q", i, out[i].Role)
		}
	}
}

func TestOpenAIToGeminiStoresReasoningUnderSynthesizedCallID(t *testing.T) {
	toolCtx := &ToolResponseContext{SessionScope: "sess-1"}

	// Unary path: blank upstream tool ID gets a deterministic callID, and
	// reasoning must be cached under that synthesized callID.
	unaryCache := NewReplayCache(16, 1<<20, time.Minute)
	resp := unaryWithToolCalls(toolCallWithoutID("lookup"))
	resp.Choices[0].Message.ReasoningContent = "unary chain of thought"
	out, _ := OpenAIUnaryToGemini(resp, "model-a", unaryCache, toolCtx)
	var unaryCallID string
	for _, p := range out.Candidates[0].Content.Parts {
		if p.FunctionCall != nil {
			unaryCallID = p.FunctionCall.ID
		}
	}
	if unaryCallID == "" {
		t.Fatal("expected synthesized unary call ID")
	}
	idKey, _ := openAIReasoningKeys("sess-1", "model-a", unaryCallID, "", nil)
	if got := string(unaryCache.get(idKey)); got != "unary chain of thought" {
		t.Fatalf("unary reasoning id-key cache lookup failed for %q: got %q", unaryCallID, got)
	}

	// Streaming path: blank upstream tool ID must also cache reasoning under
	// the synthesized callID.
	streamCache := NewReplayCache(16, 1<<20, time.Minute)
	idx := 0
	call := toolCallWithoutID("lookup")
	call.Index = &idx
	delta := &OpenAIRespMsg{
		Role:             "assistant",
		ReasoningContent: "stream chain of thought",
		ToolCalls:        []OpenAIToolCall{call},
	}
	event := OpenAIResponse{
		ID:      "resp_cache_test",
		Model:   "model-a",
		Choices: []OpenAIChoice{{Index: 0, Delta: delta, FinishReason: "tool_calls"}},
	}
	stream := sseLine(t, event) + "data: [DONE]\n\n"
	var streamCallID string
	emit := func(chunk *GeminiResponse) error {
		if len(chunk.Candidates) == 0 || chunk.Candidates[0].Content == nil {
			return nil
		}
		for _, p := range chunk.Candidates[0].Content.Parts {
			if p.FunctionCall != nil {
				streamCallID = p.FunctionCall.ID
			}
		}
		return nil
	}
	if _, err := StreamOpenAIToGemini(strings.NewReader(stream), "model-a", emit, streamCache, toolCtx); err != nil {
		t.Fatalf("stream translate: %v", err)
	}
	if streamCallID == "" {
		t.Fatal("expected synthesized stream call ID")
	}
	streamIDKey, _ := openAIReasoningKeys("sess-1", "model-a", streamCallID, "", nil)
	if got := string(streamCache.get(streamIDKey)); got != "stream chain of thought" {
		t.Fatalf("stream reasoning id-key cache lookup failed for %q: got %q", streamCallID, got)
	}
}

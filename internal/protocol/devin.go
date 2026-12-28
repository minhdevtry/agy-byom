package protocol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"
)

// devin.go — Cognition Devin (SWE) inference dialect.
//
// Upstream is Cognition's internal inference service at server.codeium.com,
// the backend Devin Desktop / Devin CLI / the IDE extension all share:
//
//	POST /exa.api_server_pb.ApiServerService/GetChatMessage
//	Connect-RPC server-streaming, binary protobuf (application/connect+proto),
//	auth via the X-Api-Key header carrying a `devin-session-token$...` token.
//
// There is no public .proto; the message layout below was reverse-engineered
// from the protobuf-es descriptors embedded in the Devin Desktop extension
// bundle and verified against the live service. Only the fields the dialect
// needs are modeled; unknown response fields are skipped by the generic
// protobuf walker.
//
// SWE-2.1 is a single base model whose suffix selects the reasoning effort:
// swe-2-1-low|medium|high|xhigh|max, plus the swe-2-1-lightning serving
// variant and the legacy swe-2-medium generation. The Antigravity thinking
// slider carries the effort end-to-end (see applyDevinEffort).

const (
	DevinUpstreamBase = "https://server.codeium.com"
	devinService      = "exa.api_server_pb.ApiServerService"
	devinMethod       = "GetChatMessage"
)

// ChatMessageSource enum values (exa.api_server_pb). These are explicit
// because iota in a shared const block silently counts the unrelated string
// constants above — a mistake that encodes every role wrong upstream.
const (
	devinSrcUnspec    = 0
	devinSrcUser      = 1
	devinSrcSystem    = 2
	devinSrcUnknown   = 3
	devinSrcTool      = 4
	devinSrcSysPrompt = 5
)

// DevinModelUID is the upstream chat_model_uid of the default model.
const DevinModelUID = "swe-2-1"

// devinEfforts are the effort levels of the upstream reasoning ladder. Every
// family exposes some subset of it (claude/gpt run the full five, gemini tops
// out at high or xhigh, several flash models start at low), so the configured
// per-entry ladder — not this set — decides what a given model accepts.
var devinEfforts = map[string]bool{
	"minimal": true, "low": true, "medium": true, "high": true, "xhigh": true, "max": true,
}

// devinEffortRank orders the ladder so out-of-range requests can clamp to the
// nearest configured rung instead of producing a uid upstream rejects.
var devinEffortRank = map[string]int{
	"minimal": 0, "low": 1, "medium": 2, "high": 3, "xhigh": 4, "max": 5,
}

// devinTerminalTokens are uid suffixes that already pin a reasoning effort
// (claude-opus-5-6-max), a serving variant (-lightning, -priority, -fast) or a
// special form (-1m, -thinking, -review). A uid ending in one is never
// effort-rewritten: an explicit model choice always beats the slider.
var devinTerminalTokens = []string{
	"-minimal", "-none", "-low", "-medium", "-high", "-xhigh", "-max",
	"-lightning", "-priority", "-fast", "-1m", "-thinking", "-review",
}

func devinHasTerminalSuffix(uid string) bool {
	for _, t := range devinTerminalTokens {
		if strings.HasSuffix(uid, t) {
			return true
		}
	}
	return false
}

// applyDevinEffort rewrites a bare effort-templated model uid with the
// requested effort: claude-opus-5-6 + high -> claude-opus-5-6-high, or
// swe-2-1 + max -> swe-2-1-max. Upstream has no bare form for most families —
// the effort is part of the uid — so the rewrite is what makes the
// Antigravity thinking slider work across the whole catalog.
//
// The rewrite only fires when the entry carries a configured effort ladder
// (the variadic argument, usually ModelConfig.Thinking.Efforts): standalone
// uids without one stay bare. Requests outside the ladder clamp to the
// nearest configured rung instead of emitting a uid upstream would reject
// with failed_precondition — minimal in particular only exists on a few
// gemini models, so for everything else it clamps down to low.
func applyDevinEffort(uid, effort string, configured ...[]string) string {
	e := strings.ToLower(strings.TrimSpace(effort))
	if e == "" || !devinEfforts[e] {
		return uid
	}
	if devinHasTerminalSuffix(uid) {
		return uid
	}
	var ladder []string
	if len(configured) > 0 {
		ladder = configured[0]
	}
	if len(ladder) == 0 {
		return uid
	}
	best := ""
	bestDist := 1 << 30
	for _, rung := range ladder {
		r := strings.ToLower(strings.TrimSpace(rung))
		if !devinEfforts[r] {
			continue
		}
		if r == e {
			return uid + "-" + r
		}
		d := devinEffortRank[e] - devinEffortRank[r]
		if d < 0 {
			d = -d
		}
		if d < bestDist {
			best, bestDist = r, d
		}
	}
	if best == "" {
		return uid
	}
	return uid + "-" + best
}

// ---------------------------------------------------------------------------
// protobuf primitives (hand-rolled, mirrors the wire layout only)
// ---------------------------------------------------------------------------

func pbVarint(n uint64) []byte {
	var out [10]byte
	i := 0
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if n == 0 {
			out[i] = b
			return out[:i+1]
		}
		out[i] = b | 0x80
		i++
	}
}

func pbTag(field, wire int) []byte {
	return pbVarint(uint64(field<<3 | wire))
}

func pbStr(field int, s string) []byte {
	if s == "" {
		return nil
	}
	return pbBytes(field, []byte(s))
}

func pbBytes(field int, b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := pbTag(field, 2)
	out = append(out, pbVarint(uint64(len(b)))...)
	return append(out, b...)
}

func pbMsg(field int, m []byte) []byte { return pbBytes(field, m) }

func pbVar(field int, n uint64) []byte {
	if n == 0 {
		return nil
	}
	return append(pbTag(field, 0), pbVarint(n)...)
}

type pbField struct {
	num  int
	wire int
	v64  uint64 // wire 0
	b    []byte // wire 1/2/5 raw contents
}

// pbWalk decodes a protobuf buffer into its top-level fields. It is tolerant
// of trailing garbage (returns what it parsed) but reports structural errors.
func pbWalk(buf []byte) ([]pbField, error) {
	var out []pbField
	i, n := 0, len(buf)
	readVarint := func() (uint64, error) {
		var result uint64
		var shift uint
		for {
			if i >= n {
				return 0, io.ErrUnexpectedEOF
			}
			b := buf[i]
			i++
			result |= uint64(b&0x7F) << shift
			if b&0x80 == 0 {
				return result, nil
			}
			shift += 7
			if shift > 63 {
				return 0, fmt.Errorf("varint overflow")
			}
		}
	}
	for i < n {
		key, err := readVarint()
		if err != nil {
			return out, err
		}
		f, w := int(key>>3), int(key&7)
		switch w {
		case 0:
			v, err := readVarint()
			if err != nil {
				return out, err
			}
			out = append(out, pbField{num: f, wire: w, v64: v})
		case 1:
			if i+8 > n {
				return out, io.ErrUnexpectedEOF
			}
			out = append(out, pbField{num: f, wire: w, b: buf[i : i+8]})
			i += 8
		case 2:
			ln, err := readVarint()
			if err != nil {
				return out, err
			}
			if i+int(ln) > n {
				return out, io.ErrUnexpectedEOF
			}
			out = append(out, pbField{num: f, wire: w, b: buf[i : i+int(ln)]})
			i += int(ln)
		case 5:
			if i+4 > n {
				return out, io.ErrUnexpectedEOF
			}
			out = append(out, pbField{num: f, wire: w, b: buf[i : i+4]})
			i += 4
		default:
			return out, fmt.Errorf("unsupported wire type %d", w)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// exa message construction
// ---------------------------------------------------------------------------

// devinMetadata builds the exa Metadata message (field numbers per the
// reverse-engineered schema). The identity mirrors the Devin CLI, the
// first-party surface this inference path belongs to; billing was verified
// not to depend on it, but matching first-party keeps behavior consistent.
func devinMetadata(apiKey, sessionID string) []byte {
	var m []byte
	m = append(m, pbStr(1, "devin")...)                                   // ide_name
	m = append(m, pbStr(7, "1.0.0")...)                                   // ide_version
	m = append(m, pbStr(12, "devin-cli")...)                              // extension_name
	m = append(m, pbStr(2, "1.0.0")...)                                   // extension_version
	m = append(m, pbStr(3, apiKey)...)                                    // api_key
	m = append(m, pbStr(5, runtime.GOOS)...)                              // os
	m = append(m, pbStr(10, sessionID)...)                                // session_id
	m = append(m, pbVar(9, uint64(time.Now().UnixMilli())&0x7FFFFFFF)...) // request_id
	m = append(m, pbStr(13, "devin-cli/3000.18.13")...)                   // user_agent
	return m
}

func devinToolCallMsg(id, name, argsJSON string) []byte {
	var m []byte
	m = append(m, pbStr(1, id)...)
	m = append(m, pbStr(2, name)...)
	m = append(m, pbStr(3, argsJSON)...)
	return m
}

func devinImageData(b64, mime string) []byte {
	var m []byte
	m = append(m, pbStr(1, b64)...)
	m = append(m, pbStr(2, mime)...)
	return m
}

func devinChatPrompt(text string, source int, toolCalls [][]string, toolCallID string, images [][2]string) []byte {
	var m []byte
	m = append(m, pbVar(2, uint64(source))...)
	m = append(m, pbStr(3, text)...)
	for _, tc := range toolCalls {
		m = append(m, pbMsg(6, devinToolCallMsg(tc[0], tc[1], tc[2]))...)
	}
	m = append(m, pbStr(7, toolCallID)...)
	for _, im := range images {
		m = append(m, pbMsg(10, devinImageData(im[0], im[1]))...)
	}
	return m
}

// BuildDevinRequest converts a translated OpenAI chat-completions request into
// the protobuf body of GetChatMessageRequest. uid is the upstream model uid;
// effort is applied on top of bare effort-templated uids, validated against
// the entry's configured ladder when the variadic efforts argument is given.
func BuildDevinRequest(oReq *OpenAIRequest, uid, effort, apiKey, sessionID string, efforts ...[]string) ([]byte, error) {
	uid = applyDevinEffort(uid, effort, efforts...)
	if uid == "" {
		uid = DevinModelUID
	}

	var req []byte
	req = append(req, pbMsg(1, devinMetadata(apiKey, sessionID))...)
	req = append(req, pbStr(21, uid)...) // chat_model_uid
	req = append(req, pbVar(7, 1)...)    // stream flag
	req = append(req, pbStr(28, sessionID)...)

	lastUser := ""
	for _, m := range oReq.Messages {
		text, images := devinFlattenContent(m.Content)
		switch m.Role {
		case "system", "developer":
			req = append(req, pbMsg(3, devinChatPrompt(text, devinSrcSysPrompt, nil, "", nil))...)
		case "user":
			lastUser = text
			req = append(req, pbMsg(3, devinChatPrompt(text, devinSrcUser, nil, "", images))...)
		case "assistant":
			var tcs [][]string
			for _, tc := range m.ToolCalls {
				tcs = append(tcs, []string{tc.ID, tc.Function.Name, tc.Function.Arguments})
			}
			// Verified against upstream: assistant context turns must be
			// source=SYSTEM (2) or the model ignores the conversation.
			req = append(req, pbMsg(3, devinChatPrompt(text, devinSrcSystem, tcs, "", nil))...)
		case "tool":
			req = append(req, pbMsg(3, devinChatPrompt(text, devinSrcTool, nil, m.ToolCallID, nil))...)
		}
	}
	req = append(req, pbStr(2, lastUser)...) // prompt: latest user message

	for _, t := range oReq.Tools {
		params := t.Function.Parameters
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		schema, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("devin: marshal tool schema: %w", err)
		}
		var td []byte
		td = append(td, pbStr(1, t.Function.Name)...)
		td = append(td, pbStr(2, t.Function.Description)...)
		td = append(td, pbStr(3, string(schema))...)
		req = append(req, pbMsg(10, td)...)
	}

	// tool_choice: ChatToolChoice{ option_name=1 | tool_name=2 }
	if oReq.ToolChoice != nil {
		switch tc := oReq.ToolChoice.(type) {
		case string:
			if tc != "" && tc != "auto" {
				req = append(req, pbMsg(12, pbStr(1, tc))...)
			}
		case map[string]any:
			if fn, ok := tc["function"].(map[string]any); ok {
				if name, ok := fn["name"].(string); ok && name != "" {
					req = append(req, pbMsg(12, pbStr(2, name))...)
				}
			}
		}
	}
	return req, nil
}

// devinFlattenContent normalizes OpenAI message content (string or parts) to
// plain text plus base64 images.
func devinFlattenContent(content any) (string, [][2]string) {
	switch c := content.(type) {
	case string:
		return c, nil
	case []any:
		var texts []string
		var images [][2]string
		for _, p := range c {
			part, ok := p.(map[string]any)
			if !ok {
				continue
			}
			switch part["type"] {
			case "text":
				if t, ok := part["text"].(string); ok {
					texts = append(texts, t)
				}
			case "image_url":
				iu, ok := part["image_url"].(map[string]any)
				if !ok {
					continue
				}
				url, _ := iu["url"].(string)
				mime, b64 := parseDataURL(url)
				if b64 != "" {
					images = append(images, [2]string{b64, mime})
				}
			}
		}
		return strings.Join(texts, "\n"), images
	}
	return "", nil
}

// parseDataURL splits a data:mime;base64,<payload> URL.
func parseDataURL(url string) (mime, b64 string) {
	if !strings.HasPrefix(url, "data:") {
		return "", ""
	}
	rest := url[len("data:"):]
	comma := strings.IndexByte(rest, ',')
	if comma < 0 {
		return "", ""
	}
	meta := rest[:comma]
	parts := strings.Split(meta, ";")
	mime = parts[0]
	for _, p := range parts[1:] {
		if p == "base64" {
			return mime, rest[comma+1:]
		}
	}
	return "", ""
}

// ---------------------------------------------------------------------------
// Connect-RPC transport
// ---------------------------------------------------------------------------

// ConnectFrame marshals one connect+proto frame (1-byte flags + big-endian
// uint32 length + payload).
func ConnectFrame(payload []byte, end bool) []byte {
	out := make([]byte, 5, 5+len(payload))
	if end {
		out[0] = 0x02
	}
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	return append(out, payload...)
}

// DevinRequestBody builds the HTTP request body (a single data frame).
func DevinRequestBody(protoReq []byte) []byte {
	return ConnectFrame(protoReq, false)
}

// DevinConnectHeaders are the headers the upstream expects.
func DevinConnectHeaders() map[string]string {
	return map[string]string{
		"Content-Type":             "application/connect+proto",
		"Connect-Protocol-Version": "1",
		"User-Agent":               "connect-es/2.1.1",
	}
}

// devinEvent is one normalized upstream delta.
type devinEvent struct {
	kind     string // text, thinking, tool, stop, usage, error
	text     string
	toolID   string
	toolName string
	toolArgs string
	stop     int
	usage    UsageSnapshot
	errMsg   string
}

// readDevinStream consumes a connect+proto server stream and emits normalized
// events. The stream is a sequence of frames; a frame with the end bit (0x02)
// carries a JSON trailer that may hold an error object.
func readDevinStream(ctx context.Context, body io.Reader, emit func(devinEvent) error) error {
	buf := make([]byte, 0, 64*1024)
	tmp := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for len(buf) >= 5 {
				flag := buf[0]
				ln := int(binary.BigEndian.Uint32(buf[1:5]))
				if len(buf) < 5+ln {
					break
				}
				payload := buf[5 : 5+ln]
				buf = buf[5+ln:]
				if flag&0x02 != 0 {
					var trailer struct {
						Error *struct {
							Code    string `json:"code"`
							Message string `json:"message"`
						} `json:"error"`
					}
					if len(payload) > 0 && json.Unmarshal(payload, &trailer) == nil && trailer.Error != nil {
						if e := emit(devinEvent{kind: "error", errMsg: trailer.Error.Message}); e != nil {
							return e
						}
					}
					continue
				}
				evs := parseDevinResponse(payload)
				for _, ev := range evs {
					if e := emit(ev); e != nil {
						return e
					}
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// parseDevinResponse decodes one GetChatMessageResponse into delta events.
// Field map: 3 delta_text, 9 delta_thinking, 6 delta_tool_calls{id=1,name=2,
// arguments_json=3}, 5 stop_reason, 7 usage{2 input,3 output}, 17 request_id.
func parseDevinResponse(payload []byte) []devinEvent {
	fields, err := pbWalk(payload)
	if err != nil {
		return nil
	}
	var out []devinEvent
	for _, f := range fields {
		switch f.num {
		case 3:
			if f.wire == 2 {
				out = append(out, devinEvent{kind: "text", text: string(f.b)})
			}
		case 9:
			if f.wire == 2 {
				out = append(out, devinEvent{kind: "thinking", text: string(f.b)})
			}
		case 6:
			if f.wire == 2 {
				ev := devinEvent{kind: "tool"}
				if sub, err := pbWalk(f.b); err == nil {
					for _, sf := range sub {
						switch sf.num {
						case 1:
							ev.toolID = string(sf.b)
						case 2:
							ev.toolName = string(sf.b)
						case 3:
							ev.toolArgs = string(sf.b)
						}
					}
				}
				out = append(out, ev)
			}
		case 5:
			out = append(out, devinEvent{kind: "stop", stop: int(f.v64)})
		case 7:
			if f.wire == 2 {
				var usage UsageSnapshot
				if sub, err := pbWalk(f.b); err == nil {
					for _, sf := range sub {
						switch sf.num {
						case 2:
							usage.InputTokens = int(sf.v64)
						case 3:
							usage.OutputTokens = int(sf.v64)
						}
					}
				}
				out = append(out, devinEvent{kind: "usage", usage: usage})
			}
		case 17:
			if f.wire == 2 {
				out = append(out, devinEvent{kind: "usage", usage: UsageSnapshot{ResponseID: string(f.b)}})
			}
		}
	}
	return out
}

// devinStopToAnthropic maps exa StopReason to Anthropic stop reasons.
func devinStopToAnthropic(stop int) string {
	switch stop {
	case 3:
		return "max_tokens"
	case 10:
		return "tool_use"
	default:
		return "end_turn"
	}
}

// devinRandomID returns a random-ish message id without external deps.
func devinRandomID() string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	return fmt.Sprintf("%x", b)
}

// DevinStreamToAnthropicSSE translates the upstream Connect-RPC stream into
// Anthropic Messages SSE events, which StreamAnthropicToGemini already
// understands — the same adapter shape as KiroStreamToAnthropicSSE.
//
// Tool calls stream as fragments: the first fragment of a call carries id and
// name (sometimes split across frames), later fragments carry only argument
// deltas. Fragments without an id continue the most recent call.
func DevinStreamToAnthropicSSE(ctx context.Context, body io.Reader, w io.Writer, model string) error {
	id := "msg_" + devinRandomID()
	if err := writeAnthropicSSE(w, "message_start", map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id": id, "type": "message", "role": "assistant", "model": model,
			"content": []any{}, "stop_reason": nil,
			"usage": map[string]int{"input_tokens": 0, "output_tokens": 0},
		},
	}); err != nil {
		return err
	}
	nextIndex := 0
	curIndex := -1
	blockType := ""
	closeBlock := func() error {
		if curIndex < 0 {
			return nil
		}
		err := writeAnthropicSSE(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": curIndex})
		curIndex, blockType = -1, ""
		return err
	}
	openBlock := func(kind string, block map[string]any) error {
		if curIndex >= 0 && blockType == kind {
			return nil
		}
		if err := closeBlock(); err != nil {
			return err
		}
		curIndex = nextIndex
		nextIndex++
		blockType = kind
		return writeAnthropicSSE(w, "content_block_start", map[string]any{
			"type": "content_block_start", "index": curIndex,
			"content_block": block,
		})
	}
	delta := func(d map[string]any) error {
		return writeAnthropicSSE(w, "content_block_delta", map[string]any{
			"type": "content_block_delta", "index": curIndex, "delta": d,
		})
	}

	// tool assembly state: fragments accumulate per synthetic call order.
	// args are buffered until the block opens because content_block_start must
	// carry the final id+name, and upstream can split id/name/args across
	// frames in any fragmentation (verified against the live service).
	type toolAcc struct {
		id          string
		name        string
		pendingArgs string
		open        bool // block already opened for this call
	}
	var tools []*toolAcc
	currentTool := func() *toolAcc {
		if len(tools) == 0 {
			tools = append(tools, &toolAcc{})
		}
		return tools[len(tools)-1]
	}
	openTool := func(t *toolAcc) error {
		if err := closeBlock(); err != nil {
			return err
		}
		if t.id == "" {
			t.id = "call_" + devinRandomID()
		}
		curIndex = nextIndex
		nextIndex++
		blockType = "tool_use"
		t.open = true
		return writeAnthropicSSE(w, "content_block_start", map[string]any{
			"type": "content_block_start", "index": curIndex,
			"content_block": map[string]any{"type": "tool_use", "id": t.id, "name": t.name, "input": map[string]any{}},
		})
	}
	flushArgs := func(t *toolAcc) error {
		if t.pendingArgs == "" {
			return nil
		}
		args := t.pendingArgs
		t.pendingArgs = ""
		return delta(map[string]any{"type": "input_json_delta", "partial_json": args})
	}

	var usage UsageSnapshot
	stopReason := "end_turn"
	stopSeen := false
	var upstreamErr string

	err := readDevinStream(ctx, body, func(ev devinEvent) error {
		switch ev.kind {
		case "text":
			if ev.text == "" {
				return nil
			}
			if err := openBlock("text", map[string]any{"type": "text", "text": ""}); err != nil {
				return err
			}
			return delta(map[string]any{"type": "text_delta", "text": ev.text})
		case "thinking":
			if ev.text == "" {
				return nil
			}
			if err := openBlock("thinking", map[string]any{"type": "thinking", "thinking": ""}); err != nil {
				return err
			}
			return delta(map[string]any{"type": "thinking_delta", "thinking": ev.text})
		case "tool":
			t := currentTool()
			if ev.toolID != "" && t.id != "" && t.id != ev.toolID {
				// a new call started; the previous one is complete upstream
				// because fragments of one call are contiguous.
				tools = append(tools, &toolAcc{id: ev.toolID})
				t = tools[len(tools)-1]
			}
			if ev.toolID != "" && t.id == "" {
				t.id = ev.toolID
			}
			if ev.toolName != "" && !t.open {
				t.name += ev.toolName
			}
			if ev.toolArgs != "" {
				t.pendingArgs += ev.toolArgs
			}
			if !t.open && t.id != "" && (t.name != "" || ev.toolArgs != "") {
				// Open as soon as id+name are known; args in the same event
				// (or a nameless edge case) force the open so nothing drops.
				if err := openTool(t); err != nil {
					return err
				}
			}
			if t.open {
				return flushArgs(t)
			}
			return nil
		case "stop":
			stopSeen = true
			stopReason = devinStopToAnthropic(ev.stop)
		case "usage":
			if ev.usage.InputTokens > 0 {
				usage.InputTokens = ev.usage.InputTokens
			}
			if ev.usage.OutputTokens > 0 {
				usage.OutputTokens = ev.usage.OutputTokens
			}
			if ev.usage.ResponseID != "" {
				usage.ResponseID = ev.usage.ResponseID
			}
		case "error":
			upstreamErr = ev.errMsg
		}
		return nil
	})
	if err != nil {
		_ = writeAnthropicSSE(w, "error", map[string]any{
			"type":  "error",
			"error": map[string]string{"type": "api_error", "message": err.Error()},
		})
		return nil
	}
	if upstreamErr != "" {
		_ = writeAnthropicSSE(w, "error", map[string]any{
			"type":  "error",
			"error": map[string]string{"type": "api_error", "message": upstreamErr},
		})
		return nil
	}
	if err := closeBlock(); err != nil {
		return err
	}
	if !stopSeen && len(tools) > 0 && tools[0].open {
		stopReason = "tool_use"
	}
	if err := writeAnthropicSSE(w, "message_delta", map[string]any{
		"type":  "message_delta",
		"delta": map[string]any{"stop_reason": stopReason},
		"usage": map[string]any{
			"input_tokens":  usage.InputTokens,
			"output_tokens": usage.OutputTokens,
		},
	}); err != nil {
		return err
	}
	return writeAnthropicSSE(w, "message_stop", map[string]any{"type": "message_stop"})
}

// DevinStreamToAnthropic collects a full upstream stream into a single
// AnthropicResponse for unary clients.
func DevinStreamToAnthropic(ctx context.Context, body io.Reader, model string) (*AnthropicResponse, error) {
	var texts, thinks []string
	type toolAcc struct {
		id, name, args string
	}
	var order []string
	toolMap := map[string]*toolAcc{}
	lastTool := ""
	usage := AnthropicUsage{}
	stopReason := "end_turn"
	var upstreamErr error

	err := readDevinStream(ctx, body, func(ev devinEvent) error {
		switch ev.kind {
		case "text":
			texts = append(texts, ev.text)
		case "thinking":
			thinks = append(thinks, ev.text)
		case "tool":
			tid := ev.toolID
			if tid == "" {
				tid = lastTool
			}
			if tid == "" {
				tid = "call_" + devinRandomID()
			}
			acc, ok := toolMap[tid]
			if !ok {
				acc = &toolAcc{id: tid}
				toolMap[tid] = acc
				order = append(order, tid)
			}
			acc.name += ev.toolName
			acc.args += ev.toolArgs
			lastTool = tid
		case "stop":
			stopReason = devinStopToAnthropic(ev.stop)
		case "usage":
			if ev.usage.InputTokens > 0 {
				usage.InputTokens = ev.usage.InputTokens
			}
			if ev.usage.OutputTokens > 0 {
				usage.OutputTokens = ev.usage.OutputTokens
			}
		case "error":
			upstreamErr = fmt.Errorf("%s", ev.errMsg)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if upstreamErr != nil {
		return nil, upstreamErr
	}

	resp := &AnthropicResponse{
		ID:         "msg_" + devinRandomID(),
		Type:       "message",
		Role:       "assistant",
		Model:      model,
		StopReason: stopReason,
		Usage:      usage,
	}
	if think := strings.Join(thinks, ""); think != "" {
		resp.Content = append(resp.Content, AnthropicContentBlock{
			Type: "thinking", Thinking: think,
		})
	}
	if text := strings.Join(texts, ""); text != "" {
		resp.Content = append(resp.Content, AnthropicContentBlock{
			Type: "text", Text: text,
		})
	}
	for _, tid := range order {
		acc := toolMap[tid]
		input := map[string]any{}
		if acc.args != "" {
			// input is advisory for unary callers; keep raw JSON when valid
			var parsed any
			if json.Unmarshal([]byte(acc.args), &parsed) == nil {
				if m, ok := parsed.(map[string]any); ok {
					input = m
				}
			}
		}
		resp.Content = append(resp.Content, AnthropicContentBlock{
			Type: "tool_use", ID: acc.id, Name: acc.name, Input: input,
		})
	}
	if len(order) > 0 && stopReason == "end_turn" {
		resp.StopReason = "tool_use"
	}
	return resp, nil
}

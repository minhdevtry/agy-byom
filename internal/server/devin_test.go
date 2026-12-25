package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"agy-byom/internal/auth"
	"agy-byom/internal/config"
	"agy-byom/internal/protocol"
	"agy-byom/internal/router"
	"agy-byom/internal/telemetry"
)

// devinMockRoundTripper stubs the upstream HTTP layer.
type devinMockRoundTripper func(*http.Request) (*http.Response, error)

func (f devinMockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// devinTestStreamPayloads assembles a connect+proto server stream fixture.
func devinTestStreamPayloads(payloads ...[]byte) []byte {
	var out []byte
	for _, p := range payloads {
		frame := make([]byte, 5, 5+len(p))
		binary.BigEndian.PutUint32(frame[1:5], uint32(len(p)))
		out = append(out, append(frame, p...)...)
	}
	end := make([]byte, 5)
	binary.BigEndian.PutUint32(end[1:5], 2)
	out = append(out, append(end, []byte(`{}`)...)...)
	return out
}

// these mirror the hand-rolled protobuf builders in the protocol package;
// tests intentionally re-derive bytes instead of reusing production helpers
// for the response side so both directions stay honest.
func dtVarint(n uint64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if n == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func dtStr(field int, s string) []byte {
	out := dtVarint(uint64(field<<3 | 2))
	out = append(out, dtVarint(uint64(len(s)))...)
	return append(out, []byte(s)...)
}

func dtVar(field int, n uint64) []byte {
	return append(dtVarint(uint64(field<<3)), dtVarint(n)...)
}

func dtMsg(field int, m []byte) []byte {
	out := dtVarint(uint64(field<<3 | 2))
	out = append(out, dtVarint(uint64(len(m)))...)
	return append(out, m...)
}

func dtTextPayload(text string) []byte  { return dtStr(3, text) }
func dtThinkPayload(text string) []byte { return dtStr(9, text) }
func dtStopPayload(reason int) []byte   { return dtVar(5, uint64(reason)) }
func dtUsagePayload(in, out int) []byte {
	return dtMsg(7, append(dtVar(2, uint64(in)), dtVar(3, uint64(out))...))
}
func dtToolPayload(id, name, args string) []byte {
	tc := append(append(dtStr(1, id), dtStr(2, name)...), dtStr(3, args)...)
	return dtMsg(6, tc)
}

// dtReadProtoField scans a protobuf body for the first wire-2 field with the
// requested number and returns its string content.
func dtReadProtoField(t *testing.T, buf []byte, num int) string {
	t.Helper()
	i := 0
	readVarint := func() uint64 {
		var result uint64
		var shift uint
		for {
			b := buf[i]
			i++
			result |= uint64(b&0x7F) << shift
			if b&0x80 == 0 {
				return result
			}
			shift += 7
		}
	}
	for i < len(buf) {
		key := readVarint()
		f, w := int(key>>3), int(key&7)
		if w == 0 {
			readVarint()
			continue
		}
		if w != 2 {
			t.Fatalf("unexpected wire type %d in request body", w)
		}
		ln := int(readVarint())
		val := buf[i : i+ln]
		i += ln
		if f == num {
			return string(val)
		}
	}
	return ""
}

func setupDevinTest(t *testing.T, handler devinMockRoundTripper) (*Server, *[][]byte) {
	t.Helper()
	oldEndpoint := devinEndpoint
	devinEndpoint = func() string { return "https://devin.test/GetChatMessage" }
	t.Cleanup(func() { devinEndpoint = oldEndpoint })

	oldAuth := devinAuthFor
	devinAuthFor = func(context.Context, string) (auth.DevinAuth, error) {
		return auth.DevinAuth{Token: "devin-session-token$testtoken0123456789", Source: "test"}, nil
	}
	t.Cleanup(func() { devinAuthFor = oldAuth })

	var bodies [][]byte
	dir := t.TempDir()
	store, err := config.NewStore(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, telemetry.NewStore(filepath.Join(dir, "data")))
	srv.httpClient = &http.Client{Transport: devinMockRoundTripper(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		return handler(r)
	})}
	return srv, &bodies
}

func devinTestTarget(effort string) router.ResolvedTarget {
	return router.ResolvedTarget{
		Ref:      "devin/swe-2-1",
		Provider: config.ProviderConfig{ID: "devin", API: "devin", AuthType: "none"},
		Model: config.ModelConfig{
			ID:        "swe-2-1",
			Reasoning: true,
			Thinking:  config.ThinkingConfig{Mode: "anthropic-adaptive", Efforts: []string{"low", "medium", "high", "xhigh", "max"}, DefaultLevel: "high"},
		},
		EffortOverride: effort,
	}
}

func TestDevinUnaryRoundTrip(t *testing.T) {
	stream := devinTestStreamPayloads(
		dtThinkPayload("let me think"),
		dtTextPayload("hello back"),
		dtUsagePayload(50, 9),
		dtStopPayload(1),
	)
	var sawAuth, sawCT string
	srv, bodies := setupDevinTest(t, func(r *http.Request) (*http.Response, error) {
		sawAuth = r.Header.Get("X-Api-Key")
		sawCT = r.Header.Get("Content-Type")
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(stream)),
			Header:     http.Header{"Content-Type": []string{"application/connect+proto"}},
			Request:    r,
		}, nil
	})

	gReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{Role: "user", Parts: []protocol.GeminiPart{{Text: "hello"}}}}}
	rec := httptest.NewRecorder()
	var effort string
	code, _, usage, err := srv.executeDevinTarget(context.Background(), rec, gReq, devinTestTarget("max"), false, false, &effort)
	if err != nil || code != http.StatusOK {
		t.Fatalf("code=%d err=%v body=%s", code, err, rec.Body.String())
	}
	if sawAuth != "devin-session-token$testtoken0123456789" {
		t.Errorf("X-Api-Key = %q", sawAuth)
	}
	if sawCT != "application/connect+proto" {
		t.Errorf("Content-Type = %q", sawCT)
	}
	// the request body is one connect frame; model uid inside must carry the effort
	if len(*bodies) != 1 {
		t.Fatalf("requests = %d", len(*bodies))
	}
	raw := (*bodies)[0]
	if len(raw) < 5 {
		t.Fatal("body too short for a frame")
	}
	protoBody := raw[5:]
	if uid := dtReadProtoField(t, protoBody, 21); uid != "swe-2-1-max" {
		t.Errorf("upstream uid = %q, want swe-2-1-max (effort rewrite)", uid)
	}
	if effort != "max" {
		t.Errorf("actualEffort = %q", effort)
	}
	// response is a Gemini unary body containing the text
	var gResp protocol.GeminiResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &gResp); err != nil {
		t.Fatalf("response not gemini JSON: %v\n%s", err, rec.Body.String())
	}
	var gotText string
	var sawThought bool
	for _, c := range gResp.Candidates {
		if c.Content == nil {
			continue
		}
		for _, p := range c.Content.Parts {
			if p.Thought {
				sawThought = true
				continue
			}
			gotText += p.Text
		}
	}
	if !sawThought {
		t.Error("thinking stream should surface as a thought part")
	}
	if gotText != "hello back" {
		t.Errorf("text = %q, want %q", gotText, "hello back")
	}
	if usage.OutputTokens != 9 {
		t.Errorf("usage = %+v", usage)
	}
}

func TestDevinStreamRoundTrip(t *testing.T) {
	stream := devinTestStreamPayloads(
		dtToolPayload("call_1", "ping_check", `{"message"`),
		dtToolPayload("", "", `:"ok"}`),
		dtUsagePayload(30, 12),
		dtStopPayload(10),
	)
	srv, _ := setupDevinTest(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(stream)),
			Request:    r,
		}, nil
	})

	gReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{Role: "user", Parts: []protocol.GeminiPart{{Text: "use the tool"}}}}}
	rec := httptest.NewRecorder()
	var effort string
	code, _, _, err := srv.executeDevinTarget(context.Background(), rec, gReq, devinTestTarget(""), true, true, &effort)
	if err != nil {
		t.Fatalf("stream err=%v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("code=%d body=%s", code, rec.Body.String())
	}
	out := rec.Body.String()
	if !strings.Contains(out, "data: ") {
		t.Fatalf("no SSE data in:\n%s", out)
	}
	if !strings.Contains(out, "ping_check") {
		t.Errorf("tool name missing from stream:\n%s", out)
	}
	// argument fragments must be accumulated — the assembled args appear in a functionCall part
	if !strings.Contains(out, `\"message\":\"ok\"`) && !strings.Contains(out, `"message":"ok"`) {
		t.Errorf("assembled tool args missing:\n%s", out)
	}
}

func TestDevinUpstreamErrorSurfaces(t *testing.T) {
	srv, _ := setupDevinTest(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(devinTestStreamPayloads()[:0])),
			Request:    r,
		}, nil
	})
	// override: return a connect error trailer only
	srv.httpClient = &http.Client{Transport: devinMockRoundTripper(func(r *http.Request) (*http.Response, error) {
		end := make([]byte, 5)
		end[0] = 0x02
		msg := []byte(`{"error":{"code":"failed_precondition","message":"invalid uid"}}`)
		binary.BigEndian.PutUint32(end[1:5], uint32(len(msg)))
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(append(end, msg...))),
			Request:    r,
		}, nil
	})}

	gReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{Role: "user", Parts: []protocol.GeminiPart{{Text: "hi"}}}}}
	rec := httptest.NewRecorder()
	code, _, _, err := srv.executeDevinTarget(context.Background(), rec, gReq, devinTestTarget(""), false, false, nil)
	if err == nil {
		t.Fatal("expected upstream error to surface")
	}
	if !strings.Contains(err.Error(), "invalid uid") {
		t.Errorf("err = %v", err)
	}
	if code == http.StatusOK {
		t.Errorf("code = %d, want failure status", code)
	}
}

func TestDevinHTTPErrorStatus(t *testing.T) {
	srv, _ := setupDevinTest(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Body:       io.NopCloser(strings.NewReader(`{"error":{"code":"unauthenticated","message":"bad token"}}`)),
			Request:    r,
		}, nil
	})
	gReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{Role: "user", Parts: []protocol.GeminiPart{{Text: "hi"}}}}}
	rec := httptest.NewRecorder()
	code, _, _, err := srv.executeDevinTarget(context.Background(), rec, gReq, devinTestTarget(""), false, false, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if code != http.StatusUnauthorized {
		t.Errorf("code = %d, want 401", code)
	}
	if !strings.Contains(err.Error(), "bad token") {
		t.Errorf("err = %v", err)
	}
}

// Validation must reject tokens even when upstream answers HTTP 200, because
// Connect-RPC carries auth failures in the end-of-stream trailer.
func TestDevinValidateTokenRejectsTrailerError(t *testing.T) {
	srv, _ := setupDevinTest(t, func(r *http.Request) (*http.Response, error) {
		end := make([]byte, 5)
		end[0] = 0x02
		msg := []byte(`{"error":{"code":"unauthenticated","message":"missing auth token"}}`)
		binary.BigEndian.PutUint32(end[1:5], uint32(len(msg)))
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(append(end, msg...))),
			Request:    r,
		}, nil
	})
	_ = srv
	err := srv.devinValidateToken(context.Background(), "devin-session-token$bogus")
	if err == nil {
		t.Fatal("validation passed a token upstream rejected in the trailer")
	}
	if !strings.Contains(err.Error(), "missing auth token") {
		t.Errorf("err = %v", err)
	}
}

func TestDevinValidateTokenAcceptsRealStream(t *testing.T) {
	stream := devinTestStreamPayloads(dtTextPayload("hi"), dtStopPayload(1))
	srv, _ := setupDevinTest(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(stream)),
			Request:    r,
		}, nil
	})
	if err := srv.devinValidateToken(context.Background(), "devin-session-token$good"); err != nil {
		t.Fatalf("validation rejected a good stream: %v", err)
	}
}

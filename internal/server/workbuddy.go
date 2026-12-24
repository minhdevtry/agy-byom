package server

// WorkBuddy unofficial/experimental chat executor: translate Gemini to OpenAI
// Chat Completions, gzip the body, lock the origin to /v2/chat/completions,
// normalize SSE, and collect streams for unary Gemini clients.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"agy-byom/internal/auth"
	"agy-byom/internal/config"
	"agy-byom/internal/protocol"
	"agy-byom/internal/router"
	"agy-byom/internal/version"
)

var workbuddyAuthFor = auth.WorkBuddyAuthFor

func (s *Server) executeWorkBuddyTarget(
	ctx context.Context,
	w http.ResponseWriter,
	gReq *protocol.GeminiRequest,
	target router.ResolvedTarget,
	isStream bool,
	wantSSE bool,
	actualEffort *string,
	approxTokens ...int,
) (int, int64, protocol.UsageSnapshot, error) {
	var approxInputTokens int
	if len(approxTokens) > 0 {
		approxInputTokens = approxTokens[0]
	}
	reqStart := time.Now()
	sess, err := workbuddyAuthFor(ctx, false)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return upstreamContextStatus(ctxErr), 0, protocol.UsageSnapshot{}, ctxErr
		}
		return http.StatusUnauthorized, 0, protocol.UsageSnapshot{}, fmt.Errorf("WorkBuddy: %w", err)
	}

	payload, effort, err := buildWorkBuddyChatPayload(gReq, target, approxInputTokens)
	if err != nil {
		return http.StatusBadRequest, 0, protocol.UsageSnapshot{}, err
	}
	if actualEffort != nil {
		*actualEffort = effort
	}

	res, err := s.workbuddySend(ctx, sess, payload, gReq.SessionID)
	if err == nil && (res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden) {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		_ = res.Body.Close()
		sess, err = workbuddyAuthFor(ctx, true)
		if err == nil {
			res, err = s.workbuddySend(ctx, sess, payload, gReq.SessionID)
		}
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return upstreamContextStatus(ctxErr), 0, protocol.UsageSnapshot{}, ctxErr
		}
		return http.StatusBadGateway, 0, protocol.UsageSnapshot{}, fmt.Errorf("WorkBuddy: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		return res.StatusCode, 0, protocol.UsageSnapshot{}, fmt.Errorf("WorkBuddy: %s", sanitizeWorkBuddyError(res.StatusCode, body))
	}
	ct := res.Header.Get("Content-Type")
	if !strings.Contains(strings.ToLower(ct), "text/event-stream") {
		return http.StatusBadGateway, 0, protocol.UsageSnapshot{}, fmt.Errorf("WorkBuddy did not return an SSE stream")
	}

	toolCtx := protocol.NewToolResponseContext(gReq)
	toolCtx.ChatEndpoint = auth.WorkBuddyChatURL()

	if !isStream {
		ttft := time.Since(reqStart).Milliseconds()
		normalized, nerr := normalizeWorkBuddySSE(res.Body)
		if nerr != nil {
			return http.StatusBadGateway, ttft, protocol.UsageSnapshot{}, nerr
		}
		oResp, cerr := collectWorkBuddyOpenAIStream(bytes.NewReader(normalized))
		if cerr != nil {
			return http.StatusBadGateway, ttft, protocol.UsageSnapshot{}, cerr
		}
		if err := protocol.ValidateOpenAIUnary(oResp); err != nil {
			return http.StatusBadGateway, ttft, protocol.UsageSnapshot{}, err
		}
		gResp, usage := protocol.OpenAIUnaryToGemini(oResp, target.Ref, toolCtx)
		w.Header().Set("X-BYOM-Provider", target.Provider.ID)
		w.Header().Set("X-BYOM-Model", target.Model.ID)
		w.Header().Set("X-BYOM-Route", target.Reason)
		writeJSON(w, http.StatusOK, gResp)
		return http.StatusOK, ttft, usage, nil
	}

	normalized := normalizeWorkBuddySSEStream(res.Body)
	defer normalized.Close()
	return s.writeGeminiStreamResponse(w, reqStart, wantSSE, target, func(emit func(*protocol.GeminiResponse) error) (protocol.UsageSnapshot, error) {
		return protocol.StreamOpenAIToGemini(normalized, target.Ref, emit, toolCtx)
	})
}

func buildWorkBuddyChatPayload(gReq *protocol.GeminiRequest, target router.ResolvedTarget, approxInputTokens int) ([]byte, string, error) {
	oReq, err := protocol.GeminiToOpenAI(gReq, protocol.TranslateOptions{
		Model:             target.Model,
		Stream:            true,
		EffortOverride:    target.EffortOverride,
		TargetRef:         target.Ref,
		ChatEndpoint:      auth.WorkBuddyChatURL(),
		ApproxInputTokens: approxInputTokens,
	})
	if err != nil {
		return nil, "", err
	}
	effort := strings.ToLower(strings.TrimSpace(oReq.ReasoningEffort))
	raw, err := json.Marshal(oReq)
	if err != nil {
		return nil, "", err
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, "", err
	}
	maxTokens := oReq.MaxCompletionTokens
	if v, ok := payload["max_tokens"].(float64); ok && int(v) > 0 {
		maxTokens = int(v)
	}
	if maxTokens <= 0 {
		maxTokens = target.Model.DefaultMaxOut
	}
	if maxTokens <= 0 {
		maxTokens = target.Model.MaxTokens
	}
	if target.Model.MaxTokens > 0 && maxTokens > target.Model.MaxTokens {
		maxTokens = target.Model.MaxTokens
	}
	payload["max_tokens"] = maxTokens
	delete(payload, "max_completion_tokens")
	payload["stream"] = true
	payload["stream_options"] = map[string]any{"include_usage": true}
	if !auth.WorkBuddySupportsReasoningEffort(target.Model.ID) {
		delete(payload, "reasoning_effort")
		effort = ""
	}
	out, err := json.Marshal(payload)
	return out, effort, err
}

func (s *Server) workbuddySend(ctx context.Context, sess auth.WorkBuddySession, payload []byte, sessionID string) (*http.Response, error) {
	chatURL := auth.WorkBuddyChatURL()
	if err := auth.AssertWorkBuddyChatURL(chatURL); err != nil {
		return nil, err
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(payload); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chatURL, bytes.NewReader(gz.Bytes()))
	if err != nil {
		return nil, err
	}
	headers, err := auth.WorkBuddyAccountHeaders(sess)
	if err != nil {
		return nil, err
	}
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	reqID := newWorkBuddyID()
	convID := strings.TrimSpace(sessionID)
	if convID == "" {
		convID = newWorkBuddyID()
	}
	for k, v := range map[string]string{
		"X-Conversation-ID":         convID,
		"X-Conversation-Request-ID": reqID,
		"X-Conversation-Message-ID": reqID,
		"X-Request-ID":              reqID,
		"X-Agent-Intent":            "craft",
		"X-IDE-Type":                "agy-byom",
		"X-IDE-Name":                "agy-byom",
		"X-IDE-Version":             version.Version,
		"X-Private-Data":            "true",
		"Content-Type":              "application/json",
		"Content-Encoding":          "gzip",
		"Accept":                    "text/event-stream",
	} {
		req.Header.Set(k, v)
	}
	return auth.WorkBuddyHTTPClient().Do(req)
}

func newWorkBuddyID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" + hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:])
}

func sanitizeWorkBuddyError(status int, body []byte) string {
	var env struct {
		Code  any `json:"code"`
		Error *struct {
			Code    any    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	code := ""
	if json.Unmarshal(body, &env) == nil {
		switch v := env.Code.(type) {
		case float64:
			code = fmt.Sprintf("%d", int(v))
		case string:
			if v == "context_length_exceeded" {
				return "context_length_exceeded"
			}
		}
		if env.Error != nil {
			if s, ok := env.Error.Code.(string); ok && s == "context_length_exceeded" {
				return "context_length_exceeded"
			}
			if n, ok := env.Error.Code.(float64); ok && code == "" {
				code = fmt.Sprintf("%d", int(n))
			}
		}
	}
	if code != "" {
		return fmt.Sprintf("request failed (HTTP %d; code %s)", status, code)
	}
	return fmt.Sprintf("request failed (HTTP %d)", status)
}

func (s *Server) workbuddyProbe(ctx context.Context, model config.ModelConfig, gReq *protocol.GeminiRequest) (*protocol.GeminiResponse, int, int64, protocol.UsageSnapshot, error) {
	start := time.Now()
	target := router.ResolvedTarget{Model: model, Provider: config.ProviderConfig{ID: "workbuddy", API: "workbuddy"}, Ref: model.ID}
	rec := newDiscardResponse()
	status, _, usage, err := s.executeWorkBuddyTarget(ctx, rec, gReq, target, false, false, nil)
	if err != nil {
		return nil, status, time.Since(start).Milliseconds(), usage, err
	}
	var gResp protocol.GeminiResponse
	if jerr := json.Unmarshal(rec.body.Bytes(), &gResp); jerr != nil {
		return nil, status, time.Since(start).Milliseconds(), usage, jerr
	}
	return &gResp, status, time.Since(start).Milliseconds(), usage, nil
}

type discardResponse struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func newDiscardResponse() *discardResponse {
	return &discardResponse{header: make(http.Header)}
}

func (d *discardResponse) Header() http.Header         { return d.header }
func (d *discardResponse) Write(b []byte) (int, error) { return d.body.Write(b) }
func (d *discardResponse) WriteHeader(status int)      { d.code = status }

package server

// Devin (Cognition SWE) executor: translate the Gemini request through the
// OpenAI shape, serialize it to the Connect-RPC protobuf body of
// server.codeium.com's GetChatMessage, and adapt the server stream back into
// Anthropic Messages semantics — mirroring the Kiro executor's structure.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"agy-byom/internal/auth"
	"agy-byom/internal/protocol"
	"agy-byom/internal/router"
)

var devinAuthFor = auth.DevinAuthFor

// devinEndpoint is a var so tests can point the executor at an httptest server.
var devinEndpoint = func() string {
	return protocol.DevinUpstreamBase + "/exa.api_server_pb.ApiServerService/GetChatMessage"
}

// devinSend posts one protobuf frame with the account's session token.
func (s *Server) devinSend(ctx context.Context, a auth.DevinAuth, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, devinEndpoint(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range protocol.DevinConnectHeaders() {
		req.Header.Set(k, v)
	}
	a.Header(req.Header)
	return s.httpClient.Do(req)
}

// devinFailure extracts a meaningful message from a Connect-RPC error body
// (JSON {"error":{"code","message"}} or plain text).
func devinFailure(status int, body []byte) (int, string) {
	var e struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &e) == nil {
		switch {
		case e.Error != nil && e.Error.Message != "":
			msg = e.Error.Message
		case e.Message != "":
			msg = e.Message
		}
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	if strings.Contains(msg, "failed_precondition") {
		return 400, "upstream rejected the request shape or model uid: " + msg
	}
	return status, msg
}

func (s *Server) executeDevinTarget(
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
	apiKey := target.Provider.APIKey.Expose()
	reqStart := time.Now()

	a, err := devinAuthFor(ctx, apiKey)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return upstreamContextStatus(ctxErr), 0, protocol.UsageSnapshot{}, ctxErr
		}
		return http.StatusUnauthorized, 0, protocol.UsageSnapshot{}, fmt.Errorf("Devin: %w", err)
	}

	oReq, err := protocol.GeminiToOpenAI(gReq, protocol.TranslateOptions{
		Model:             target.Model,
		Stream:            isStream,
		EffortOverride:    target.EffortOverride,
		TargetRef:         target.Ref,
		ChatEndpoint:      devinEndpoint(),
		ApproxInputTokens: approxInputTokens,
	})
	if err != nil {
		return http.StatusBadRequest, 0, protocol.UsageSnapshot{}, err
	}
	if actualEffort != nil {
		*actualEffort = strings.ToLower(strings.TrimSpace(oReq.ReasoningEffort))
	}

	buildBody := func() ([]byte, error) {
		protoReq, err := protocol.BuildDevinRequest(oReq, target.Model.ID, oReq.ReasoningEffort, a.Token, newRequestID()[:16], target.Model.Thinking.Efforts)
		if err != nil {
			return nil, err
		}
		return protocol.DevinRequestBody(protoReq), nil
	}

	body, err := buildBody()
	if err != nil {
		return http.StatusBadRequest, 0, protocol.UsageSnapshot{}, err
	}
	res, err := s.devinSend(ctx, a, body)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return upstreamContextStatus(ctxErr), 0, protocol.UsageSnapshot{}, ctxErr
		}
		return http.StatusBadGateway, 0, protocol.UsageSnapshot{}, fmt.Errorf("Devin: %w", err)
	}
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		_ = res.Body.Close()
		status, msg := devinFailure(res.StatusCode, b)
		return status, 0, protocol.UsageSnapshot{}, errors.New("Devin: " + msg)
	}
	defer res.Body.Close()

	// Unary response
	if !isStream {
		ttft := time.Since(reqStart).Milliseconds()
		aResp, err := protocol.DevinStreamToAnthropic(ctx, res.Body, target.Model.ID)
		if err != nil || ctx.Err() != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return upstreamContextStatus(ctxErr), ttft, protocol.UsageSnapshot{}, ctxErr
			}
			return http.StatusBadGateway, ttft, protocol.UsageSnapshot{}, fmt.Errorf("Devin: %w", err)
		}
		gResp, usage := protocol.AnthropicUnaryToGemini(aResp, target.Ref, protocol.NewToolResponseContext(gReq))
		w.Header().Set("X-BYOM-Provider", target.Provider.ID)
		w.Header().Set("X-BYOM-Model", target.Model.ID)
		w.Header().Set("X-BYOM-Route", target.Reason)
		writeJSON(w, http.StatusOK, gResp)
		return http.StatusOK, ttft, usage, nil
	}

	// Streaming response
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-BYOM-Provider", target.Provider.ID)
	w.Header().Set("X-BYOM-Model", target.Model.ID)
	w.Header().Set("X-BYOM-Route", target.Reason)
	if wantSSE {
		w.Header().Set("Content-Type", "text/event-stream")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(http.StatusOK)

	var firstChunk bool
	var ttftMs int64
	var arrayStarted bool

	if !wantSSE {
		_, _ = io.WriteString(w, "[")
	}

	pr, pw := io.Pipe()
	go func() {
		serr := protocol.DevinStreamToAnthropicSSE(ctx, res.Body, pw, target.Model.ID)
		_ = pw.CloseWithError(serr)
	}()

	usage, streamErr := protocol.StreamAnthropicToGemini(pr, target.Ref, func(chunk *protocol.GeminiResponse) error {
		if !firstChunk {
			firstChunk = true
			ttftMs = time.Since(reqStart).Milliseconds()
		}
		b, err := json.Marshal(chunk)
		if err != nil {
			return err
		}
		if wantSSE {
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
				return err
			}
		} else {
			if arrayStarted {
				if _, err := io.WriteString(w, ",\n"); err != nil {
					return err
				}
			}
			arrayStarted = true
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}, protocol.NewToolResponseContext(gReq))
	_ = pr.Close()

	if !wantSSE && streamErr == nil {
		_, _ = io.WriteString(w, "]")
		if flusher != nil {
			flusher.Flush()
		}
	}
	if streamErr != nil {
		return http.StatusOK, ttftMs, usage, fmt.Errorf("%w: %v", errStreamCommitted, streamErr)
	}
	return http.StatusOK, ttftMs, usage, nil
}

// devinProbe verifies credentials and upstream reachability with the smallest
// possible real request (inference on this path is zero-rated for the
// account, so a two-token probe costs nothing measurable).
func (s *Server) devinProbe(ctx context.Context, apiKey string) (int, error) {
	a, err := devinAuthFor(ctx, apiKey)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	oReq := &protocol.OpenAIRequest{
		Model:    "swe-2-1-low",
		Messages: []protocol.OpenAIMessage{{Role: "user", Content: "hi"}},
	}
	protoReq, err := protocol.BuildDevinRequest(oReq, "swe-2-1-low", "", a.Token, newRequestID()[:16])
	if err != nil {
		return http.StatusInternalServerError, err
	}
	res, err := s.devinSend(ctx, a, protocol.DevinRequestBody(protoReq))
	if err != nil {
		return http.StatusBadGateway, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		status, msg := devinFailure(res.StatusCode, b)
		return status, errors.New(msg)
	}
	// Connect-RPC answers 200 even for upstream failures (including
	// unauthenticated), carrying the error in the end-of-stream trailer —
	// parse the stream instead of trusting the status code.
	if _, err := protocol.DevinStreamToAnthropic(ctx, res.Body, "swe-2-1-low"); err != nil {
		return http.StatusUnauthorized, err
	}
	return http.StatusOK, nil
}

// devinValidateToken is the sign-in validation hook: it runs the probe with
// the candidate token directly, bypassing resolution.
func (s *Server) devinValidateToken(ctx context.Context, token string) error {
	a := auth.DevinAuth{Token: token, Source: "validate"}
	oReq := &protocol.OpenAIRequest{
		Model:    "swe-2-1-low",
		Messages: []protocol.OpenAIMessage{{Role: "user", Content: "hi"}},
	}
	protoReq, err := protocol.BuildDevinRequest(oReq, "swe-2-1-low", "", a.Token, newRequestID()[:16])
	if err != nil {
		return err
	}
	res, err := s.devinSend(ctx, a, protocol.DevinRequestBody(protoReq))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		_, msg := devinFailure(res.StatusCode, b)
		return errors.New(msg)
	}
	// same trailer-error subtlety as devinProbe — validation means the
	// upstream actually accepted the token, not just the TCP connection.
	if _, err := protocol.DevinStreamToAnthropic(ctx, res.Body, "swe-2-1-low"); err != nil {
		return err
	}
	return nil
}

// devinRoundTrip executes one unary request end-to-end and converts the
// upstream stream into an Anthropic response — shared by the test-provider
// and test-tools probes.
func (s *Server) devinRoundTrip(ctx context.Context, apiKey, modelID string, oReq *protocol.OpenAIRequest) (*protocol.AnthropicResponse, int, int64, error) {
	a, err := devinAuthFor(ctx, apiKey)
	if err != nil {
		return nil, http.StatusUnauthorized, 0, err
	}
	start := time.Now()
	protoReq, err := protocol.BuildDevinRequest(oReq, modelID, oReq.ReasoningEffort, a.Token, newRequestID()[:16])
	if err != nil {
		return nil, http.StatusBadRequest, 0, err
	}
	res, err := s.devinSend(ctx, a, protocol.DevinRequestBody(protoReq))
	if err != nil {
		return nil, http.StatusBadGateway, time.Since(start).Milliseconds(), err
	}
	defer res.Body.Close()
	latency := time.Since(start).Milliseconds()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		status, msg := devinFailure(res.StatusCode, b)
		return nil, status, latency, errors.New(msg)
	}
	aResp, err := protocol.DevinStreamToAnthropic(ctx, res.Body, modelID)
	if err != nil {
		return nil, http.StatusBadGateway, latency, err
	}
	return aResp, http.StatusOK, latency, nil
}

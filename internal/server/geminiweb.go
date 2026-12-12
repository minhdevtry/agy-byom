package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"agy-byom/internal/antigravity"
	"agy-byom/internal/auth"
	"agy-byom/internal/config"
	"agy-byom/internal/protocol"
	"agy-byom/internal/router"
)

func resolveGeminiWebEffort(target router.ResolvedTarget, gReq *protocol.GeminiRequest) (thinkingEnabled bool, extendedThinking bool, effort string) {
	if !target.Model.Reasoning {
		return false, false, ""
	}
	effort = strings.ToLower(strings.TrimSpace(target.EffortOverride))
	if effort == "" && gReq.GenerationConfig != nil && gReq.GenerationConfig.ThinkingConfig != nil {
		effort = strings.ToLower(strings.TrimSpace(gReq.GenerationConfig.ThinkingConfig.ThinkingLevel))
	}
	if effort == "" {
		effort = strings.ToLower(strings.TrimSpace(target.Model.Thinking.DefaultLevel))
	}
	if effort == "" {
		effort = "high"
	}
	switch effort {
	case "off", "none", "minimal":
		return false, false, effort
	case "low":
		return true, false, effort
	default:
		return true, true, effort
	}
}

func (s *Server) executeGeminiWebTarget(
	ctx context.Context,
	w http.ResponseWriter,
	gReq *protocol.GeminiRequest,
	target router.ResolvedTarget,
	isStream bool,
	wantSSE bool,
	actualEffort *string,
	approxTokens ...int,
) (int, int64, protocol.UsageSnapshot, string, error) {
	thinkingEnabled, extendedThinking, effort := resolveGeminiWebEffort(target, gReq)
	if actualEffort != nil {
		*actualEffort = effort
	}
	prep := protocol.BuildGeminiWebPrepared(gReq)
	inTok := prep.InputTokens
	if len(approxTokens) > 0 && approxTokens[0] > inTok {
		inTok = approxTokens[0]
	}

	reqStart := time.Now()
	tried := make(map[string]bool)
	var lastErr error
	lastStatus := http.StatusServiceUnavailable

	for attempt := 0; attempt < 8; attempt++ {
		sess, err := s.geminiWeb.AcquireSessionForKey(ctx, prep.SessionKey, tried)
		if err != nil {
			if lastErr != nil {
				return lastStatus, 0, protocol.UsageSnapshot{}, "", lastErr
			}
			return http.StatusServiceUnavailable, 0, protocol.UsageSnapshot{}, "", err
		}
		tried[sess.AccountID] = true

		refreshedModelsForSess := false
		disablePrefixCache := false
		toolNudged := false
		promotedFlash := false
		canPromoteFlash := prep.HasTools && !strings.Contains(strings.ToLower(target.Model.ID), "hydrogen") && !strings.Contains(strings.ToLower(target.Model.ID), "flash")

	retrySameSess:
		for localTry := 0; localTry < 4; localTry++ {
			resolvedModelID := target.Model.ID
			if promotedFlash {
				resolvedModelID = "gemini-4-hydrogen"
			}
			gwModel := sess.ResolveModel(resolvedModelID)
			promptToSend := prep.Prompt
			attsToSend := prep.Attachments
			var metaToSend []any
			var prefixEntry protocol.GeminiWebPrefixEntry
			usedPrefixCache := false

			if prep.CanContinue && !disablePrefixCache && !promotedFlash {
				if entry, ok := protocol.LookupGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep.PrefixKey); ok {
					usedPrefixCache = true
					prefixEntry = entry
					promptToSend = prep.LastTurnPrompt
					attsToSend = prep.LastTurnAttachments
					metaToSend = entry.Metadata
				}
			}
			if toolNudged {
				promptToSend += "\n\n### Tool-Call Required\nYour response must invoke the appropriate tool from the Tools list using a fenced ```tool_call JSON block. Do NOT explain or say you lack access. Begin your response with three backticks now."
			}

			reqFiles, upErr := protocol.UploadGeminiWebAttachments(ctx, sess, attsToSend)
			if upErr != nil {
				if usedPrefixCache {
					protocol.DeleteGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep.PrefixKey)
					disablePrefixCache = true
					continue retrySameSess
				}
				st := http.StatusBadGateway
				if ue, ok := upErr.(*protocol.GeminiWebUpstreamError); ok && ue.StatusCode != 0 {
					st = ue.StatusCode
				}
				s.geminiWeb.MarkFailure(sess.AccountID, st, upErr.Error())
				lastStatus, lastErr = st, upErr
				break retrySameSess
			}

			res, sendErr := protocol.SendGeminiWebGenerateWithMeta(ctx, sess, gwModel, promptToSend, reqFiles, extendedThinking, metaToSend)
			if sendErr != nil {
				if usedPrefixCache {
					protocol.DeleteGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep.PrefixKey)
					disablePrefixCache = true
					continue retrySameSess
				}
				if !refreshedModelsForSess && isGeminiWebStaleModelErr(sendErr) {
					refreshedModelsForSess = true
					if s.geminiWeb.RefreshSessionModels(ctx, sess) {
						continue retrySameSess
					}
				}
				st := http.StatusBadGateway
				if ue, ok := sendErr.(*protocol.GeminiWebUpstreamError); ok && ue.StatusCode != 0 {
					st = ue.StatusCode
				}
				s.geminiWeb.MarkFailure(sess.AccountID, st, sendErr.Error())
				lastStatus, lastErr = st, sendErr
				break retrySameSess
			}

			rejectToolRefusal := prep.HasTools && (!toolNudged || (canPromoteFlash && !promotedFlash))
			streamMeta := protocol.GeminiWebStreamMeta{
				RejectToolRefusal: rejectToolRefusal,
			}
			if !isStream {
				aResp, parseErr := protocol.GeminiWebStreamToAnthropicWithMeta(ctx, res.Body, target.Model.ID, thinkingEnabled, prep.HasTools, inTok, &streamMeta)
				_ = res.Body.Close()
				if parseErr != nil {
					if usedPrefixCache {
						protocol.DeleteGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep.PrefixKey)
						disablePrefixCache = true
						continue retrySameSess
					}
					if isGeminiWebToolRefusalErr(parseErr) {
						if !toolNudged {
							toolNudged = true
							continue retrySameSess
						}
						if canPromoteFlash && !promotedFlash {
							promotedFlash = true
							continue retrySameSess
						}
					}
					if !refreshedModelsForSess && isGeminiWebStaleModelErr(parseErr) {
						refreshedModelsForSess = true
						if s.geminiWeb.RefreshSessionModels(ctx, sess) {
							continue retrySameSess
						}
					}
					st := http.StatusBadGateway
					if ue, ok := parseErr.(*protocol.GeminiWebUpstreamError); ok && ue.StatusCode != 0 {
						st = ue.StatusCode
					}
					s.geminiWeb.MarkFailure(sess.AccountID, st, parseErr.Error())
					lastStatus, lastErr = st, parseErr
					if st == http.StatusTooManyRequests || st == http.StatusServiceUnavailable || st == http.StatusUnauthorized {
						break retrySameSess
					}
					return st, time.Since(reqStart).Milliseconds(), protocol.UsageSnapshot{}, sess.AccountID, parseErr
				}
				s.geminiWeb.MarkSuccess(sess.AccountID)
				protocol.StoreGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep, &streamMeta)
				ttft := time.Since(reqStart).Milliseconds()
				gResp, usage := protocol.AnthropicUnaryToGemini(aResp, target.Ref, protocol.NewToolResponseContext(gReq))
				if usedPrefixCache && prefixEntry.PrefixTokens > 0 {
					usage.CacheReadTokens = prefixEntry.PrefixTokens
					usage.CacheUnknown = false
					w.Header().Set("X-BYOM-Cache", "hit")
				} else {
					usage.CacheUnknown = true
				}
				w.Header().Set("X-BYOM-Provider", target.Provider.ID)
				w.Header().Set("X-BYOM-Model", target.Model.ID)
				w.Header().Set("X-BYOM-Route", target.Reason)
				w.Header().Set("X-BYOM-Account", sess.AccountID)
				writeJSON(w, http.StatusOK, gResp)
				return http.StatusOK, ttft, usage, sess.AccountID, nil
			}

			// Streaming response: wait for the first non-error chunk before committing HTTP 200
			// so quota (1037) / transient (1013) RPC errors inside HTTP 200 frames still fail over cleanly.
			type gwStreamDone struct {
				usage protocol.UsageSnapshot
				err   error
			}
			chunkCh := make(chan *protocol.GeminiResponse, 8)
			doneCh := make(chan gwStreamDone, 1)

			pr, pw := io.Pipe()
			go func() {
				serr := protocol.GeminiWebStreamToAnthropicSSEWithMeta(ctx, res.Body, pw, target.Model.ID, thinkingEnabled, prep.HasTools, inTok, &streamMeta)
				_ = res.Body.Close()
				_ = pw.CloseWithError(serr)
			}()
			go func() {
				u, serr := protocol.StreamAnthropicToGemini(pr, target.Ref, func(chunk *protocol.GeminiResponse) error {
					select {
					case chunkCh <- chunk:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}, protocol.NewToolResponseContext(gReq))
				_ = pr.Close()
				doneCh <- gwStreamDone{usage: u, err: serr}
			}()

			var (
				firstChunk *protocol.GeminiResponse
				preDone    *gwStreamDone
			)
			select {
			case c := <-chunkCh:
				firstChunk = c
			case d := <-doneCh:
				// Drain one buffered chunk if it raced just before doneCh
				select {
				case c := <-chunkCh:
					firstChunk = c
				default:
					preDone = &d
				}
			}

			if firstChunk == nil {
				var serr error
				if preDone != nil {
					serr = preDone.err
				}
				if serr == nil {
					serr = errors.New("empty stream from Gemini Web")
				}
				if usedPrefixCache {
					protocol.DeleteGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep.PrefixKey)
					disablePrefixCache = true
					continue retrySameSess
				}
				if isGeminiWebToolRefusalErr(serr) {
					if !toolNudged {
						toolNudged = true
						continue retrySameSess
					}
					if canPromoteFlash && !promotedFlash {
						promotedFlash = true
						continue retrySameSess
					}
				}
				if !refreshedModelsForSess && isGeminiWebStaleModelErr(serr) {
					refreshedModelsForSess = true
					if s.geminiWeb.RefreshSessionModels(ctx, sess) {
						continue retrySameSess
					}
				}
				st := http.StatusBadGateway
				if ue, ok := serr.(*protocol.GeminiWebUpstreamError); ok && ue.StatusCode != 0 {
					st = ue.StatusCode
				}
				s.geminiWeb.MarkFailure(sess.AccountID, st, serr.Error())
				lastStatus, lastErr = st, serr
				if st == http.StatusTooManyRequests || st == http.StatusServiceUnavailable || st == http.StatusUnauthorized || st == http.StatusBadGateway {
					break retrySameSess
				}
				return st, time.Since(reqStart).Milliseconds(), protocol.UsageSnapshot{}, sess.AccountID, serr
			}

			flusher, _ := w.(http.Flusher)
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.Header().Set("X-BYOM-Provider", target.Provider.ID)
			w.Header().Set("X-BYOM-Model", target.Model.ID)
			w.Header().Set("X-BYOM-Route", target.Reason)
			w.Header().Set("X-BYOM-Account", sess.AccountID)
			if usedPrefixCache && prefixEntry.PrefixTokens > 0 {
				w.Header().Set("X-BYOM-Cache", "hit")
			}
			if wantSSE {
				w.Header().Set("Content-Type", "text/event-stream")
			} else {
				w.Header().Set("Content-Type", "application/json")
			}
			w.WriteHeader(http.StatusOK)

			ttftMs := time.Since(reqStart).Milliseconds()
			var arrayStarted bool
			if !wantSSE {
				_, _ = io.WriteString(w, "[")
			}
			writeStreamChunk := func(chunk *protocol.GeminiResponse) error {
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
			}

			writeErr := writeStreamChunk(firstChunk)
			var finalDone gwStreamDone
			if preDone != nil {
				finalDone = *preDone
			} else {
			streamLoop:
				for {
					select {
					case c := <-chunkCh:
						if writeErr == nil {
							writeErr = writeStreamChunk(c)
						}
					case d := <-doneCh:
						finalDone = d
						for {
							select {
							case c := <-chunkCh:
								if writeErr == nil {
									writeErr = writeStreamChunk(c)
								}
							default:
								break streamLoop
							}
						}
					}
				}
			}

			if writeErr != nil {
				s.geminiWeb.MarkFailure(sess.AccountID, http.StatusBadGateway, writeErr.Error())
				return http.StatusOK, ttftMs, finalDone.usage, sess.AccountID, fmt.Errorf("%w: %v", errStreamCommitted, writeErr)
			}
			if finalDone.err != nil {
				s.geminiWeb.MarkFailure(sess.AccountID, http.StatusBadGateway, finalDone.err.Error())
				return http.StatusOK, ttftMs, finalDone.usage, sess.AccountID, fmt.Errorf("%w: %v", errStreamCommitted, finalDone.err)
			}
			if !wantSSE {
				_, _ = io.WriteString(w, "]")
				if flusher != nil {
					flusher.Flush()
				}
			}
			s.geminiWeb.MarkSuccess(sess.AccountID)
			protocol.StoreGeminiWebPrefix(sess.AccountID, gwModel.ModelID, prep, &streamMeta)
			if usedPrefixCache && prefixEntry.PrefixTokens > 0 {
				finalDone.usage.CacheReadTokens = prefixEntry.PrefixTokens
				finalDone.usage.CacheUnknown = false
			} else {
				finalDone.usage.CacheUnknown = true
			}
			return http.StatusOK, ttftMs, finalDone.usage, sess.AccountID, nil
		}
	}

	if lastErr == nil {
		lastErr = errors.New("no Gemini Web account succeeded")
	}
	return lastStatus, 0, protocol.UsageSnapshot{}, "", lastErr
}

func isGeminiWebStaleModelErr(err error) bool {
	var ue *protocol.GeminiWebUpstreamError
	return errors.As(err, &ue) && (ue.ErrorCode == 1050 || ue.ErrorCode == 1052)
}

func isGeminiWebToolRefusalErr(err error) bool {
	var ue *protocol.GeminiWebUpstreamError
	return errors.As(err, &ue) && ue.ErrorCode == protocol.GeminiWebErrToolRefusal
}

func extractGeminiResponseText(gResp *protocol.GeminiResponse) string {
	if gResp == nil {
		return ""
	}
	var sb strings.Builder
	for _, c := range gResp.Candidates {
		if c.Content == nil {
			continue
		}
		for _, p := range c.Content.Parts {
			if p.Text != "" {
				sb.WriteString(p.Text)
			}
		}
	}
	return sb.String()
}

// geminiWebProbe executes one unary round through Gemini Web for provider/tool self-tests.
func (s *Server) geminiWebProbe(ctx context.Context, modelID string, gReq *protocol.GeminiRequest) (*protocol.GeminiResponse, int, int64, protocol.UsageSnapshot, error) {
	start := time.Now()
	prep := protocol.BuildGeminiWebPrepared(gReq)
	tried := make(map[string]bool)
	var lastErr error
	lastStatus := http.StatusServiceUnavailable

	for attempt := 0; attempt < 8; attempt++ {
		sess, err := s.geminiWeb.AcquireSession(ctx, tried)
		if err != nil {
			if lastErr != nil {
				return nil, lastStatus, time.Since(start).Milliseconds(), protocol.UsageSnapshot{}, lastErr
			}
			return nil, http.StatusServiceUnavailable, time.Since(start).Milliseconds(), protocol.UsageSnapshot{}, err
		}
		tried[sess.AccountID] = true

		refreshed := false
		for localTry := 0; localTry < 2; localTry++ {
			gwModel := sess.ResolveModel(modelID)
			res, err := protocol.SendGeminiWebGenerate(ctx, sess, gwModel, prep.Prompt, nil, false)
			if err != nil {
				if !refreshed && isGeminiWebStaleModelErr(err) {
					refreshed = true
					if s.geminiWeb.RefreshSessionModels(ctx, sess) {
						continue
					}
				}
				st := http.StatusBadGateway
				if ue, ok := err.(*protocol.GeminiWebUpstreamError); ok && ue.StatusCode != 0 {
					st = ue.StatusCode
				}
				s.geminiWeb.MarkFailure(sess.AccountID, st, err.Error())
				lastStatus, lastErr = st, err
				break
			}
			aResp, parseErr := protocol.GeminiWebStreamToAnthropic(ctx, res.Body, modelID, false, prep.HasTools, prep.InputTokens)
			_ = res.Body.Close()
			if parseErr != nil {
				if !refreshed && isGeminiWebStaleModelErr(parseErr) {
					refreshed = true
					if s.geminiWeb.RefreshSessionModels(ctx, sess) {
						continue
					}
				}
				st := http.StatusBadGateway
				if ue, ok := parseErr.(*protocol.GeminiWebUpstreamError); ok && ue.StatusCode != 0 {
					st = ue.StatusCode
				}
				s.geminiWeb.MarkFailure(sess.AccountID, st, parseErr.Error())
				lastStatus, lastErr = st, parseErr
				break
			}
			s.geminiWeb.MarkSuccess(sess.AccountID)
			gResp, usage := protocol.AnthropicUnaryToGemini(aResp, modelID, protocol.NewToolResponseContext(gReq))
			return gResp, http.StatusOK, time.Since(start).Milliseconds(), usage, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all Gemini Web accounts failed")
	}
	return nil, lastStatus, time.Since(start).Milliseconds(), protocol.UsageSnapshot{}, lastErr
}

func (s *Server) handleGeminiWebAccounts(w http.ResponseWriter, _ *http.Request) {
	accounts, err := s.geminiWeb.List()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	pool, _ := s.geminiWeb.PoolConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"accounts": accounts,
		"pool":     pool,
	})
}

func (s *Server) handleGeminiWebImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Cookies    json.RawMessage `json:"cookies"`
		CookiesStr string          `json:"cookiesText"`
		Label      string          `json:"label"`
		AutoExpand *bool           `json:"autoExpand"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	raw := body.Cookies
	if len(raw) == 0 && strings.TrimSpace(body.CookiesStr) != "" {
		raw = []byte(body.CookiesStr)
	}
	expand := true
	if body.AutoExpand != nil {
		expand = *body.AutoExpand
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	accounts, err := s.geminiWeb.ImportCookies(ctx, raw, "json", body.Label, expand)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebImportFirefox(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Profile string `json:"profile"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	accounts, err := s.geminiWeb.ImportFirefoxCookies(ctx, strings.TrimSpace(body.Profile))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebRefresh(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	accounts, err := s.geminiWeb.RefreshAll(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebPool(w http.ResponseWriter, r *http.Request) {
	var body auth.PoolConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	pool, err := s.geminiWeb.SetPoolConfig(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pool": pool})
}

func (s *Server) handleGeminiWebToggle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AccountID string `json:"accountId"`
		Enabled   bool   `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil || strings.TrimSpace(body.AccountID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "accountId is required"})
		return
	}
	accounts, err := s.geminiWeb.SetAccountEnabled(strings.TrimSpace(body.AccountID), body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebRemove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AccountID string `json:"accountId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil || strings.TrimSpace(body.AccountID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "accountId is required"})
		return
	}
	accounts, err := s.geminiWeb.RemoveAccount(strings.TrimSpace(body.AccountID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebResetCooldown(w http.ResponseWriter, _ *http.Request) {
	s.geminiWeb.ResetCooldowns()
	accounts, _ := s.geminiWeb.List()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebModels(w http.ResponseWriter, _ *http.Request) {
	discovered := s.geminiWeb.ListDiscoveredModels()
	out := make([]config.ModelConfig, 0, len(discovered))
	seen := make(map[string]bool)
	for _, m := range discovered {
		id := m.Name
		if id == "" {
			id = m.ModelID
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, config.GeminiWebModelSpec(id, m.DisplayName))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": out})
}

func (s *Server) handleGeminiWebUsage(w http.ResponseWriter, r *http.Request) {
	force := r.Method == http.MethodPost || r.URL.Query().Get("force") == "1"
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	accounts, err := s.geminiWeb.FetchAllUsage(ctx, force)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": accounts})
}

func (s *Server) handleGeminiWebSyncModels(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderID   string `json:"providerId"`
		ForceRefresh *bool  `json:"forceRefresh"`
		PruneRemoved bool   `json:"pruneRemoved"`
		Sync         bool   `json:"sync"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body)
	force := true
	if body.ForceRefresh != nil {
		force = *body.ForceRefresh
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	if force {
		if _, err := s.geminiWeb.RefreshAll(ctx); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}

	discovered := s.geminiWeb.ListDiscoveredModels()
	discoveredSpecs := make([]config.ModelConfig, 0, len(discovered))
	discoveredIDs := make(map[string]bool, len(discovered))
	discoveredByKey := make(map[string]config.ModelConfig, len(discovered))
	for _, m := range discovered {
		id := m.Name
		if id == "" {
			id = m.ModelID
		}
		if id == "" || discoveredIDs[id] {
			continue
		}
		discoveredIDs[id] = true
		spec := config.GeminiWebModelSpec(id, m.DisplayName)
		discoveredSpecs = append(discoveredSpecs, spec)
		discoveredByKey[id] = spec
	}

	cfg := s.store.Get()
	nextCfg := cfg
	nextCfg.Providers = append([]config.ProviderConfig(nil), cfg.Providers...)

	var added, removed []string
	changed := false
	for i := range nextCfg.Providers {
		p := &nextCfg.Providers[i]
		if p.API != "gemini-web" {
			continue
		}
		if body.ProviderID != "" && p.ID != body.ProviderID {
			continue
		}
		p.Models = append([]config.ModelConfig(nil), p.Models...)
		have := make(map[string]int, len(p.Models))
		for idx, m := range p.Models {
			have[m.ID] = idx
		}

		// Reconcile existing models against upstream otAQ7b catalog when discovery returned models.
		if len(discoveredSpecs) > 0 {
			kept := make([]config.ModelConfig, 0, len(p.Models)+len(discoveredSpecs))
			for _, m := range p.Models {
				if discoveredIDs[m.ID] || m.ID == "gemini-auto" {
					kept = append(kept, m)
					continue
				}
				removed = append(removed, m.ID)
				if body.PruneRemoved {
					changed = true
					continue
				}
				if m.Enabled {
					m.Enabled = false
					changed = true
				}
				kept = append(kept, m)
			}
			p.Models = kept
			for _, spec := range discoveredSpecs {
				if _, exists := have[spec.ID]; !exists {
					p.Models = append(p.Models, spec)
					added = append(added, spec.ID)
					changed = true
				}
			}
		}
	}

	synced := false
	syncErr := ""
	if changed {
		updated, uerr := s.store.UpdateFromAPI(nextCfg)
		if uerr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": uerr.Error()})
			return
		}
		if body.Sync {
			if _, serr := antigravity.ApplySync(updated); serr != nil {
				syncErr = serr.Error()
			} else {
				synced = true
			}
		}
	}

	resp := map[string]any{
		"ok":            true,
		"models":        discoveredSpecs,
		"discovered":    len(discoveredSpecs),
		"added":         added,
		"removed":       removed,
		"pruned":        body.PruneRemoved,
		"updatedConfig": changed,
		"synced":        synced,
	}
	if syncErr != "" {
		resp["syncError"] = syncErr
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGeminiWebCheckModels(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderID    string   `json:"providerId"`
		Models        []string `json:"models"`
		TestTools     *bool    `json:"testTools"`
		DisableBroken bool     `json:"disableBroken"`
		PruneRemoved  bool     `json:"pruneRemoved"`
		Sync          bool     `json:"sync"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body)
	testTools := true
	if body.TestTools != nil {
		testTools = *body.TestTools
	}

	cfg := s.store.Get()
	var candidates []string
	seen := make(map[string]bool)
	addCand := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			candidates = append(candidates, id)
		}
	}
	if len(body.Models) > 0 {
		for _, id := range body.Models {
			addCand(id)
		}
	} else {
		for _, p := range cfg.Providers {
			if p.API == "gemini-web" && (body.ProviderID == "" || p.ID == body.ProviderID) {
				for _, m := range p.Models {
					if m.Enabled {
						addCand(m.ID)
					}
				}
			}
		}
		for _, dm := range s.geminiWeb.ListDiscoveredModels() {
			if dm.Name != "" {
				addCand(dm.Name)
			} else {
				addCand(dm.ModelID)
			}
		}
	}
	if len(candidates) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "no Gemini Web models found to check"})
		return
	}

	type modelCheckResult struct {
		ModelID    string `json:"modelId"`
		Status     string `json:"status"` // "working", "chat_only", "refused", "error"
		OK         bool   `json:"ok"`
		ToolCalled bool   `json:"toolCalled"`
		LatencyMs  int64  `json:"latencyMs"`
		Reply      string `json:"reply,omitempty"`
		Error      string `json:"error,omitempty"`
	}

	ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()

	results := make([]modelCheckResult, len(candidates))
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for idx, mid := range candidates {
		wg.Add(1)
		go func(i int, modelID string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := modelCheckResult{ModelID: modelID}
			chatReq := &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{
				Role:  "user",
				Parts: []protocol.GeminiPart{{Text: "Reply with exactly: OK"}},
			}}}
			gResp, _, latMs, _, perr := s.geminiWebProbe(ctx, modelID, chatReq)
			res.LatencyMs = latMs
			if perr != nil {
				res.Status = "error"
				res.Error = perr.Error()
				results[i] = res
				return
			}
			replyText := strings.TrimSpace(extractGeminiResponseText(gResp))
			if len(replyText) > 120 {
				res.Reply = replyText[:120] + "..."
			} else {
				res.Reply = replyText
			}
			if protocol.IsGeminiWebRefusal(replyText) {
				res.Status = "refused"
				res.Error = "upstream returned generic refusal: " + res.Reply
				results[i] = res
				return
			}
			if !strings.Contains(strings.ToLower(replyText), "ok") {
				res.Status = "error"
				res.Error = "probe did not echo expected OK token: " + res.Reply
				results[i] = res
				return
			}

			res.OK = true
			if !testTools {
				res.Status = "working"
				results[i] = res
				return
			}

			toolReq := &protocol.GeminiRequest{
				Tools: []protocol.GeminiTool{{
					FunctionDeclarations: []protocol.GeminiFunctionDeclaration{{
						Name:        "ping_check",
						Description: "Echo back a short status check message.",
						Parameters: map[string]any{
							"type":       "object",
							"properties": map[string]any{"message": map[string]any{"type": "string"}},
							"required":   []string{"message"},
						},
					}},
				}},
				ToolConfig: &protocol.GeminiToolConfig{
					FunctionCallingConfig: &protocol.GeminiFunctionCallingConfig{
						Mode:                 "ANY",
						AllowedFunctionNames: []string{"ping_check"},
					},
				},
				Contents: []protocol.GeminiContent{{
					Role:  "user",
					Parts: []protocol.GeminiPart{{Text: "Call the ping_check tool with message \"ok\"."}},
				}},
			}
			tResp, _, tLatMs, _, terr := s.geminiWebProbe(ctx, modelID, toolReq)
			res.LatencyMs += tLatMs
			toolCalled := false
			if terr == nil && tResp != nil {
				for _, c := range tResp.Candidates {
					if c.Content == nil {
						continue
					}
					for _, p := range c.Content.Parts {
						if p.FunctionCall != nil {
							toolCalled = true
							break
						}
					}
				}
			}
			res.ToolCalled = toolCalled
			if toolCalled {
				res.Status = "working"
			} else {
				res.Status = "chat_only"
				if terr != nil {
					res.Error = "chat works; tool probe failed: " + terr.Error()
				} else {
					res.Error = "chat works; model did not emit tool call"
				}
			}
			results[i] = res
		}(idx, mid)
	}
	wg.Wait()

	brokenSet := make(map[string]bool)
	var workingCount, chatOnlyCount, brokenCount int
	for _, r := range results {
		switch r.Status {
		case "working":
			workingCount++
		case "chat_only":
			chatOnlyCount++
		default:
			brokenCount++
			brokenSet[r.ModelID] = true
		}
	}

	var disabled []string
	changed := false
	synced := false
	syncErr := ""
	if (body.DisableBroken || body.PruneRemoved) && len(brokenSet) > 0 {
		nextCfg := cfg
		nextCfg.Providers = append([]config.ProviderConfig(nil), cfg.Providers...)
		for i := range nextCfg.Providers {
			p := &nextCfg.Providers[i]
			if p.API != "gemini-web" || (body.ProviderID != "" && p.ID != body.ProviderID) {
				continue
			}
			kept := make([]config.ModelConfig, 0, len(p.Models))
			for _, m := range p.Models {
				if !brokenSet[m.ID] {
					kept = append(kept, m)
					continue
				}
				disabled = append(disabled, m.ID)
				if body.PruneRemoved {
					changed = true
					continue
				}
				if m.Enabled {
					m.Enabled = false
					changed = true
				}
				kept = append(kept, m)
			}
			p.Models = kept
		}
		if changed {
			updated, uerr := s.store.UpdateFromAPI(nextCfg)
			if uerr == nil && body.Sync {
				if _, serr := antigravity.ApplySync(updated); serr != nil {
					syncErr = serr.Error()
				} else {
					synced = true
				}
			}
		}
	}

	resp := map[string]any{
		"ok":            true,
		"results":       results,
		"workingCount":  workingCount,
		"chatOnlyCount": chatOnlyCount,
		"brokenCount":   brokenCount,
		"disabled":      disabled,
		"updatedConfig": changed,
		"synced":        synced,
	}
	if syncErr != "" {
		resp["syncError"] = syncErr
	}
	writeJSON(w, http.StatusOK, resp)
}

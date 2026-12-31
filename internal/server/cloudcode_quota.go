package server

import (
	"context"
	"log"
	"math"
	"strings"
	"time"

	"agy-byom/internal/auth"
	"agy-byom/internal/config"
)

// injectChatGPTQuotaSummary appends a ChatGPT (BYOM) group to a native
// retrieveUserQuotaSummary response so the subscription quota shows up in
// Antigravity's own View Usage panel next to the Gemini and Claude/GPT
// groups. Any failure leaves the native response untouched.
func (s *Server) injectChatGPTQuotaSummary(ctx context.Context, doc map[string]any, cfg config.Config) {
	if s.siwc == nil || !hasEnabledChatGPTProvider(cfg) {
		return
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	accounts, err := s.siwc.FetchAllChatGPTUsage(fetchCtx, false)
	if err != nil {
		log.Printf("cloudcode quota summary: ChatGPT usage fetch failed: %v", err)
		return
	}
	injected := injectChatGPTQuotaGroup(doc, cfg, accounts)
	log.Printf("cloudcode quota summary: injected %d ChatGPT group(s) from %d account(s)", injected, len(accounts))
}

func hasEnabledChatGPTProvider(cfg config.Config) bool {
	for _, p := range cfg.Providers {
		if p.Enabled && p.AuthType == "chatgpt-oauth" {
			return true
		}
	}
	return false
}

// injectChatGPTQuotaGroup is the pure mutation half of
// injectChatGPTQuotaSummary, split out for tests. It returns how many
// ChatGPT groups were appended.
func injectChatGPTQuotaGroup(doc map[string]any, cfg config.Config, accounts []auth.ChatGPTAccountUsage) int {
	accountIDs := map[string]bool{}
	var modelNames []string
	seenModel := map[string]bool{}
	for _, p := range cfg.Providers {
		if !p.Enabled || p.AuthType != "chatgpt-oauth" {
			continue
		}
		if id := strings.TrimSpace(p.AccountID); id != "" {
			accountIDs[id] = true
		}
		for _, m := range p.Models {
			if !m.Enabled || m.Hidden {
				continue
			}
			name := strings.TrimSpace(m.Name)
			if name == "" {
				name = strings.TrimSpace(m.ID)
			}
			if name != "" && !seenModel[name] {
				seenModel[name] = true
				modelNames = append(modelNames, name)
			}
		}
	}
	if len(modelNames) == 0 {
		return 0
	}

	var selected []auth.ChatGPTAccountUsage
	for _, acct := range accounts {
		if acct.Status != "ok" {
			continue
		}
		if len(accountIDs) > 0 && !accountIDs[acct.AccountID] {
			continue
		}
		if _, ok := acct.Quotas["session"]; !ok {
			if _, ok := acct.Quotas["weekly"]; !ok {
				continue
			}
		}
		selected = append(selected, acct)
	}
	if len(selected) == 0 {
		return 0
	}

	groups, _ := doc["groups"].([]any)
	weeklyWindow, weeklyLabel := nativeQuotaWindow(groups, true)
	sessionWindow, sessionLabel := nativeQuotaWindow(groups, false)

	// Drop previously injected BYOM groups so repeated mutation of the
	// same document never duplicates them.
	var kept []any
	for _, raw := range groups {
		if isBYOMChatGPTQuotaGroup(raw) {
			continue
		}
		kept = append(kept, raw)
	}
	groups = kept

	names := modelNames
	if len(names) > 12 {
		names = names[:12]
	}
	description := "Models within this group: " + strings.Join(names, ", ")

	injected := 0
	for _, acct := range selected {
		var buckets []any
		if q, ok := acct.Quotas["weekly"]; ok {
			buckets = append(buckets, chatGPTQuotaBucket("weekly", weeklyLabel, weeklyWindow, q, acct, len(selected) > 1))
		}
		if q, ok := acct.Quotas["session"]; ok {
			buckets = append(buckets, chatGPTQuotaBucket("5h", sessionLabel, sessionWindow, q, acct, len(selected) > 1))
		}
		if len(buckets) == 0 {
			continue
		}
		displayName := "ChatGPT (BYOM)"
		if len(selected) > 1 {
			if label := accountLabel(acct); label != "" {
				displayName += " - " + label
			}
		}
		groups = append(groups, map[string]any{
			"displayName": displayName,
			"description": description,
			"buckets":     buckets,
		})
		injected++
	}
	if injected > 0 {
		doc["groups"] = groups
	}
	return injected
}

func chatGPTQuotaBucket(suffix, label, window string, q auth.QuotaWindow, acct auth.ChatGPTAccountUsage, multi bool) map[string]any {
	bucketID := "byom-chatgpt-" + suffix
	if multi && acct.AccountID != "" {
		bucketID += "-" + sanitizeQuotaID(acct.AccountID)
	}
	bucket := map[string]any{
		"bucketId":          bucketID,
		"displayName":       label,
		"window":            window,
		"remainingFraction": clampFraction(q.RemainingPct / 100),
	}
	if reset := strings.TrimSpace(q.ResetAt); reset != "" {
		if _, err := time.Parse(time.RFC3339, reset); err == nil {
			bucket["resetTime"] = reset
		}
	}
	return bucket
}

// nativeQuotaWindow clones the window string and bucket label from a native
// bucket already present in the response, so the injected buckets match
// whatever enum spelling the upstream uses ("weekly"/"5h" in the language
// server JSON, "WEEKLY" in direct CloudCode captures).
func nativeQuotaWindow(groups []any, weekly bool) (window, label string) {
	window, label = "5h", "Five Hour Limit Remaining"
	if weekly {
		window, label = "weekly", "Weekly Limit Remaining"
	}
	for _, rawGroup := range groups {
		group, ok := rawGroup.(map[string]any)
		if !ok {
			continue
		}
		buckets, _ := group["buckets"].([]any)
		for _, rawBucket := range buckets {
			bucket, ok := rawBucket.(map[string]any)
			if !ok {
				continue
			}
			id := strings.ToLower(stringField(bucket, "bucketId"))
			win := strings.ToLower(stringField(bucket, "window"))
			matched := false
			if weekly {
				matched = strings.Contains(id, "week") || strings.Contains(win, "week")
			} else {
				matched = strings.Contains(id, "5h") || strings.Contains(win, "5h") ||
					strings.Contains(id, "five") || strings.Contains(win, "five")
			}
			if !matched {
				continue
			}
			if w := stringField(bucket, "window"); w != "" {
				window = w
			}
			if l := stringField(bucket, "displayName"); l != "" {
				label = l
			}
			return window, label
		}
	}
	return window, label
}

func isBYOMChatGPTQuotaGroup(raw any) bool {
	group, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	buckets, _ := group["buckets"].([]any)
	for _, rawBucket := range buckets {
		bucket, ok := rawBucket.(map[string]any)
		if !ok {
			continue
		}
		if strings.HasPrefix(stringField(bucket, "bucketId"), "byom-chatgpt-") {
			return true
		}
	}
	return false
}

func accountLabel(acct auth.ChatGPTAccountUsage) string {
	if name := strings.TrimSpace(acct.Name); name != "" {
		return name
	}
	if email := strings.TrimSpace(acct.Email); email != "" {
		return email
	}
	return strings.TrimSpace(acct.AccountID)
}

func sanitizeQuotaID(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func clampFraction(f float64) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

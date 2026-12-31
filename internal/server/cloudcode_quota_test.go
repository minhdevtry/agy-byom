package server

import (
	"testing"

	"agy-byom/internal/auth"
	"agy-byom/internal/config"
)

func TestInjectChatGPTQuotaGroup(t *testing.T) {
	doc := map[string]any{
		"groups": []any{
			map[string]any{
				"displayName": "Gemini Models",
				"buckets": []any{
					map[string]any{"bucketId": "gemini-weekly", "displayName": "Weekly Limit Remaining", "window": "WEEKLY", "remainingFraction": 0.5},
					map[string]any{"bucketId": "gemini-5h", "displayName": "Five Hour Limit Remaining", "window": "FIVE_HOUR", "remainingFraction": 0.9},
				},
			},
		},
	}
	cfg := config.Config{Providers: []config.ProviderConfig{{
		ID: "chatgpt-sub", Enabled: true, AuthType: "chatgpt-oauth", AccountID: "acct-1",
		Models: []config.ModelConfig{{ID: "gpt-x", Name: "GPT X", Enabled: true}},
	}}}
	accounts := []auth.ChatGPTAccountUsage{{
		AccountID: "acct-1", Status: "ok",
		Quotas: map[string]auth.QuotaWindow{
			"session": {RemainingPct: 72.5, ResetAt: "2027-01-01T00:00:00Z"},
			"weekly":  {RemainingPct: 40, ResetAt: "2027-01-07T00:00:00Z"},
		},
	}}

	if got := injectChatGPTQuotaGroup(doc, cfg, accounts); got != 1 {
		t.Fatalf("injected = %d, want 1", got)
	}
	groups := doc["groups"].([]any)
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	group := groups[1].(map[string]any)
	if group["displayName"] != "ChatGPT (BYOM)" {
		t.Fatalf("displayName = %v", group["displayName"])
	}
	buckets := group["buckets"].([]any)
	if len(buckets) != 2 {
		t.Fatalf("buckets = %d, want 2", len(buckets))
	}
	weekly := buckets[0].(map[string]any)
	if weekly["bucketId"] != "byom-chatgpt-weekly" || weekly["window"] != "WEEKLY" {
		t.Fatalf("weekly bucket = %v", weekly)
	}
	if weekly["remainingFraction"] != 0.4 || weekly["resetTime"] != "2027-01-07T00:00:00Z" {
		t.Fatalf("weekly quota = %v", weekly)
	}
	session := buckets[1].(map[string]any)
	if session["bucketId"] != "byom-chatgpt-5h" || session["window"] != "FIVE_HOUR" {
		t.Fatalf("session bucket = %v", session)
	}
	if session["remainingFraction"] != 0.725 || session["resetTime"] != "2027-01-01T00:00:00Z" {
		t.Fatalf("session quota = %v", session)
	}

	// Mutating the same document again must not duplicate the group.
	if got := injectChatGPTQuotaGroup(doc, cfg, accounts); got != 1 {
		t.Fatalf("second inject = %d, want 1", got)
	}
	if groups := doc["groups"].([]any); len(groups) != 2 {
		t.Fatalf("groups after second inject = %d, want 2", len(groups))
	}
}

func TestInjectChatGPTQuotaGroupDisabledProvider(t *testing.T) {
	doc := map[string]any{"groups": []any{}}
	cfg := config.Config{Providers: []config.ProviderConfig{{
		ID: "chatgpt-sub", Enabled: false, AuthType: "chatgpt-oauth", AccountID: "acct-1",
		Models: []config.ModelConfig{{ID: "gpt-x", Name: "GPT X", Enabled: true}},
	}}}
	accounts := []auth.ChatGPTAccountUsage{{
		AccountID: "acct-1", Status: "ok",
		Quotas: map[string]auth.QuotaWindow{"session": {RemainingPct: 50}},
	}}
	if got := injectChatGPTQuotaGroup(doc, cfg, accounts); got != 0 {
		t.Fatalf("injected = %d, want 0", got)
	}
}

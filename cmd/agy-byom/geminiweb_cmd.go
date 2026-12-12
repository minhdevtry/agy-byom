package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agy-byom/internal/antigravity"
	"agy-byom/internal/auth"
	"agy-byom/internal/config"
	"agy-byom/internal/protocol"
)

func cmdGeminiWeb(args []string) error {
	fs := flag.NewFlagSet("gemini-web", flag.ContinueOnError)
	if transferJSONRequested(args) {
		fs.SetOutput(io.Discard)
	}
	cfgPath := fs.String("config", "", "Path to config.json vault")
	accountID := fs.String("account", "", "Gemini Web account ID")
	fileFlag := fs.String("file", "", "Cookie JSON file path for import")
	profileFlag := fs.String("profile", "", "Firefox profile substring filter for import-firefox")
	labelFlag := fs.String("label", "", "Optional label for imported account(s)")
	noExpand := fs.Bool("no-expand", false, "Skip ListAccounts /u/{N}/ multi-account expansion")
	addFlag := fs.Bool("add", false, "Add discovered Gemini Web models as a provider")
	syncFlag := fs.Bool("sync", false, "Sync Antigravity after saving")
	pruneFlag := fs.Bool("prune", false, "Remove upstream-deleted or broken models from config")
	disableBroken := fs.Bool("disable-broken", false, "Disable models that refuse or fail probes during check-models")
	noToolsFlag := fs.Bool("no-tools", false, "Skip tool-calling test during check-models")
	strategyFlag := fs.String("strategy", "", "Pool strategy: round-robin or fill-first")
	jsonOut := fs.Bool("json", false, "Emit JSON output")

	flagArgs, positional := splitFlagArgs(fs, args)
	for _, a := range args {
		if a == "--help" || a == "-h" {
			printGeminiWebUsage()
			return nil
		}
	}
	if len(positional) == 0 || positional[0] == "help" {
		printGeminiWebUsage()
		return nil
	}
	sub := positional[0]
	if err := fs.Parse(append(flagArgs, positional[1:]...)); err != nil {
		return transferCLIError(*jsonOut, err)
	}
	fail := func(err error) error { return transferCLIError(*jsonOut, err) }

	store, err := config.NewStore(*cfgPath)
	if err != nil {
		return fail(err)
	}
	mgr := auth.NewGeminiWebManager(filepath.Join(filepath.Dir(store.Path()), "gemini_web_accounts.json"))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	switch sub {
	case "import-firefox":
		accounts, err := mgr.ImportFirefoxCookies(ctx, strings.TrimSpace(*profileFlag))
		if err != nil {
			return fail(err)
		}
		if *addFlag {
			if err := addGeminiWebProvider(store, mgr, *syncFlag); err != nil {
				return fail(err)
			}
		} else {
			notifyGatewayReload(store.Get())
		}
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	case "import":
		if strings.TrimSpace(*fileFlag) == "" {
			return fail(errors.New("--file is required (Cookie JSON array exported from Firefox/Chrome)"))
		}
		raw, err := os.ReadFile(*fileFlag)
		if err != nil {
			return fail(err)
		}
		accounts, err := mgr.ImportCookies(ctx, raw, "json", strings.TrimSpace(*labelFlag), !*noExpand)
		if err != nil {
			return fail(err)
		}
		if *addFlag {
			if err := addGeminiWebProvider(store, mgr, *syncFlag); err != nil {
				return fail(err)
			}
		} else {
			notifyGatewayReload(store.Get())
		}
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	case "status":
		accounts, err := mgr.List()
		if err != nil {
			return fail(err)
		}
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	case "refresh":
		accounts, err := mgr.RefreshAll(ctx)
		if err != nil {
			return fail(err)
		}
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	case "models":
		models := buildGeminiWebModelConfigs(mgr)
		if *addFlag {
			if err := addGeminiWebProvider(store, mgr, *syncFlag); err != nil {
				return fail(err)
			}
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(map[string]any{"ok": true, "added": *addFlag, "models": models}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		for _, m := range models {
			fmt.Printf("  - %s (%s)\n", m.ID, m.Name)
		}
		return nil

	case "sync-models":
		return runGeminiWebSyncModelsCLI(ctx, store, mgr, *pruneFlag, *syncFlag, *jsonOut)

	case "check-models":
		return runGeminiWebCheckModelsCLI(ctx, store, mgr, !*noToolsFlag, *disableBroken, *pruneFlag, *syncFlag, *jsonOut)

	case "pool":
		if strings.TrimSpace(*strategyFlag) == "" {
			pool, err := mgr.PoolConfig()
			if err != nil {
				return fail(err)
			}
			if *jsonOut {
				b, _ := json.MarshalIndent(map[string]any{"ok": true, "pool": pool}, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			fmt.Printf("Pool strategy: %s\n", pool.Strategy)
			return nil
		}
		pool, err := mgr.SetPoolConfig(auth.PoolConfig{Strategy: *strategyFlag, StickyLimit: 1})
		if err != nil {
			return fail(err)
		}
		notifyGatewayReload(store.Get())
		if *jsonOut {
			b, _ := json.MarshalIndent(map[string]any{"ok": true, "pool": pool}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("✓ Pool strategy updated: %s\n", pool.Strategy)
		return nil

	case "enable", "disable":
		if strings.TrimSpace(*accountID) == "" {
			return fail(errors.New("--account is required"))
		}
		accounts, err := mgr.SetAccountEnabled(strings.TrimSpace(*accountID), sub == "enable")
		if err != nil {
			return fail(err)
		}
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	case "remove":
		if strings.TrimSpace(*accountID) == "" {
			return fail(errors.New("--account is required"))
		}
		accounts, err := mgr.RemoveAccount(strings.TrimSpace(*accountID))
		if err != nil {
			return fail(err)
		}
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	case "reset-cooldown":
		mgr.ResetCooldowns()
		accounts, _ := mgr.List()
		return printGeminiWebAccountsResult(accounts, *jsonOut)

	default:
		return fail(fmt.Errorf("unknown gemini-web subcommand %q (try: agy-byom gemini-web --help)", sub))
	}
}

func buildGeminiWebModelConfigs(mgr *auth.GeminiWebManager) []config.ModelConfig {
	discovered := mgr.ListDiscoveredModels()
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
	return out
}

func addGeminiWebProvider(store *config.Store, mgr *auth.GeminiWebManager, sync bool) error {
	cfg := store.Get()
	models := buildGeminiWebModelConfigs(mgr)
	dedupeProviderAliases(cfg, "gemini-web", "gemini-web", models)
	prov := config.ProviderConfig{
		ID:       "gemini-web",
		Name:     "Gemini Web (Firefox / Cookie)",
		Enabled:  true,
		API:      "gemini-web",
		BaseURL:  "https://gemini.google.com",
		AuthType: "none",
		Source:   "gemini-web",
		Models:   models,
	}
	updated := false
	for i := range cfg.Providers {
		if cfg.Providers[i].ID == "gemini-web" {
			cfg.Providers[i] = prov
			updated = true
			break
		}
	}
	if !updated {
		cfg.Providers = append(cfg.Providers, prov)
	}
	if err := store.Save(cfg); err != nil {
		return err
	}
	notifyGatewayReload(store.Get())
	if sync {
		if _, err := antigravity.ApplySync(store.Get()); err != nil {
			return err
		}
	}
	return nil
}

func printGeminiWebAccountsResult(accounts []auth.GeminiWebAccountSummary, jsonOut bool) error {
	if jsonOut {
		b, _ := json.MarshalIndent(map[string]any{"ok": true, "accounts": accounts}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if len(accounts) == 0 {
		fmt.Println("No Gemini Web accounts configured. Run `agy-byom gemini-web import-firefox --add --sync` or `agy-byom gemini-web import --file cookies.json --add --sync`.")
		return nil
	}
	for _, a := range accounts {
		stateStr := a.Status
		if a.Disabled {
			stateStr = "disabled"
		}
		line := fmt.Sprintf("  %s  %-22s  tier=%-4s  status=%s  reqs=%d", a.ID, a.Label, a.Tier, stateStr, a.RequestCount)
		if a.TosURL != "" {
			line += "  Accept ToS: " + a.TosURL
		}
		fmt.Println(line)
	}
	return nil
}

func runGeminiWebSyncModelsCLI(ctx context.Context, store *config.Store, mgr *auth.GeminiWebManager, prune, doSync, jsonOut bool) error {
	if _, err := mgr.RefreshAll(ctx); err != nil {
		return transferCLIError(jsonOut, err)
	}
	discovered := buildGeminiWebModelConfigs(mgr)
	discMap := make(map[string]config.ModelConfig, len(discovered))
	for _, m := range discovered {
		discMap[m.ID] = m
	}

	cfg := store.Get()
	var added, removed []string
	changed := false
	foundProv := false
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		if p.API != "gemini-web" {
			continue
		}
		foundProv = true
		have := make(map[string]bool, len(p.Models))
		for _, m := range p.Models {
			have[m.ID] = true
		}
		if len(discovered) > 0 {
			kept := make([]config.ModelConfig, 0, len(p.Models)+len(discovered))
			for _, m := range p.Models {
				if _, ok := discMap[m.ID]; ok || m.ID == "gemini-auto" {
					kept = append(kept, m)
					continue
				}
				removed = append(removed, m.ID)
				if prune {
					changed = true
					continue
				}
				if m.Enabled {
					m.Enabled = false
					changed = true
				}
				kept = append(kept, m)
			}
			for _, spec := range discovered {
				if !have[spec.ID] {
					kept = append(kept, spec)
					added = append(added, spec.ID)
					changed = true
				}
			}
			p.Models = kept
		}
	}
	if !foundProv && len(discovered) > 0 {
		if err := addGeminiWebProvider(store, mgr, doSync); err != nil {
			return transferCLIError(jsonOut, err)
		}
		for _, m := range discovered {
			added = append(added, m.ID)
		}
		changed = true
	} else if changed {
		if err := store.Save(cfg); err != nil {
			return transferCLIError(jsonOut, err)
		}
		notifyGatewayReload(store.Get())
		if doSync {
			if _, err := antigravity.ApplySync(store.Get()); err != nil {
				return transferCLIError(jsonOut, err)
			}
		}
	}

	if jsonOut {
		b, _ := json.MarshalIndent(map[string]any{
			"ok":            true,
			"discovered":    len(discovered),
			"added":         added,
			"removed":       removed,
			"pruned":        prune,
			"updatedConfig": changed,
			"models":        discovered,
		}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("Synced %d Gemini Web model(s) (added=%d, removed=%d, configUpdated=%v)\n", len(discovered), len(added), len(removed), changed)
	for _, m := range discovered {
		fmt.Printf("  - %s (%s)\n", m.ID, m.Name)
	}
	return nil
}

func runGeminiWebCheckModelsCLI(ctx context.Context, store *config.Store, mgr *auth.GeminiWebManager, testTools, disableBroken, prune, doSync, jsonOut bool) error {
	cfg := store.Get()
	var candidates []string
	seen := make(map[string]bool)
	addCand := func(id string) {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			candidates = append(candidates, id)
		}
	}
	for _, p := range cfg.Providers {
		if p.API == "gemini-web" {
			for _, m := range p.Models {
				if m.Enabled {
					addCand(m.ID)
				}
			}
		}
	}
	for _, dm := range mgr.ListDiscoveredModels() {
		if dm.Name != "" {
			addCand(dm.Name)
		} else {
			addCand(dm.ModelID)
		}
	}
	if len(candidates) == 0 {
		return transferCLIError(jsonOut, errors.New("no Gemini Web models found to check"))
	}

	type cliCheckResult struct {
		ModelID    string `json:"modelId"`
		Status     string `json:"status"`
		OK         bool   `json:"ok"`
		ToolCalled bool   `json:"toolCalled"`
		LatencyMs  int64  `json:"latencyMs"`
		Reply      string `json:"reply,omitempty"`
		Error      string `json:"error,omitempty"`
	}

	probeModel := func(modelID string, gReq *protocol.GeminiRequest) (*protocol.GeminiResponse, int64, error) {
		start := time.Now()
		prep := protocol.BuildGeminiWebPrepared(gReq)
		tried := make(map[string]bool)
		var lastErr error
		for attempt := 0; attempt < 6; attempt++ {
			sess, err := mgr.AcquireSession(ctx, tried)
			if err != nil {
				if lastErr != nil {
					return nil, time.Since(start).Milliseconds(), lastErr
				}
				return nil, time.Since(start).Milliseconds(), err
			}
			tried[sess.AccountID] = true
			gwModel := sess.ResolveModel(modelID)
			res, err := protocol.SendGeminiWebGenerate(ctx, sess, gwModel, prep.Prompt, nil, false)
			if err != nil {
				lastErr = err
				mgr.MarkFailure(sess.AccountID, 502, err.Error())
				continue
			}
			aResp, perr := protocol.GeminiWebStreamToAnthropic(ctx, res.Body, modelID, false, prep.HasTools, prep.InputTokens)
			_ = res.Body.Close()
			if perr != nil {
				lastErr = perr
				mgr.MarkFailure(sess.AccountID, 502, perr.Error())
				continue
			}
			mgr.MarkSuccess(sess.AccountID)
			gResp, _ := protocol.AnthropicUnaryToGemini(aResp, modelID, protocol.NewToolResponseContext(gReq))
			return gResp, time.Since(start).Milliseconds(), nil
		}
		if lastErr == nil {
			lastErr = errors.New("all accounts failed")
		}
		return nil, time.Since(start).Milliseconds(), lastErr
	}

	results := make([]cliCheckResult, 0, len(candidates))
	brokenSet := make(map[string]bool)
	for _, mid := range candidates {
		res := cliCheckResult{ModelID: mid}
		gResp, latMs, err := probeModel(mid, &protocol.GeminiRequest{Contents: []protocol.GeminiContent{{
			Role:  "user",
			Parts: []protocol.GeminiPart{{Text: "Reply with exactly: OK"}},
		}}})
		res.LatencyMs = latMs
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
			brokenSet[mid] = true
			results = append(results, res)
			continue
		}
		var replySb strings.Builder
		if gResp != nil {
			for _, c := range gResp.Candidates {
				if c.Content != nil {
					for _, p := range c.Content.Parts {
						replySb.WriteString(p.Text)
					}
				}
			}
		}
		replyText := strings.TrimSpace(replySb.String())
		if len(replyText) > 100 {
			res.Reply = replyText[:100] + "..."
		} else {
			res.Reply = replyText
		}
		if protocol.IsGeminiWebRefusal(replyText) {
			res.Status = "refused"
			res.Error = "upstream refusal: " + res.Reply
			brokenSet[mid] = true
			results = append(results, res)
			continue
		}
		if !strings.Contains(strings.ToLower(replyText), "ok") {
			res.Status = "error"
			res.Error = "unexpected probe reply: " + res.Reply
			brokenSet[mid] = true
			results = append(results, res)
			continue
		}
		res.OK = true
		if !testTools {
			res.Status = "working"
			results = append(results, res)
			continue
		}
		tResp, tLatMs, terr := probeModel(mid, &protocol.GeminiRequest{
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
		})
		res.LatencyMs += tLatMs
		toolCalled := false
		if terr == nil && tResp != nil {
			for _, c := range tResp.Candidates {
				if c.Content != nil {
					for _, p := range c.Content.Parts {
						if p.FunctionCall != nil {
							toolCalled = true
							break
						}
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
				res.Error = "chat OK; tool failed: " + terr.Error()
			}
		}
		results = append(results, res)
	}

	var disabled []string
	changed := false
	if (disableBroken || prune) && len(brokenSet) > 0 {
		for i := range cfg.Providers {
			p := &cfg.Providers[i]
			if p.API != "gemini-web" {
				continue
			}
			kept := make([]config.ModelConfig, 0, len(p.Models))
			for _, m := range p.Models {
				if !brokenSet[m.ID] {
					kept = append(kept, m)
					continue
				}
				disabled = append(disabled, m.ID)
				if prune {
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
			if err := store.Save(cfg); err != nil {
				return transferCLIError(jsonOut, err)
			}
			notifyGatewayReload(store.Get())
			if doSync {
				if _, err := antigravity.ApplySync(store.Get()); err != nil {
					return transferCLIError(jsonOut, err)
				}
			}
		}
	}

	if jsonOut {
		b, _ := json.MarshalIndent(map[string]any{
			"ok":            true,
			"results":       results,
			"disabled":      disabled,
			"updatedConfig": changed,
		}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	for _, r := range results {
		extra := ""
		if r.Error != "" {
			extra = "  (" + r.Error + ")"
		}
		fmt.Printf("  %-26s  %-9s  tools=%-5v  %4dms%s\n", r.ModelID, r.Status, r.ToolCalled, r.LatencyMs, extra)
	}
	if len(disabled) > 0 {
		fmt.Printf("Updated config for broken model(s): %s\n", strings.Join(disabled, ", "))
	}
	return nil
}

func printGeminiWebUsage() {
	fmt.Print(`Manage Gemini Web accounts (Firefox auto-import / Cookie JSON) and multi-account pool:

  agy-byom gemini-web import-firefox [--profile filter] [--add] [--sync] [--json]
  agy-byom gemini-web import --file cookies.json [--label name] [--no-expand] [--add] [--sync] [--json]
  agy-byom gemini-web status [--json]
  agy-byom gemini-web refresh [--json]
  agy-byom gemini-web models [--add] [--sync] [--json]
  agy-byom gemini-web sync-models [--prune] [--sync] [--json]
  agy-byom gemini-web check-models [--disable-broken] [--prune] [--no-tools] [--sync] [--json]
  agy-byom gemini-web pool [--strategy round-robin|fill-first] [--json]
  agy-byom gemini-web enable|disable|remove --account <id> [--json]
  agy-byom gemini-web reset-cooldown [--json]
`)
}

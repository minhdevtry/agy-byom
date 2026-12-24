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
)

var openWorkBuddyBrowser = auth.OpenExternalURL

func formatWorkBuddyAmount(n *float64) string {
	if n == nil {
		return "unknown"
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.6f", *n), "0"), ".")
}

func printWorkBuddyCredits(credits auth.WorkBuddyCredits) {
	left := formatWorkBuddyAmount(credits.CreditsRemaining)
	total := formatWorkBuddyAmount(credits.CreditsTotal)
	used := formatWorkBuddyAmount(credits.CreditsUsed)
	line := "Credits: " + left + " left"
	if credits.CreditsTotal != nil {
		line += " of " + total
	}
	if credits.CreditsUsed != nil {
		line += " (" + used + " used)"
	}
	if credits.Stale {
		line += " [stale]"
	}
	fmt.Println(line)
	if credits.PlanName != "" {
		fmt.Printf("Plan: %s\n", credits.PlanName)
	}
	details := credits.PackageDetails
	if details.State == "unavailable" || len(details.Items) == 0 {
		if details.State == "partial" {
			fmt.Println("Package details: partial")
		}
		return
	}
	for _, item := range details.Items {
		expiry := "unknown"
		if item.ExpiresAt != nil {
			expiry = time.UnixMilli(*item.ExpiresAt).Local().Format("2006-01-02 15:04")
		} else if item.ExpiresText != "" {
			expiry = item.ExpiresText + " server"
		}
		fmt.Printf("  %s: %s / %s left · expires %s\n", item.Kind, formatWorkBuddyAmount(item.Remaining), formatWorkBuddyAmount(item.Total), expiry)
	}
	if details.State == "partial" {
		fmt.Println("Package details: partial")
	}
}

func printWorkBuddyUsage() {
	fmt.Print(`Usage: agy-byom workbuddy <subcommand> [flags]

WorkBuddy support is unofficial/experimental. Tokens stay on this machine;
desktop WorkBuddy credentials are never read.

Subcommands:
  login     Sign in to WorkBuddy in a browser
  status    Show sign-in status and personal-account credits
  models [--add] [--sync]  List WorkBuddy models; --add saves them as provider workbuddy
  logout    Forget the local WorkBuddy session

Flags (accepted before or after the subcommand):
  --config path   Path to config.json vault
  --json          Emit machine-readable JSON
  -h, --help      Show this help
`)
}

func cmdWorkBuddy(args []string) error {
	fs := flag.NewFlagSet("workbuddy", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to config.json vault")
	addFlag := fs.Bool("add", false, "Add fetched WorkBuddy models as a provider")
	syncFlag := fs.Bool("sync", false, "Sync Antigravity after adding")
	jsonOut := fs.Bool("json", false, "Emit JSON output")
	for _, a := range args {
		if a == "--help" || a == "-h" {
			printWorkBuddyUsage()
			return nil
		}
	}
	jsonRequested := hasJSONFlag(args)
	if jsonRequested {
		fs.SetOutput(io.Discard)
	}
	flagArgs, positional := splitFlagArgs(fs, args)
	if len(positional) == 0 || positional[0] == "help" {
		printWorkBuddyUsage()
		return nil
	}
	if err := fs.Parse(append(flagArgs, positional[1:]...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printWorkBuddyUsage()
			return nil
		}
		return updateCLIError(jsonRequested, invalidFlagsError("workbuddy", err))
	}
	sub := positional[0]
	store, err := config.NewStore(*cfgPath)
	if err != nil {
		return updateCLIError(*jsonOut, err)
	}
	auth.SetWorkBuddyAccountPath(filepath.Join(filepath.Dir(store.Path()), "workbuddy", "workbuddy-auth-token.json"))
	auth.SetWorkBuddyTransport(config.NewOutboundTransport(func() string { return store.Get().Server.ProxyURL }, 30*time.Second))

	failJSON := func(err error) error {
		return updateCLIError(*jsonOut, err)
	}

	switch sub {
	case "login":
		var printed bool
		onURL := func(u string) {
			if *jsonOut {
				b, _ := json.MarshalIndent(map[string]any{"ok": true, "waiting": true, "url": u}, "", "  ")
				fmt.Println(string(b))
				printed = true
				return
			}
			fmt.Fprintf(os.Stderr, "Open this URL to sign in with WorkBuddy:\n%s\n", u)
			printed = true
		}
		openBrowser := func(u string) error {
			if err := openWorkBuddyBrowser(u); err != nil {
				if !printed {
					onURL(u)
				}
				return nil // headless fallback: URL already printed for the operator
			}
			return nil
		}
		sess, err := auth.WorkBuddyLogin(context.Background(), openBrowser, onURL)
		if err != nil {
			return failJSON(err)
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(map[string]any{"ok": true, "signedIn": true, "userId": sess.UserID}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("✓ Signed in to WorkBuddy (%s)\n", sess.UserID)
		return nil
	case "status":
		st := auth.WorkBuddyStatus()
		payload := map[string]any{"signedIn": st.SignedIn, "userId": st.UserID, "domain": st.Domain}
		if st.SignedIn {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			credits, err := auth.WorkBuddyUsage(ctx, false)
			cancel()
			if err != nil {
				payload["creditsError"] = err.Error()
			} else {
				payload["credits"] = credits
			}
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(payload, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		if !st.SignedIn {
			fmt.Println("WorkBuddy is not signed in. Run `agy-byom workbuddy login`.")
			return nil
		}
		fmt.Printf("WorkBuddy signed in as %s\n", st.UserID)
		if errText, _ := payload["creditsError"].(string); errText != "" {
			fmt.Printf("Credits unavailable: %s\n", errText)
			return nil
		}
		if credits, ok := payload["credits"].(auth.WorkBuddyCredits); ok {
			printWorkBuddyCredits(credits)
		}
		return nil
	case "logout":
		if err := auth.SignOutWorkBuddy(); err != nil {
			return failJSON(err)
		}
		if *jsonOut {
			fmt.Println(`{"ok":true,"signedIn":false}`)
			return nil
		}
		fmt.Println("✓ WorkBuddy signed out")
		return nil
	case "models":
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		models, source, err := auth.DiscoverWorkBuddyModels(ctx)
		if err != nil && source != "cache" {
			return failJSON(err)
		}
		if *addFlag && len(models) > 0 {
			if err := saveWorkBuddyModels(store, models); err != nil {
				return failJSON(err)
			}
			notifyGatewayReload(store.Get())
			if *syncFlag {
				if _, serr := antigravity.ApplySync(store.Get()); serr != nil {
					return failJSON(serr)
				}
			}
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(map[string]any{"ok": true, "models": models, "catalogSource": source, "warning": errString(err)}, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		for _, m := range models {
			fmt.Printf("%s\t%s\n", m.ID, m.Name)
		}
		return nil
	default:
		return failJSON(fmt.Errorf("unknown workbuddy subcommand %q", sub))
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func saveWorkBuddyModels(store *config.Store, models []auth.WorkBuddyModel) error {
	cfg := store.Get()
	converted := make([]config.ModelConfig, 0, len(models))
	for _, m := range models {
		efforts := m.Efforts
		if len(efforts) == 0 {
			efforts = []string{"low", "medium", "high"}
		}
		defaultLevel := m.DefaultEffort
		if defaultLevel == "" {
			defaultLevel = "medium"
		}
		mode := "off"
		if m.Reasoning {
			mode = "anthropic-adaptive"
		}
		converted = append(converted, config.ModelConfig{
			ID: m.ID, Alias: config.SanitizeModelAlias(m.ID), Name: m.Name, Enabled: true,
			Inputs: m.Inputs, Reasoning: m.Reasoning,
			Thinking:      config.ThinkingConfig{Mode: mode, Efforts: efforts, DefaultLevel: defaultLevel},
			ContextWindow: m.ContextWindow, MaxTokens: m.MaxTokens, DefaultMaxOut: min(16384, m.MaxTokens),
			SupportsTools: true,
		})
	}
	var existing *config.ProviderConfig
	for i := range cfg.Providers {
		if cfg.Providers[i].ID == "workbuddy" {
			existing = &cfg.Providers[i]
			break
		}
	}
	prov := config.ProviderConfig{
		ID: "workbuddy", Name: "WorkBuddy (experimental)", Enabled: true,
		API: "workbuddy", BaseURL: "https://www.workbuddy.ai", AuthType: "none",
		Source: "workbuddy", Models: converted,
	}
	if existing != nil {
		prov.Name = existing.Name
		*existing = prov
	} else {
		cfg.Providers = append(cfg.Providers, prov)
	}
	return store.Save(cfg)
}

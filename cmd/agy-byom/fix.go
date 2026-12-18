package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"agy-byom/internal/antigravity"
	"agy-byom/internal/config"
)

// fixStatus is the outcome of one self-heal step.
type fixStatus int

const (
	fixOK     fixStatus = iota // nothing to do
	fixFixed                   // was broken, repaired and re-checked
	fixFailed                  // tried to repair it and it is still broken
	fixManual                  // not safe to change automatically; the user decides
)

func (s fixStatus) String() string {
	return [...]string{"ok", "fixed", "failed", "manual"}[s]
}

func (s fixStatus) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

type fixResult struct {
	Name   string    `json:"name"`
	Status fixStatus `json:"status"`
	Detail string    `json:"detail,omitempty"`
}

func hasUnresolved(rs []fixResult) bool {
	for _, r := range rs {
		if r.Status == fixFailed || r.Status == fixManual {
			return true
		}
	}
	return false
}

// fixEnv holds every side effect a repair needs, so the steps can be tested
// without a service manager, an Antigravity install or a real vault.
type fixEnv struct {
	VaultPath      string
	Config         func() config.Config
	SaveConfig     func(config.Config) error
	GatewayUp      func() bool
	RestartGateway func() error
	ReloadGateway  func() error // optional: tell a running gateway to re-read the vault
	PendingSync    func(config.Config) int
	ApplySync      func(config.Config) error
	PluginOutdated func() (bool, string)
	RefreshPlugin  func() error
	Sleep          func(time.Duration) // optional; nil means do not wait
	Now            func() time.Time    // optional
	GOOS           string
}

// pruneDanglingFallback drops fallbackOrder and fallbackPools entries that name
// no configured provider/model. Only these lists are rewritten: removing an entry
// cannot change which primary model answers a request, unlike single-value routing fields.
func pruneDanglingFallback(cfg config.Config) (config.Config, []string) {
	var removed []string
	var kept []string
	var removedOrder bool
	for _, ref := range cfg.Routing.FallbackOrder {
		probe := config.Config{Providers: cfg.Providers}
		probe.Routing.FallbackOrder = []string{ref}
		if len(danglingRoutingRefs(probe)) > 0 {
			removed = append(removed, ref)
			removedOrder = true
			continue
		}
		kept = append(kept, ref)
	}
	if removedOrder {
		cfg.Routing.FallbackOrder = kept
	}
	if len(cfg.Routing.FallbackPools) > 0 {
		names := make([]string, 0, len(cfg.Routing.FallbackPools))
		for name := range cfg.Routing.FallbackPools {
			names = append(names, name)
		}
		sort.Strings(names)
		updatedPools := make(map[string]config.FallbackPoolConfig, len(cfg.Routing.FallbackPools))
		poolsChanged := false
		for _, name := range names {
			pool := cfg.Routing.FallbackPools[name]
			var keptPool []string
			for _, ref := range pool.Models {
				probe := config.Config{Providers: cfg.Providers}
				probe.Routing.FallbackOrder = []string{ref}
				if len(danglingRoutingRefs(probe)) > 0 {
					removed = append(removed, ref)
					poolsChanged = true
					continue
				}
				keptPool = append(keptPool, ref)
			}
			if len(keptPool) > 0 {
				updatedPools[name] = config.FallbackPoolConfig{
					Models:   keptPool,
					Isolated: pool.Isolated,
				}
			}
		}
		if poolsChanged {
			if len(updatedPools) == 0 {
				cfg.Routing.FallbackPools = nil
			} else {
				cfg.Routing.FallbackPools = updatedPools
			}
		}
	}
	return cfg, removed
}

func (e fixEnv) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e fixEnv) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
	}
}

// backupVault copies the vault next to itself before it is rewritten.
func (e fixEnv) backupVault() (string, error) {
	raw, err := os.ReadFile(e.VaultPath)
	if err != nil {
		return "", err
	}
	dst := e.VaultPath + ".bak-fix-" + e.now().UTC().Format("20060102T150405")
	return dst, os.WriteFile(dst, raw, 0o600)
}

func fixVaultPermissions(e fixEnv) fixResult {
	r := fixResult{Name: "vault-permissions"}
	if e.VaultPath == "" || e.GOOS == "windows" {
		return r
	}
	st, err := os.Stat(e.VaultPath)
	if err != nil || st.Mode().Perm()&0o077 == 0 {
		return r
	}
	if err := os.Chmod(e.VaultPath, 0o600); err != nil {
		return fixResult{r.Name, fixFailed, err.Error()}
	}
	return fixResult{r.Name, fixFixed, fmt.Sprintf("config vault was readable by other users (%v); set to 0600", st.Mode().Perm())}
}

func fixGateway(e fixEnv) fixResult {
	r := fixResult{Name: "gateway"}
	if e.GatewayUp() {
		return r
	}
	if err := e.RestartGateway(); err != nil {
		return fixResult{r.Name, fixFailed, "gateway was down and could not be (re)started: " + err.Error()}
	}
	for i := 0; i < 10; i++ {
		if e.GatewayUp() {
			return fixResult{r.Name, fixFixed, "gateway was down; the background service was restarted"}
		}
		e.sleep(time.Second)
	}
	return fixResult{r.Name, fixFailed, "gateway was down and is still not answering after a restart; run `agy-byom serve` in a terminal to see why"}
}

func fixSync(e fixEnv, cfg config.Config) fixResult {
	r := fixResult{Name: "antigravity-sync"}
	pending := e.PendingSync(cfg)
	if pending == 0 {
		return r
	}
	if err := e.ApplySync(cfg); err != nil {
		return fixResult{r.Name, fixFailed, fmt.Sprintf("%d item(s) not synced to Antigravity and the sync failed: %v", pending, err)}
	}
	if left := e.PendingSync(cfg); left > 0 {
		return fixResult{r.Name, fixFailed, fmt.Sprintf("sync ran but %d item(s) are still pending", left)}
	}
	return fixResult{r.Name, fixFixed, fmt.Sprintf("%d item(s) were not synced to Antigravity; synced now (restart Antigravity to see them)", pending)}
}

func fixPlugin(e fixEnv) fixResult {
	r := fixResult{Name: "plugin"}
	outdated, why := e.PluginOutdated()
	if !outdated {
		return r
	}
	if err := e.RefreshPlugin(); err != nil {
		return fixResult{r.Name, fixFailed, why + "; refresh failed: " + err.Error()}
	}
	return fixResult{r.Name, fixFixed, why + "; refreshed"}
}

func fixRouting(e fixEnv, cfg config.Config) []fixResult {
	var out []fixResult
	pruned, removed := pruneDanglingFallback(cfg)
	if len(removed) == 0 {
		out = append(out, fixResult{Name: "routing"})
	} else if e.VaultPath == "" {
		out = append(out, fixResult{"routing", fixFailed, "dangling fallback entries found but there is no vault file to update"})
	} else if backup, err := e.backupVault(); err != nil {
		out = append(out, fixResult{"routing", fixFailed, "could not back up the vault, so nothing was changed: " + err.Error()})
	} else if err := e.SaveConfig(pruned); err != nil {
		out = append(out, fixResult{"routing", fixFailed, "could not save the vault: " + err.Error()})
	} else {
		detail := fmt.Sprintf("removed %d fallback entr%s that named no configured model (%s); backup: %s",
			len(removed), map[bool]string{true: "y", false: "ies"}[len(removed) == 1], strings.Join(removed, ", "), backup)
		if e.ReloadGateway != nil {
			_ = e.ReloadGateway()
		}
		out = append(out, fixResult{"routing", fixFixed, detail})
		cfg = pruned
	}

	var manual []string
	for _, line := range danglingRoutingRefs(cfg) {
		if !strings.Contains(line, "fallbackOrder[") && !strings.Contains(line, "fallbackPools.") {
			manual = append(manual, line)
		}
	}
	if len(manual) == 0 {
		return append(out, fixResult{Name: "routing-refs"})
	}
	return append(out, fixResult{"routing-refs", fixManual, strings.Join(manual, "; ") + " (choose the model in BYOM Studio; changing it automatically could change which model answers)"})
}

// runFixes checks every known failure and repairs the safe ones. A step never
// aborts the others, and everything it changed is described in its Detail.
func runFixes(e fixEnv) []fixResult {
	var out []fixResult
	out = append(out, fixVaultPermissions(e))
	out = append(out, fixGateway(e))
	cfg := e.Config()
	out = append(out, fixSync(e, cfg))
	out = append(out, fixPlugin(e))
	out = append(out, fixRouting(e, cfg)...)
	return out
}

func printFixResults(w io.Writer, rs []fixResult) {
	for _, r := range rs {
		mark := map[fixStatus]string{fixOK: "✓", fixFixed: "🔧", fixFailed: "✗", fixManual: "!"}[r.Status]
		line := fmt.Sprintf("%s %-18s %s", mark, r.Name, r.Status)
		if r.Detail != "" {
			line += ": " + r.Detail
		}
		fmt.Fprintln(w, line)
	}
}

// realFixEnv wires fixEnv to this machine.
func realFixEnv(store *config.Store) fixEnv {
	base := antigravity.EndpointBase(store.Get())
	httpClient := &http.Client{Timeout: 2 * time.Second}
	return fixEnv{
		VaultPath:  store.Path(),
		Config:     store.Get,
		SaveConfig: store.Save,
		GatewayUp: func() bool {
			resp, err := httpClient.Get(base + "/healthz")
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		},
		RestartGateway: func() error {
			if antigravity.ServiceInstalled() {
				if ok, err := antigravity.RestartService(); err != nil {
					return err
				} else if ok {
					return nil
				}
			}
			_, err := antigravity.InstallService("")
			return err
		},
		ReloadGateway: func() error {
			resp, err := httpClient.Post(base+"/api/v1/reload", "application/json", bytes.NewReader([]byte("{}")))
			if err != nil {
				return err
			}
			resp.Body.Close()
			return nil
		},
		PendingSync: func(cfg config.Config) int {
			st := antigravity.GetSyncStatus(cfg)
			n := len(st.PendingKeys) + len(st.Hub.PendingKeys)
			if n == 0 && len(expectedPickerModels(cfg)) > 0 && !st.DesktopHook.Installed {
				n = 1 // models are enabled but the desktop env hook is missing
			}
			return n
		},
		ApplySync: func(cfg config.Config) error {
			_, err := antigravity.ApplySync(cfg)
			return err
		},
		PluginOutdated: func() (bool, string) {
			if cliBuildOrigin != "release" {
				return false, "" // never overwrite a developer's plugin with a source build
			}
			st := installedPluginStatus()
			switch {
			case !st.Installed:
				return true, "BYOM Studio plugin is not installed"
			case !st.UpToDate:
				return true, fmt.Sprintf("plugin v%s does not match this binary (v%s)", st.InstalledVersion, st.EmbeddedVersion)
			}
			return false, ""
		},
		RefreshPlugin: func() error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			return installPluginFrom("", installedPluginDir(home))
		},
		Sleep: time.Sleep,
		GOOS:  runtime.GOOS,
	}
}

const reportHint = "Not everything could be fixed automatically. Run `agy-byom report` to prepare a redacted report you can send to the maintainer (nothing is sent automatically)."

func cmdFix(args []string) error {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to config.json vault")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON")
	_ = fs.Parse(args)

	store, err := config.NewStore(*cfgPath)
	if err != nil {
		return err
	}
	if !store.Exists() {
		return errors.New("no config vault yet: run `agy-byom install` first")
	}
	results := runFixes(realFixEnv(store))
	unresolved := hasUnresolved(results)
	if *jsonOut {
		b, _ := json.MarshalIndent(map[string]any{"ok": !unresolved, "results": results}, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Println("agy-byom fix — checking and repairing")
		fmt.Println("=====================================")
		printFixResults(os.Stdout, results)
		if unresolved {
			fmt.Println("\n" + reportHint)
		} else {
			fmt.Println("\nEverything is healthy or was repaired.")
		}
	}
	if unresolved {
		return errSilent
	}
	return nil
}

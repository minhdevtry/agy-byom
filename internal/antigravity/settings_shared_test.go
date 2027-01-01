package antigravity

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"agy-byom/internal/config"
	"agy-byom/internal/router"
)

func TestSyncQualifiesSharedModelIDs(t *testing.T) {
	for name, shape := range map[string]customModelsShape{"array": customModelsArray, "map": customModelsMap} {
		t.Run(name, func(t *testing.T) {
			_, cfg := isolateSyncEnv(t)
			probeCustomModelsShape = func() (customModelsShape, bool) { return shape, true }
			cfg.Antigravity.ModelPrefix = "test-"
			cfg.Providers = []config.ProviderConfig{
				{ID: "pool", Enabled: true, Models: []config.ModelConfig{
					{ID: "shared", Name: "Pool", Alias: "free", Enabled: true},
					{ID: "unique", Enabled: true},
				}},
				{ID: "local", Enabled: true, Models: []config.ModelConfig{
					{ID: "Shared", Name: "Local", Alias: "web", Enabled: true},
					{ID: "unique", Enabled: false},
				}},
				{ID: "off", Enabled: false, Models: []config.ModelConfig{{ID: "unique", Enabled: true}}},
			}
			base := "gemini-api://" + EndpointBase(cfg) + "/models/"
			path := cfg.Antigravity.SettingsPath
			old := fmt.Sprintf(`{"customModelsConfig":{"customModels":[
				{"label":"test-Pool","modelName":"%[1]sshared"},
				{"label":"test-Local","modelName":"%[1]sShared"},
				{"label":"test-unique","modelName":"%[1]sunique"}
			]}}`, base)
			if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
			entries := BuildCustomModelsList(cfg)
			if st := customModelsFileStatus(path, entries); st.InSync || len(st.PendingKeys) != 2 {
				t.Errorf("ambiguous settings reported as synced: %+v", st)
			}
			if len(entries) != 3 || entries[1].ModelName != base+"unique" {
				t.Fatalf("unique or disabled model changed: %+v", entries)
			}
			for i, provider := range []string{"pool", "pool", "local"} {
				ref := strings.TrimPrefix(entries[i].ModelName, base)
				target, ok := router.ResolveExplicitModel(cfg, ref)
				if !ok || target.Provider.ID != provider {
					t.Errorf("picker %q routes to %q, want %q", entries[i].Label, target.Provider.ID, provider)
				}
			}
			if err := applyCLISettings(cfg); err != nil {
				t.Fatal(err)
			}
			if st := customModelsFileStatus(path, entries); !st.InSync {
				t.Errorf("sync still pending: %+v", st)
			}
			if changed, err := applyCLISettingsWithChange(cfg); err != nil || changed {
				t.Errorf("repeat sync: changed=%v, err=%v", changed, err)
			}
		})
	}
}

func TestSyncSharedIDWithSameLabelOrHiddenTarget(t *testing.T) {
	_, cfg := isolateSyncEnv(t)
	cfg.Providers = []config.ProviderConfig{
		{ID: "first", Enabled: true, Models: []config.ModelConfig{{ID: "x", Alias: "a", Enabled: true}}},
		{ID: "second", Enabled: true, Models: []config.ModelConfig{{ID: "x", Alias: "b", Enabled: true}}},
	}
	entries := BuildCustomModelsList(cfg)
	if len(entries) != 2 || entries[0].Label == entries[1].Label || entries[0].ModelName == entries[1].ModelName {
		t.Errorf("label-keyed settings would lose a route: %+v", entries)
	}
	cfg.Providers[0].Models[0].Hidden = true
	entries = BuildCustomModelsList(cfg)
	if len(entries) != 1 || !strings.HasSuffix(entries[0].ModelName, "/models/second/x") {
		t.Errorf("hidden target shadows visible model: %+v", entries)
	}
}

func TestSyncQualifiedIDsRoundTrip(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Providers = []config.ProviderConfig{
		{ID: "p", Enabled: true, Models: []config.ModelConfig{{ID: "foo", Alias: "alpha", Enabled: true}}},
		{ID: "P", Enabled: true, Models: []config.ModelConfig{{ID: "foo", Alias: "beta", Enabled: true}}},
		{ID: "q", Enabled: true, Models: []config.ModelConfig{{ID: "p/foo", Alias: "path", Enabled: true}}},
	}
	entries := BuildCustomModelsList(cfg)
	if len(entries) != 3 {
		t.Fatalf("expected three routes: %+v", entries)
	}
	for i, entry := range entries {
		ref := strings.TrimPrefix(entry.ModelName, "gemini-api://"+EndpointBase(cfg)+"/models/")
		target, ok := router.ResolveExplicitModel(cfg, ref)
		if !ok || target.Provider.ID != cfg.Providers[i].ID {
			t.Errorf("%s routes to %q, want %q", ref, target.Provider.ID, cfg.Providers[i].ID)
		}
	}

	// If even the fallback alias collides under case folding, skip the
	// unreachable entry and tell the user which provider needs a new alias.
	cfg.Providers[1].Models[0].Alias = "ALPHA"
	entries, warnings := planCustomModels(cfg)
	if len(entries) != 2 || len(warnings) != 2 || !strings.Contains(warnings[1], `provider "P"`) {
		t.Fatalf("unreachable model: entries=%+v warnings=%v", entries, warnings)
	}
}

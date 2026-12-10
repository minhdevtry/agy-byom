package server

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The first static option is what the "Add API provider" select starts on;
// renderPresetOptions keeps that selection when it rebuilds the list.
func TestStudioAddProviderDefaultsToAIMLAPIPreset(t *testing.T) {
	ui, err := os.ReadFile(filepath.FromSlash("../../plugin/sidecars/byom_studio/ui.html"))
	if err != nil {
		t.Fatalf("read ui.html: %v", err)
	}
	m := regexp.MustCompile(`<select id="preset-select"[^>]*>\s*<option value="([^"]+)"`).FindSubmatch(ui)
	if m == nil {
		t.Fatal("preset-select not found")
	}
	if got := string(m[1]); got != "aimlapi" {
		t.Fatalf("default preset = %q, want aimlapi", got)
	}
}

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	workbuddyFallbackContext = 32768
	workbuddyFallbackOutput  = 4096
)

var workbuddyModelID = regexp.MustCompile(`^[\w./:-]+$`)

// WorkBuddyModel is one catalog entry projected for the model picker.
type WorkBuddyModel struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name"`
	Inputs                  []string `json:"inputs"`
	Reasoning               bool     `json:"reasoning"`
	Efforts                 []string `json:"reasoningEfforts,omitempty"`
	DefaultEffort           string   `json:"defaultEffort,omitempty"`
	ContextWindow           int      `json:"contextWindow"`
	MaxTokens               int      `json:"maxTokens"`
	SupportsTools           bool     `json:"supportsTools"`
	SupportsReasoningEffort bool     `json:"supportsReasoningEffort"`
}

type workbuddyVendor struct {
	ContextWindow           int
	MaxOutputTokens         int
	Images                  bool
	Reasoning               bool
	OnlyReasoning           bool
	Efforts                 []string
	SupportsReasoningEffort *bool
}

func wbBool(v bool) *bool { return &v }

var workbuddyVendors = func() map[string]workbuddyVendor {
	deepseek := workbuddyVendor{ContextWindow: 1048576, MaxOutputTokens: 393216, Images: true, Reasoning: true, Efforts: []string{"low", "high", "max"}}
	out := map[string]workbuddyVendor{
		"deepseek-v4.1-flash": deepseek,
		"gemini-3.5-flash":    {ContextWindow: 1048576, MaxOutputTokens: 65536, Images: true, Reasoning: true, OnlyReasoning: true, Efforts: []string{"minimal", "low", "medium", "high"}},
		"gemini-3.8-flash":    {ContextWindow: 1048576, MaxOutputTokens: 65536, Images: true, Reasoning: true, OnlyReasoning: true, Efforts: []string{"low", "medium", "high"}},
		"glm-5.2":             {ContextWindow: 1000000, MaxOutputTokens: 131072, Reasoning: true, Efforts: []string{"minimal", "low", "medium", "high", "xhigh", "max"}},
		"glm-5.3":             {ContextWindow: 1000000, MaxOutputTokens: 131072, Reasoning: true, OnlyReasoning: true, Efforts: []string{"low", "high", "max"}},
		"glm-5.3-flash":       {ContextWindow: 1000000, MaxOutputTokens: 131072, Images: true, Reasoning: true, OnlyReasoning: true, Efforts: []string{"low", "high", "max"}},
		"grok-4.7":            {ContextWindow: 500000, Images: true, Reasoning: true, OnlyReasoning: true, Efforts: []string{"low", "medium", "high", "xhigh"}},
		"hy3":                 {ContextWindow: 256000, MaxOutputTokens: 128000, Reasoning: true, Efforts: []string{"low", "high"}},
		"hy4-preview":         {ContextWindow: 1000000, MaxOutputTokens: 64000, Reasoning: true, Efforts: []string{"high"}},
		"kimi-k2.6":           {ContextWindow: 262144, MaxOutputTokens: 262144, Images: true, Reasoning: true, SupportsReasoningEffort: wbBool(false)},
		"kimi-k2.8-preview":   {ContextWindow: 1048576, Reasoning: true, Efforts: []string{"low", "high", "max"}},
		"kimi-k3":             {ContextWindow: 1048576, MaxOutputTokens: 1048576, Images: true, Reasoning: true, OnlyReasoning: true, Efforts: []string{"low", "high", "max"}},
		"minimax-m3.1-flash":  {ContextWindow: 1000000, MaxOutputTokens: 524288, Images: true, Reasoning: true, OnlyReasoning: true, Efforts: []string{"low", "medium", "high", "xhigh", "max"}},
		"step-5-preview":      {ContextWindow: 1000000, MaxOutputTokens: 64000, Images: true, Reasoning: true, Efforts: []string{"low", "medium", "high"}},
	}
	gpt := func(id string, efforts []string, only bool) {
		out[id] = workbuddyVendor{ContextWindow: 1050000, MaxOutputTokens: 128000, Images: true, Reasoning: true, Efforts: efforts, OnlyReasoning: only}
	}
	gptEfforts := []string{"low", "medium", "high", "xhigh"}
	gptEffortsMax := []string{"low", "medium", "high", "xhigh", "max"}
	gpt("gpt-5.4", gptEfforts, false)
	gpt("gpt-5.5", gptEfforts, false)
	for _, id := range []string{"gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-6-luna", "gpt-6-sol"} {
		gpt(id, gptEffortsMax, false)
	}
	gpt("gpt-6-astra", gptEffortsMax, true)
	gpt("gpt-6.1-sol", gptEffortsMax, true)
	return out
}()

var workbuddyEffortLevels = map[string]bool{
	"minimal": true, "low": true, "medium": true, "high": true, "xhigh": true, "max": true,
}

type workbuddyCatalogDoc struct {
	Models          []workbuddyCatalogItem `json:"models"`
	AvailableModels []string               `json:"availableModels"`
}

type workbuddyCatalogItem struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Disabled          bool            `json:"disabled"`
	SupportsToolCall  *bool           `json:"supportsToolCall"`
	SupportsImages    bool            `json:"supportsImages"`
	SupportsReasoning bool            `json:"supportsReasoning"`
	OnlyReasoning     bool            `json:"onlyReasoning"`
	URL               string          `json:"url"`
	APIKey            string          `json:"apiKey"`
	UseCustomProtocol bool            `json:"useCustomProtocol"`
	MaxInputTokens    json.RawMessage `json:"maxInputTokens"`
	MaxOutputTokens   json.RawMessage `json:"maxOutputTokens"`
	MaxAllowedSize    json.RawMessage `json:"maxAllowedSize"`
	ContextWindow     *struct {
		DefaultLength    json.RawMessage `json:"defaultLength"`
		SupportedLengths json.RawMessage `json:"supportedLengths"`
	} `json:"contextWindow"`
	Reasoning *struct {
		DefaultEffort      string          `json:"defaultEffort"`
		SupportedEfforts   json.RawMessage `json:"supportedEfforts"`
		CanDisableThinking *bool           `json:"canDisableThinking"`
	} `json:"reasoning"`
}

func isWorkBuddyTokenLimit(n int) bool {
	return n > 0 && n <= math.MaxInt32*1024 // keep well inside JSON-safe integers used as token counts
}

func workbuddySafeInt(raw json.RawMessage) (int, bool) {
	n, ok := workbuddyPositiveNumber(raw)
	if !ok || n > math.MaxInt32 {
		return 0, false
	}
	return int(n), isWorkBuddyTokenLimit(int(n))
}

func workbuddyMaxPositive(values ...int) int {
	max := 0
	for _, v := range values {
		if isWorkBuddyTokenLimit(v) && v > max {
			max = v
		}
	}
	return max
}

func resolveWorkBuddyLimits(item workbuddyCatalogItem, vendor workbuddyVendor) (contextWindow, maxTokens int) {
	var contexts []int
	if n, ok := workbuddySafeInt(item.MaxInputTokens); ok {
		contexts = append(contexts, n)
	}
	if item.ContextWindow != nil {
		if n, ok := workbuddySafeInt(item.ContextWindow.DefaultLength); ok {
			contexts = append(contexts, n)
		}
		var supported []json.RawMessage
		if json.Unmarshal(item.ContextWindow.SupportedLengths, &supported) == nil {
			for _, raw := range supported {
				if n, ok := workbuddySafeInt(raw); ok {
					contexts = append(contexts, n)
				}
			}
		}
	}
	if isWorkBuddyTokenLimit(vendor.ContextWindow) {
		contexts = append(contexts, vendor.ContextWindow)
	}
	contextWindow = workbuddyMaxPositive(contexts...)
	if contextWindow == 0 {
		contextWindow = workbuddyFallbackContext
	}
	var outputs []int
	if n, ok := workbuddySafeInt(item.MaxOutputTokens); ok {
		outputs = append(outputs, n)
	}
	if isWorkBuddyTokenLimit(vendor.MaxOutputTokens) {
		outputs = append(outputs, vendor.MaxOutputTokens)
	}
	maxTokens = workbuddyMaxPositive(outputs...)
	if maxTokens == 0 {
		maxTokens = workbuddyFallbackOutput
	}
	if maxTokens > contextWindow {
		maxTokens = contextWindow
	}
	_ = item.MaxAllowedSize // units are not established; never used as a token budget
	return contextWindow, maxTokens
}

func catalogEfforts(item workbuddyCatalogItem) []string {
	if item.Reasoning == nil {
		return nil
	}
	var raw []any
	if json.Unmarshal(item.Reasoning.SupportedEfforts, &raw) != nil {
		return nil
	}
	var out []string
	for _, v := range raw {
		s, _ := v.(string)
		if workbuddyEffortLevels[s] {
			out = append(out, s)
		}
	}
	return out
}

func uniqueEfforts(parts ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range parts {
		for _, e := range list {
			if workbuddyEffortLevels[e] && !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out
}

func validWorkBuddyModelID(id string) bool {
	return id != "" && utf8.RuneCountInString(id) <= 256 && workbuddyModelID.MatchString(id)
}

// ProjectWorkBuddyModels filters and projects a /v3/config payload.
func ProjectWorkBuddyModels(raw json.RawMessage) ([]WorkBuddyModel, error) {
	var doc workbuddyCatalogDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("invalid WorkBuddy model catalog")
	}
	if doc.Models == nil || len(doc.Models) > 2000 {
		return nil, errors.New("invalid WorkBuddy model catalog")
	}
	var available map[string]bool
	if len(doc.AvailableModels) > 0 {
		available = make(map[string]bool, len(doc.AvailableModels))
		for _, id := range doc.AvailableModels {
			available[id] = true
		}
	}
	seen := map[string]bool{}
	var models []WorkBuddyModel
	for _, item := range doc.Models {
		if !validWorkBuddyModelID(item.ID) || seen[item.ID] {
			continue
		}
		if item.Disabled {
			continue
		}
		if item.SupportsToolCall != nil && !*item.SupportsToolCall {
			continue
		}
		if item.URL != "" || item.APIKey != "" || item.UseCustomProtocol {
			continue
		}
		if available != nil && !available[item.ID] {
			continue
		}
		seen[item.ID] = true
		vendor := workbuddyVendors[item.ID]
		ctx, out := resolveWorkBuddyLimits(item, vendor)
		reasoning := item.SupportsReasoning || vendor.Reasoning
		efforts := uniqueEfforts(catalogEfforts(item), vendor.Efforts)
		name := item.Name
		if name == "" {
			name = item.ID
		}
		if utf8.RuneCountInString(name) > 256 {
			name = string([]rune(name)[:256])
		}
		if strings.HasSuffix(strings.ToLower(item.ID), "-sg") && !strings.HasSuffix(strings.ToLower(name), "-sg") {
			runes := []rune(name)
			if len(runes) > 252 {
				runes = runes[:252]
			}
			name = string(runes) + " -sg"
		}
		inputs := []string{"text"}
		if item.SupportsImages || vendor.Images {
			inputs = []string{"text", "image"}
		}
		supportsEffort := reasoning
		if vendor.SupportsReasoningEffort != nil && !*vendor.SupportsReasoningEffort && len(catalogEfforts(item)) == 0 {
			supportsEffort = false
		}
		defaultEffort := ""
		if item.Reasoning != nil {
			defaultEffort = item.Reasoning.DefaultEffort
		}
		models = append(models, WorkBuddyModel{
			ID: item.ID, Name: name, Inputs: inputs, Reasoning: reasoning, Efforts: efforts,
			DefaultEffort: defaultEffort, ContextWindow: ctx, MaxTokens: out, SupportsTools: true,
			SupportsReasoningEffort: supportsEffort,
		})
	}
	if len(models) == 0 {
		return nil, errors.New("WorkBuddy returned no supported tool-capable models")
	}
	return models, nil
}

// FallbackWorkBuddyModels is used only until a live catalog is available.
func FallbackWorkBuddyModels() []WorkBuddyModel {
	models, _ := ProjectWorkBuddyModels([]byte(`{"models":[{"id":"default-model","name":"WorkBuddy Default (fallback)","maxInputTokens":32768,"maxOutputTokens":4096}]}`))
	return models
}

var workbuddyCatalogCache struct {
	sync.Mutex
	models []WorkBuddyModel
	live   bool
}

func resetWorkBuddyCatalog() {
	workbuddyCatalogCache.Lock()
	workbuddyCatalogCache.models = nil
	workbuddyCatalogCache.live = false
	workbuddyCatalogCache.Unlock()
}

// ResetWorkBuddyCatalogForTest clears the last-good catalog.
func ResetWorkBuddyCatalogForTest() { resetWorkBuddyCatalog() }

func cachedWorkBuddyModels() ([]WorkBuddyModel, bool) {
	workbuddyCatalogCache.Lock()
	defer workbuddyCatalogCache.Unlock()
	if !workbuddyCatalogCache.live || len(workbuddyCatalogCache.models) == 0 {
		return nil, false
	}
	out := append([]WorkBuddyModel(nil), workbuddyCatalogCache.models...)
	return out, true
}

func storeWorkBuddyModels(models []WorkBuddyModel) {
	workbuddyCatalogCache.Lock()
	workbuddyCatalogCache.models = append([]WorkBuddyModel(nil), models...)
	workbuddyCatalogCache.live = true
	workbuddyCatalogCache.Unlock()
}

// WorkBuddySupportsReasoningEffort reports whether chat may send reasoning_effort.
func WorkBuddySupportsReasoningEffort(modelID string) bool {
	if models, ok := cachedWorkBuddyModels(); ok {
		for _, m := range models {
			if m.ID == modelID {
				return m.SupportsReasoningEffort
			}
		}
	}
	if v, ok := workbuddyVendors[modelID]; ok && v.SupportsReasoningEffort != nil {
		return *v.SupportsReasoningEffort
	}
	return true
}

// DiscoverWorkBuddyModels fetches /v3/config and keeps the last-good catalog
// when refresh fails. Fallback default-model is used only until a live catalog exists.
func DiscoverWorkBuddyModels(ctx context.Context) ([]WorkBuddyModel, string, error) {
	sess, err := WorkBuddyAuthFor(ctx, false)
	if err != nil {
		return nil, "", err
	}
	data, _, err := workbuddyRequest(ctx, http.MethodGet, "/v3/config", &sess, nil, nil, 0)
	if err != nil {
		if models, ok := cachedWorkBuddyModels(); ok {
			return models, "cache", err
		}
		return nil, "", err
	}
	models, perr := ProjectWorkBuddyModels(data)
	if perr != nil {
		if cached, ok := cachedWorkBuddyModels(); ok {
			return cached, "cache", perr
		}
		return nil, "", perr
	}
	storeWorkBuddyModels(models)
	return models, "remote", nil
}

// WorkBuddyDiscoverResult is the picker payload plus catalog source.
type WorkBuddyDiscoverResult struct {
	Models []WorkBuddyModel
	Source string
	Error  error
}

func (r WorkBuddyDiscoverResult) Warning() string {
	if r.Error == nil {
		return ""
	}
	if r.Source == "cache" {
		return fmt.Sprintf("WorkBuddy catalog refresh failed; keeping the last good catalog (%s)", r.Error.Error())
	}
	return r.Error.Error()
}

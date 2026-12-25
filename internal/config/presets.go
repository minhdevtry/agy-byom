package config

// PresetDefinition describes a provider without containing credentials.
type PresetDefinition struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	API               string        `json:"api"`
	AuthType          string        `json:"auth"`
	BaseURL           string        `json:"baseUrl"`
	RequiresAccountID bool          `json:"requiresAccountId,omitempty"`
	DefaultModels     []ModelConfig `json:"defaultModels,omitempty"`
}

func providerPreset(id, name, api, auth, url, model string, reasoning bool, context, maxOut int, inputs ...string) PresetDefinition {
	preset := PresetDefinition{ID: id, Name: name, API: api, AuthType: auth, BaseURL: url}
	if model != "" {
		if len(inputs) == 0 {
			inputs = []string{"text"}
		}
		preset.DefaultModels = []ModelConfig{{ID: model, Enabled: true, Inputs: inputs, Reasoning: reasoning, ContextWindow: context, MaxTokens: maxOut, SupportsTools: true}}
	}
	return preset
}

// ProviderPresets returns fresh definitions so callers cannot mutate shared state.
func ProviderPresets() map[string]PresetDefinition {
	workers := providerPreset("workers-ai", "Cloudflare Workers AI", "openai-compatible", "bearer", "https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/v1", "", false, 0, 0)
	workers.RequiresAccountID = true
	return map[string]PresetDefinition{
		"anthropic":        providerPreset("anthropic", "Anthropic", "anthropic-messages", "apiKey", "https://api.anthropic.com", "claude-sonnet-4-5", true, 200000, 64000, "text", "image"),
		"openai":           providerPreset("openai", "OpenAI", "openai-compatible", "bearer", "https://api.openai.com/v1", "gpt-4.1", false, 1000000, 32768, "text", "image"),
		"openai-responses": providerPreset("openai-responses", "OpenAI Responses", "openai-responses", "bearer", "https://api.openai.com/v1", "gpt-5.4", true, 400000, 128000, "text", "image"),
		"aimlapi":          providerPreset("aimlapi", "AI/ML API", "openai-compatible", "bearer", "https://api.aimlapi.com/v1", "anthropic/claude-sonnet-4.6", true, 200000, 64000, "text", "image"),
		"undersky":         providerPreset("undersky", "UnderSky", "openai-compatible", "bearer", "https://api.undersky.ai/v1", "gemini-4-neon", true, 1048576, 65536, "text", "image"),
		"openrouter":       providerPreset("openrouter", "OpenRouter", "openai-compatible", "bearer", "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4.5", true, 200000, 32768, "text", "image"),
		"deepseek":         providerPreset("deepseek", "DeepSeek", "openai-compatible", "bearer", "https://api.deepseek.com/v1", "deepseek-chat", false, 128000, 8192),
		"groq":             providerPreset("groq", "Groq", "openai-compatible", "bearer", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile", false, 128000, 32768),
		"together":         providerPreset("together", "Together AI", "openai-compatible", "bearer", "https://api.together.xyz/v1", "meta-llama/Llama-3.3-70B-Instruct-Turbo", false, 128000, 16384),
		"fireworks":        providerPreset("fireworks", "Fireworks AI", "openai-compatible", "bearer", "https://api.fireworks.ai/inference/v1", "accounts/fireworks/models/deepseek-v3", false, 128000, 16384),
		"gemini":           providerPreset("gemini-api", "Google AI Studio", "openai-compatible", "bearer", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.8-flash", true, 1000000, 65536, "text", "image"),
		"qwen":             providerPreset("qwen", "Qwen / DashScope", "openai-compatible", "bearer", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", "qwen-max", true, 128000, 32768),
		"dashscope":        providerPreset("dashscope", "DashScope", "openai-compatible", "bearer", "https://dashscope.aliyuncs.com/compatible-mode/v1", "", false, 0, 0),
		"zai":              providerPreset("zai", "Z.ai / GLM", "openai-compatible", "bearer", "https://api.z.ai/api/paas/v4", "glm-5.3", true, 200000, 32768),
		"kimi":             providerPreset("kimi", "Moonshot / Kimi", "openai-compatible", "bearer", "https://api.moonshot.ai/v1", "kimi-k2.5", true, 256000, 32768, "text", "image"),
		"ollama":           providerPreset("ollama", "Ollama (Local)", "openai-compatible", "none", "http://127.0.0.1:11434/v1", "llama3.3", false, 128000, 16384),
		"lmstudio":         providerPreset("lmstudio", "LM Studio (Local)", "openai-compatible", "none", "http://127.0.0.1:1234/v1", "local-model", false, 128000, 16384),
		"vllm":             providerPreset("vllm", "vLLM (Local)", "openai-compatible", "none", "http://127.0.0.1:8000/v1", "local-model", false, 128000, 16384),
		"llamacpp":         providerPreset("llamacpp", "llama.cpp (Local)", "openai-compatible", "none", "http://127.0.0.1:8080/v1", "local-model", false, 128000, 16384),
		"chatgpt":          providerPreset("chatgpt", "ChatGPT Subscription", "openai-responses", "chatgpt-oauth", "https://api.openai.com/v1", "gpt-5.4", true, 400000, 128000, "text", "image"),
		"kiro":             providerPreset("kiro", "Kiro", "kiro", "none", "https://kiro.dev", "auto", true, 200000, 64000, "text", "image"),
		"devin":            devinPreset(),
		"nvidia":           providerPreset("nvidia", "NVIDIA NIM", "openai-compatible", "bearer", "https://integrate.api.nvidia.com/v1", "", false, 0, 0),
		"mistral":          providerPreset("mistral", "Mistral", "openai-compatible", "bearer", "https://api.mistral.ai/v1", "", false, 0, 0),
		"codestral":        providerPreset("codestral", "Codestral", "openai-compatible", "bearer", "https://codestral.mistral.ai/v1", "", false, 0, 0),
		"cerebras":         providerPreset("cerebras", "Cerebras", "openai-compatible", "bearer", "https://api.cerebras.ai/v1", "", false, 0, 0),
		"sambanova":        providerPreset("sambanova", "SambaNova", "openai-compatible", "bearer", "https://api.sambanova.ai/v1", "", false, 0, 0),
		"siliconflow":      providerPreset("siliconflow", "SiliconFlow", "openai-compatible", "bearer", "https://api.siliconflow.cn/v1", "", false, 0, 0),
		"novita":           providerPreset("novita", "Novita AI", "openai-compatible", "bearer", "https://api.novita.ai/openai", "", false, 0, 0),
		"huggingface":      providerPreset("huggingface", "Hugging Face", "openai-compatible", "bearer", "https://router.huggingface.co/v1", "", false, 0, 0),
		"xai":              providerPreset("xai", "xAI", "openai-compatible", "bearer", "https://api.x.ai/v1", "", false, 0, 0),
		"minimax":          providerPreset("minimax", "MiniMax", "anthropic-messages", "apiKey", "https://api.minimax.io/anthropic", "", false, 0, 0),
		"opencode":         providerPreset("opencode", "OpenCode Zen", "openai-compatible", "bearer", "https://opencode.ai/zen/v1", "", false, 0, 0),
		"opencode-go":      providerPreset("opencode-go", "OpenCode Go", "openai-compatible", "bearer", "https://opencode.ai/zen/go/v1", "", false, 0, 0),
		"workers-ai":       workers,
	}
}

type LocalRuntime struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	BaseURL string `json:"baseUrl"`
	API     string `json:"api"`
}

// DefaultLocalRuntimes returns the loopback endpoints supported by detection.
func DefaultLocalRuntimes() []LocalRuntime {
	return []LocalRuntime{
		{ID: "ollama", Name: "Ollama (Local)", BaseURL: "http://127.0.0.1:11434/v1", API: "openai-compatible"},
		{ID: "lmstudio", Name: "LM Studio (Local)", BaseURL: "http://127.0.0.1:1234/v1", API: "openai-compatible"},
		{ID: "vllm", Name: "vLLM (Local)", BaseURL: "http://127.0.0.1:8000/v1", API: "openai-compatible"},
		{ID: "llamacpp", Name: "llama.cpp (Local)", BaseURL: "http://127.0.0.1:8080/v1", API: "openai-compatible"},
		{ID: "tabbyapi", Name: "TabbyAPI / KoboldCPP (Local)", BaseURL: "http://127.0.0.1:5000/v1", API: "openai-compatible"},
		{ID: "textgen-webui", Name: "text-generation-webui (Local)", BaseURL: "http://127.0.0.1:5001/v1", API: "openai-compatible"},
		{ID: "localai", Name: "LocalAI (Local)", BaseURL: "http://127.0.0.1:8081/v1", API: "openai-compatible"},
		{ID: "litellm", Name: "LiteLLM (Local)", BaseURL: "http://127.0.0.1:4000/v1", API: "openai-compatible"},
		{ID: "gpt4all", Name: "GPT4All (Local)", BaseURL: "http://127.0.0.1:2242/v1", API: "openai-compatible"},
	}
}

// devinPreset describes the Cognition Devin (SWE) provider. There is no public
// model listing endpoint on the inference path, so the catalog mirrors what
// the first-party clients expose: SWE-2.1 as one effort-scalable entry (the
// Antigravity thinking slider selects low..max), the lightning speed variant,
// and the legacy swe-2-medium. IDs are the upstream chat_model_uid values;
// the dialect rewrites the bare swe-2-1 uid by reasoning effort.
func devinPreset() PresetDefinition {
	thinking := ThinkingConfig{Mode: "anthropic-adaptive", Efforts: []string{"low", "medium", "high", "xhigh", "max"}, DefaultLevel: "high"}
	mk := func(id, alias, name string, efforts bool) ModelConfig {
		m := ModelConfig{
			ID:            id,
			Alias:         alias,
			Name:          name,
			Enabled:       true,
			Inputs:        []string{"text", "image"},
			Reasoning:     true,
			Thinking:      thinking,
			ContextWindow: 262144,
			MaxTokens:     65536,
			DefaultMaxOut: 16384,
			SupportsTools: true,
		}
		if !efforts {
			m.Thinking = ThinkingConfig{Mode: "anthropic-adaptive", Efforts: []string{"low", "medium", "high"}, DefaultLevel: "high"}
		}
		return m
	}
	return PresetDefinition{
		ID:       "devin",
		Name:     "Devin (Cognition SWE)",
		API:      "devin",
		AuthType: "none",
		BaseURL:  "https://devin.ai",
		DefaultModels: []ModelConfig{
			mk("swe-2-1", "swe-2.1", "SWE 2.1", true),
			mk("swe-2-1-lightning", "swe-2.1-lightning", "SWE 2.1 Lightning", false),
			mk("swe-2-medium", "swe-2-medium", "SWE 2 Medium", false),
		},
	}
}

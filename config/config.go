package config

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AccountConfig represents one Groq account API token.
type AccountConfig struct {
	Label  string
	APIKey string
}

// Config holds all server, auth, Groq, and agent runtime settings.
type Config struct {
	Port          string
	PublicBaseURL string
	AppAuthToken  string

	GroqBaseURL    string
	GroqAccounts   []AccountConfig
	PlannerModels  []string
	FastModels     []string
	HTTPTimeout    time.Duration
	MaxRateWait    time.Duration
	MaxIterations  int
	ToolTimeout    time.Duration
	SSEKeepAlive   time.Duration
	CompressChars  int
	MaxBodyBytes   int64
}

// Load reads and validates all configuration from environment variables.
func Load() (*Config, error) {
	port := envOrDefault("PORT", "8080")
	publicURL := strings.TrimRight(envOrDefault("PUBLIC_BASE_URL", "https://docdev.dekhohatke.store"), "/")

	authToken := strings.TrimSpace(os.Getenv("APP_AUTH_TOKEN"))
	if authToken == "" {
		return nil, fmt.Errorf("APP_AUTH_TOKEN environment variable is required")
	}

	accounts := loadGroqAccounts()
	if len(accounts) == 0 {
		return nil, fmt.Errorf("at least one Groq API token is required via GROQ_API_KEYS, GROQ_API_KEY, or GROQ_API_KEY_1..N")
	}

	plannerModels := envCSV("GROQ_PLANNER_MODELS", []string{
		"openai/gpt-oss-120b",
		"qwen/qwen3.8-27b",
		"llama-3.3-70b-versatile",
		"openai/gpt-oss-20b",
	})

	fastModels := envCSV("GROQ_FAST_MODELS", []string{
		"openai/gpt-oss-20b",
		"llama-3.1-8b-instant",
		"qwen/qwen3.8-27b",
	})

	cfg := &Config{
		Port:          port,
		PublicBaseURL: publicURL,
		AppAuthToken:  authToken,
		GroqBaseURL:   strings.TrimRight(envOrDefault("GROQ_BASE_URL", "https://api.groq.com/openai/v1"), "/"),
		GroqAccounts:  accounts,
		PlannerModels: plannerModels,
		FastModels:    fastModels,
		HTTPTimeout:   time.Duration(envInt("GROQ_HTTP_TIMEOUT_SEC", 90)) * time.Second,
		MaxRateWait:   time.Duration(envInt("GROQ_MAX_RATE_WAIT_SEC", 35)) * time.Second,
		MaxIterations: envInt("AGENT_MAX_ITERATIONS", 14),
		ToolTimeout:   time.Duration(envInt("TOOL_TIMEOUT_SEC", 180)) * time.Second,
		SSEKeepAlive:  time.Duration(envInt("SSE_KEEPALIVE_SEC", 25)) * time.Second,
		CompressChars: envInt("COMPRESS_THRESHOLD_CHARS", 4200),
		MaxBodyBytes:  int64(envInt("MAX_BODY_MB", 12)) * 1024 * 1024,
	}

	return cfg, nil
}

// loadGroqAccounts gathers tokens in deterministic order without duplicates.
// Supported formats:
//   - GROQ_API_KEYS="acc1:gsk_xxx,acc2:gsk_yyy" or "gsk_xxx,gsk_yyy"
//   - GROQ_API_KEY_1="gsk_xxx", GROQ_API_KEY_2="gsk_yyy", ...
//   - GROQ_API_KEY="gsk_xxx"
func loadGroqAccounts() []AccountConfig {
	seen := make(map[string]struct{})
	var out []AccountConfig

	add := func(label, raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		key := raw
		lbl := strings.TrimSpace(label)

		// Allow optional "account_name:gsk_..." syntax
		if idx := strings.Index(raw, ":"); idx > 0 {
			left := strings.TrimSpace(raw[:idx])
			right := strings.TrimSpace(raw[idx+1:])
			if right != "" && !strings.HasPrefix(left, "gsk_") {
				lbl = left
				key = right
			}
		}

		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}

		if lbl == "" {
			lbl = fmt.Sprintf("account-%d", len(out)+1)
		}
		out = append(out, AccountConfig{
			Label:  lbl,
			APIKey: key,
		})
	}

	// 1. Multi-key list (comma, semicolon, or newline separated)
	if multi := os.Getenv("GROQ_API_KEYS"); strings.TrimSpace(multi) != "" {
		replacer := strings.NewReplacer("\r\n", ",", "\n", ",", ";", ",")
		for _, part := range strings.Split(replacer.Replace(multi), ",") {
			add("", part)
		}
	}

	// 2. Numbered env vars: GROQ_API_KEY_1 .. GROQ_API_KEY_N (sorted numerically)
	type numberedKey struct {
		num int
		val string
	}
	var numbered []numberedKey
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		if strings.HasPrefix(k, "GROQ_API_KEY_") {
			suffix := strings.TrimPrefix(k, "GROQ_API_KEY_")
			if n, err := strconv.Atoi(suffix); err == nil && n > 0 {
				numbered = append(numbered, numberedKey{num: n, val: v})
			}
		}
	}
	sort.Slice(numbered, func(i, j int) bool { return numbered[i].num < numbered[j].num })
	for _, nk := range numbered {
		add(fmt.Sprintf("account-%d", nk.num), nk.val)
	}

	// 3. Single fallback key
	if single := os.Getenv("GROQ_API_KEY"); strings.TrimSpace(single) != "" {
		add("account-primary", single)
	}

	return out
}

// MaskSecret returns a safe preview of a token for logs and status APIs.
func MaskSecret(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "****"
	}
	return s[:6] + "..." + s[len(s)-4:]
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func envCSV(key string, fallback []string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		cp := make([]string, len(fallback))
		copy(cp, fallback)
		return cp
	}
	var out []string
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}
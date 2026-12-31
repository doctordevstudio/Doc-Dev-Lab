package groq

import (
	"encoding/json"
	"fmt"
	"time"
)

// ChatRequest is the request payload for POST /chat/completions.
type ChatRequest struct {
	Model               string          `json:"model"`
	Messages            []Message       `json:"messages"`
	Tools               []Tool          `json:"tools,omitempty"`
	ToolChoice          any             `json:"tool_choice,omitempty"`
	ParallelToolCalls   *bool           `json:"parallel_tool_calls,omitempty"`
	Temperature         *float64        `json:"temperature,omitempty"`
	MaxCompletionTokens int             `json:"max_completion_tokens,omitempty"`
	ReasoningEffort     string          `json:"reasoning_effort,omitempty"`
	ResponseFormat      *ResponseFormat `json:"response_format,omitempty"`
}

// ResponseFormat optionally enforces JSON output.
type ResponseFormat struct {
	Type string `json:"type"` // "json_object" or "text"
}

// Message represents a system, user, assistant, or tool message.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content,omitempty"`
	Reasoning  string     `json:"reasoning,omitempty"`
	Name       string     `json:"name,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// Tool describes a local or remote function exposed to Groq.
type Tool struct {
	Type     string       `json:"type"` // always "function"
	Function ToolFunction `json:"function"`
}

// ToolFunction holds the JSON Schema definition of a tool.
type ToolFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// ToolCall is a single function invocation requested by the model.
type ToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ToolCallFunction `json:"function"`
}

// ToolCallFunction carries the function name and raw JSON arguments string.
type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ParseArguments unmarshals raw JSON arguments into a generic map safely.
func (f ToolCallFunction) ParseArguments() (map[string]any, error) {
	out := make(map[string]any)
	if f.Arguments == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(f.Arguments), &out); err != nil {
		return nil, fmt.Errorf("invalid tool arguments JSON for %s: %w", f.Name, err)
	}
	return out, nil
}

// ChatResponse is the response payload from POST /chat/completions.
type ChatResponse struct {
	ID      string   `json:"id"`
	Object  string   `json:"object"`
	Created int64    `json:"created"`
	Model   string   `json:"model"`
	Choices []Choice `json:"choices"`
	Usage   Usage    `json:"usage"`
}

// Choice represents a single completion candidate.
type Choice struct {
	Index        int     `json:"index"`
	Message      Message `json:"message"`
	FinishReason string  `json:"finish_reason"`
}

// Usage tracks token consumption including Groq prompt-cache hits.
type Usage struct {
	PromptTokens        int                  `json:"prompt_tokens"`
	CompletionTokens    int                  `json:"completion_tokens"`
	TotalTokens         int                  `json:"total_tokens"`
	PromptTokensDetails *PromptTokensDetails `json:"prompt_tokens_details,omitempty"`
}

// PromptTokensDetails reports cached tokens (which do not count against TPM).
type PromptTokensDetails struct {
	CachedTokens int `json:"cached_tokens"`
}

// APIErrorEnvelope parses Groq error JSON payloads.
type APIErrorEnvelope struct {
	Error APIErrorDetail `json:"error"`
}

// APIErrorDetail captures Groq error metadata including failed_generation.
type APIErrorDetail struct {
	Message          string `json:"message"`
	Type             string `json:"type"`
	Code             string `json:"code"`
	FailedGeneration string `json:"failed_generation,omitempty"`
}

// RateLimitHeaders captures Groq's x-ratelimit-* and Retry-After response headers.
type RateLimitHeaders struct {
	LimitRequests     int           `json:"limit_requests"`
	RemainingRequests int           `json:"remaining_requests"`
	ResetRequests     time.Duration `json:"reset_requests"`
	LimitTokens       int           `json:"limit_tokens"`
	RemainingTokens   int           `json:"remaining_tokens"`
	ResetTokens       time.Duration `json:"reset_tokens"`
	RetryAfter        time.Duration `json:"retry_after"`
	HasHeaders        bool          `json:"has_headers"`
}

// CallResult bundles the model response with routing and token-pool metadata.
type CallResult struct {
	Response     *ChatResponse    `json:"response"`
	AccountLabel string           `json:"account_label"`
	ModelUsed    string           `json:"model_used"`
	RateLimits   RateLimitHeaders `json:"rate_limits"`
	Attempts     int              `json:"attempts"`
	LatencyMS    int64            `json:"latency_ms"`
}
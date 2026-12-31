package groq

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"docdev-apklab-backend/config"
)

// CallOptions tunes a single Groq completion call.
type CallOptions struct {
	Models              []string
	Temperature         float64
	MaxCompletionTokens int
	ReasoningEffort     string // "", "low", "medium", "high" (applied to gpt-oss models)
	ToolChoice          any
	JSONMode            bool
	OnAccountSwitch     func(fromLabel, toLabel, reason string)
}

// Client communicates directly with Groq's OpenAI-compatible HTTP API.
type Client struct {
	cfg        *config.Config
	pool       *KeyPool
	httpClient *http.Client
}

// NewClient initializes a zero-dependency Groq API client backed by a sticky KeyPool.
func NewClient(cfg *config.Config) *Client {
	transport := &http.Transport{
		MaxIdleConns:        20,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{
		cfg:  cfg,
		pool: NewKeyPool(cfg.GroqAccounts),
		httpClient: &http.Client{
			Timeout:   cfg.HTTPTimeout,
			Transport: transport,
		},
	}
}

// Pool exposes the sticky multi-account KeyPool for status reporting and admin control.
func (c *Client) Pool() *KeyPool {
	return c.pool
}

// CompletePlanner calls the planner model chain. When tools is nil, uses compact JSON-routed mode.
func (c *Client) CompletePlanner(ctx context.Context, messages []Message, tools []Tool, onSwitch func(from, to, reason string)) (*CallResult, error) {
	opts := CallOptions{
		Models:              c.cfg.PlannerModels,
		Temperature:         0.1,
		MaxCompletionTokens: 1400,
		ReasoningEffort:     "low",
		JSONMode:            len(tools) == 0,
		OnAccountSwitch:     onSwitch,
	}
	if len(tools) > 0 {
		opts.ToolChoice = "auto"
	}
	return c.Complete(ctx, messages, tools, opts)
}

// CompleteFast calls the ultra-fast model chain for log distillation and triage.
func (c *Client) CompleteFast(ctx context.Context, messages []Message, jsonMode bool) (*CallResult, error) {
	return c.Complete(ctx, messages, nil, CallOptions{
		Models:              c.cfg.FastModels,
		Temperature:         0.1,
		MaxCompletionTokens: 900,
		ReasoningEffort:     "low",
		JSONMode:            jsonMode,
	})
}

// Complete executes a chat completion across configured accounts (sticky) and fallback models.
func (c *Client) Complete(ctx context.Context, messages []Message, tools []Tool, opts CallOptions) (*CallResult, error) {
	models := opts.Models
	if len(models) == 0 {
		models = c.cfg.PlannerModels
	}

	var lastErr error
	totalAttempts := 0
	waitedForCooldown := false

	for modelIdx, model := range models {
		triedAccounts := make(map[int]bool)
		toolRetryCount := 0
		transient5xx := 0

		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			lease, waitDur, err := c.pool.Acquire(triedAccounts)
			if err != nil {
				// All untried accounts are cooling down.
				// If we haven't waited yet and the earliest cooldown is short, wait once and retry.
				if !waitedForCooldown && waitDur > 0 && waitDur <= c.cfg.MaxRateWait {
					waitedForCooldown = true
					log.Printf("[groq] all accounts cooling down; waiting %s for earliest recovery", waitDur.Round(time.Second))
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(waitDur + 500*time.Millisecond):
					}
					triedAccounts = make(map[int]bool)
					continue
				}
				lastErr = fmt.Errorf("model %s exhausted available accounts: %w", model, err)
				break // move to next fallback model
			}

			totalAttempts++
			start := time.Now()
			reqPayload := buildChatRequest(model, messages, tools, opts)

			resp, rl, statusCode, apiErr, netErr := c.doSingleRequest(ctx, lease.APIKey, reqPayload)
			latency := time.Since(start).Milliseconds()

			// 1. Network / transport error
			if netErr != nil {
				lastErr = netErr
				transient5xx++
				if transient5xx <= 2 {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(time.Duration(transient5xx) * 2 * time.Second):
					}
					continue
				}
				triedAccounts[lease.Index] = true
				continue
			}

			// 2. Success (200 OK)
			if statusCode >= 200 && statusCode < 300 && resp != nil && len(resp.Choices) > 0 {
				switched, nextLabel := c.pool.RecordSuccess(lease.Index, resp.Usage, rl)
				if switched && opts.OnAccountSwitch != nil {
					opts.OnAccountSwitch(lease.Label, nextLabel, "proactive quota threshold reached")
				}
				return &CallResult{
					Response:     resp,
					AccountLabel: lease.Label,
					ModelUsed:    model,
					RateLimits:   rl,
					Attempts:     totalAttempts,
					LatencyMS:    latency,
				}, nil
			}

			errMsg := formatAPIError(statusCode, apiErr)
			lastErr = errors.New(errMsg)

			// 3. Rate Limited (429) -> cooldown this account & immediately switch to next account
			if statusCode == http.StatusTooManyRequests {
				cd := determineCooldown(rl, apiErr)
				switched, nextLabel := c.pool.RecordRateLimit(lease.Index, cd, errMsg, rl)
				log.Printf("[groq] 429 on %s (model=%s, cooldown=%s): %s", lease.Label, model, cd.Round(time.Second), errMsg)
				if switched {
					log.Printf("[groq] switched sticky account %s -> %s", lease.Label, nextLabel)
					if opts.OnAccountSwitch != nil {
						opts.OnAccountSwitch(lease.Label, nextLabel, errMsg)
					}
				}
				triedAccounts[lease.Index] = true
				continue
			}

			// 4. Auth / Billing / Spend Limit (401, 402, 403) -> disable/long-cool & immediately switch account
			if statusCode == http.StatusUnauthorized || statusCode == http.StatusPaymentRequired || statusCode == http.StatusForbidden {
				permanent := statusCode == http.StatusUnauthorized
				switched, nextLabel := c.pool.RecordAuthOrBillingFailure(lease.Index, permanent, errMsg)
				log.Printf("[groq] HTTP %d on %s (permanent=%v): %s", statusCode, lease.Label, permanent, errMsg)
				if switched {
					log.Printf("[groq] switched sticky account %s -> %s", lease.Label, nextLabel)
					if opts.OnAccountSwitch != nil {
						opts.OnAccountSwitch(lease.Label, nextLabel, errMsg)
					}
				}
				triedAccounts[lease.Index] = true
				continue
			}

			// 5. Groq transient tool_use_failed / json_validate_failed (HTTP 400) -> retry once, then fallback model
			if statusCode == http.StatusBadRequest && apiErr != nil &&
				(apiErr.Code == "tool_use_failed" || apiErr.Code == "json_validate_failed") {
				toolRetryCount++
				log.Printf("[groq] %s on %s (retry %d): %s", apiErr.Code, model, toolRetryCount, apiErr.Message)
				if toolRetryCount == 1 {
					opts.Temperature = 0.0
					if apiErr.Code == "json_validate_failed" {
						opts.JSONMode = false
					}
					continue
				}
				break // move to next fallback model
			}

			// 6. Request too large (413) or model unavailable/decommissioned (404/400) -> try next model
			if statusCode == http.StatusRequestEntityTooLarge || statusCode == http.StatusNotFound || isModelUnavailable(apiErr) {
				log.Printf("[groq] model %s unavailable/rejected (%d): %s", model, statusCode, errMsg)
				break // move to next model
			}

			// 7. Server-side 5xx -> short backoff, then try next account or model
			if statusCode >= 500 {
				transient5xx++
				if transient5xx <= 2 {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(time.Duration(transient5xx) * 2 * time.Second):
					}
					continue
				}
				if modelIdx < len(models)-1 {
					break
				}
				return nil, lastErr
			}

			// 8. Other 4xx (invalid schema/payload) -> fail fast
			return nil, lastErr
		}
	}

	if lastErr == nil {
		lastErr = ErrNoHealthyAccount
	}
	return nil, fmt.Errorf("groq completion failed after %d attempts: %w", totalAttempts, lastErr)
}

func (c *Client) doSingleRequest(ctx context.Context, apiKey string, payload ChatRequest) (*ChatResponse, RateLimitHeaders, int, *APIErrorDetail, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, RateLimitHeaders{}, 0, nil, fmt.Errorf("marshal groq request: %w", err)
	}

	endpoint := c.cfg.GroqBaseURL + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, RateLimitHeaders{}, 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, RateLimitHeaders{}, 0, nil, err
	}
	defer resp.Body.Close()

	rl := ParseRateLimitHeaders(resp.Header)
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, rl, resp.StatusCode, nil, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var parsed ChatResponse
		if err := json.Unmarshal(rawBody, &parsed); err != nil {
			return nil, rl, resp.StatusCode, nil, fmt.Errorf("decode groq response: %w", err)
		}
		return &parsed, rl, resp.StatusCode, nil, nil
	}

	var errEnv APIErrorEnvelope
	if err := json.Unmarshal(rawBody, &errEnv); err == nil && errEnv.Error.Message != "" {
		return nil, rl, resp.StatusCode, &errEnv.Error, nil
	}
	return nil, rl, resp.StatusCode, &APIErrorDetail{
		Message: strings.TrimSpace(string(rawBody)),
	}, nil
}

func buildChatRequest(model string, messages []Message, tools []Tool, opts CallOptions) ChatRequest {
	temp := opts.Temperature
	req := ChatRequest{
		Model:               model,
		Messages:            messages,
		Temperature:         &temp,
		MaxCompletionTokens: opts.MaxCompletionTokens,
	}

	if len(tools) > 0 {
		req.Tools = tools
		if opts.ToolChoice != nil {
			req.ToolChoice = opts.ToolChoice
		} else {
			req.ToolChoice = "auto"
		}
		// openai/gpt-oss models support single tool calling (parallel_tool_calls = false)
		if strings.HasPrefix(model, "openai/gpt-oss") {
			f := false
			req.ParallelToolCalls = &f
		}
	}

	// reasoning_effort is supported on openai/gpt-oss-* models
	if opts.ReasoningEffort != "" && strings.HasPrefix(model, "openai/gpt-oss") {
		req.ReasoningEffort = opts.ReasoningEffort
	}

	if opts.JSONMode {
		req.ResponseFormat = &ResponseFormat{Type: "json_object"}
	}

	return req
}

func determineCooldown(rl RateLimitHeaders, apiErr *APIErrorDetail) time.Duration {
	msg := ""
	if apiErr != nil {
		msg = strings.ToLower(apiErr.Message)
	}

	// Check if this is a daily (TPD / RPD) or spend-limit exhaustion
	if strings.Contains(msg, "tokens per day") || strings.Contains(msg, "requests per day") || strings.Contains(msg, "spend limit") {
		if rl.ResetRequests > 0 {
			return rl.ResetRequests
		}
		if rl.RetryAfter > 0 {
			return rl.RetryAfter
		}
		return 30 * time.Minute
	}

	if rl.RetryAfter > 0 {
		return rl.RetryAfter + time.Second
	}
	if rl.ResetTokens > 0 {
		return rl.ResetTokens + time.Second
	}
	if rl.ResetRequests > 0 && rl.ResetRequests < 5*time.Minute {
		return rl.ResetRequests + time.Second
	}
	return 65 * time.Second
}

func isModelUnavailable(apiErr *APIErrorDetail) bool {
	if apiErr == nil {
		return false
	}
	code := strings.ToLower(apiErr.Code)
	msg := strings.ToLower(apiErr.Message)
	return code == "model_not_found" ||
		code == "model_decommissioned" ||
		strings.Contains(msg, "decommissioned") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "not supported")
}

func formatAPIError(status int, apiErr *APIErrorDetail) string {
	if apiErr == nil {
		return fmt.Sprintf("groq HTTP %d", status)
	}
	if apiErr.Code != "" {
		return fmt.Sprintf("groq HTTP %d [%s]: %s", status, apiErr.Code, apiErr.Message)
	}
	return fmt.Sprintf("groq HTTP %d: %s", status, apiErr.Message)
}

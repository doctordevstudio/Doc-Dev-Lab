package groq

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"docdev-apklab-backend/config"
)

// ErrNoHealthyAccount is returned when all configured Groq accounts are currently cooling down or disabled.
var ErrNoHealthyAccount = errors.New("all groq accounts are currently rate-limited or unavailable")

// Lease represents an acquired Groq account for a single request.
type Lease struct {
	Index  int
	Label  string
	APIKey string
}

// AccountSnapshot is the JSON-safe status view of one Groq account.
type AccountSnapshot struct {
	Index             int       `json:"index"`
	Label             string    `json:"label"`
	KeyPreview        string    `json:"key_preview"`
	Active            bool      `json:"active"`
	Healthy           bool      `json:"healthy"`
	Disabled          bool      `json:"disabled"`
	RequestsOK        int64     `json:"requests_ok"`
	RateLimitHits     int64     `json:"rate_limit_hits"`
	TokensUsed        int64     `json:"tokens_used"`
	RemainingRequests int       `json:"remaining_requests"`
	LimitRequests     int       `json:"limit_requests"`
	RemainingTokens   int       `json:"remaining_tokens"`
	LimitTokens       int       `json:"limit_tokens"`
	CooldownRemaining string    `json:"cooldown_remaining,omitempty"`
	CooldownUntil     time.Time `json:"cooldown_until,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	LastUsedAt        time.Time `json:"last_used_at,omitempty"`
}

type accountState struct {
	label             string
	apiKey            string
	disabled          bool
	cooldownUntil     time.Time
	requestsOK        int64
	rateLimitHits     int64
	tokensUsed        int64
	remainingRequests int
	limitRequests     int
	remainingTokens   int
	limitTokens       int
	lastError         string
	lastUsedAt        time.Time
}

// KeyPool manages multiple Groq accounts in sticky failover order.
// It stays on the active account until rate-limited or exhausted, then switches automatically.
type KeyPool struct {
	mu           sync.Mutex
	accounts     []*accountState
	activeIdx    int
	switchEvents int64
}

// NewKeyPool builds a sticky account pool from loaded AccountConfig entries.
func NewKeyPool(cfgs []config.AccountConfig) *KeyPool {
	accs := make([]*accountState, 0, len(cfgs))
	for _, c := range cfgs {
		accs = append(accs, &accountState{
			label:             c.Label,
			apiKey:            c.APIKey,
			remainingRequests: -1,
			remainingTokens:   -1,
		})
	}
	return &KeyPool{
		accounts:  accs,
		activeIdx: 0,
	}
}

// Acquire returns the current sticky account if available, otherwise switches to the next healthy account.
// exclude may contain account indices already tried in the current call attempt.
func (p *KeyPool) Acquire(exclude map[int]bool) (Lease, time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	n := len(p.accounts)
	if n == 0 {
		return Lease{}, 0, ErrNoHealthyAccount
	}

	// Start from activeIdx (sticky) and scan circularly only if activeIdx is unavailable.
	for offset := 0; offset < n; offset++ {
		idx := (p.activeIdx + offset) % n
		if exclude != nil && exclude[idx] {
			continue
		}
		acc := p.accounts[idx]
		if acc.disabled {
			continue
		}
		if now.Before(acc.cooldownUntil) {
			continue
		}

		// Promote this account as the new sticky active account if we moved.
		if idx != p.activeIdx {
			p.activeIdx = idx
			p.switchEvents++
		}
		acc.lastUsedAt = now
		return Lease{
			Index:  idx,
			Label:  acc.label,
			APIKey: acc.apiKey,
		}, 0, nil
	}

	// No healthy account right now — compute earliest recovery wait time.
	var earliest time.Duration = -1
	for idx, acc := range p.accounts {
		if acc.disabled || (exclude != nil && exclude[idx]) {
			continue
		}
		if now.Before(acc.cooldownUntil) {
			wait := acc.cooldownUntil.Sub(now)
			if earliest < 0 || wait < earliest {
				earliest = wait
			}
		}
	}

	if earliest < 0 {
		return Lease{}, 0, ErrNoHealthyAccount
	}
	return Lease{}, earliest, ErrNoHealthyAccount
}

// RecordSuccess updates usage and header telemetry. If Groq reports 0 remaining RPD/TPM,
// it proactively cools down this account and switches activeIdx to the next healthy account.
func (p *KeyPool) RecordSuccess(idx int, usage Usage, rl RateLimitHeaders) (switched bool, nextLabel string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if idx < 0 || idx >= len(p.accounts) {
		return false, ""
	}
	acc := p.accounts[idx]
	acc.requestsOK++
	acc.tokensUsed += int64(usage.TotalTokens)
	acc.lastError = ""
	acc.lastUsedAt = time.Now()

	if rl.HasHeaders {
		if rl.LimitRequests > 0 {
			acc.limitRequests = rl.LimitRequests
			acc.remainingRequests = rl.RemainingRequests
		}
		if rl.LimitTokens > 0 {
			acc.limitTokens = rl.LimitTokens
			acc.remainingTokens = rl.RemainingTokens
		}

		// Proactive switch if daily requests are depleted (0 remaining)
		if rl.LimitRequests > 0 && rl.RemainingRequests == 0 {
			cd := rl.ResetRequests
			if cd <= 0 {
				cd = 15 * time.Minute
			}
			acc.cooldownUntil = time.Now().Add(cd)
			acc.lastError = fmt.Sprintf("daily request quota reached (reset in %s)", cd.Round(time.Second))
			return p.advanceActiveLocked(idx)
		}

		// Proactive switch if TPM bucket is nearly empty (< 800 tokens left) and another account is healthy
		if rl.LimitTokens > 0 && rl.RemainingTokens >= 0 && rl.RemainingTokens < 800 && p.hasOtherHealthyLocked(idx) {
			cd := rl.ResetTokens
			if cd <= 0 {
				cd = 15 * time.Second
			}
			acc.cooldownUntil = time.Now().Add(cd)
			acc.lastError = fmt.Sprintf("low TPM remaining (%d); cooling %s", rl.RemainingTokens, cd.Round(time.Second))
			return p.advanceActiveLocked(idx)
		}
	}

	return false, ""
}

// RecordRateLimit puts an account on cooldown and immediately switches activeIdx to the next account.
func (p *KeyPool) RecordRateLimit(idx int, cooldown time.Duration, reason string, rl RateLimitHeaders) (switched bool, nextLabel string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if idx < 0 || idx >= len(p.accounts) {
		return false, ""
	}
	if cooldown < 5*time.Second {
		cooldown = 5 * time.Second
	}

	acc := p.accounts[idx]
	acc.rateLimitHits++
	acc.cooldownUntil = time.Now().Add(cooldown)
	acc.lastError = truncateErr(reason)

	if rl.HasHeaders {
		if rl.LimitRequests > 0 {
			acc.limitRequests = rl.LimitRequests
			acc.remainingRequests = rl.RemainingRequests
		}
		if rl.LimitTokens > 0 {
			acc.limitTokens = rl.LimitTokens
			acc.remainingTokens = rl.RemainingTokens
		}
	}

	return p.advanceActiveLocked(idx)
}

// RecordAuthOrBillingFailure disables (or long-cools) a broken/exhausted account and switches immediately.
func (p *KeyPool) RecordAuthOrBillingFailure(idx int, permanent bool, reason string) (switched bool, nextLabel string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if idx < 0 || idx >= len(p.accounts) {
		return false, ""
	}
	acc := p.accounts[idx]
	acc.lastError = truncateErr(reason)
	if permanent {
		acc.disabled = true
	} else {
		acc.cooldownUntil = time.Now().Add(30 * time.Minute)
	}
	return p.advanceActiveLocked(idx)
}

// ResetCooldowns clears temporary cooldowns on all non-disabled accounts (useful via admin API).
func (p *KeyPool) ResetCooldowns() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, acc := range p.accounts {
		if !acc.disabled {
			acc.cooldownUntil = time.Time{}
			acc.lastError = ""
		}
	}
}

// TotalCount returns total configured accounts.
func (p *KeyPool) TotalCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.accounts)
}

// Snapshot returns current health and quota status of all accounts (with masked keys).
func (p *KeyPool) Snapshot() (activeLabel string, switches int64, items []AccountSnapshot) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	items = make([]AccountSnapshot, 0, len(p.accounts))
	for i, acc := range p.accounts {
		cooling := now.Before(acc.cooldownUntil)
		healthy := !acc.disabled && !cooling
		snap := AccountSnapshot{
			Index:             i,
			Label:             acc.label,
			KeyPreview:        config.MaskSecret(acc.apiKey),
			Active:            i == p.activeIdx,
			Healthy:           healthy,
			Disabled:          acc.disabled,
			RequestsOK:        acc.requestsOK,
			RateLimitHits:     acc.rateLimitHits,
			TokensUsed:        acc.tokensUsed,
			RemainingRequests: acc.remainingRequests,
			LimitRequests:     acc.limitRequests,
			RemainingTokens:   acc.remainingTokens,
			LimitTokens:       acc.limitTokens,
			LastError:         acc.lastError,
			LastUsedAt:        acc.lastUsedAt,
		}
		if cooling {
			snap.CooldownUntil = acc.cooldownUntil
			snap.CooldownRemaining = acc.cooldownUntil.Sub(now).Round(time.Second).String()
		}
		if i == p.activeIdx {
			activeLabel = acc.label
		}
		items = append(items, snap)
	}
	return activeLabel, p.switchEvents, items
}

func (p *KeyPool) hasOtherHealthyLocked(excludeIdx int) bool {
	now := time.Now()
	for i, acc := range p.accounts {
		if i == excludeIdx || acc.disabled {
			continue
		}
		if !now.Before(acc.cooldownUntil) {
			return true
		}
	}
	return false
}

func (p *KeyPool) advanceActiveLocked(fromIdx int) (bool, string) {
	n := len(p.accounts)
	if n <= 1 {
		return false, ""
	}
	now := time.Now()
	for offset := 1; offset < n; offset++ {
		next := (fromIdx + offset) % n
		acc := p.accounts[next]
		if !acc.disabled && !now.Before(acc.cooldownUntil) {
			p.activeIdx = next
			p.switchEvents++
			return true, acc.label
		}
	}
	// If all others are also cooling down, still move pointer to next non-disabled account.
	for offset := 1; offset < n; offset++ {
		next := (fromIdx + offset) % n
		if !p.accounts[next].disabled {
			p.activeIdx = next
			p.switchEvents++
			return true, p.accounts[next].label
		}
	}
	return false, ""
}

// ParseRateLimitHeaders extracts Groq's x-ratelimit-* and retry-after HTTP headers.
func ParseRateLimitHeaders(h http.Header) RateLimitHeaders {
	rl := RateLimitHeaders{
		RemainingRequests: -1,
		RemainingTokens:   -1,
	}

	if v := h.Get("x-ratelimit-limit-requests"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			rl.LimitRequests = n
			rl.HasHeaders = true
		}
	}
	if v := h.Get("x-ratelimit-remaining-requests"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			rl.RemainingRequests = n
			rl.HasHeaders = true
		}
	}
	if v := h.Get("x-ratelimit-reset-requests"); v != "" {
		if d, err := parseGroqDuration(v); err == nil {
			rl.ResetRequests = d
			rl.HasHeaders = true
		}
	}
	if v := h.Get("x-ratelimit-limit-tokens"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			rl.LimitTokens = n
			rl.HasHeaders = true
		}
	}
	if v := h.Get("x-ratelimit-remaining-tokens"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			rl.RemainingTokens = n
			rl.HasHeaders = true
		}
	}
	if v := h.Get("x-ratelimit-reset-tokens"); v != "" {
		if d, err := parseGroqDuration(v); err == nil {
			rl.ResetTokens = d
			rl.HasHeaders = true
		}
	}
	if v := h.Get("retry-after"); v != "" {
		v = strings.TrimSpace(v)
		if secs, err := strconv.ParseFloat(v, 64); err == nil && secs > 0 {
			rl.RetryAfter = time.Duration(secs * float64(time.Second))
			rl.HasHeaders = true
		} else if d, err := parseGroqDuration(v); err == nil && d > 0 {
			rl.RetryAfter = d
			rl.HasHeaders = true
		}
	}

	return rl
}

// parseGroqDuration parses Go-style durations such as "7.66s", "2m59.56s", "14h12m3s", "500ms".
func parseGroqDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	// Handle optional "1d2h..." day prefix if returned by Groq
	if idx := strings.IndexByte(s, 'd'); idx > 0 {
		days, err := strconv.Atoi(s[:idx])
		if err == nil {
			rest := s[idx+1:]
			var rem time.Duration
			if rest != "" {
				rem, _ = time.ParseDuration(rest)
			}
			return time.Duration(days)*24*time.Hour + rem, nil
		}
	}
	return 0, fmt.Errorf("unparseable duration: %s", s)
}

func truncateErr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 220 {
		return s[:220] + "..."
	}
	return s
}
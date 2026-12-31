package agent

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"docdev-apklab-backend/groq"
)

// Compressor shrinks oversized tool outputs using Groq's fast model with deterministic fallback.
type Compressor struct {
	client    *groq.Client
	threshold int
}

// NewCompressor constructs a context-budget compressor.
func NewCompressor(client *groq.Client, thresholdChars int) *Compressor {
	if thresholdChars <= 0 {
		thresholdChars = 4200
	}
	return &Compressor{
		client:    client,
		threshold: thresholdChars,
	}
}

// CompressIfNeeded returns raw unchanged if it fits under the character budget,
// or returns a high-signal distilled version preserving exact offsets, paths, and errors.
func (c *Compressor) CompressIfNeeded(ctx context.Context, toolName, raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) <= c.threshold {
		return raw, false
	}

	// Never compress exact source slices needed for Find-and-Replace anchors;
	// instead hard-cap safely so line numbers stay verbatim.
	if toolName == "read_file_slice" || toolName == "get_backend_script" {
		if len(raw) > 9500 {
			return raw[:9500] + "\n... [truncated exact file slice; request a narrower line range]", true
		}
		return raw, false
	}

	// Cap input sent to fast compressor to protect TPM.
	sample := raw
	if len(sample) > 22000 {
		head := sample[:10500]
		tail := sample[len(sample)-10500:]
		sample = head + "\n\n... [MIDDLE OMITTED: " + fmt.Sprintf("%d", len(raw)-21000) + " chars] ...\n\n" + tail
	}

	msgs := []groq.Message{
		{Role: "system", Content: CompressorSystemPrompt},
		{Role: "user", Content: fmt.Sprintf("Tool: %s\nRaw length: %d chars\n\n=== RAW OUTPUT ===\n%s", toolName, len(raw), sample)},
	}

	res, err := c.client.CompleteFast(ctx, msgs, false)
	if err == nil && res != nil && len(res.Response.Choices) > 0 {
		summary := strings.TrimSpace(res.Response.Choices[0].Message.Content)
		if summary != "" {
			return fmt.Sprintf("[COMPRESSED %s OUTPUT (%d -> %d chars via %s)]\n%s",
				toolName, len(raw), len(summary), res.ModelUsed, summary), true
		}
	}

	// Deterministic zero-LLM fallback if fast model fails or times out.
	return deterministicExtract(toolName, raw, c.threshold), true
}

var highSignalLineRe = regexp.MustCompile(
	`(?i)(error|exception|fatal|abort|sigtrap|sigsegv|sigabrt|sigill|brk\s*#|native-crash|native-kill|java-crash|java-kill|` +
		`\[ssl-out\]|\[ssl-in\]|\[jni-reg\]|\[new-str\]|\[pthread\]|\[patch\]|\[dump\]|\[openat\]|\[unpin\]|` +
		`\.so\+0x[0-9a-f]+|buildid:|#0[0-9]\s+pc\s+|http/1\.|https?://|tamper|integrity|signature|repackaged|unsatisfiedlink|classnotfound|apksigner|aapt2)`,
)

func deterministicExtract(toolName, raw string, maxChars int) string {
	lines := strings.Split(raw, "\n")
	var signal []string
	seen := make(map[string]struct{})

	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if highSignalLineRe.MatchString(t) {
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			signal = append(signal, t)
			if len(signal) >= 65 {
				break
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[TRIMMED %s OUTPUT (raw %d chars; deterministic signal extract)]\n", toolName, len(raw))
	if len(signal) > 0 {
		b.WriteString("--- High-Signal Lines ---\n")
		for _, s := range signal {
			b.WriteString(s)
			b.WriteByte('\n')
		}
	}

	// Always include the tail of the log where the final crash or verdict usually appears.
	tailBudget := maxChars - b.Len() - 120
	if tailBudget > 400 {
		tail := raw
		if len(tail) > tailBudget {
			tail = tail[len(tail)-tailBudget:]
		}
		b.WriteString("\n--- Output Tail ---\n")
		b.WriteString(tail)
	}

	out := b.String()
	if len(out) > maxChars+600 {
		out = out[:maxChars+600] + "\n... [truncated]"
	}
	return out
}
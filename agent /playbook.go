package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// PlaybookLesson represents one verified troubleshooting or bypass pattern learned across APKs.
type PlaybookLesson struct {
	ID               string    `json:"id"`
	ErrorSignature   string    `json:"error_signature"`
	MatchKeywords    []string  `json:"match_keywords"`
	Category         string    `json:"category"` // "build", "native", "runtime", "static", "network", "lua_dex"
	RootCause        string    `json:"root_cause"`
	FixStrategy      string    `json:"fix_strategy"`
	RecommendedTools []string  `json:"recommended_tools,omitempty"`
	VerifiedCount    int       `json:"verified_count"`
	Builtin          bool      `json:"builtin"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// PlaybookStore holds built-in and dynamically learned lessons safely across concurrent sessions.
type PlaybookStore struct {
	mu      sync.RWMutex
	lessons map[string]*PlaybookLesson // keyed by normalized ErrorSignature
}

// NewPlaybookStore initializes the store with battle-tested built-in reverse-engineering lessons.
func NewPlaybookStore() *PlaybookStore {
	ps := &PlaybookStore{
		lessons: make(map[string]*PlaybookLesson),
	}
	now := time.Now().UTC()
	for _, l := range builtinLessons() {
		l.Builtin = true
		l.ErrorSignature = normalizeSigKey(l.ErrorSignature)
		if l.ID == "" {
			l.ID = lessonID(l.ErrorSignature)
		}
		if l.VerifiedCount <= 0 {
			l.VerifiedCount = 1
		}
		l.UpdatedAt = now
		cp := cloneLesson(l)
		ps.lessons[cp.ErrorSignature] = &cp
	}
	return ps
}

// Query returns up to limit lessons that best match an error string, crash log, or signature.
func (ps *PlaybookStore) Query(queryText string, limit int) []PlaybookLesson {
	ps.mu.RLock()
	defer ps.mu.RUnlock()

	if limit <= 0 {
		limit = 4
	}
	qLower := strings.ToLower(strings.TrimSpace(queryText))
	qSig := NormalizeErrorSignature(queryText)

	type scored struct {
		lesson PlaybookLesson
		score  int
	}
	var matches []scored

	for _, l := range ps.lessons {
		score := 0
		if qSig != "" && l.ErrorSignature == qSig {
			score += 100
		}
		if qLower != "" && strings.Contains(qLower, l.ErrorSignature) {
			score += 60
		}
		for _, kw := range l.MatchKeywords {
			kwL := strings.ToLower(strings.TrimSpace(kw))
			if kwL != "" && strings.Contains(qLower, kwL) {
				score += 20
			}
		}
		if qLower != "" && strings.Contains(strings.ToLower(l.RootCause), qLower) {
			score += 15
		}
		if qLower == "" {
			// Empty query lists highest-verified lessons.
			score = 10 + l.VerifiedCount
		}
		if score > 0 {
			score += minInt(l.VerifiedCount, 10)
			matches = append(matches, scored{
				lesson: cloneLesson(*l),
				score:  score,
			})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].lesson.VerifiedCount > matches[j].lesson.VerifiedCount
	})

	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]PlaybookLesson, len(matches))
	for i := range matches {
		out[i] = matches[i].lesson
	}
	return out
}

// Record adds a new learned lesson or strengthens an existing one when verified.
func (ps *PlaybookStore) Record(sig, category, rootCause, fixStrategy string, keywords, tools []string, verified bool) PlaybookLesson {
	normSig := normalizeSigKey(sig)
	if normSig == "" {
		normSig = NormalizeErrorSignature(rootCause + " " + fixStrategy)
	}
	if normSig == "" {
		normSig = "custom:general_fix"
	}
	category = strings.ToLower(strings.TrimSpace(category))
	if category == "" {
		category = "runtime"
	}

	ps.mu.Lock()
	defer ps.mu.Unlock()

	now := time.Now().UTC()
	if existing, ok := ps.lessons[normSig]; ok {
		if strings.TrimSpace(rootCause) != "" {
			existing.RootCause = strings.TrimSpace(rootCause)
		}
		if strings.TrimSpace(fixStrategy) != "" {
			existing.FixStrategy = strings.TrimSpace(fixStrategy)
		}
		existing.MatchKeywords = mergeUniqueStrings(existing.MatchKeywords, keywords)
		existing.RecommendedTools = mergeUniqueStrings(existing.RecommendedTools, tools)
		if verified {
			existing.VerifiedCount++
		}
		existing.UpdatedAt = now
		return cloneLesson(*existing)
	}

	vc := 1
	if !verified {
		vc = 0
	}
	l := PlaybookLesson{
		ID:               lessonID(normSig),
		ErrorSignature:   normSig,
		MatchKeywords:    mergeUniqueStrings(extractAutoKeywords(normSig, rootCause), keywords),
		Category:         category,
		RootCause:        strings.TrimSpace(rootCause),
		FixStrategy:      strings.TrimSpace(fixStrategy),
		RecommendedTools: mergeUniqueStrings(nil, tools),
		VerifiedCount:    vc,
		Builtin:          false,
		UpdatedAt:        now,
	}
	ps.lessons[normSig] = &l
	return cloneLesson(l)
}

// MergeFromClient imports persisted lessons uploaded by the Android client at session start.
func (ps *PlaybookStore) MergeFromClient(incoming []PlaybookLesson) int {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	merged := 0
	for _, in := range incoming {
		sig := normalizeSigKey(in.ErrorSignature)
		if sig == "" || strings.TrimSpace(in.FixStrategy) == "" {
			continue
		}
		if existing, ok := ps.lessons[sig]; ok {
			// Keep newer or more-verified details without wiping built-in metadata.
			if in.VerifiedCount > existing.VerifiedCount {
				existing.VerifiedCount = in.VerifiedCount
			}
			existing.MatchKeywords = mergeUniqueStrings(existing.MatchKeywords, in.MatchKeywords)
			existing.RecommendedTools = mergeUniqueStrings(existing.RecommendedTools, in.RecommendedTools)
			if !existing.Builtin && in.UpdatedAt.After(existing.UpdatedAt) {
				existing.RootCause = in.RootCause
				existing.FixStrategy = in.FixStrategy
				existing.UpdatedAt = in.UpdatedAt
			}
			merged++
			continue
		}

		cp := cloneLesson(in)
		cp.ErrorSignature = sig
		cp.Builtin = false
		if cp.ID == "" {
			cp.ID = lessonID(sig)
		}
		if cp.UpdatedAt.IsZero() {
			cp.UpdatedAt = time.Now().UTC()
		}
		ps.lessons[sig] = &cp
		merged++
	}
	return merged
}

// ExportAll returns all lessons sorted by category and signature for client persistence.
func (ps *PlaybookStore) ExportAll() []PlaybookLesson {
	ps.mu.RLock()
	defer ps.mu.RUnlock()

	out := make([]PlaybookLesson, 0, len(ps.lessons))
	for _, l := range ps.lessons {
		out = append(out, cloneLesson(*l))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].ErrorSignature < out[j].ErrorSignature
	})
	return out
}

// Count returns total lessons currently stored.
func (ps *PlaybookStore) Count() int {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return len(ps.lessons)
}

var (
	reNativePC   = regexp.MustCompile(`(?i)([a-z0-9._-]+\.so)\+0x([0-9a-f]+)`)
	reAapt2Xml   = regexp.MustCompile(`(?i)invalid value for type ['"]?(xml|layout|menu|raw|anim)`)
	reJavaBridge = regexp.MustCompile(`(?i)unable to find fields in java/lang/thread`)
)

// NormalizeErrorSignature converts raw crash logs, build stderr, or UI blocks into a universal
// signature key for playbook matching and anti-loop strategy pivoting.
func NormalizeErrorSignature(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)

	switch {
	case reAapt2Xml.MatchString(s):
		return "build:aapt2_invalid_xml_ref"
	case strings.Contains(lower, "aapt2") && strings.Contains(lower, "failed to compile"):
		return "build:aapt2_resource_compile_fail"
	case strings.Contains(lower, "exception") && strings.Contains(lower, "smali"):
		return "build:smali_compile_error"
	case strings.Contains(lower, "apksigner") && strings.Contains(lower, "fail"):
		return "build:apksigner_fail"
	case strings.Contains(lower, "type=breakpoint") || strings.Contains(lower, "sigtrap") || strings.Contains(lower, "brk #"):
		if m := reNativePC.FindStringSubmatch(s); len(m) == 3 {
			return fmt.Sprintf("native:sigtrap:%s+0x%s", strings.ToLower(m[1]), strings.ToLower(m[2]))
		}
		return "native:sigtrap"
	case strings.Contains(lower, "access-violation") || strings.Contains(lower, "sigsegv"):
		if m := reNativePC.FindStringSubmatch(s); len(m) == 3 {
			return fmt.Sprintf("native:sigsegv:%s+0x%s", strings.ToLower(m[1]), strings.ToLower(m[2]))
		}
		return "native:sigsegv"
	case strings.Contains(lower, "type=abort") || strings.Contains(lower, "sigabrt"):
		if strings.Contains(lower, "vulkan") || strings.Contains(lower, "hwui") || strings.Contains(lower, "libgles") {
			return "runtime:gpu_hwui_abort"
		}
		if m := reNativePC.FindStringSubmatch(s); len(m) == 3 {
			return fmt.Sprintf("native:sigabrt:%s+0x%s", strings.ToLower(m[1]), strings.ToLower(m[2]))
		}
		return "native:sigabrt"
	case reJavaBridge.MatchString(s):
		return "frida:art_java_bridge_unavailable"
	case strings.Contains(lower, "sslpeerunverifiedexception") || strings.Contains(lower, "certpathvalidatorexception") || strings.Contains(lower, "sslhandshakeexception"):
		return "network:ssl_pinning_failure"
	case strings.Contains(lower, "tamper") || strings.Contains(lower, "integrity") || strings.Contains(lower, "repackaged") ||
		strings.Contains(lower, "signature mismatch") || strings.Contains(lower, "apk is modified") || strings.Contains(lower, "app is not safe"):
		return "runtime:integrity_or_signature_block"
	case strings.Contains(lower, "frida") && (strings.Contains(lower, "detect") || strings.Contains(lower, "killed")) ||
		strings.Contains(lower, "root detected") || strings.Contains(lower, "debugger detected"):
		return "runtime:anti_instrumentation_block"
	case strings.Contains(lower, "unsatisfiedlinkerror") || strings.Contains(lower, "classnotfoundexception") ||
		strings.Contains(lower, "bad magic") || strings.Contains(lower, "syntax error near"):
		return "runtime:packed_or_encrypted_asset_error"
	case strings.Contains(lower, "expected") && strings.Contains(lower, "occurrence") && strings.Contains(lower, "find block"):
		return "patch:find_replace_mismatch"
	}

	return ""
}

func builtinLessons() []PlaybookLesson {
	return []PlaybookLesson{
		{
			ErrorSignature:   "build:aapt2_invalid_xml_ref",
			MatchKeywords:    []string{"invalid value for type", "expected a reference", "aapt2", "failed to compile"},
			Category:         "build",
			RootCause:        "Apktool decodes legacy or obfuscated res/values*/*.xml entries with literal values instead of @reference/@null, causing aapt2 compilation failure.",
			FixStrategy:      "Run sanitize_resources to normalize invalid resource entries to @null. If aapt2 still fails on obfuscated resource tables, re-decode with decode_apk(no_res=true) so resources.arsc is copied verbatim.",
			RecommendedTools: []string{"sanitize_resources", "decode_apk"},
			VerifiedCount:    5,
		},
		{
			ErrorSignature:   "native:sigtrap",
			MatchKeywords:    []string{"type=breakpoint", "sigtrap", "brk #", "__pthread_start"},
			Category:         "native",
			RootCause:        "A native protection thread detected tampering/instrumentation (often via direct syscalls) and executed a trap instruction (e.g., ARM64 brk) to terminate the process without calling libc exit().",
			FixStrategy:      "Disassemble around LR-4 (call site) and PC (trap) via analyze_native_so or frida_anti_tamper_patch.js, test neutralizing the check dynamically, then bake verified ELF byte patches via apply_native_so_patch.",
			RecommendedTools: []string{"analyze_native_so", "patch_backend_script", "run_frida_session", "apply_native_so_patch"},
			VerifiedCount:    5,
		},
		{
			ErrorSignature:   "runtime:integrity_or_signature_block",
			MatchKeywords:    []string{"tamper", "integrity", "signature", "modified", "repackaged", "base.apk", "META-INF"},
			Category:         "runtime",
			RootCause:        "The target verifies APK signing certificate, DEX/file CRC, APK byte size, or server-side integrity metadata after repacking.",
			FixStrategy:      "Trace Java signature callers (PackageManager/Signature) and native checks (frida_native_jni_ssl_trace.js for RegisterNatives, NewStringUTF, openat, and embedded SSL traffic) to locate and patch the exact verification branch.",
			RecommendedTools: []string{"grep_smali", "run_frida_session", "apply_find_replace", "apply_native_so_patch"},
			VerifiedCount:    4,
		},
		{
			ErrorSignature:   "runtime:anti_instrumentation_block",
			MatchKeywords:    []string{"frida", "root detected", "magisk", "xposed", "debugger detected", "27042"},
			Category:         "runtime",
			RootCause:        "The app detected instrumentation artifacts (/proc/self/maps library names, default port 27042, TracerPid, or root binaries).",
			FixStrategy:      "Ensure inject_frida_gadget_harness uses a randomized neutral stealth_lib name and non-default listen_port; enable CLOAK_PROC_MAPS in frida_anti_tamper_patch.js or patch the offending detector method/function.",
			RecommendedTools: []string{"inject_frida_gadget_harness", "patch_backend_script", "run_frida_session"},
			VerifiedCount:    4,
		},
		{
			ErrorSignature:   "runtime:packed_or_encrypted_asset_error",
			MatchKeywords:    []string{"ClassNotFoundException", "UnsatisfiedLinkError", "Bad magic", "syntax error near", "InMemoryDexClassLoader"},
			Category:         "runtime",
			RootCause:        "The APK uses runtime DEX packing, native library ABI mismatch, or signature-keyed asset decryption that breaks after repacking.",
			FixStrategy:      "Inspect lib/<abi>/ consistency and companion native loaders with inspect_apk_structure + analyze_native_so, or run frida_runtime_unpacker.js to dump decrypted in-memory DEX/assets.",
			RecommendedTools: []string{"inspect_apk_structure", "analyze_native_so", "run_frida_session"},
			VerifiedCount:    4,
		},
		{
			ErrorSignature:   "frida:art_java_bridge_unavailable",
			MatchKeywords:    []string{"Unable to find fields in java/lang/Thread", "Java bridge init failed"},
			Category:         "runtime",
			RootCause:        "Newer Android ART internal field changes can break Frida's Java.perform bridge while native GumJS instrumentation remains fully operational.",
			FixStrategy:      "Do not waste turns retrying Java.perform. Pivot immediately to pure native instrumentation (frida_native_jni_ssl_trace.js for libart.so RegisterNatives/NewStringUTF + OpenSSL/libc hooks) combined with Accessibility UI state inspection.",
			RecommendedTools: []string{"run_frida_session", "read_live_ui_state"},
			VerifiedCount:    4,
		},
		{
			ErrorSignature:   "network:ssl_pinning_failure",
			MatchKeywords:    []string{"SSLPeerUnverifiedException", "CertPathValidatorException", "SSLHandshakeException", "CertificatePinner"},
			Category:         "network",
			RootCause:        "TLS certificate pinning blocked traffic inspection or custom certificates.",
			FixStrategy:      "Attach frida_ssl_unpin.js (Java TrustManager/OkHttp/Conscrypt + native OpenSSL/BoringSSL hooks) or neutralize android:networkSecurityConfig in AndroidManifest.xml via apply_find_replace.",
			RecommendedTools: []string{"run_frida_session", "apply_find_replace"},
			VerifiedCount:    4,
		},
		{
			ErrorSignature:   "patch:find_replace_mismatch",
			MatchKeywords:    []string{"expected", "occurrence", "find block", "patch rejected"},
			Category:         "static",
			RootCause:        "The supplied Find block did not match exact indentation/context or matched multiple locations.",
			FixStrategy:      "Always read exact target lines with read_file_slice or get_backend_script first, and include 2-3 unique surrounding lines in every find block.",
			RecommendedTools: []string{"read_file_slice", "get_backend_script"},
			VerifiedCount:    5,
		},
	}
}

func normalizeSigKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "_")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func lessonID(sig string) string {
	sum := sha256.Sum256([]byte(sig))
	return "lsn_" + hex.EncodeToString(sum[:6])
}

func extractAutoKeywords(sig, rootCause string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(sig, func(r rune) bool {
		return r == ':' || r == '_' || r == '-'
	}) {
		if len(part) >= 4 {
			out = append(out, part)
		}
	}
	if len(out) == 0 && len(rootCause) >= 6 {
		out = append(out, rootCause[:minInt(len(rootCause), 24)])
	}
	return out
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			t := strings.TrimSpace(item)
			if t == "" {
				continue
			}
			key := strings.ToLower(t)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func cloneLesson(l PlaybookLesson) PlaybookLesson {
	cp := l
	if len(l.MatchKeywords) > 0 {
		cp.MatchKeywords = append([]string(nil), l.MatchKeywords...)
	}
	if len(l.RecommendedTools) > 0 {
		cp.RecommendedTools = append([]string(nil), l.RecommendedTools...)
	}
	return cp
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
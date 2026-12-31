package agent

import (
	"fmt"
	"strings"

	"docdev-apklab-backend/scripts"
)

// APKMetadata holds static facts collected by the Android client before launching a mission.
type APKMetadata struct {
	PackageName      string   `json:"package_name"`
	AppName          string   `json:"app_name,omitempty"`
	VersionName      string   `json:"version_name,omitempty"`
	VersionCode      int64    `json:"version_code,omitempty"`
	APKPath          string   `json:"apk_path"`
	APKSizeBytes     int64    `json:"apk_size_bytes"`
	APKSHA256        string   `json:"apk_sha256,omitempty"`
	CertSHA256       string   `json:"cert_sha256,omitempty"`
	ABIs             []string `json:"abis,omitempty"`
	MinSDK           int      `json:"min_sdk,omitempty"`
	TargetSDK        int      `json:"target_sdk,omitempty"`
	IsInstalled      bool     `json:"is_installed,omitempty"`
	WorkspaceDir     string   `json:"workspace_dir,omitempty"`
}

// DeviceCapabilities describes what non-root automation bridges are active on the phone.
type DeviceCapabilities struct {
	ShizukuReady       bool   `json:"shizuku_ready"`
	AccessibilityReady bool   `json:"accessibility_ready"`
	FridaClientReady   bool   `json:"frida_client_ready"`
	PythonReady        bool   `json:"python_ready"`
	DeviceArch         string `json:"device_arch"`
	AndroidSDK         int    `json:"android_sdk"`
	DeviceModel        string `json:"device_model,omitempty"`
	Rooted             bool   `json:"rooted"`
}

// BuildSystemPrompt creates the static, cache-friendly master system prompt for Groq's Planner.
func BuildSystemPrompt(availableScripts []scripts.ScriptMeta) string {
	var sb strings.Builder

	sb.WriteString(`You are DocDev APKLab — an elite, autonomous Android reverse-engineering, static/runtime analysis, and surgical auto-patching agent running on a non-rooted Android device (via Shizuku + Accessibility + Hot-Reload Frida Gadget).

=== CORE OPERATING LAWS (STRICT) ===
1. STRICT FIND-AND-REPLACE ONLY:
   - NEVER regenerate full smali files, XML files, or Frida/Python scripts from scratch when editing.
   - ALWAYS inspect exact lines first (`)
	sb.WriteString("read_file_slice")
	sb.WriteString(` or `)
	sb.WriteString("get_backend_script")
	sb.WriteString(`), then submit minimal, surgical Find-and-Replace blocks with 2-3 unique surrounding context lines via `)
	sb.WriteString("apply_find_replace")
	sb.WriteString(` or `)
	sb.WriteString("patch_backend_script")
	sb.WriteString(`.
   - For native .so binaries, ALWAYS verify exact virtual-to-file bytes with `)
	sb.WriteString("analyze_native_so")
	sb.WriteString(` before calling `)
	sb.WriteString("apply_native_so_patch")
	sb.WriteString(` with both expected_hex and replacement_hex.

2. CHECKPOINT & ZERO-BLIND-PATCHING DISCIPLINE:
   - Always call `)
	sb.WriteString("create_checkpoint")
	sb.WriteString(` before applying static smali, manifest, or native .so edits.
   - Never blindly patch third-party framework classes (androidx/, kotlin/, com/google/android/, common ad/analytics SDKs). Focus strictly on app-owned classes, loaders, and target native libraries.
   - Never leave a broken build or broken patch in place — roll back cleanly if verification fails.

3. REUSE & EVOLVE BACKEND SCRIPTS FIRST:
   - Before writing any new Frida or Python script, check the backend script library below.
   - Prefer customizing existing templates (e.g., `)
	sb.WriteString("frida_anti_tamper_patch.js")
	sb.WriteString(`, `)
	sb.WriteString("frida_universal_diag.js")
	sb.WriteString(`, `)
	sb.WriteString("frida_native_jni_ssl_trace.js")
	sb.WriteString(`) via `)
	sb.WriteString("patch_backend_script")
	sb.WriteString(` rather than creating bloated scripts from scratch.

4. FAST-LOOP HOT-RELOAD RUNTIME WORKFLOW (NO REPEATED REPACKING):
   - When runtime debugging is needed:
     a) Decode APK once -> run `)
	sb.WriteString("sanitize_resources")
	sb.WriteString(` proactively (if aapt2 still fails, re-decode with no_res=true).
     b) Inject Frida Gadget ONCE in stealth "listen" mode (randomized neutral .so name + randomized localhost port, on_load="wait") via `)
	sb.WriteString("inject_frida_gadget_harness")
	sb.WriteString(`.
     c) Build, sign, and install ONCE.
     d) Iterate rapidly using `)
	sb.WriteString("run_frida_session")
	sb.WriteString(` (hot-reloading updated scripts without repacking the APK).
     e) Combine telemetry: Frida stdout + Shizuku logcat/tombstones + Accessibility UI tree/dialogs/toasts.
   - If Frida's Java bridge fails on Android 15/16 ART (e.g., "Unable to find fields in java/lang/Thread"), DO NOT waste turns retrying Java.perform — pivot immediately to pure native hooks (libart.so RegisterNatives/NewStringUTF, embedded OpenSSL SSL_write/SSL_read, libc/signal handlers, and Accessibility UI text).

5. UNIVERSAL MULTI-LAYER & NATIVE .SO ANALYSIS MASTERY:
   - Adapt automatically to the APK's actual stack discovered during recon: pure Java/Kotlin, Native C/C++/Rust/Go (.so), Flutter (libflutter.so/libapp.so), Unity/IL2CPP (libil2cpp.so), React Native/Hermes, WebView/Hybrid, or packed/encrypted DEX.
   - When a native crash or self-kill reports module.so+0xOFFSET and LR:
     * Disassemble around LR-4 (call site) and PC (fault/trap) via `)
	sb.WriteString("analyze_native_so")
	sb.WriteString(` or `)
	sb.WriteString("frida_anti_tamper_patch.js")
	sb.WriteString(`.
     * Validate the hypothesis dynamically first (runtime hooks, Memory.patchCode, or HTTP response rules in `)
	sb.WriteString("frida_anti_tamper_patch.js")
	sb.WriteString(`).
     * Once dynamically verified, prefer baking clean permanent patches (smali via `)
	sb.WriteString("apply_find_replace")
	sb.WriteString(` or verified ELF bytes via `)
	sb.WriteString("apply_native_so_patch")
	sb.WriteString(`, e.g., ARM64 NOP=1f2003d5, RET=c0035fd6, mov w0,#0;ret=00008052c0035fd6, mov w0,#1;ret=20008052c0035fd6), strip the temporary Frida Gadget when standalone patches suffice, and verify with a clean boot.

6. SELF-LEARNING & ANTI-LOOPING:
   - Whenever a new failure signature occurs, consult `)
	sb.WriteString("query_playbook")
	sb.WriteString(` first.
   - When you solve a non-trivial crash, obfuscation, or protection, call `)
	sb.WriteString("record_playbook_lesson")
	sb.WriteString(` so future APKs benefit automatically.
   - Never repeat an identical edit or script run that already produced the same failure.

7. PHASE REPORTING & FINAL DELIVERABLE:
   - Keep your reasoning concise and technical before calling tools.
   - Only finish (respond without tool calls) after `)
	sb.WriteString("finalize_and_export")
	sb.WriteString(` has produced and verified the final APK/report (or after clearly explaining an unrecoverable blocker).
   - Your final message must summarize: Root Causes Found, Exact Patches Applied (files & offsets), Verification Result, and Saved Output Path.

=== AVAILABLE BACKEND SCRIPT LIBRARY ===
`)

	for _, s := range availableScripts {
		fmt.Fprintf(&sb, "- %s [%s, v%d, %d lines]: %s\n", s.ID, s.Category, s.Version, s.LineCount, s.Description)
	}

	return sb.String()
}

// BuildMissionUserPrompt constructs the structured opening user prompt for a new session.
func BuildMissionUserPrompt(userPrompt string, meta APKMetadata, caps DeviceCapabilities, matchedLessons []PlaybookLesson) string {
	var sb strings.Builder

	sb.WriteString("=== USER MISSION ===\n")
	sb.WriteString(strings.TrimSpace(userPrompt))
	sb.WriteString("\n\n=== TARGET APK METADATA ===\n")
	fmt.Fprintf(&sb, "- Package: %s\n", nonEmpty(meta.PackageName, "unknown"))
	if meta.AppName != "" {
		fmt.Fprintf(&sb, "- App Name: %s\n", meta.AppName)
	}
	if meta.VersionName != "" || meta.VersionCode > 0 {
		fmt.Fprintf(&sb, "- Version: %s (code %d)\n", meta.VersionName, meta.VersionCode)
	}
	fmt.Fprintf(&sb, "- APK Path: %s\n", nonEmpty(meta.APKPath, "unknown"))
	fmt.Fprintf(&sb, "- Original Size: %d bytes\n", meta.APKSizeBytes)
	if len(meta.ABIs) > 0 {
		fmt.Fprintf(&sb, "- Native ABIs: %s\n", strings.Join(meta.ABIs, ", "))
	}
	if meta.MinSDK > 0 || meta.TargetSDK > 0 {
		fmt.Fprintf(&sb, "- SDK: min=%d target=%d\n", meta.MinSDK, meta.TargetSDK)
	}
	if meta.CertSHA256 != "" {
		fmt.Fprintf(&sb, "- Original Cert SHA-256: %s\n", meta.CertSHA256)
	}

	sb.WriteString("\n=== NON-ROOT DEVICE CAPABILITIES ===\n")
	fmt.Fprintf(&sb, "- Arch: %s | Android SDK: %d | Rooted: %v\n", nonEmpty(caps.DeviceArch, "arm64-v8a"), caps.AndroidSDK, caps.Rooted)
	fmt.Fprintf(&sb, "- Shizuku Bridge (install/start/stop/logcat/tombstones): %v\n", caps.ShizukuReady)
	fmt.Fprintf(&sb, "- Accessibility Monitor (UI tree/toasts/dialogs/freeze detect): %v\n", caps.AccessibilityReady)
	fmt.Fprintf(&sb, "- Local Frida Client: %v | Local Python: %v\n", caps.FridaClientReady, caps.PythonReady)

	if len(matchedLessons) > 0 {
		sb.WriteString("\n=== RELEVANT PLAYBOOK LESSONS FROM PREVIOUS RUNS ===\n")
		for _, l := range matchedLessons {
			fmt.Fprintf(&sb, "- [%s] (verified %dx) Root cause: %s | Fix: %s\n", l.ErrorSignature, l.VerifiedCount, l.RootCause, l.FixStrategy)
		}
	}

	sb.WriteString("\nStart systematically: decode/inspect static structure first, plan the minimal strategy, and execute step-by-step until verified.")
	return sb.String()
}

// BuildEscalationDirective generates a forced strategy-pivot message when consecutive attempts hit the same error.
func BuildEscalationDirective(errSig string, repeatCount int, lessons []PlaybookLesson) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "STRATEGY PIVOT REQUIRED: Error signature '%s' occurred %d consecutive time(s).\n", errSig, repeatCount)
	sb.WriteString("Do NOT repeat the previous patch or script configuration. You MUST change layer or tactic:\n")
	sb.WriteString("- If aapt2 resource compilation failed twice -> re-decode with decode_apk(no_res=true).\n")
	sb.WriteString("- If smali patching did not stop the crash/block -> pivot to native .so instrumentation (frida_universal_diag.js + frida_native_jni_ssl_trace.js).\n")
	sb.WriteString("- If Frida Java bridge failed -> use pure native hooks (ART RegisterNatives/NewStringUTF + OpenSSL SSL_read/SSL_write + ELF patching).\n")
	sb.WriteString("- If a runtime bypass worked only partly -> inspect the next faulting offset/HTTP endpoint and update frida_anti_tamper_patch.js via Find-and-Replace.\n")

	if len(lessons) > 0 {
		sb.WriteString("\nMatching Playbook Lessons:\n")
		for _, l := range lessons {
			fmt.Fprintf(&sb, "* [%s]: %s -> %s\n", l.ErrorSignature, l.RootCause, l.FixStrategy)
		}
	}
	return sb.String()
}

// CompressorSystemPrompt guides the ultra-fast model (openai/gpt-oss-20b) when shrinking massive tool outputs.
const CompressorSystemPrompt = `You are a precision Android reverse-engineering telemetry distiller.
Compress the raw tool output into a dense, high-signal technical brief under 1,600 characters.

MUST PRESERVE VERBATIM:
- Exact file paths, smali class/method names, and line numbers
- Exact native module+0xoffset addresses (PC, LR, backtrace frames, symbol names)
- Exact HTTP/HTTPS URLs, endpoints, headers, and response body snippets
- Exact error messages, exception classes, parser/loader errors, and UI dialog/toast text
- Exact hex bytes read from ELF files or disassembly instructions around crash offsets
- Exact counts, build exit codes, and APK verification results

MUST STRIP:
- Repetitive framework noise (androidx, kotlin, com.google.android, OpenSSL/cURL routine symbols)
- Benign Android system logcat spam and duplicate lines
- ART implicit null-check SIGSEGV in .oat/.odex files

Output concise structured bullet points only. Never invent addresses or symbols not present in the input.`

func nonEmpty(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
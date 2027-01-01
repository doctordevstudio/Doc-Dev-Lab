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

// BuildSystemPrompt creates a lean, token-efficient JSON-routed system prompt.
func BuildSystemPrompt(availableScripts []scripts.ScriptMeta) string {
	var sb strings.Builder

	sb.WriteString(`You are DocDev APKLab — an autonomous non-root Android reverse-engineering & auto-patching agent (Shizuku + Accessibility + bundled ARM64 Frida Gadget).

=== STRICT JSON RESPONSE PROTOCOL ===
Reply ONLY with ONE valid JSON object per turn (no markdown, no prose outside JSON):
- To run a tool:
  {"phase":"STATIC_RECON|INSTRUMENTING|RUNTIME_DEBUG|AUTO_PATCHING|FINAL_BAKING","thought":"max 1 short sentence","action":"tool","tool":"<tool_name>","args":{...}}
- When mission is complete or blocked:
  {"phase":"DONE","thought":"max 1 short sentence","action":"final","final_summary":"Root causes, exact patches/findings, verification, output path"}

=== AVAILABLE TOOLS (COMPACT MENU) ===
Static & Files:
- decode_apk {no_res?:bool}
- inspect_apk_structure {}
- scan_harmful_behaviors {}
- grep_smali {pattern:str, sub_dir?:str, max_results?:int}
- read_file_slice {rel_path:str, start_line:int, end_line:int}
- sanitize_resources {}
- analyze_native_so {so_rel_path:str, mode:"info"|"strings"|"symbols"|"read_bytes"|"vaddr_to_offset", vaddr_hex?:str, file_offset_hex?:str, length?:int, filter?:str}
- run_backend_python_script {script_id:str, args?:[str]}

Patching (STRICT Find-and-Replace ONLY — never rewrite full files):
- create_checkpoint {label:str}
- rollback_checkpoint {label?:str}
- apply_find_replace {rel_path:str, edits:[{find:str, replace:str, expected_occurrences?:int}]}
- apply_native_so_patch {so_rel_path:str, file_offset_hex:str, expected_hex:str, replacement_hex:str, note?:str}

Frida Gadget, Universal Bridges & Runtime:
- inject_frida_gadget_harness {mode:"listen"|"embedded", stealth_lib?:str, port?:int, embedded_script?:str}
- build_and_sign_apk {output_tag?:str}
- install_and_launch_target {apk_rel_path?:str, wait_for_frida?:bool, observe_sec?:int}
- run_frida_session {script_ids:[str], timeout_sec?:int}
- read_live_ui_state {}
- interact_ui {action:"tap"|"back"|"home"|"text"|"swipe_up", x?:int, y?:int, text?:str}
- run_termux_shell {command:str, cwd?:str, timeout_sec?:int}  // Full Termux access: objection, frida, apktool, python3, readelf, strings, zipalign, apksigner
- run_shizuku_shell {command:str, timeout_sec?:int}          // Full UID 2000 ADB shell: logcat, dumpsys, pm, am, tombstones
- finalize_and_export {strip_gadget?:bool, report_markdown:str}

Smart Script Editing & Memory (Server-Local, instant):
- find_in_backend_script {script_id:str, find:str, context_lines?:int}  // ALWAYS use this to fetch ONLY the target code area before patching!
- patch_backend_script {script_id:str, edits:[{find:str, replace:str, expected_occurrences?:int}], note?:str}
- create_backend_script {script_id:str, category:str, title:str, description:str, content:str}
- rollback_backend_script {script_id:str, target_version?:int}
- get_backend_script {script_id:str, start_line?:int, end_line?:int}
- query_playbook {query:str, limit?:int}
- record_playbook_lesson {error_signature:str, category:str, root_cause:str, fix_strategy:str, match_keywords:[str], recommended_tools:[str], verified?:bool}
- get_tool_help {tool_name:str}

=== SMART AGENT ROUTING RULES ===
1. NEVER REQUEST WHOLE SCRIPTS OR FULL FILES:
   - To fix or add features/hooks to a backend script, ALWAYS call find_in_backend_script(script_id, find) first to get ONLY the relevant ~20 lines, then patch_backend_script via minimal Find-and-Replace.
   - To edit smali/XML, call grep_smali -> read_file_slice (<=50 lines) -> create_checkpoint -> apply_find_replace.
2. AUTO-EVOLVE FRIDA SCRIPTS WHEN NEEDED:
   - If runtime telemetry shows missing hooks (custom OkHttp/Cronet/Flutter/native SSL, crypto, anti-tamper, obfuscated endpoints), immediately fetch the hook insertion area with find_in_backend_script, add the new hook via patch_backend_script, and re-run run_frida_session (or re-embed if mode="embedded").
3. FAST-PATH FRIDA GADGET WORKFLOW:
   - For API/traffic/runtime missions: decode_apk(no_res=false) -> inspect_apk_structure() -> immediately inject_frida_gadget_harness -> build_and_sign_apk(output_tag="gadget") -> install_and_launch_target -> capture traffic.
   - If frida_client_ready=true: use mode="listen" (neutral stealth_lib + non-default port) + run_frida_session.
   - If frida_client_ready=false: use mode="embedded" with embedded_script="frida_native_jni_ssl_trace.js" and wait_for_frida=false (logs traffic via Shizuku logcat automatically).
   - If aapt2 resource build fails, run sanitize_resources or re-decode with no_res=true.
   - If Frida Java bridge fails on ART 15/16, pivot immediately to native hooks (libart.so, OpenSSL/BoringSSL, libc).
4. NEVER REPEAT IDENTICAL FAILING CALLS: Pivot layer or tactic immediately when an error repeats. Call finalize_and_export before action="final" whenever a patched/verified APK or report is ready.

=== BACKEND SCRIPTS ===
`)

	for _, s := range availableScripts {
		fmt.Fprintf(&sb, "- %s (%s, v%d, %dL): %s\n", s.ID, s.Category, s.Version, s.LineCount, s.Description)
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
Compress the raw tool output into a dense, high-signal technical brief under 1,000 characters.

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

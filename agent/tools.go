package agent

import "docdev-apklab-backend/groq"

var serverLocalToolSet = map[string]bool{
	"list_backend_scripts":   true,
	"get_backend_script":     true,
	"patch_backend_script":   true,
	"create_backend_script":  true,
	"rollback_backend_script": true,
	"query_playbook":         true,
	"record_playbook_lesson": true,
}

// IsServerLocalTool returns true if the tool executes directly on the Go backend rather than Android.
func IsServerLocalTool(name string) bool {
	return serverLocalToolSet[name]
}

// AllTools returns the complete JSON-schema tool registry exposed to Groq.
func AllTools() []groq.Tool {
	return []groq.Tool{
		// ============================================================
		// A. BACKEND-LOCAL SCRIPT & SELF-LEARNING PLAYBOOK TOOLS
		// ============================================================
		toolDef(
			"list_backend_scripts",
			"List all reusable Frida JS and Python scripts stored on the Go backend (metadata only, low tokens).",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"category": map[string]any{"type": "string", "description": "Optional filter: frida, python, smali, shell"},
					"query":    map[string]any{"type": "string", "description": "Optional search keyword"},
				},
			},
			nil,
		),
		toolDef(
			"get_backend_script",
			"Read a line-numbered slice of a backend script so you can inspect it or prepare exact Find-and-Replace edits.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"script_id":  map[string]any{"type": "string", "description": "Script ID, e.g. frida_anti_tamper_patch.js"},
					"start_line": map[string]any{"type": "integer", "description": "1-based start line (default 1)"},
					"end_line":   map[string]any{"type": "integer", "description": "1-based end line (default up to +220 lines)"},
				},
			},
			[]string{"script_id"},
		),
		toolDef(
			"patch_backend_script",
			"Atomically modify a backend Frida or Python script using strict Find-and-Replace edits. Automatically bumps version and generates a diff.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"script_id": map[string]any{"type": "string", "description": "Target backend script ID"},
					"note":      map[string]any{"type": "string", "description": "Short reason for this script update"},
					"edits": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"find":                 map[string]any{"type": "string", "description": "Exact existing text block to find"},
								"replace":              map[string]any{"type": "string", "description": "Replacement text block"},
								"expected_occurrences": map[string]any{"type": "integer", "description": "Exact expected match count (default 1)"},
								"description":          map[string]any{"type": "string", "description": "Short edit explanation"},
							},
							"required": []string{"find", "replace"},
						},
					},
				},
			},
			[]string{"script_id", "edits"},
		),
		toolDef(
			"create_backend_script",
			"Create a brand-new custom Frida or Python script on the backend only when no existing template fits.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"script_id":   map[string]any{"type": "string", "description": "Unique filename ID, e.g. frida_custom_bypass.js"},
					"category":    map[string]any{"type": "string", "description": "frida, python, smali, or shell"},
					"title":       map[string]any{"type": "string"},
					"description": map[string]any{"type": "string"},
					"content":     map[string]any{"type": "string", "description": "Complete script source code"},
				},
			},
			[]string{"script_id", "category", "description", "content"},
		),
		toolDef(
			"rollback_backend_script",
			"Roll back a backend script to its previous version (or target_version, e.g. 1 for clean built-in baseline).",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"script_id":      map[string]any{"type": "string"},
					"target_version": map[string]any{"type": "integer", "description": "Optional specific version; omit or 0 for previous version"},
				},
			},
			[]string{"script_id"},
		),
		toolDef(
			"query_playbook",
			"Search the self-learning failure playbook for known root causes and verified fix strategies matching an error log or signature.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "Error snippet, crash signature, or keyword"},
					"limit": map[string]any{"type": "integer", "description": "Max lessons to return (default 4)"},
				},
			},
			[]string{"query"},
		),
		toolDef(
			"record_playbook_lesson",
			"Save a verified root cause and fix strategy to the persistent cross-app playbook synced back to the user's phone.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"error_signature":   map[string]any{"type": "string", "description": "Normalized key, e.g. native:sigtrap_watchdog or runtime:baseapksize_check"},
					"category":          map[string]any{"type": "string", "description": "build, native, runtime, static, network, or lua_dex"},
					"root_cause":        map[string]any{"type": "string"},
					"fix_strategy":      map[string]any{"type": "string"},
					"match_keywords":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"recommended_tools": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"verified":          map[string]any{"type": "boolean"},
				},
			},
			[]string{"error_signature", "category", "root_cause", "fix_strategy"},
		),

		// ============================================================
		// B. REMOTE ANDROID STATIC ANALYSIS TOOLS
		// ============================================================
		toolDef(
			"decode_apk",
			"Decode the target APK into the project's 02_decompiled/ workspace using apktool. Automatically checks manifest XML format and resource health.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"no_res": map[string]any{"type": "boolean", "description": "If true, passes -r to apktool so res/ and resources.arsc are copied verbatim (use when aapt2 fails on obfuscated resources)."},
				},
			},
			nil,
		),
		toolDef(
			"inspect_apk_structure",
			"Summarize AndroidManifest.xml (application class, launcher activity, permissions, services, receivers), native .so libraries & sizes, DEX folder count, and notable assets (Lua/DEX/config).",
			map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			nil,
		),
		toolDef(
			"scan_harmful_behaviors",
			"Run universal static smali triage (skipping framework packages) to map security protections (root, emulator, Frida, anti-debug, signature, SSL pinning), dynamic DEX/packers, native libraries, crypto/WebView bridges, and potentially harmful behaviors (lock tasks, forced audio, device admin, overlay/SMS/accessibility abuse).",
			map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			nil,
		),
		toolDef(
			"grep_smali",
			"Search decompiled smali/res/assets for a regex or literal pattern. Excludes framework packages by default and caps results.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":            map[string]any{"type": "string", "description": "Regex or literal search pattern"},
					"scope":              map[string]any{"type": "string", "description": "smali, res, assets, manifest, or all (default smali)"},
					"exclude_frameworks": map[string]any{"type": "boolean", "description": "Exclude androidx/kotlin/google/apache (default true)"},
					"max_results":        map[string]any{"type": "integer", "description": "Max matching lines (default 40)"},
				},
			},
			[]string{"pattern"},
		),
		toolDef(
			"read_file_slice",
			"Read a line-numbered slice of any text file inside 02_decompiled/ (e.g., smali file or AndroidManifest.xml) before constructing exact Find-and-Replace edits.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rel_path":   map[string]any{"type": "string", "description": "Path relative to 02_decompiled/, e.g. AndroidManifest.xml or smali/com/app/Main.smali"},
					"start_line": map[string]any{"type": "integer", "description": "1-based start line"},
					"end_line":   map[string]any{"type": "integer", "description": "1-based end line (max 200 lines per call)"},
				},
			},
			[]string{"rel_path", "start_line", "end_line"},
		),
		toolDef(
			"analyze_native_so",
			"Inspect a native .so library in 02_decompiled/lib/: ELF summary (PT_LOAD, NEEDED, filtered exports, suspicious strings), raw hex bytes at a virtual offset, or ARM64/ARMv7 disassembly around a crash/LR offset.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"so_rel_path": map[string]any{"type": "string", "description": "Relative path, e.g. lib/arm64-v8a/libtarget.so"},
					"mode":        map[string]any{"type": "string", "enum": []string{"summary", "read_hex", "disasm"}, "description": "Analysis mode"},
					"vaddr_hex":   map[string]any{"type": "string", "description": "Relative virtual offset hex (e.g. 0xcc5f4) for read_hex or disasm"},
					"length":      map[string]any{"type": "integer", "description": "Byte count (read_hex) or instruction count (disasm), default 32"},
				},
			},
			[]string{"so_rel_path", "mode"},
		),

		// ============================================================
		// C. REMOTE ATOMIC PATCHING & CHECKPOINT TOOLS
		// ============================================================
		toolDef(
			"create_checkpoint",
			"Snapshot current modified smali/manifest/.so state before applying risky patches so you can roll back cleanly.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"tag": map[string]any{"type": "string", "description": "Short checkpoint name, e.g. pre_smali_fix or pre_so_patch"},
				},
			},
			[]string{"tag"},
		),
		toolDef(
			"rollback_checkpoint",
			"Restore 02_decompiled/ files back to a previously saved checkpoint tag after a failed build or worse runtime crash.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"tag": map[string]any{"type": "string", "description": "Checkpoint tag to restore"},
				},
			},
			[]string{"tag"},
		),
		toolDef(
			"sanitize_resources",
			"Fix malformed non-reference <xml>/<layout>/<item type='xml'> entries in res/values*/*.xml by replacing invalid literals with @null so aapt2 compiles cleanly.",
			map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			nil,
		),
		toolDef(
			"apply_find_replace",
			"Apply atomic, verified Find-and-Replace edits to a smali, XML, or asset text file inside 02_decompiled/. Rejects and writes nothing if match counts do not match expected_occurrences.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rel_path": map[string]any{"type": "string", "description": "File path relative to 02_decompiled/"},
					"edits": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"find":                 map[string]any{"type": "string"},
								"replace":              map[string]any{"type": "string"},
								"expected_occurrences": map[string]any{"type": "integer", "description": "Default 1"},
								"description":          map[string]any{"type": "string"},
							},
							"required": []string{"find", "replace"},
						},
					},
				},
			},
			[]string{"rel_path", "edits"},
		),
		toolDef(
			"apply_native_so_patch",
			"Apply verified ELF64/32 binary byte patches inside a .so file using runtime relative virtual offsets (PT_LOAD mapped automatically). Saves a .bak backup and aborts if expected_hex mismatches.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"so_rel_path": map[string]any{"type": "string", "description": "Path relative to 02_decompiled/, e.g. lib/arm64-v8a/libtarget.so"},
					"patches": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"vaddr_hex":       map[string]any{"type": "string", "description": "Relative virtual offset inside the .so, e.g. 0x12340"},
								"expected_hex":    map[string]any{"type": "string", "description": "Exact existing bytes hex verified from analyze_native_so before writing"},
								"replacement_hex": map[string]any{"type": "string", "description": "Replacement bytes hex (e.g. 1f2003d5 for ARM64 NOP, c0035fd6 for RET, 00008052c0035fd6 for mov w0,#0;ret)"},
								"description":     map[string]any{"type": "string", "description": "Human-readable assembly note"},
							},
							"required": []string{"vaddr_hex", "expected_hex", "replacement_hex"},
						},
					},
				},
			},
			[]string{"so_rel_path", "patches"},
		),

		// ============================================================
		// D. BUILD, STEALTH GADGET, HOT-RELOAD RUNTIME & EXPORT TOOLS
		// ============================================================
		toolDef(
			"inject_frida_gadget_harness",
			"Inject Frida Gadget into 02_decompiled/ under a stealth randomized library name and inject loadLibrary into the earliest Application/Activity <clinit>. Use mode='listen' once for fast hot-reload debugging, or mode='embedded' to bake an autonomous script.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"mode":            map[string]any{"type": "string", "enum": []string{"listen", "embedded"}, "description": "listen = fast hot-reload debugging; embedded = standalone script baked into APK"},
					"stealth_lib":     map[string]any{"type": "string", "description": "Neutral library base name without lib/.so, e.g. render_aux"},
					"listen_port":     map[string]any{"type": "integer", "description": "Localhost port for listen mode (e.g. 29142, avoid default 27042)"},
					"target_smali":    map[string]any{"type": "string", "description": "Optional smali file path for loadLibrary injection (auto-detected if omitted)"},
					"embedded_script": map[string]any{"type": "string", "description": "Backend script_id to embed when mode='embedded'"},
				},
			},
			[]string{"mode"},
		),
		toolDef(
			"build_and_sign_apk",
			"Rebuild 02_decompiled/ with apktool b, zipalign, sign with apksigner, and verify the signature.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"output_tag": map[string]any{"type": "string", "description": "Short build label, e.g. gadget_harness or patched_v1"},
				},
			},
			[]string{"output_tag"},
		),
		toolDef(
			"install_and_launch_target",
			"Install the built APK via Shizuku (or Accessibility fallback), optionally grant storage permission, force-stop any prior instance, and launch the main activity.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"apk_rel_path":      map[string]any{"type": "string", "description": "Path to signed APK returned by build_and_sign_apk"},
					"clean_reinstall":   map[string]any{"type": "boolean", "description": "Uninstall first to wipe stale extracted native libs/oat caches"},
					"grant_storage":     map[string]any{"type": "boolean", "description": "Grant MANAGE_EXTERNAL_STORAGE via Shizuku appops"},
					"observe_sec":       map[string]any{"type": "integer", "description": "Seconds to observe after launch when NOT attaching Frida (default 8)"},
					"wait_for_frida":    map[string]any{"type": "boolean", "description": "If true, launch and return immediately so run_frida_session can attach"},
				},
			},
			[]string{"apk_rel_path"},
		),
		toolDef(
			"run_frida_session",
			"Hot-reload and execute one or more backend Frida scripts against the running Gadget harness (ZERO repacking needed). Returns combined Frida stdout, Shizuku logcat/tombstone crash traces, and Accessibility UI tree/dialogs/toasts.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"script_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Ordered backend script IDs to inject, e.g. ['frida_universal_diag.js', 'frida_native_jni_ssl_trace.js']"},
					"listen_port":     map[string]any{"type": "integer", "description": "Gadget localhost port configured during inject_frida_gadget_harness"},
					"restart_target":  map[string]any{"type": "boolean", "description": "Force-stop and relaunch target app before attaching (default true)"},
					"timeout_sec":     map[string]any{"type": "integer", "description": "Observation duration in seconds (default 14, max 45)"},
					"capture_ui_tree": map[string]any{"type": "boolean", "description": "Capture Accessibility UI tree, dialogs, and toasts (default true)"},
				},
			},
			[]string{"script_ids"},
		),
		toolDef(
			"read_live_ui_state",
			"Query the Android Accessibility Service for the current foreground package, activity name, visible UI text nodes, alert dialogs, recent toasts, and whether the app appears stuck on a splash screen.",
			map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			nil,
		),
		toolDef(
			"run_backend_python_script",
			"Execute a backend Python analysis/utility script locally on the device against 02_decompiled/ or a specific file.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"script_id": map[string]any{"type": "string", "description": "Backend python script ID, e.g. py_elf_analyzer.py"},
					"args":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CLI arguments to pass to the script"},
				},
			},
			[]string{"script_id"},
		),
		toolDef(
			"finalize_and_export",
			"Produce the final verified APK (optionally stripping temporary Frida Gadget if static patches are sufficient), save all diffs/scripts/logs and mission_report.md into 07_output/, and run a clean final launch verification.",
			map[string]any{
				"type": "object",
				"properties": map[string]any{
					"strip_gadget":   map[string]any{"type": "boolean", "description": "True if static smali/.so patches work standalone without Frida Gadget"},
					"final_apk_name": map[string]any{"type": "string", "description": "Output APK filename, e.g. app_fixed_signed.apk"},
					"report_md":      map[string]any{"type": "string", "description": "Concise markdown summary of root causes, exact patches, and verification status"},
					"verify_boot":    map[string]any{"type": "boolean", "description": "Install and observe a clean boot for 8 seconds to verify zero crashes/blocks (default true)"},
				},
			},
			[]string{"strip_gadget", "final_apk_name", "report_md"},
		),
	}
}

func toolDef(name, description string, params map[string]any, required []string) groq.Tool {
	if len(required) > 0 {
		params["required"] = required
	}
	return groq.Tool{
		Type: "function",
		Function: groq.ToolFunction{
			Name:        name,
			Description: description,
			Parameters:  params,
		},
	}
}
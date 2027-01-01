package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"docdev-apklab-backend/config"
	"docdev-apklab-backend/groq"
	"docdev-apklab-backend/scripts"
	"docdev-apklab-backend/session"
)

// MissionRequest is the JSON payload accepted by POST /api/v1/sessions.
type MissionRequest struct {
	UserPrompt           string             `json:"user_prompt"`
	APKMeta              APKMetadata        `json:"apk_meta"`
	DeviceCapabilities   DeviceCapabilities `json:"device_capabilities"`
	RequirePatchApproval bool               `json:"require_patch_approval,omitempty"`
	MaxIterations        int                `json:"max_iterations,omitempty"`
	Playbook             []PlaybookLesson   `json:"playbook,omitempty"`
	SyncedScripts        []scripts.Script   `json:"synced_scripts,omitempty"`
}

// Orchestrator drives autonomous reverse-engineering missions on the Go server.
type Orchestrator struct {
	cfg        *config.Config
	groqClient *groq.Client
	scriptsMgr *scripts.Manager
	playbook   *PlaybookStore
	compressor *Compressor
	hub        *session.Hub
}

// NewOrchestrator wires together Groq, scripts, playbook, log compressor, and session hub.
func NewOrchestrator(
	cfg *config.Config,
	groqClient *groq.Client,
	scriptsMgr *scripts.Manager,
	playbook *PlaybookStore,
	hub *session.Hub,
) *Orchestrator {
	ensureAntiGemBuiltinScript(scriptsMgr)
	return &Orchestrator{
		cfg:        cfg,
		groqClient: groqClient,
		scriptsMgr: scriptsMgr,
		playbook:   playbook,
		compressor: NewCompressor(groqClient, cfg.CompressChars),
		hub:        hub,
	}
}

// StartMission creates a session, merges synced state from Android, and launches the autonomous loop asynchronously.
func (o *Orchestrator) StartMission(req MissionRequest) (*session.Session, error) {
	if strings.TrimSpace(req.UserPrompt) == "" {
		return nil, errors.New("user_prompt is required")
	}

	if len(req.Playbook) > 0 {
		o.playbook.MergeFromClient(req.Playbook)
	}
	if len(req.SyncedScripts) > 0 {
		o.scriptsMgr.ImportSynced(req.SyncedScripts)
	}

	maxIter := req.MaxIterations
	if maxIter <= 0 || maxIter > 30 {
		maxIter = o.cfg.MaxIterations
	}

	pkg := strings.TrimSpace(req.APKMeta.PackageName)
	if pkg == "" {
		pkg = "unknown.apk"
	}

	sess := o.hub.Create(pkg, req.UserPrompt, maxIter, req.RequirePatchApproval)
	go o.runMissionLoop(sess, req)
	return sess, nil
}

func (o *Orchestrator) runMissionLoop(sess *session.Session, req MissionRequest) {
	ctx := sess.Context()
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("internal orchestrator panic: %v", r)
			log.Printf("[orchestrator] %s: %s", sess.ID, msg)
			o.finishMission(sess, "failed", "", "", msg)
		}
	}()

	sess.SetPhase("PLANNING", "Initializing DocDev APKLab autonomous brain")

	matchedLessons := o.playbook.Query(req.UserPrompt+" "+req.APKMeta.PackageName, 4)
	sysPrompt := BuildSystemPrompt(o.scriptsMgr.List("", ""))
	userMsg := BuildMissionUserPrompt(req.UserPrompt, req.APKMeta, req.DeviceCapabilities, matchedLessons)

	messages := []groq.Message{
		{Role: "system", Content: sysPrompt},
		{Role: "user", Content: userMsg},
	}

	var finalAPKPath string
	var state missionState
	remoteSteps := 0
	badJSONStreak := 0

	// PHASE 0 (0 AI TOKENS): Deterministic AntiGem-style pipeline before waking up the AI Brain.
	preflightBrief, preBuiltAPK, preSteps, preCanceled := o.runDeterministicPreflight(sess, req, &state)
	if preCanceled {
		o.finishMission(sess, "canceled", preBuiltAPK, "Mission canceled during deterministic pre-flight.", "canceled")
		return
	}
	if preBuiltAPK != "" {
		finalAPKPath = preBuiltAPK
	}
	remoteSteps += preSteps
	if preflightBrief != "" {
		messages = append(messages, groq.Message{
			Role:    "user",
			Content: preflightBrief,
		})
	}

	maxTotalTurns := sess.MaxIterations * 3
	if maxTotalTurns < 18 {
		maxTotalTurns = 18
	}

	for turn := 1; turn <= maxTotalTurns; turn++ {
		if err := sess.WaitIfPaused(ctx); err != nil {
			o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled while paused.", err.Error())
			return
		}
		if ctx.Err() != nil {
			o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled.", ctx.Err().Error())
			return
		}

		if notes := sess.DrainUserNotes(); len(notes) > 0 {
			combined := "LIVE USER STEERING NOTE:\n- " + strings.Join(notes, "\n- ")
			messages = append(messages, groq.Message{Role: "user", Content: combined})
		}

		messages = pruneMessageHistory(messages, 10, state.Summary())

		callRes, err := o.groqClient.CompletePlanner(ctx, messages, nil, func(from, to, reason string) {
			sess.Publish("account_switch", map[string]any{
				"from_account": from,
				"to_account":   to,
				"reason":       reason,
			})
		})
		if err != nil {
			if ctx.Err() != nil {
				o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled during AI call.", err.Error())
				return
			}
			o.finishMission(sess, "failed", finalAPKPath, "Groq planner error.", err.Error())
			return
		}

		choice := callRes.Response.Choices[0]
		assistantMsg := choice.Message
		sess.RecordModelUsage(callRes.AccountLabel, callRes.ModelUsed, callRes.Response.Usage.TotalTokens)

		rawContent := strings.TrimSpace(assistantMsg.Content)
		dec, parseErr := parseAgentTurn(rawContent)
		if parseErr != nil {
			badJSONStreak++
			if badJSONStreak >= 3 {
				summary := rawContent
				if summary == "" {
					summary = "Mission stopped after repeated non-JSON responses."
				}
				o.finishMission(sess, "completed", finalAPKPath, summary, "")
				return
			}
			messages = append(messages,
				groq.Message{Role: "assistant", Content: truncateText(rawContent, 400)},
				groq.Message{Role: "user", Content: `Invalid format. Reply ONLY with one valid JSON object: {"phase":"...","thought":"...","action":"tool","tool":"<name>","args":{...}} or {"phase":"DONE","action":"final","final_summary":"..."}`},
			)
			continue
		}
		badJSONStreak = 0

		thoughtText := strings.TrimSpace(dec.Thought)
		if thoughtText == "" {
			thoughtText = strings.TrimSpace(assistantMsg.Reasoning)
		}
		sess.Publish("thought", map[string]any{
			"turn":           turn,
			"iteration":      remoteSteps,
			"model":          callRes.ModelUsed,
			"account":        callRes.AccountLabel,
			"content":        thoughtText,
			"reasoning":      truncateText(strings.TrimSpace(assistantMsg.Reasoning), 600),
			"tokens_total":   callRes.Response.Usage.TotalTokens,
			"latency_ms":     callRes.LatencyMS,
			"has_tool_calls": dec.Action == "tool",
		})

		compactAssistant := mustJSON(map[string]any{
			"phase":   dec.Phase,
			"thought": truncateText(thoughtText, 180),
			"action":  dec.Action,
			"tool":    dec.Tool,
			"args":    dec.Args,
		})
		messages = append(messages, groq.Message{Role: "assistant", Content: compactAssistant})

		if dec.Action == "final" || strings.TrimSpace(dec.Tool) == "" {
			summary := strings.TrimSpace(dec.FinalSummary)
			if summary == "" {
				summary = thoughtText
			}
			if summary == "" {
				summary = "Mission completed."
			}
			o.finishMission(sess, "completed", finalAPKPath, summary, "")
			return
		}

		toolName := strings.TrimSpace(dec.Tool)
		args := dec.Args
		if args == nil {
			args = map[string]any{}
		}
		o.updatePhaseForTool(sess, toolName)

		var toolOutput string
		var toolOK bool
		var detectedErrSig string

		if isSmartLocalTool(toolName) {
			toolOutput, toolOK = o.executeLocalTool(sess, toolName, args)
			if !toolOK {
				detectedErrSig = NormalizeErrorSignature(toolOutput)
			} else if toolName == "patch_backend_script" {
				state.AddPatchedScript(strArg(args, "script_id"))
			}
			sess.AddJournal(toolName, toolOK, detectedErrSig, truncateText(toolOutput, 180))
		} else {
			remoteSteps++
			sess.SetIteration(remoteSteps)

			if isPatchingTool(toolName) {
				if err := sess.WaitForPatchApproval(ctx, toolName, args); err != nil {
					if errors.Is(err, session.ErrApprovalRejected) {
						messages = append(messages, groq.Message{
							Role:    "user",
							Content: fmt.Sprintf("[TOOL RESULT: %s | ok=false]\nUser rejected this patch. Propose an alternative or safer approach.", toolName),
						})
						continue
					}
					o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled while awaiting approval.", err.Error())
					return
				}
			}

			enrichedArgs, routeNote, resolveErr := o.enrichRemoteToolArgs(toolName, args, req.APKMeta, req.DeviceCapabilities, &state)
			if resolveErr != nil {
				messages = append(messages, groq.Message{
					Role:    "user",
					Content: fmt.Sprintf("[TOOL RESULT: %s | ok=false]\nerror: %s", toolName, resolveErr.Error()),
				})
				continue
			}

			res, dispErr := sess.DispatchAndWait(ctx, toolName, enrichedArgs, o.cfg.ToolTimeout)
			if errors.Is(dispErr, session.ErrSessionCanceled) {
				o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled.", dispErr.Error())
				return
			}

			toolOK = res.OK && dispErr == nil
			if p := extractFinalAPKPath(toolName, res); p != "" {
				finalAPKPath = p
			}
			state.RecordRemote(toolName, enrichedArgs, toolOK, finalAPKPath)

			if diffStr, ok := res.Artifacts["diff"].(string); ok && strings.TrimSpace(diffStr) != "" {
				sess.Publish("diff_preview", map[string]any{
					"tool_name": toolName,
					"target":    args["rel_path"],
					"so_target": args["so_rel_path"],
					"diff":      diffStr,
				})
			}

			rawCombined := formatRemoteToolOutput(res)
			detectedErrSig = NormalizeErrorSignature(rawCombined)
			streak := sess.AddJournal(toolName, toolOK, detectedErrSig, buildJournalSummary(res))

			distilled, compressed := o.compressor.CompressIfNeeded(ctx, toolName, rawCombined)
			if compressed {
				sess.Publish("telemetry_compressed", map[string]any{
					"tool_name":  toolName,
					"raw_chars":  len(rawCombined),
					"kept_chars": len(distilled),
				})
			}
			toolOutput = truncateText(distilled, 2400)
			if routeNote != "" {
				toolOutput = routeNote + "\n" + toolOutput
			}

			if detectedErrSig != "" {
				state.LastError = detectedErrSig
				lessons := o.playbook.Query(detectedErrSig+" "+res.Error+" "+res.Stderr, 2)
				if streak >= 2 {
					toolOutput += "\n\n" + BuildEscalationDirective(detectedErrSig, streak, lessons)
					sess.Publish("strategy_pivot", map[string]any{
						"error_signature": detectedErrSig,
						"repeat_count":    streak,
					})
				} else if len(lessons) > 0 {
					toolOutput += "\n\n[PLAYBOOK]\n"
					for _, l := range lessons {
						toolOutput += fmt.Sprintf("- %s -> %s\n", l.ErrorSignature, l.FixStrategy)
					}
				}
			}
		}

		obs := fmt.Sprintf("[TOOL RESULT: %s | ok=%v]\n%s", toolName, toolOK, truncateText(toolOutput, 2600))
		if remoteSteps >= sess.MaxIterations {
			obs += fmt.Sprintf("\n\n[BUDGET] Reached %d/%d remote steps. Call finalize_and_export or return action=\"final\" now.", remoteSteps, sess.MaxIterations)
		}
		messages = append(messages, groq.Message{Role: "user", Content: obs})
	}

	o.finishMission(sess, "completed", finalAPKPath, "Mission reached maximum turns; inspect saved workspace and journal for details.", "")
}

func (o *Orchestrator) executeLocalTool(sess *session.Session, name string, args map[string]any) (string, bool) {
	switch name {
	case "list_backend_scripts":
		cat := strArg(args, "category")
		q := strArg(args, "query")
		items := o.scriptsMgr.List(cat, q)
		return mustJSON(map[string]any{"ok": true, "count": len(items), "scripts": items}), true

	case "find_in_backend_script":
		id := strArg(args, "script_id")
		query := strArg(args, "find")
		ctxLines := intArg(args, "context_lines", 10)
		if ctxLines < 2 || ctxLines > 25 {
			ctxLines = 10
		}
		sc, ok := o.scriptsMgr.Get(id)
		if !ok {
			return mustJSON(map[string]any{"ok": false, "error": "script not found: " + id}), false
		}
		return findInScript(sc, query, ctxLines), true

	case "get_tool_help":
		return toolHelpText(strArg(args, "tool_name")), true

	case "get_backend_script":
		id := strArg(args, "script_id")
		startLine := intArg(args, "start_line", 1)
		endLine := intArg(args, "end_line", 0)
		capped := false
		if endLine <= 0 || endLine-startLine >= 60 {
			endLine = startLine + 59
			capped = true
		}
		slice, meta, err := o.scriptsMgr.GetSlice(id, startLine, endLine)
		if err != nil {
			return mustJSON(map[string]any{"ok": false, "error": err.Error()}), false
		}
		note := ""
		if capped && meta.LineCount > endLine {
			note = "\n[Capped to 60 lines to save tokens. Use find_in_backend_script(script_id, find) to jump directly to a target hook/function.]"
		}
		return fmt.Sprintf("Script: %s (v%d, %d lines)\n%s%s", meta.ID, meta.Version, meta.LineCount, slice, note), true

	case "patch_backend_script":
		id := strArg(args, "script_id")
		note := strArg(args, "note")
		edits, err := parseEditsArg(args["edits"])
		if err != nil {
			return mustJSON(map[string]any{"ok": false, "error": err.Error()}), false
		}
		res, err := o.scriptsMgr.Patch(id, edits, note)
		if err != nil {
			return mustJSON(map[string]any{"ok": false, "error": err.Error()}), false
		}
		sess.Publish("diff_preview", map[string]any{
			"tool_name":   "patch_backend_script",
			"script_id":   res.ScriptID,
			"old_version": res.OldVersion,
			"new_version": res.NewVersion,
			"diff":        res.Diff,
		})
		return mustJSON(map[string]any{"ok": true, "result": res}), true

	case "create_backend_script":
		s, err := o.scriptsMgr.Create(scripts.Script{
			ID:          strArg(args, "script_id"),
			Category:    strArg(args, "category"),
			Title:       strArg(args, "title"),
			Description: strArg(args, "description"),
			Content:     strArg(args, "content"),
		})
		if err != nil {
			return mustJSON(map[string]any{"ok": false, "error": err.Error()}), false
		}
		return mustJSON(map[string]any{
			"ok":         true,
			"script_id":  s.ID,
			"version":    s.Version,
			"line_count": s.LineCount,
		}), true

	case "rollback_backend_script":
		id := strArg(args, "script_id")
		targetVer := intArg(args, "target_version", 0)
		s, err := o.scriptsMgr.Rollback(id, targetVer)
		if err != nil {
			return mustJSON(map[string]any{"ok": false, "error": err.Error()}), false
		}
		return mustJSON(map[string]any{"ok": true, "script_id": s.ID, "version": s.Version}), true

	case "query_playbook":
		q := strArg(args, "query")
		limit := intArg(args, "limit", 4)
		lessons := o.playbook.Query(q, limit)
		return mustJSON(map[string]any{"ok": true, "count": len(lessons), "lessons": lessons}), true

	case "record_playbook_lesson":
		lesson := o.playbook.Record(
			strArg(args, "error_signature"),
			strArg(args, "category"),
			strArg(args, "root_cause"),
			strArg(args, "fix_strategy"),
			strSliceArg(args, "match_keywords"),
			strSliceArg(args, "recommended_tools"),
			boolArg(args, "verified", true),
		)
		sess.Publish("playbook_update", map[string]any{"lesson": lesson})
		return mustJSON(map[string]any{"ok": true, "lesson": lesson}), true

	default:
		return mustJSON(map[string]any{"ok": false, "error": "unknown server tool: " + name}), false
	}
}

func bindScriptMeta(content string, meta APKMetadata) string {
	r := strings.NewReplacer(
		"__ORIG_APK_PATH__", meta.APKPath,
		"__TARGET_PKG__", meta.PackageName,
		"__ORIG_CERT_SHA256__", meta.CertSHA256,
	)
	return r.Replace(content)
}

func (o *Orchestrator) enrichRemoteToolArgs(toolName string, args map[string]any, meta APKMetadata, caps DeviceCapabilities, state *missionState) (map[string]any, string, error) {
	enriched := make(map[string]any, len(args)+3)
	for k, v := range args {
		enriched[k] = v
	}
	var routeNote string

	switch toolName {
	case "run_frida_session":
		if !caps.FridaClientReady {
			return nil, "", errors.New("frida_client_ready=false on device; use inject_frida_gadget_harness(mode=\"embedded\", embedded_script=\"frida_antigem_core.js\") + build_and_sign_apk + install_and_launch_target(wait_for_frida=false) instead")
		}
		ids := strSliceArg(args, "script_ids")
		if len(ids) == 0 {
			return nil, "", errors.New("run_frida_session requires at least one script_id in script_ids")
		}
		resolved := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			sc, ok := o.scriptsMgr.Get(id)
			if !ok {
				return nil, "", fmt.Errorf("backend script not found: %s", id)
			}
			resolved = append(resolved, map[string]any{
				"id":      sc.ID,
				"version": sc.Version,
				"sha256":  sc.SHA256,
				"content": bindScriptMeta(sc.Content, meta),
			})
		}
		enriched["_resolved_scripts"] = resolved

	case "run_backend_python_script":
		id := strArg(args, "script_id")
		sc, ok := o.scriptsMgr.Get(id)
		if !ok {
			return nil, "", fmt.Errorf("backend python script not found: %s", id)
		}
		enriched["_resolved_script"] = map[string]any{
			"id":      sc.ID,
			"version": sc.Version,
			"sha256":  sc.SHA256,
			"content": sc.Content,
		}

	case "inject_frida_gadget_harness":
		mode := strArg(args, "mode")
		if mode == "" {
			if caps.FridaClientReady {
				mode = "listen"
			} else {
				mode = "embedded"
			}
			enriched["mode"] = mode
		}
		if mode == "listen" && !caps.FridaClientReady {
			mode = "embedded"
			enriched["mode"] = "embedded"
			if strArg(enriched, "embedded_script") == "" {
				enriched["embedded_script"] = "frida_native_jni_ssl_trace.js"
			}
			routeNote = "[SMART ROUTER] frida_client_ready=false -> auto-switched Gadget to mode=\"embedded\" with " + strArg(enriched, "embedded_script")
		}
		if mode == "embedded" {
			id := strArg(enriched, "embedded_script")
			if id == "" {
				id = "frida_native_jni_ssl_trace.js"
				enriched["embedded_script"] = id
			}
			sc, ok := o.scriptsMgr.Get(id)
			if !ok {
				return nil, "", fmt.Errorf("embedded_script not found: %s", id)
			}
			enriched["_resolved_script"] = map[string]any{
				"id":      sc.ID,
				"version": sc.Version,
				"sha256":  sc.SHA256,
				"content": bindScriptMeta(sc.Content, meta),
			}
		}

	case "install_and_launch_target":
		if state != nil && state.GadgetMode == "embedded" && boolArg(args, "wait_for_frida", false) {
			enriched["wait_for_frida"] = false
			routeNote = "[SMART ROUTER] Gadget is in embedded mode -> set wait_for_frida=false so app runs and streams logcat."
		}
	}

	return enriched, routeNote, nil
}

func (o *Orchestrator) finishMission(sess *session.Session, status, finalAPK, summary, lastErr string) {
	sess.MarkFinished(status, finalAPK, summary, lastErr)
	snap := sess.Snapshot()
	sess.Publish("mission_complete", map[string]any{
		"session_id":        snap.SessionID,
		"status":            snap.Status,
		"final_apk_path":    snap.FinalAPKPath,
		"summary":           snap.FinalSummary,
		"error":             snap.LastError,
		"total_tokens_used": snap.TotalTokensUsed,
		"iterations":        snap.Iteration,
		"journal":           snap.Journal,
		"playbook":          o.playbook.ExportAll(),
		"synced_scripts":    o.scriptsMgr.ExportModifiedOrCustom(),
	})
}

func (o *Orchestrator) updatePhaseForTool(sess *session.Session, toolName string) {
	switch toolName {
	case "decode_apk", "inspect_apk_structure", "scan_harmful_behaviors", "grep_smali", "read_file_slice", "analyze_native_so", "run_backend_python_script":
		sess.SetPhase("STATIC_RECON", "Running "+toolName)
	case "inject_frida_gadget_harness", "build_and_sign_apk", "sanitize_resources":
		sess.SetPhase("INSTRUMENTING", "Running "+toolName)
	case "install_and_launch_target", "run_frida_session", "read_live_ui_state":
		sess.SetPhase("RUNTIME_DEBUG", "Running "+toolName)
	case "apply_find_replace", "apply_native_so_patch", "patch_backend_script", "create_checkpoint", "rollback_checkpoint":
		sess.SetPhase("AUTO_PATCHING", "Running "+toolName)
	case "finalize_and_export":
		sess.SetPhase("FINAL_BAKING", "Building & verifying final APK")
	}
}

func isPatchingTool(name string) bool {
	return name == "apply_find_replace" || name == "apply_native_so_patch"
}

func formatRemoteToolOutput(res session.ToolResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tool=%s ok=%v duration_ms=%d\n", res.ToolName, res.OK, res.DurationMS)
	if res.Error != "" {
		fmt.Fprintf(&b, "error: %s\n", res.Error)
	}
	if len(res.Artifacts) > 0 {
		if raw, err := json.Marshal(res.Artifacts); err == nil {
			fmt.Fprintf(&b, "artifacts: %s\n", string(raw))
		}
	}
	if strings.TrimSpace(res.Stdout) != "" {
		b.WriteString("--- stdout ---\n")
		b.WriteString(strings.TrimSpace(res.Stdout))
		b.WriteByte('\n')
	}
	if strings.TrimSpace(res.Stderr) != "" {
		b.WriteString("--- stderr ---\n")
		b.WriteString(strings.TrimSpace(res.Stderr))
		b.WriteByte('\n')
	}
	return strings.TrimSpace(b.String())
}

func buildJournalSummary(res session.ToolResult) string {
	if res.OK {
		if res.Stdout != "" {
			return truncateText(strings.ReplaceAll(strings.TrimSpace(res.Stdout), "\n", " | "), 180)
		}
		return "ok"
	}
	if res.Error != "" {
		return truncateText(res.Error, 180)
	}
	return truncateText(strings.ReplaceAll(strings.TrimSpace(res.Stderr), "\n", " | "), 180)
}

func extractFinalAPKPath(toolName string, res session.ToolResult) string {
	if !res.OK || res.Artifacts == nil {
		return ""
	}
	if toolName == "finalize_and_export" || toolName == "build_and_sign_apk" {
		if p, ok := res.Artifacts["final_apk_path"].(string); ok && p != "" {
			return p
		}
		if p, ok := res.Artifacts["signed_apk_path"].(string); ok && p != "" {
			return p
		}
	}
	return ""
}

func pruneMessageHistory(msgs []groq.Message, maxMsgs int, stateSummary string) []groq.Message {
	if len(msgs) <= maxMsgs {
		return msgs
	}
	cut := len(msgs) - (maxMsgs - 3)
	if cut < 2 {
		cut = 2
	}
	out := make([]groq.Message, 0, maxMsgs)
	out = append(out, msgs[0], msgs[1], groq.Message{
		Role:    "user",
		Content: "[ROLLED MEMORY — earlier verbose turns trimmed]\n" + stateSummary,
	})
	out = append(out, msgs[cut:]...)
	return out
}

type agentTurnDecision struct {
	Phase        string         `json:"phase"`
	Thought      string         `json:"thought"`
	Action       string         `json:"action"`
	Tool         string         `json:"tool"`
	Args         map[string]any `json:"args"`
	Parameters   map[string]any `json:"parameters"`
	FinalSummary string         `json:"final_summary"`
	Summary      string         `json:"summary"`
}

func parseAgentTurn(raw string) (*agentTurnDecision, error) {
	jsonStr := extractFirstJSONObject(raw)
	if jsonStr == "" {
		return nil, errors.New("no JSON object found in assistant response")
	}
	var dec agentTurnDecision
	if err := json.Unmarshal([]byte(jsonStr), &dec); err != nil {
		return nil, err
	}
	if len(dec.Args) == 0 && len(dec.Parameters) > 0 {
		dec.Args = dec.Parameters
	}
	if dec.Args == nil {
		dec.Args = map[string]any{}
	}
	if dec.FinalSummary == "" && dec.Summary != "" {
		dec.FinalSummary = dec.Summary
	}
	dec.Action = strings.ToLower(strings.TrimSpace(dec.Action))
	if dec.Action == "" {
		if strings.TrimSpace(dec.Tool) != "" {
			dec.Action = "tool"
		} else if strings.TrimSpace(dec.FinalSummary) != "" {
			dec.Action = "final"
		}
	}
	if dec.Action != "tool" && dec.Action != "final" {
		return nil, fmt.Errorf("invalid action %q", dec.Action)
	}
	return &dec, nil
}

func extractFirstJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return ""
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

func isSmartLocalTool(name string) bool {
	return IsServerLocalTool(name) || name == "find_in_backend_script" || name == "get_tool_help"
}

type missionState struct {
	Decoded        bool
	Inspected      bool
	GadgetInjected bool
	GadgetMode     string
	LastBuiltAPK   string
	PatchedScripts []string
	PatchedFiles   []string
	LastError      string
}

func (m *missionState) AddPatchedScript(id string) {
	if id == "" {
		return
	}
	for _, s := range m.PatchedScripts {
		if s == id {
			return
		}
	}
	m.PatchedScripts = append(m.PatchedScripts, id)
}

func (m *missionState) RecordRemote(toolName string, args map[string]any, ok bool, builtAPK string) {
	if !ok {
		return
	}
	switch toolName {
	case "decode_apk":
		m.Decoded = true
	case "inspect_apk_structure":
		m.Inspected = true
	case "inject_frida_gadget_harness":
		m.GadgetInjected = true
		m.GadgetMode = strArg(args, "mode")
	case "build_and_sign_apk", "finalize_and_export":
		if builtAPK != "" {
			m.LastBuiltAPK = builtAPK
		}
	case "apply_find_replace":
		if p := strArg(args, "rel_path"); p != "" {
			m.PatchedFiles = append(m.PatchedFiles, p)
		}
	case "apply_native_so_patch":
		if p := strArg(args, "so_rel_path"); p != "" {
			m.PatchedFiles = append(m.PatchedFiles, p)
		}
	}
}

func (m *missionState) Summary() string {
	return fmt.Sprintf(
		"State: decoded=%v | inspected=%v | gadget=%v(%s) | last_apk=%s | patched_scripts=%v | patched_files=%v | last_err=%s",
		m.Decoded, m.Inspected, m.GadgetInjected, m.GadgetMode, m.LastBuiltAPK, m.PatchedScripts, m.PatchedFiles, m.LastError,
	)
}

func findInScript(sc scripts.Script, query string, ctxLines int) string {
	norm := strings.ReplaceAll(sc.Content, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	q := strings.TrimSpace(query)
	qLower := strings.ToLower(q)

	type span struct{ lo, hi int }
	var spans []span

	if qLower != "" {
		firstLineQ := strings.Split(qLower, "\n")[0]
		for i, ln := range lines {
			if strings.Contains(strings.ToLower(ln), firstLineQ) {
				lo := i - ctxLines
				if lo < 0 {
					lo = 0
				}
				hi := i + ctxLines
				if hi >= len(lines) {
					hi = len(lines) - 1
				}
				if len(spans) > 0 && lo <= spans[len(spans)-1].hi+1 {
					if hi > spans[len(spans)-1].hi {
						spans[len(spans)-1].hi = hi
					}
				} else {
					spans = append(spans, span{lo: lo, hi: hi})
				}
				if len(spans) >= 4 {
					break
				}
			}
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Script: %s (v%d, %d lines) | find=%q\n", sc.ID, sc.Version, len(lines), q)
	if len(spans) == 0 {
		sb.WriteString("No exact match. Compact function/hook outline (pick a keyword or line range):\n")
		shown := 0
		for i, ln := range lines {
			trim := strings.TrimSpace(ln)
			if strings.HasPrefix(trim, "function ") ||
				strings.HasPrefix(trim, "def ") ||
				strings.HasPrefix(trim, "class ") ||
				strings.Contains(trim, "Interceptor.attach") ||
				strings.Contains(trim, "Java.perform") ||
				strings.HasPrefix(trim, "const ") {
				fmt.Fprintf(&sb, "%4d | %s\n", i+1, truncateText(ln, 110))
				shown++
				if shown >= 28 {
					break
				}
			}
		}
		return sb.String()
	}

	for idx, sp := range spans {
		if idx > 0 {
			sb.WriteString("---\n")
		}
		for i := sp.lo; i <= sp.hi; i++ {
			fmt.Fprintf(&sb, "%4d | %s\n", i+1, lines[i])
		}
	}
	return sb.String()
}

func toolHelpText(name string) string {
	docs := map[string]string{
		"inject_frida_gadget_harness": `inject_frida_gadget_harness: {mode:"listen"|"embedded", stealth_lib?:"libaudio_fx.so", port?:29142, embedded_script?:"frida_native_jni_ssl_trace.js"}`,
		"patch_backend_script":        `patch_backend_script: {script_id:"...", note:"...", edits:[{find:"exact multi-line snippet", replace:"new snippet", expected_occurrences:1}]}`,
		"apply_find_replace":          `apply_find_replace: {rel_path:"smali/...", edits:[{find:"exact snippet", replace:"replacement", expected_occurrences:1}]}`,
		"apply_native_so_patch":       `apply_native_so_patch: {so_rel_path:"lib/arm64-v8a/libfoo.so", file_offset_hex:"0x1234", expected_hex:"...", replacement_hex:"1f2003d5", note:"..."}`,
		"install_and_launch_target":   `install_and_launch_target: {apk_rel_path?:"gadget.signed.apk", wait_for_frida?:false, observe_sec?:12}`,
		"run_frida_session":           `run_frida_session: {script_ids:["frida_native_jni_ssl_trace.js"], timeout_sec?:15}`,
	}
	if d, ok := docs[name]; ok {
		return d
	}
	return "Tool '" + name + "' uses the exact parameters shown in the compact tool menu."
}

func parseEditsArg(raw any) ([]scripts.FindReplaceEdit, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid edits field: %w", err)
	}
	var edits []scripts.FindReplaceEdit
	if err := json.Unmarshal(b, &edits); err != nil {
		return nil, fmt.Errorf("invalid edits array: %w", err)
	}
	return edits, nil
}

func strArg(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func intArg(m map[string]any, key string, def int) int {
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	}
	return def
}

func boolArg(m map[string]any, key string, def bool) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	return def
}

func strSliceArg(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		if ss, ok2 := m[key].([]string); ok2 {
			return ss
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error())
	}
	return string(b)
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
func (o *Orchestrator) runDeterministicPreflight(
	sess *session.Session,
	req MissionRequest,
	state *missionState,
) (brief string, builtAPK string, steps int, canceled bool) {
	sessCtx := sess.Context()
	var sb strings.Builder
	sb.WriteString("=== PHASE 0 AUTO-PIPELINE BRIEF (0 AI TOKENS USED) ===\n")

	runStep := func(tool string, args map[string]any) (session.ToolResult, bool, bool) {
		o.updatePhaseForTool(sess, tool)
		enriched, _, err := o.enrichRemoteToolArgs(tool, args, req.APKMeta, req.DeviceCapabilities, state)
		if err != nil {
			return session.ToolResult{ToolName: tool, OK: false, Error: err.Error()}, false, false
		}
		steps++
		sess.SetIteration(steps)
		res, dispErr := sess.DispatchAndWait(sessCtx, tool, enriched, o.cfg.ToolTimeout)
		if errors.Is(dispErr, session.ErrSessionCanceled) || sessCtx.Err() != nil {
			return res, false, true
		}
		ok := res.OK && dispErr == nil
		if p := extractFinalAPKPath(tool, res); p != "" {
			builtAPK = p
		}
		state.RecordRemote(tool, enriched, ok, builtAPK)
		sig := NormalizeErrorSignature(formatRemoteToolOutput(res))
		sess.AddJournal(tool, ok, sig, buildJournalSummary(res))
		return res, ok, false
	}

	// 1. Decode APK (auto-fallback to no_res=true if aapt2 resources break)
	decRes, decOK, stop := runStep("decode_apk", map[string]any{"no_res": false})
	if stop {
		return "", builtAPK, steps, true
	}
	decodedNoRes := false
	if !decOK {
		decRes, decOK, stop = runStep("decode_apk", map[string]any{"no_res": true})
		if stop {
			return "", builtAPK, steps, true
		}
		decodedNoRes = decOK
	}
	if !decOK {
		fmt.Fprintf(&sb, "[DECODE FAILED] %s\n", truncateText(formatRemoteToolOutput(decRes), 600))
		return sb.String(), builtAPK, steps, false
	}

	// 2. Structure + Stack & Packer fingerprinting
	insRes, insOK, stop := runStep("inspect_apk_structure", map[string]any{})
	if stop {
		return "", builtAPK, steps, true
	}
	insOut := formatRemoteToolOutput(insRes)
	stackInfo, isPacked := fingerprintStack(insOut)
	fmt.Fprintf(&sb, "[STACK] %s | packed=%v | no_res=%v | ok=%v\n%s\n\n", stackInfo, isPacked, decodedNoRes, insOK, truncateText(insOut, 850))

	// 3. One-shot static behavior scan (replaces 4-5 manual grep_smali turns)
	scanRes, _, stop := runStep("scan_harmful_behaviors", map[string]any{})
	if stop {
		return "", builtAPK, steps, true
	}
	fmt.Fprintf(&sb, "[STATIC SCAN]\n%s\n\n", truncateText(formatRemoteToolOutput(scanRes), 600))

	// 4. Auto Frida Gadget + Signature Killer + Packer Unpacker whenever runtime work is needed
	lowPrompt := strings.ToLower(req.UserPrompt)
	wantsRuntime := isPacked ||
		strings.Contains(lowPrompt, "frida") ||
		strings.Contains(lowPrompt, "gadget") ||
		strings.Contains(lowPrompt, "api") ||
		strings.Contains(lowPrompt, "traffic") ||
		strings.Contains(lowPrompt, "runtime") ||
		strings.Contains(lowPrompt, "ssl") ||
		strings.Contains(lowPrompt, "unpack") ||
		strings.Contains(lowPrompt, "crash") ||
		strings.Contains(lowPrompt, "bypass") ||
		strings.Contains(lowPrompt, "fix") ||
		strings.Contains(lowPrompt, "sig")

	if !wantsRuntime {
		sb.WriteString("Static recon finished. Perform only the targeted analysis or edits requested.\n")
		return sb.String(), builtAPK, steps, false
	}

	mode := "embedded"
	if req.DeviceCapabilities.FridaClientReady {
		mode = "listen"
	}
	gadgetArgs := map[string]any{
		"mode":            mode,
		"stealth_lib":     "libmedia_codec_ext.so",
		"port":            29417,
		"embedded_script": "frida_antigem_core.js",
	}

	injRes, injOK, stop := runStep("inject_frida_gadget_harness", gadgetArgs)
	if stop {
		return "", builtAPK, steps, true
	}

	bldOK := false
	var bldRes session.ToolResult
	if injOK {
		bldRes, bldOK, stop = runStep("build_and_sign_apk", map[string]any{"output_tag": "gadget"})
		if stop {
			return "", builtAPK, steps, true
		}
		if !bldOK && !decodedNoRes {
			_, _, stop = runStep("sanitize_resources", map[string]any{})
			if stop {
				return "", builtAPK, steps, true
			}
			bldRes, bldOK, stop = runStep("build_and_sign_apk", map[string]any{"output_tag": "gadget"})
			if stop {
				return "", builtAPK, steps, true
			}
		}
		if !bldOK && !decodedNoRes {
			_, d2OK, stop := runStep("decode_apk", map[string]any{"no_res": true})
			if stop {
				return "", builtAPK, steps, true
			}
			if d2OK {
				_, _, stop = runStep("inject_frida_gadget_harness", gadgetArgs)
				if stop {
					return "", builtAPK, steps, true
				}
				bldRes, bldOK, stop = runStep("build_and_sign_apk", map[string]any{"output_tag": "gadget"})
				if stop {
					return "", builtAPK, steps, true
				}
			}
		}
	}

	// Self-heal fallback: use Termux `objection patchapk` if smali/apktool injection failed
	if !bldOK && req.APKMeta.APKPath != "" {
		objOut := "/storage/emulated/0/DocDevLab/tools/objection_patched.apk"
		objCmd := fmt.Sprintf("rm -f '%s' && objection patchapk -s '%s' -a arm64-v8a -d '%s' 2>&1 || true", objOut, req.APKMeta.APKPath, objOut)
		oRes, oOK, stop := runStep("run_termux_shell", map[string]any{"command": objCmd, "timeout_sec": 240})
		if stop {
			return "", builtAPK, steps, true
		}
		if oOK && strings.Contains(strings.ToLower(oRes.Stdout), "signing") {
			builtAPK = objOut
			bldOK = true
			mode = "listen"
			state.GadgetInjected = true
			state.GadgetMode = "listen"
			sb.WriteString("[AUTO-FALLBACK] objection patchapk succeeded -> " + objOut + "\n")
		} else {
			fmt.Fprintf(&sb, "[BUILD/INJECT FAILED]\ninject=%v\nbuild=%s\nobjection=%s\n", injOK, truncateText(formatRemoteToolOutput(bldRes), 400), truncateText(formatRemoteToolOutput(injRes)+" "+oRes.Stdout, 300))
			return sb.String(), builtAPK, steps, false
		}
	}

	// 5. Auto-install via Shizuku & capture live runtime traffic / unpacked DEX / crash offsets
	if req.DeviceCapabilities.ShizukuReady && builtAPK != "" {
		instRes, instOK, stop := runStep("install_and_launch_target", map[string]any{
			"apk_rel_path":   builtAPK,
			"wait_for_frida": mode == "listen",
			"observe_sec":    12,
		})
		if stop {
			return "", builtAPK, steps, true
		}
		fmt.Fprintf(&sb, "[LIVE LAUNCH] ok=%v | apk=%s\n%s\n\n", instOK, builtAPK, truncateText(formatRemoteToolOutput(instRes), 850))

		if instOK && mode == "listen" && req.DeviceCapabilities.FridaClientReady {
			fridaRes, fridaOK, stop := runStep("run_frida_session", map[string]any{
				"script_ids":  []string{"frida_antigem_core.js", "frida_ssl_unpin.js"},
				"timeout_sec": 15,
			})
			if stop {
				return "", builtAPK, steps, true
			}
			fmt.Fprintf(&sb, "[LIVE FRIDA CAPTURE] ok=%v\n%s\n\n", fridaOK, truncateText(formatRemoteToolOutput(fridaRes), 1000))
		}
	}

	sb.WriteString("Phase 0 complete. If a crash offset, signature kill, or unpacked DEX appeared above, fix/analyze surgically (use find_in_backend_script before patch_backend_script, or run_termux_shell/run_shizuku_shell/interact_ui). Otherwise present verified findings and finalize.\n")
	return sb.String(), builtAPK, steps, false
}

func fingerprintStack(inspectOut string) (string, bool) {
	low := strings.ToLower(inspectOut)
	var tags []string
	packed := false
	packers := []string{"libjiagu", "libdexhelper", "libsecmain", "libtup", "libmobisec", "libbaiduprotect", "libprotectclass", "libkwscmm", "libdxshell", "stubapp", "proxyapplication", "dexprotector", "npmanager"}
	for _, p := range packers {
		if strings.Contains(low, p) {
			packed = true
			tags = append(tags, "Packer("+p+")")
			break
		}
	}
	if strings.Contains(low, "libflutter.so") {
		tags = append(tags, "Flutter")
	}
	if strings.Contains(low, "libil2cpp.so") {
		tags = append(tags, "Unity/IL2CPP")
	}
	if strings.Contains(low, "libhermes.so") || strings.Contains(low, "libreactnativejni.so") {
		tags = append(tags, "ReactNative")
	}
	if strings.Contains(low, "libmono") {
		tags = append(tags, "Xamarin/Mono")
	}
	if len(tags) == 0 {
		tags = append(tags, "Standard Java/Kotlin/Native")
	}
	return strings.Join(tags, "+"), packed
}

func ensureAntiGemBuiltinScript(mgr *scripts.Manager) {
	if _, ok := mgr.Get("frida_antigem_core.js"); ok {
		return
	}
	_, _ = mgr.Create(scripts.Script{
		ID:          "frida_antigem_core.js",
		Category:    "frida",
		Title:       "AntiGem Core (SigKiller + Packer DEX Dumper + SSL + Crash Trap)",
		Description: "Auto-spoofs native/Java APK signature checks, dumps runtime-decrypted DEX from ART memory, traces native SSL/OkHttp API traffic, and logs exact module+offset crashes.",
		Content: `'use strict';
const ORIG_APK_COPY = "__ORIG_APK_PATH__";
const TARGET_PKG = "__TARGET_PKG__";
const ORIG_CERT_HEX = "";
const DUMP_DIR_BASE = "/sdcard/DocDevLab/dumps";

function logTag(tag, msg) { try { console.log("[ANTIGEM][" + tag + "] " + msg); } catch (_) {} }

(function installCrashTrap() {
  Process.setExceptionHandler(function (d) {
    const pm = Process.findModuleByAddress(d.address);
    const pc = pm ? pm.name + "+0x" + d.address.sub(pm.base).toString(16) : d.address;
    const lr = d.context && d.context.lr ? d.context.lr : null;
    const lm = lr ? Process.findModuleByAddress(lr) : null;
    const lrS = lm ? lm.name + "+0x" + lr.sub(lm.base).toString(16) : String(lr || "n/a");
    logTag("CRASH", "type=" + d.type + " PC=" + pc + " LR=" + lrS);
    return false;
  });
  ["exit", "_exit", "abort"].forEach(function (fn) {
    const addr = Module.findExportByName("libc.so", fn);
    if (!addr) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        const bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 6).map(function (a) {
          const m = Process.findModuleByAddress(a);
          return m ? m.name + "+0x" + a.sub(m.base).toString(16) : a;
        }).join(" <- ");
        logTag("KILL", fn + "(" + args[0].toInt32() + ") bt=" + bt);
      }
    });
  });
})();

(function installNativeApkRedirect() {
  if (!ORIG_APK_COPY || ORIG_APK_COPY.indexOf("__") === 0) return;
  const openat = Module.findExportByName("libc.so", "openat") || Module.findExportByName("libc.so", "__openat");
  if (!openat) return;
  Interceptor.attach(openat, {
    onEnter: function (args) {
      const p = args[1].readUtf8String();
      if (p && p.indexOf("/base.apk") !== -1 && p.indexOf("/data/app/") !== -1) {
        logTag("SIG_NATIVE", "Redirected base.apk read -> " + ORIG_APK_COPY);
        this._fake = Memory.allocUtf8String(ORIG_APK_COPY);
        args[1] = this._fake;
      }
    }
  });
})();

(function installDexDumper() {
  const dumped = new Set();
  const libart = Process.findModuleByName("libart.so") || Process.findModuleByName("libdexfile.so");
  if (!libart) return;
  libart.enumerateSymbols().filter(function (s) {
    return s.name.indexOf("DexFileLoader") !== -1 && (s.name.indexOf("OpenCommon") !== -1 || s.name.indexOf("OpenMemory") !== -1);
  }).slice(0, 4).forEach(function (sym) {
    try {
      Interceptor.attach(sym.address, {
        onEnter: function (args) {
          for (let i = 0; i < 4; i++) {
            try {
              const ptr = args[i];
              if (ptr.isNull()) continue;
              if (ptr.readU32() === 0x0a786564) {
                const sz = ptr.add(0x20).readU32();
                if (sz > 1024 && sz < 60 * 1024 * 1024) {
                  const key = ptr + "_" + sz;
                  if (!dumped.has(key)) {
                    dumped.add(key);
                    const out = DUMP_DIR_BASE + "/" + TARGET_PKG + "_unpacked_" + dumped.size + "_" + sz + ".dex";
                    try {
                      const f = new File(out, "wb");
                      f.write(ptr.readByteArray(sz));
                      f.flush();
                      f.close();
                      logTag("UNPACK_DEX", "Dumped " + sz + "B -> " + out);
                    } catch (e) {
                      logTag("UNPACK_DEX", "Detected DEX (" + sz + "B) err=" + e);
                    }
                  }
                }
                break;
              }
            } catch (_) {}
          }
        }
      });
    } catch (_) {}
  });
})();

(function installNativeSslTrace() {
  Process.enumerateModules().forEach(function (m) {
    if (!/ssl|crypto|cronet|flutter/i.test(m.name)) return;
    ["SSL_write", "SSL_read"].forEach(function (fn) {
      const addr = m.findExportByName(fn);
      if (!addr) return;
      Interceptor.attach(addr, {
        onEnter: function (args) { this.buf = args[1]; },
        onLeave: function (ret) {
          const n = ret.toInt32();
          if (n <= 0 || !this.buf) return;
          try {
            const s = this.buf.readUtf8String(Math.min(n, 512));
            if (s && /(HTTP\/|GET |POST |PUT |Authorization:|"token"|"code"|"status"|\{)/i.test(s)) {
              logTag(fn, s.replace(/\r?\n/g, " | ").slice(0, 360));
            }
          } catch (_) {}
        }
      });
    });
  });
})();

setImmediate(function () {
  if (!Java.available || !ORIG_CERT_HEX) return;
  try {
    Java.perform(function () {
      const Sig = Java.use("android.content.pm.Signature");
      const fake = Sig.$new(ORIG_CERT_HEX);
      const APM = Java.use("android.app.ApplicationPackageManager");
      APM.getPackageInfo.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const info = ov.apply(this, arguments);
          try {
            if (info && info.signatures && info.signatures.value) {
              info.signatures.value = Java.array("android.content.pm.Signature", [fake]);
              logTag("SIG_JAVA", "Spoofed signatures for " + info.packageName.value);
            }
          } catch (_) {}
          return info;
        };
      });
    });
  } catch (e) { logTag("JAVA_SKIP", String(e)); }
});
`,
	})
}

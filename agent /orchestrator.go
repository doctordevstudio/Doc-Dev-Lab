package agent

import (
	"context"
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

	// Merge persisted cross-app playbook & custom scripts sent by the phone (survives Render Free Tier restarts).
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
	tools := AllTools()

	var finalAPKPath string
	remoteSteps := 0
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

		// Inject any live steering notes typed by the user mid-mission.
		if notes := sess.DrainUserNotes(); len(notes) > 0 {
			combined := "LIVE USER STEERING NOTE:\n- " + strings.Join(notes, "\n- ")
			messages = append(messages, groq.Message{Role: "user", Content: combined})
		}

		// Trim older middle tool outputs if conversation gets very long (keep system + opening user + recent turns).
		messages = pruneMessageHistory(messages, 34)

		callRes, err := o.groqClient.CompletePlanner(ctx, messages, tools, func(from, to, reason string) {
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

		// Emit AI reasoning / thought card to Android UI.
		if strings.TrimSpace(assistantMsg.Content) != "" || strings.TrimSpace(assistantMsg.Reasoning) != "" {
			sess.Publish("thought", map[string]any{
				"turn":           turn,
				"iteration":      remoteSteps,
				"model":          callRes.ModelUsed,
				"account":        callRes.AccountLabel,
				"content":        strings.TrimSpace(assistantMsg.Content),
				"reasoning":      truncateText(strings.TrimSpace(assistantMsg.Reasoning), 1000),
				"tokens_total":   callRes.Response.Usage.TotalTokens,
				"latency_ms":     callRes.LatencyMS,
				"has_tool_calls": len(assistantMsg.ToolCalls) > 0,
			})
		}

		messages = append(messages, groq.Message{
			Role:      "assistant",
			Content:   assistantMsg.Content,
			ToolCalls: assistantMsg.ToolCalls,
		})

		// No tool calls => AI has completed the mission and produced its final technical report.
		if len(assistantMsg.ToolCalls) == 0 {
			summary := strings.TrimSpace(assistantMsg.Content)
			if summary == "" {
				summary = "Mission completed."
			}
			o.finishMission(sess, "completed", finalAPKPath, summary, "")
			return
		}

		// Execute requested tool call(s) sequentially.
		for _, tc := range assistantMsg.ToolCalls {
			if err := sess.WaitIfPaused(ctx); err != nil {
				o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled.", err.Error())
				return
			}

			args, parseErr := tc.Function.ParseArguments()
			if parseErr != nil {
				errText := fmt.Sprintf(`{"ok":false,"error":%q}`, parseErr.Error())
				messages = append(messages, groq.Message{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    errText,
				})
				continue
			}

			toolName := tc.Function.Name
			o.updatePhaseForTool(sess, toolName)

			var toolOutput string
			var toolOK bool
			var detectedErrSig string

			if IsServerLocalTool(toolName) {
				toolOutput, toolOK = o.executeLocalTool(sess, toolName, args)
				if !toolOK {
					detectedErrSig = NormalizeErrorSignature(toolOutput)
				}
				sess.AddJournal(toolName, toolOK, detectedErrSig, truncateText(toolOutput, 180))
			} else {
				remoteSteps++
				sess.SetIteration(remoteSteps)

				// Optional human-in-the-loop gate before modifying smali or native .so binaries.
				if isPatchingTool(toolName) {
					if err := sess.WaitForPatchApproval(ctx, toolName, args); err != nil {
						if errors.Is(err, session.ErrApprovalRejected) {
							messages = append(messages, groq.Message{
								Role:       "tool",
								ToolCallID: tc.ID,
								Name:       toolName,
								Content:    `{"ok":false,"error":"User rejected this patch. Propose an alternative or safer approach."}`,
							})
							continue
						}
						o.finishMission(sess, "canceled", finalAPKPath, "Mission canceled while awaiting approval.", err.Error())
						return
					}
				}

				// Resolve backend script contents into the dispatch payload so Android executes fresh patches immediately.
				enrichedArgs, resolveErr := o.enrichRemoteToolArgs(toolName, args)
				if resolveErr != nil {
					messages = append(messages, groq.Message{
						Role:       "tool",
						ToolCallID: tc.ID,
						Name:       toolName,
						Content:    fmt.Sprintf(`{"ok":false,"error":%q}`, resolveErr.Error()),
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

				// Broadcast diff previews when Android reports patch diffs.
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

				// Distill oversized telemetry using fast model before inserting into Planner context.
				distilled, compressed := o.compressor.CompressIfNeeded(ctx, toolName, rawCombined)
				if compressed {
					sess.Publish("telemetry_compressed", map[string]any{
						"tool_name":  toolName,
						"raw_chars":  len(rawCombined),
						"kept_chars": len(distilled),
					})
				}
				toolOutput = distilled

				// Auto-enrich with Playbook hints when a known failure signature appears.
				if detectedErrSig != "" {
					lessons := o.playbook.Query(detectedErrSig+" "+res.Error+" "+res.Stderr, 3)
					if streak >= 2 {
						toolOutput += "\n\n" + BuildEscalationDirective(detectedErrSig, streak, lessons)
						sess.Publish("strategy_pivot", map[string]any{
							"error_signature": detectedErrSig,
							"repeat_count":    streak,
						})
					} else if len(lessons) > 0 {
						toolOutput += "\n\n[AUTO-PLAYBOOK MATCH]\n"
						for _, l := range lessons {
							toolOutput += fmt.Sprintf("- %s -> %s\n", l.ErrorSignature, l.FixStrategy)
						}
					}
				}
			}

			messages = append(messages, groq.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       toolName,
				Content:    toolOutput,
			})

			if remoteSteps >= sess.MaxIterations {
				messages = append(messages, groq.Message{
					Role:    "user",
					Content: fmt.Sprintf("Iteration budget reached (%d/%d remote steps). Call finalize_and_export if a verified build is ready, or present your complete final findings now.", remoteSteps, sess.MaxIterations),
				})
				break
			}
		}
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

	case "get_backend_script":
		id := strArg(args, "script_id")
		startLine := intArg(args, "start_line", 1)
		endLine := intArg(args, "end_line", 0)
		slice, meta, err := o.scriptsMgr.GetSlice(id, startLine, endLine)
		if err != nil {
			return mustJSON(map[string]any{"ok": false, "error": err.Error()}), false
		}
		return fmt.Sprintf("Script: %s (v%d, %d lines)\n%s", meta.ID, meta.Version, meta.LineCount, slice), true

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

// enrichRemoteToolArgs attaches exact current script content from the Go backend
// so Android executes newly patched Frida/Python scripts without extra HTTP fetches.
func (o *Orchestrator) enrichRemoteToolArgs(toolName string, args map[string]any) (map[string]any, error) {
	enriched := make(map[string]any, len(args)+2)
	for k, v := range args {
		enriched[k] = v
	}

	switch toolName {
	case "run_frida_session":
		ids := strSliceArg(args, "script_ids")
		if len(ids) == 0 {
			return nil, errors.New("run_frida_session requires at least one script_id in script_ids")
		}
		resolved := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			sc, ok := o.scriptsMgr.Get(id)
			if !ok {
				return nil, fmt.Errorf("backend script not found: %s (call list_backend_scripts first)", id)
			}
			resolved = append(resolved, map[string]any{
				"id":      sc.ID,
				"version": sc.Version,
				"sha256":  sc.SHA256,
				"content": sc.Content,
			})
		}
		enriched["_resolved_scripts"] = resolved

	case "run_backend_python_script":
		id := strArg(args, "script_id")
		sc, ok := o.scriptsMgr.Get(id)
		if !ok {
			return nil, fmt.Errorf("backend python script not found: %s", id)
		}
		enriched["_resolved_script"] = map[string]any{
			"id":      sc.ID,
			"version": sc.Version,
			"sha256":  sc.SHA256,
			"content": sc.Content,
		}

	case "inject_frida_gadget_harness":
		if strArg(args, "mode") == "embedded" {
			if id := strArg(args, "embedded_script"); id != "" {
				sc, ok := o.scriptsMgr.Get(id)
				if !ok {
					return nil, fmt.Errorf("embedded_script not found: %s", id)
				}
				enriched["_resolved_script"] = map[string]any{
					"id":      sc.ID,
					"version": sc.Version,
					"sha256":  sc.SHA256,
					"content": sc.Content,
				}
			}
		}
	}

	return enriched, nil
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

func pruneMessageHistory(msgs []groq.Message, maxMsgs int) []groq.Message {
	if len(msgs) <= maxMsgs {
		return msgs
	}
	// Preserve system (0) + initial user prompt (1), plus the most recent tail starting cleanly at an assistant or user turn.
	cut := len(msgs) - (maxMsgs - 3)
	for cut < len(msgs)-2 && msgs[cut].Role == "tool" {
		cut++
	}
	out := make([]groq.Message, 0, maxMsgs)
	out = append(out, msgs[0], msgs[1], groq.Message{
		Role:    "user",
		Content: "[Earlier intermediate tool traces trimmed to stay within token budget; continue cleanly from current workspace state.]",
	})
	out = append(out, msgs[cut:]...)
	return out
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
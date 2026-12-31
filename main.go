package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"docdev-apklab-backend/agent"
	"docdev-apklab-backend/config"
	"docdev-apklab-backend/groq"
	"docdev-apklab-backend/scripts"
	"docdev-apklab-backend/session"
)

type Server struct {
	cfg          *config.Config
	startedAt    time.Time
	groqClient   *groq.Client
	scriptsMgr   *scripts.Manager
	playbook     *agent.PlaybookStore
	hub          *session.Hub
	orchestrator *agent.Orchestrator
}

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("[boot] configuration error: %v", err)
	}

	groqClient := groq.NewClient(cfg)
	scriptsMgr := scripts.NewManager()
	playbook := agent.NewPlaybookStore()
	hub := session.NewHub()
	orch := agent.NewOrchestrator(cfg, groqClient, scriptsMgr, playbook, hub)

	srv := &Server{
		cfg:          cfg,
		startedAt:    time.Now().UTC(),
		groqClient:   groqClient,
		scriptsMgr:   scriptsMgr,
		playbook:     playbook,
		hub:          hub,
		orchestrator: orch,
	}

	mux := http.NewServeMux()

	// Public UptimeRobot keep-alive health check
	mux.HandleFunc("GET /health", srv.handleHealth)
	mux.HandleFunc("HEAD /health", srv.handleHealthHead)

	// Authenticated API v1
	mux.Handle("GET /api/v1/status", srv.requireAuth(srv.handleStatus))
	mux.Handle("POST /api/v1/accounts/reset", srv.requireAuth(srv.handleAccountsReset))

	mux.Handle("GET /api/v1/scripts", srv.requireAuth(srv.handleListScripts))
	mux.Handle("POST /api/v1/scripts", srv.requireAuth(srv.handleCreateScript))
	mux.Handle("GET /api/v1/scripts/{id}", srv.requireAuth(srv.handleGetScript))
	mux.Handle("POST /api/v1/scripts/{id}/patch", srv.requireAuth(srv.handlePatchScript))
	mux.Handle("POST /api/v1/scripts/{id}/rollback", srv.requireAuth(srv.handleRollbackScript))
	mux.Handle("DELETE /api/v1/scripts/{id}", srv.requireAuth(srv.handleDeleteScript))

	mux.Handle("GET /api/v1/playbook", srv.requireAuth(srv.handleGetPlaybook))
	mux.Handle("POST /api/v1/playbook/sync", srv.requireAuth(srv.handleSyncPlaybook))

	mux.Handle("GET /api/v1/sessions", srv.requireAuth(srv.handleListSessions))
	mux.Handle("POST /api/v1/sessions", srv.requireAuth(srv.handleCreateSession))
	mux.Handle("GET /api/v1/sessions/{id}", srv.requireAuth(srv.handleGetSession))
	mux.Handle("GET /api/v1/sessions/{id}/events", srv.requireAuth(srv.handleSessionSSE))
	mux.Handle("POST /api/v1/sessions/{id}/tool-result", srv.requireAuth(srv.handleToolResult))
	mux.Handle("POST /api/v1/sessions/{id}/control", srv.requireAuth(srv.handleSessionControl))

	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.withCORSAndLogging(mux),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		// WriteTimeout is intentionally 0 so long-lived SSE streams are never killed.
	}

	log.Printf("[boot] DocDev APKLab Backend listening on :%s (%s)", cfg.Port, cfg.PublicBaseURL)
	log.Printf("[boot] Loaded %d sticky Groq account(s), %d built-in scripts, %d built-in playbook lessons",
		groqClient.Pool().TotalCount(), len(scriptsMgr.List("", "")), playbook.Count())

	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[boot] server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Printf("[shutdown] draining server...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

// ============================================================
// MIDDLEWARE
// ============================================================

func (s *Server) withCORSAndLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS, HEAD")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Last-Event-ID")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		start := time.Now()
		next.ServeHTTP(w, r)
		if r.URL.Path != "/health" {
			log.Printf("[http] %s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.Handler {
	expected := []byte(s.cfg.AppAuthToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			token = strings.TrimSpace(authHeader[7:])
		} else if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
			token = q
		}

		if len(token) == 0 || subtle.ConstantTimeCompare([]byte(token), expected) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"ok":    false,
				"error": "unauthorized: invalid or missing Bearer token",
			})
			return
		}
		next(w, r)
	})
}

// ============================================================
// HEALTH & STATUS HANDLERS
// ============================================================

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	activeAcc, switches, _ := s.groqClient.Pool().Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"service":         "docdev-apklab-backend",
		"uptime_sec":      int64(time.Since(s.startedAt).Seconds()),
		"active_sessions": s.hub.ActiveCount(),
		"active_account":  activeAcc,
		"account_count":   s.groqClient.Pool().TotalCount(),
		"account_switches": switches,
		"timestamp":       time.Now().UTC(),
	})
}

func (s *Server) handleHealthHead(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	activeAcc, switches, accounts := s.groqClient.Pool().Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"service":          "docdev-apklab-backend",
		"public_url":       s.cfg.PublicBaseURL,
		"uptime_sec":       int64(time.Since(s.startedAt).Seconds()),
		"active_account":   activeAcc,
		"account_switches": switches,
		"accounts":         accounts,
		"planner_models":   s.cfg.PlannerModels,
		"fast_models":      s.cfg.FastModels,
		"script_count":     len(s.scriptsMgr.List("", "")),
		"playbook_count":   s.playbook.Count(),
		"active_sessions":  s.hub.ActiveCount(),
	})
}

func (s *Server) handleAccountsReset(w http.ResponseWriter, r *http.Request) {
	s.groqClient.Pool().ResetCooldowns()
	activeAcc, switches, accounts := s.groqClient.Pool().Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"message":          "temporary cooldowns cleared",
		"active_account":   activeAcc,
		"account_switches": switches,
		"accounts":         accounts,
	})
}

// ============================================================
// SCRIPT STUDIO HANDLERS
// ============================================================

func (s *Server) handleListScripts(w http.ResponseWriter, r *http.Request) {
	cat := r.URL.Query().Get("category")
	q := r.URL.Query().Get("q")
	items := s.scriptsMgr.List(cat, q)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"count":   len(items),
		"scripts": items,
	})
}

func (s *Server) handleGetScript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, ok := s.scriptsMgr.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "script not found"})
		return
	}
	history, _ := s.scriptsMgr.History(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"script":  sc,
		"history": history,
	})
}

func (s *Server) handleCreateScript(w http.ResponseWriter, r *http.Request) {
	var body scripts.Script
	if err := decodeJSON(r, s.cfg.MaxBodyBytes, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	created, err := s.scriptsMgr.Create(body)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, scripts.ErrScriptExists) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "script": created})
}

func (s *Server) handlePatchScript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Note  string                    `json:"note"`
		Edits []scripts.FindReplaceEdit `json:"edits"`
	}
	if err := decodeJSON(r, s.cfg.MaxBodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	res, err := s.scriptsMgr.Patch(id, req.Edits, req.Note)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, scripts.ErrScriptNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleRollbackScript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		TargetVersion int `json:"target_version"`
	}
	_ = decodeJSON(r, s.cfg.MaxBodyBytes, &req)
	sc, err := s.scriptsMgr.Rollback(id, req.TargetVersion)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, scripts.ErrScriptNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "script": sc})
}

func (s *Server) handleDeleteScript(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.scriptsMgr.Delete(id); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, scripts.ErrScriptNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

// ============================================================
// PLAYBOOK SYNC HANDLERS
// ============================================================

func (s *Server) handleGetPlaybook(w http.ResponseWriter, r *http.Request) {
	lessons := s.playbook.ExportAll()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"count":   len(lessons),
		"lessons": lessons,
	})
}

func (s *Server) handleSyncPlaybook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lessons       []agent.PlaybookLesson `json:"lessons"`
		SyncedScripts []scripts.Script       `json:"synced_scripts"`
	}
	if err := decodeJSON(r, s.cfg.MaxBodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	mergedLessons := s.playbook.MergeFromClient(req.Lessons)
	mergedScripts := s.scriptsMgr.ImportSynced(req.SyncedScripts)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"merged_lessons": mergedLessons,
		"merged_scripts": mergedScripts,
		"lessons":        s.playbook.ExportAll(),
		"synced_scripts": s.scriptsMgr.ExportModifiedOrCustom(),
	})
}

// ============================================================
// MISSION SESSION & SSE HANDLERS
// ============================================================

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	items := s.hub.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"count":    len(items),
		"sessions": items,
	})
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req agent.MissionRequest
	if err := decodeJSON(r, s.cfg.MaxBodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	sess, err := s.orchestrator.StartMission(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":         true,
		"session_id": sess.ID,
		"events_url": fmt.Sprintf("/api/v1/sessions/%s/events", sess.ID),
		"session":    sess.Snapshot(),
	})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.hub.Get(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": sess.Snapshot()})
}

func (s *Server) handleSessionSSE(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.hub.Get(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "streaming unsupported"})
		return
	}

	var lastID int64
	if hdr := strings.TrimSpace(r.Header.Get("Last-Event-ID")); hdr != "" {
		if n, err := strconv.ParseInt(hdr, 10, 64); err == nil {
			lastID = n
		}
	} else if q := strings.TrimSpace(r.URL.Query().Get("last_event_id")); q != "" {
		if n, err := strconv.ParseInt(q, 10, 64); err == nil {
			lastID = n
		}
	}

	// Cloudflare + Nginx + Render SSE headers
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	subID, ch, replay, pending := sess.Subscribe(lastID)
	defer sess.Unsubscribe(subID)

	// Send initial connection comment immediately so Cloudflare sees active bytes.
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	// Replay missed events cleanly.
	sentPending := false
	for _, ev := range replay {
		if pending != nil && ev.Type == "tool_dispatch" {
			if cid, _ := ev.Data["call_id"].(string); cid == pending.CallID {
				sentPending = true
			}
		}
		if raw, err := ev.FormatSSE(); err == nil {
			if _, err := w.Write(raw); err != nil {
				return
			}
			flusher.Flush()
		}
	}

	// If client reconnected after missing a pending tool dispatch, re-emit it immediately.
	if pending != nil && !sentPending {
		ev := session.Event{
			ID:        0,
			Type:      "tool_dispatch",
			Timestamp: time.Now().UTC(),
			Data: map[string]any{
				"call_id":     pending.CallID,
				"tool_name":   pending.ToolName,
				"arguments":   pending.Arguments,
				"iteration":   pending.Iteration,
				"timeout_sec": pending.TimeoutSec,
				"replayed":    true,
			},
		}
		if raw, err := ev.FormatSSE(); err == nil {
			_, _ = w.Write(raw)
			flusher.Flush()
		}
	}

	ticker := time.NewTicker(s.cfg.SSEKeepAlive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			raw, err := ev.FormatSSE()
			if err != nil {
				continue
			}
			if _, err := w.Write(raw); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleToolResult(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.hub.Get(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
		return
	}
	var res session.ToolResult
	if err := decodeJSON(r, s.cfg.MaxBodyBytes, &res); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if strings.TrimSpace(res.CallID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "call_id is required"})
		return
	}
	if err := sess.SubmitToolResult(res); err != nil {
		status := http.StatusConflict
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "call_id": res.CallID})
}

func (s *Server) handleSessionControl(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.hub.Get(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "session not found"})
		return
	}
	var req struct {
		Action     string `json:"action"`
		Note       string `json:"note"`
		ApprovalID string `json:"approval_id"`
	}
	if err := decodeJSON(r, s.cfg.MaxBodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := sess.Control(req.Action, req.Note, req.ApprovalID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session": sess.Snapshot()})
}

// ============================================================
// JSON HELPERS
// ============================================================

func decodeJSON(r *http.Request, maxBytes int64, dst any) error {
	limited := io.LimitReader(r.Body, maxBytes)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
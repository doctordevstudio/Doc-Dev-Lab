package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrSessionNotFound  = errors.New("session not found")
	ErrCallNotPending   = errors.New("no pending tool call matches call_id")
	ErrSessionCanceled  = errors.New("session canceled by user")
	ErrToolTimeout      = errors.New("timed out waiting for Android device tool result")
	ErrApprovalRejected = errors.New("patch rejected by user")
)

// Event is a single typed SSE message pushed from Go server to the Android client.
type Event struct {
	ID        int64          `json:"id"`
	Type      string         `json:"type"`
	Timestamp time.Time      `json:"timestamp"`
	Data      map[string]any `json:"data"`
}

// ToolDispatch is emitted inside a "tool_dispatch" SSE event and tracked until Android posts its result.
type ToolDispatch struct {
	CallID     string         `json:"call_id"`
	ToolName   string         `json:"tool_name"`
	Arguments  map[string]any `json:"arguments"`
	Iteration  int            `json:"iteration"`
	TimeoutSec int            `json:"timeout_sec"`
	IssuedAt   time.Time      `json:"issued_at"`
}

// ToolResult is posted back by the Android client to /api/v1/sessions/{id}/tool-result.
type ToolResult struct {
	CallID     string         `json:"call_id"`
	ToolName   string         `json:"tool_name,omitempty"`
	OK         bool           `json:"ok"`
	Stdout     string         `json:"stdout,omitempty"`
	Stderr     string         `json:"stderr,omitempty"`
	Error      string         `json:"error,omitempty"`
	Artifacts  map[string]any `json:"artifacts,omitempty"`
	DurationMS int64          `json:"duration_ms,omitempty"`
}

// JournalEntry tracks each step's hypothesis, outcome, and error signature for anti-loop learning.
type JournalEntry struct {
	Step           int       `json:"step"`
	Iteration      int       `json:"iteration"`
	Phase          string    `json:"phase"`
	ToolName       string    `json:"tool_name"`
	OK             bool      `json:"ok"`
	ErrorSignature string    `json:"error_signature,omitempty"`
	Summary        string    `json:"summary"`
	Timestamp      time.Time `json:"timestamp"`
}

// Snapshot is the JSON status view returned by GET /api/v1/sessions and GET /api/v1/sessions/{id}.
type Snapshot struct {
	SessionID            string         `json:"session_id"`
	PackageName          string         `json:"package_name"`
	UserPrompt           string         `json:"user_prompt"`
	Status               string         `json:"status"` // "running", "paused", "awaiting_approval", "completed", "failed", "canceled"
	Phase                string         `json:"phase"`
	Iteration            int            `json:"iteration"`
	MaxIterations        int            `json:"max_iterations"`
	RequirePatchApproval bool           `json:"require_patch_approval"`
	ActiveAccount        string         `json:"active_account,omitempty"`
	ActiveModel          string         `json:"active_model,omitempty"`
	TotalTokensUsed      int            `json:"total_tokens_used"`
	PendingCall          *ToolDispatch  `json:"pending_call,omitempty"`
	FinalAPKPath         string         `json:"final_apk_path,omitempty"`
	FinalSummary         string         `json:"final_summary,omitempty"`
	LastError            string         `json:"last_error,omitempty"`
	Journal              []JournalEntry `json:"journal"`
	CreatedAt            time.Time      `json:"created_at"`
	UpdatedAt            time.Time      `json:"updated_at"`
}

type subscriber struct {
	id int64
	ch chan Event
}

// Session holds live state, SSE subscribers, pending tool future, and controls for one mission.
type Session struct {
	ID                   string
	PackageName          string
	UserPrompt           string
	MaxIterations        int
	RequirePatchApproval bool
	CreatedAt            time.Time

	ctx    context.Context
	cancel context.CancelFunc

	mu              sync.Mutex
	status          string
	phase           string
	iteration       int
	activeAccount   string
	activeModel     string
	totalTokensUsed int
	finalAPKPath    string
	finalSummary    string
	lastError       string
	updatedAt       time.Time

	nextEventID int64
	events      []Event
	subs        map[int64]*subscriber
	nextSubID   int64

	pendingDispatch *ToolDispatch
	pendingCh       chan ToolResult

	approvalCallID string
	approvalCh     chan bool

	paused     bool
	resumeCh   chan struct{}
	userNotes  []string
	journal    []JournalEntry
	lastErrSig string
	errStreak  int
}

// Context returns the session's cancellation context.
func (s *Session) Context() context.Context {
	return s.ctx
}

// Cancel stops the mission immediately.
func (s *Session) Cancel(reason string) {
	s.mu.Lock()
	if s.status == "completed" || s.status == "failed" || s.status == "canceled" {
		s.mu.Unlock()
		return
	}
	s.status = "canceled"
	s.phase = "CANCELED"
	s.lastError = reason
	s.updatedAt = time.Now().UTC()
	if s.paused && s.resumeCh != nil {
		close(s.resumeCh)
		s.paused = false
		s.resumeCh = nil
	}
	s.mu.Unlock()

	s.cancel()
	s.Publish("mission_canceled", map[string]any{
		"session_id": s.ID,
		"reason":     reason,
	})
}

// SetPhase updates the active mission phase and emits a phase_change SSE event.
func (s *Session) SetPhase(phase, detail string) {
	s.mu.Lock()
	changed := s.phase != phase
	s.phase = phase
	s.updatedAt = time.Now().UTC()
	iter := s.iteration
	s.mu.Unlock()

	if changed || detail != "" {
		s.Publish("phase_change", map[string]any{
			"phase":     phase,
			"iteration": iter,
			"detail":    detail,
		})
	}
}

// SetIteration updates the current iteration counter.
func (s *Session) SetIteration(iter int) {
	s.mu.Lock()
	s.iteration = iter
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()
}

// RecordModelUsage updates active account/model and total tokens consumed.
func (s *Session) RecordModelUsage(accountLabel, model string, tokens int) {
	s.mu.Lock()
	s.activeAccount = accountLabel
	s.activeModel = model
	s.totalTokensUsed += tokens
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()
}

// MarkFinished sets terminal status ("completed" or "failed") and summary metadata.
func (s *Session) MarkFinished(status, finalAPK, summary, lastErr string) {
	s.mu.Lock()
	if s.status != "canceled" {
		s.status = status
		if status == "completed" {
			s.phase = "COMPLETED"
		} else {
			s.phase = "FAILED"
		}
		if finalAPK != "" {
			s.finalAPKPath = finalAPK
		}
		s.finalSummary = summary
		s.lastError = lastErr
		s.updatedAt = time.Now().UTC()
	}
	s.mu.Unlock()
}

// AddJournal appends an execution step and returns the updated consecutive streak for errSig.
func (s *Session) AddJournal(toolName string, ok bool, errSig, summary string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry := JournalEntry{
		Step:           len(s.journal) + 1,
		Iteration:      s.iteration,
		Phase:          s.phase,
		ToolName:       toolName,
		OK:             ok,
		ErrorSignature: errSig,
		Summary:        summary,
		Timestamp:      time.Now().UTC(),
	}
	s.journal = append(s.journal, entry)
	s.updatedAt = entry.Timestamp

	if errSig != "" {
		if errSig == s.lastErrSig {
			s.errStreak++
		} else {
			s.lastErrSig = errSig
			s.errStreak = 1
		}
		return s.errStreak
	}

	if ok {
		s.lastErrSig = ""
		s.errStreak = 0
	}
	return 0
}

// Publish records an event into the replay buffer and fans it out to all connected SSE clients.
func (s *Session) Publish(eventType string, data map[string]any) Event {
	s.mu.Lock()
	s.nextEventID++
	ev := Event{
		ID:        s.nextEventID,
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Data:      data,
	}
	s.events = append(s.events, ev)
	// Keep up to 400 recent events in memory per session.
	if len(s.events) > 400 {
		s.events = s.events[len(s.events)-400:]
	}
	s.updatedAt = ev.Timestamp

	targets := make([]*subscriber, 0, len(s.subs))
	for _, sub := range s.subs {
		targets = append(targets, sub)
	}
	s.mu.Unlock()

	for _, sub := range targets {
		select {
		case sub.ch <- ev:
		default:
			// Drop oldest queued message for slow subscriber so orchestrator never stalls.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	return ev
}

// Subscribe attaches an SSE listener, returning missed events since lastEventID (plus any active pending dispatch).
func (s *Session) Subscribe(lastEventID int64) (subID int64, ch <-chan Event, replay []Event, pending *ToolDispatch) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextSubID++
	sub := &subscriber{
		id: s.nextSubID,
		ch: make(chan Event, 64),
	}
	s.subs[sub.id] = sub

	for _, ev := range s.events {
		if ev.ID > lastEventID {
			replay = append(replay, ev)
		}
	}
	if s.pendingDispatch != nil {
		cp := *s.pendingDispatch
		pending = &cp
	}
	return sub.id, sub.ch, replay, pending
}

// Unsubscribe detaches an SSE listener cleanly.
func (s *Session) Unsubscribe(subID int64) {
	s.mu.Lock()
	if sub, ok := s.subs[subID]; ok {
		delete(s.subs, subID)
		close(sub.ch)
	}
	s.mu.Unlock()
}

// DispatchAndWait emits a remote device tool_dispatch event and blocks until Android submits its result or times out.
func (s *Session) DispatchAndWait(ctx context.Context, toolName string, args map[string]any, timeout time.Duration) (ToolResult, error) {
	callID := randomHex(8)
	resCh := make(chan ToolResult, 1)

	s.mu.Lock()
	iter := s.iteration
	disp := &ToolDispatch{
		CallID:     callID,
		ToolName:   toolName,
		Arguments:  args,
		Iteration:  iter,
		TimeoutSec: int(timeout.Seconds()),
		IssuedAt:   time.Now().UTC(),
	}
	s.pendingDispatch = disp
	s.pendingCh = resCh
	s.updatedAt = disp.IssuedAt
	s.mu.Unlock()

	s.Publish("tool_dispatch", map[string]any{
		"call_id":     disp.CallID,
		"tool_name":   disp.ToolName,
		"arguments":   disp.Arguments,
		"iteration":   disp.Iteration,
		"timeout_sec": disp.TimeoutSec,
	})

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	defer func() {
		s.mu.Lock()
		if s.pendingDispatch != nil && s.pendingDispatch.CallID == callID {
			s.pendingDispatch = nil
			s.pendingCh = nil
		}
		s.mu.Unlock()
	}()

	select {
	case res := <-resCh:
		if res.ToolName == "" {
			res.ToolName = toolName
		}
		return res, nil
	case <-timer.C:
		return ToolResult{
			CallID:   callID,
			ToolName: toolName,
			OK:       false,
			Error:    fmt.Sprintf("device did not return tool result within %s", timeout.Round(time.Second)),
		}, ErrToolTimeout
	case <-ctx.Done():
		return ToolResult{
			CallID:   callID,
			ToolName: toolName,
			OK:       false,
			Error:    "session canceled",
		}, ErrSessionCanceled
	}
}

// SubmitToolResult delivers Android's execution output to the waiting orchestrator goroutine.
func (s *Session) SubmitToolResult(res ToolResult) error {
	s.mu.Lock()
	if s.pendingDispatch == nil || s.pendingCh == nil || s.pendingDispatch.CallID != res.CallID {
		s.mu.Unlock()
		return ErrCallNotPending
	}
	ch := s.pendingCh
	s.pendingDispatch = nil
	s.pendingCh = nil
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()

	select {
	case ch <- res:
	default:
	}

	s.Publish("tool_result_ack", map[string]any{
		"call_id":     res.CallID,
		"tool_name":   res.ToolName,
		"ok":          res.OK,
		"duration_ms": res.DurationMS,
	})
	return nil
}

// WaitIfPaused blocks cleanly while the user has paused the autonomous loop.
func (s *Session) WaitIfPaused(ctx context.Context) error {
	for {
		s.mu.Lock()
		if !s.paused {
			s.mu.Unlock()
			return nil
		}
		ch := s.resumeCh
		s.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return ErrSessionCanceled
		}
	}
}

// WaitForPatchApproval pauses before applying a destructive patch if RequirePatchApproval is enabled.
func (s *Session) WaitForPatchApproval(ctx context.Context, toolName string, preview map[string]any) error {
	s.mu.Lock()
	if !s.RequirePatchApproval {
		s.mu.Unlock()
		return nil
	}
	approvalID := randomHex(6)
	ch := make(chan bool, 1)
	s.approvalCallID = approvalID
	s.approvalCh = ch
	s.status = "awaiting_approval"
	s.updatedAt = time.Now().UTC()
	s.mu.Unlock()

	s.Publish("approval_required", map[string]any{
		"approval_id": approvalID,
		"tool_name":   toolName,
		"preview":     preview,
	})

	defer func() {
		s.mu.Lock()
		if s.approvalCallID == approvalID {
			s.approvalCallID = ""
			s.approvalCh = nil
		}
		if s.status == "awaiting_approval" {
			s.status = "running"
		}
		s.mu.Unlock()
	}()

	select {
	case approved := <-ch:
		if !approved {
			return ErrApprovalRejected
		}
		return nil
	case <-ctx.Done():
		return ErrSessionCanceled
	}
}

// DrainUserNotes returns and clears any mid-mission instructions injected by the user.
func (s *Session) DrainUserNotes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.userNotes) == 0 {
		return nil
	}
	out := make([]string, len(s.userNotes))
	copy(out, s.userNotes)
	s.userNotes = nil
	return out
}

// Control applies pause, resume, cancel, approve_patch, reject_patch, or inject_user_note actions.
func (s *Session) Control(action, note, approvalID string) error {
	switch action {
	case "pause":
		s.mu.Lock()
		if !s.paused && s.status == "running" {
			s.paused = true
			s.status = "paused"
			s.resumeCh = make(chan struct{})
			s.updatedAt = time.Now().UTC()
		}
		s.mu.Unlock()
		s.Publish("status_change", map[string]any{"status": "paused"})
		return nil

	case "resume":
		s.mu.Lock()
		if s.paused {
			s.paused = false
			if s.status == "paused" {
				s.status = "running"
			}
			if s.resumeCh != nil {
				close(s.resumeCh)
				s.resumeCh = nil
			}
			s.updatedAt = time.Now().UTC()
		}
		s.mu.Unlock()
		s.Publish("status_change", map[string]any{"status": "running"})
		return nil

	case "cancel":
		reason := note
		if reason == "" {
			reason = "canceled by user"
		}
		s.Cancel(reason)
		return nil

	case "approve_patch", "reject_patch":
		approved := action == "approve_patch"
		s.mu.Lock()
		ch := s.approvalCh
		expectedID := s.approvalCallID
		s.mu.Unlock()
		if ch == nil {
			return errors.New("no patch is currently awaiting approval")
		}
		if approvalID != "" && approvalID != expectedID {
			return fmt.Errorf("approval_id mismatch: expected %s", expectedID)
		}
		select {
		case ch <- approved:
		default:
		}
		s.Publish("approval_resolved", map[string]any{
			"approval_id": expectedID,
			"approved":    approved,
		})
		return nil

	case "inject_user_note":
		if note == "" {
			return errors.New("note cannot be empty")
		}
		s.mu.Lock()
		s.userNotes = append(s.userNotes, note)
		s.updatedAt = time.Now().UTC()
		s.mu.Unlock()
		s.Publish("user_note_queued", map[string]any{"note": note})
		return nil

	default:
		return fmt.Errorf("unsupported control action: %s", action)
	}
}

// Snapshot returns a thread-safe copy of session state.
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	j := make([]JournalEntry, len(s.journal))
	copy(j, s.journal)

	var pend *ToolDispatch
	if s.pendingDispatch != nil {
		cp := *s.pendingDispatch
		pend = &cp
	}

	return Snapshot{
		SessionID:            s.ID,
		PackageName:          s.PackageName,
		UserPrompt:           s.UserPrompt,
		Status:               s.status,
		Phase:                s.phase,
		Iteration:            s.iteration,
		MaxIterations:        s.MaxIterations,
		RequirePatchApproval: s.RequirePatchApproval,
		ActiveAccount:        s.activeAccount,
		ActiveModel:          s.activeModel,
		TotalTokensUsed:      s.totalTokensUsed,
		PendingCall:          pend,
		FinalAPKPath:         s.finalAPKPath,
		FinalSummary:         s.finalSummary,
		LastError:            s.lastError,
		Journal:              j,
		CreatedAt:            s.CreatedAt,
		UpdatedAt:            s.updatedAt,
	}
}

// FormatSSE serializes an Event into wire-format Server-Sent Events lines.
func (e Event) FormatSSE() ([]byte, error) {
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", e.ID, e.Type, payload)), nil
}

// Hub manages all active and recently finished sessions in memory.
type Hub struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

// NewHub creates an empty session Hub.
func NewHub() *Hub {
	return &Hub{
		sessions: make(map[string]*Session),
	}
}

// Create registers a new mission Session and prunes stale completed sessions if needed.
func (h *Hub) Create(pkgName, userPrompt string, maxIterations int, requireApproval bool) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now().UTC()
	id := "msn_" + now.Format("20060102_150405") + "_" + randomHex(4)

	s := &Session{
		ID:                   id,
		PackageName:          pkgName,
		UserPrompt:           userPrompt,
		MaxIterations:        maxIterations,
		RequirePatchApproval: requireApproval,
		CreatedAt:            now,
		ctx:                  ctx,
		cancel:               cancel,
		status:               "running",
		phase:                "INITIALIZING",
		updatedAt:            now,
		subs:                 make(map[int64]*subscriber),
	}

	h.mu.Lock()
	h.pruneLocked(25)
	h.sessions[id] = s
	h.mu.Unlock()

	return s
}

// Get retrieves a session by ID.
func (h *Hub) Get(id string) (*Session, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	s, ok := h.sessions[id]
	return s, ok
}

// List returns snapshots of all tracked sessions (newest first).
func (h *Hub) List() []Snapshot {
	h.mu.RLock()
	list := make([]*Session, 0, len(h.sessions))
	for _, s := range h.sessions {
		list = append(list, s)
	}
	h.mu.RUnlock()

	out := make([]Snapshot, 0, len(list))
	for _, s := range list {
		out = append(out, s.Snapshot())
	}
	// Simple insertion sort by CreatedAt descending.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].CreatedAt.After(out[j-1].CreatedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// ActiveCount returns how many sessions are currently running/paused/awaiting_approval.
func (h *Hub) ActiveCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := 0
	for _, s := range h.sessions {
		st := s.Snapshot().Status
		if st == "running" || st == "paused" || st == "awaiting_approval" {
			n++
		}
	}
	return n
}

func (h *Hub) pruneLocked(maxTotal int) {
	if len(h.sessions) < maxTotal {
		return
	}
	var oldestID string
	var oldestTime time.Time
	for id, s := range h.sessions {
		snap := s.Snapshot()
		if snap.Status == "running" || snap.Status == "paused" || snap.Status == "awaiting_approval" {
			continue
		}
		if oldestID == "" || snap.UpdatedAt.Before(oldestTime) {
			oldestID = id
			oldestTime = snap.UpdatedAt
		}
	}
	if oldestID != "" {
		delete(h.sessions, oldestID)
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
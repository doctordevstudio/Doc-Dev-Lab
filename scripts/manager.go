package scripts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrScriptNotFound = errors.New("script not found")
	ErrScriptExists   = errors.New("script already exists")
	ErrInvalidID      = errors.New("invalid script id: use lowercase letters, digits, underscores, hyphens, or dots")
	ErrNoEdits        = errors.New("at least one find-and-replace edit is required")
	ErrBuiltinDelete  = errors.New("cannot delete built-in script; use rollback to reset to version 1")
)

var validIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,79}$`)

// Script represents a reusable backend script (Frida JS, Python, Smali helper, etc.).
type Script struct {
	ID          string    `json:"id"`
	Category    string    `json:"category"`    // "frida", "python", "smali", "shell"
	Language    string    `json:"language"`    // "javascript", "python", "smali", "bash"
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Tags        []string  `json:"tags,omitempty"`
	Content     string    `json:"content"`
	Version     int       `json:"version"`
	Builtin     bool      `json:"builtin"`
	SHA256      string    `json:"sha256"`
	LineCount   int       `json:"line_count"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ScriptMeta is a compact header view without full source code (saves Groq context tokens).
type ScriptMeta struct {
	ID          string    `json:"id"`
	Category    string    `json:"category"`
	Language    string    `json:"language"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Tags        []string  `json:"tags,omitempty"`
	Version     int       `json:"version"`
	Builtin     bool      `json:"builtin"`
	SHA256      string    `json:"sha256"`
	LineCount   int       `json:"line_count"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// FindReplaceEdit defines one exact, validated find-and-replace operation.
type FindReplaceEdit struct {
	Find                string `json:"find"`
	Replace             string `json:"replace"`
	ExpectedOccurrences int    `json:"expected_occurrences,omitempty"` // defaults to 1 if <= 0
	Description         string `json:"description,omitempty"`
}

// PatchResult summarizes a successful atomic find-and-replace update.
type PatchResult struct {
	ScriptID     string `json:"script_id"`
	OldVersion   int    `json:"old_version"`
	NewVersion   int    `json:"new_version"`
	OldSHA256    string `json:"old_sha256"`
	NewSHA256    string `json:"new_sha256"`
	EditsApplied int    `json:"edits_applied"`
	LineCount    int    `json:"line_count"`
	Diff         string `json:"diff"`
}

// VersionMeta describes one historical revision of a script.
type VersionMeta struct {
	Version   int       `json:"version"`
	SHA256    string    `json:"sha256"`
	LineCount int       `json:"line_count"`
	Note      string    `json:"note,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

type versionRecord struct {
	Version   int
	Content   string
	SHA256    string
	LineCount int
	Note      string
	Timestamp time.Time
}

type storedScript struct {
	current Script
	history []versionRecord
}

// Manager stores built-in and custom scripts with atomic Find-and-Replace editing and version rollback.
type Manager struct {
	mu      sync.RWMutex
	scripts map[string]*storedScript
}

// NewManager initializes the library with all built-in Frida and Python scripts.
func NewManager() *Manager {
	m := &Manager{
		scripts: make(map[string]*storedScript),
	}
	now := time.Now().UTC()
	for _, s := range BuiltinScripts() {
		s.Builtin = true
		s.Version = 1
		s.Content = normalizeNewlines(s.Content)
		s.SHA256 = sha256Hex(s.Content)
		s.LineCount = countLines(s.Content)
		s.UpdatedAt = now
		m.scripts[s.ID] = &storedScript{
			current: s,
			history: []versionRecord{
				{
					Version:   1,
					Content:   s.Content,
					SHA256:    s.SHA256,
					LineCount: s.LineCount,
					Note:      "built-in baseline",
					Timestamp: now,
				},
			},
		}
	}
	return m
}

// List returns sorted metadata for all scripts matching optional category and search query.
func (m *Manager) List(category, query string) []ScriptMeta {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cat := strings.ToLower(strings.TrimSpace(category))
	q := strings.ToLower(strings.TrimSpace(query))

	out := make([]ScriptMeta, 0, len(m.scripts))
	for _, entry := range m.scripts {
		s := entry.current
		if cat != "" && strings.ToLower(s.Category) != cat {
			continue
		}
		if q != "" && !matchesQuery(s, q) {
			continue
		}
		out = append(out, toMeta(s))
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns a copy of the full script by ID.
func (m *Manager) Get(id string) (Script, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	entry, ok := m.scripts[strings.TrimSpace(id)]
	if !ok {
		return Script{}, false
	}
	return cloneScript(entry.current), true
}

// GetSlice returns a 1-based line-numbered slice of a script so the AI can build exact find blocks.
func (m *Manager) GetSlice(id string, startLine, endLine int) (string, ScriptMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	entry, ok := m.scripts[strings.TrimSpace(id)]
	if !ok {
		return "", ScriptMeta{}, ErrScriptNotFound
	}

	lines := strings.Split(entry.current.Content, "\n")
	total := len(lines)

	if startLine <= 0 {
		startLine = 1
	}
	if endLine <= 0 || endLine > total {
		endLine = total
	}
	if startLine > total {
		startLine = total
	}
	if endLine < startLine {
		endLine = startLine
	}

	// Cap single slice to 220 lines to keep LLM context lean.
	if endLine-startLine+1 > 220 {
		endLine = startLine + 219
	}

	var b strings.Builder
	for i := startLine; i <= endLine; i++ {
		fmt.Fprintf(&b, "%4d | %s\n", i, lines[i-1])
	}
	if endLine < total {
		fmt.Fprintf(&b, "... (%d more lines; call get_backend_script with start_line=%d to read next chunk)\n", total-endLine, endLine+1)
	}

	return b.String(), toMeta(entry.current), nil
}

// Create adds a new custom script to the backend library.
func (m *Manager) Create(s Script) (Script, error) {
	s.ID = strings.TrimSpace(s.ID)
	if !validIDRe.MatchString(s.ID) {
		return Script{}, ErrInvalidID
	}
	s.Category = strings.ToLower(strings.TrimSpace(s.Category))
	if s.Category == "" {
		s.Category = inferCategory(s.ID)
	}
	s.Language = strings.ToLower(strings.TrimSpace(s.Language))
	if s.Language == "" {
		s.Language = inferLanguage(s.ID, s.Category)
	}
	if strings.TrimSpace(s.Title) == "" {
		s.Title = s.ID
	}
	if strings.TrimSpace(s.Content) == "" {
		return Script{}, errors.New("script content cannot be empty")
	}

	s.Content = normalizeNewlines(s.Content)
	s.Builtin = false
	s.Version = 1
	s.SHA256 = sha256Hex(s.Content)
	s.LineCount = countLines(s.Content)
	s.UpdatedAt = time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.scripts[s.ID]; exists {
		return Script{}, fmt.Errorf("%w: %s (use patch_backend_script with find-and-replace to modify existing scripts)", ErrScriptExists, s.ID)
	}

	m.scripts[s.ID] = &storedScript{
		current: cloneScript(s),
		history: []versionRecord{
			{
				Version:   1,
				Content:   s.Content,
				SHA256:    s.SHA256,
				LineCount: s.LineCount,
				Note:      "created",
				Timestamp: s.UpdatedAt,
			},
		},
	}

	return cloneScript(s), nil
}

// Patch applies an atomic sequence of validated Find-and-Replace edits to an existing script.
// If any edit fails its expected_occurrences check, zero changes are committed.
func (m *Manager) Patch(id string, edits []FindReplaceEdit, note string) (PatchResult, error) {
	if len(edits) == 0 {
		return PatchResult{}, ErrNoEdits
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.scripts[strings.TrimSpace(id)]
	if !ok {
		return PatchResult{}, fmt.Errorf("%w: %s", ErrScriptNotFound, id)
	}

	oldContent := entry.current.Content
	oldVersion := entry.current.Version
	oldHash := entry.current.SHA256

	newContent, diffText, err := ApplyFindReplaceText(oldContent, edits)
	if err != nil {
		return PatchResult{}, fmt.Errorf("patch rejected for %s (no changes saved): %w", id, err)
	}

	newVersion := oldVersion + 1
	newHash := sha256Hex(newContent)
	newLines := countLines(newContent)
	now := time.Now().UTC()

	entry.current.Content = newContent
	entry.current.Version = newVersion
	entry.current.SHA256 = newHash
	entry.current.LineCount = newLines
	entry.current.UpdatedAt = now

	if strings.TrimSpace(note) == "" {
		note = fmt.Sprintf("applied %d find-and-replace edit(s)", len(edits))
	}

	entry.history = append(entry.history, versionRecord{
		Version:   newVersion,
		Content:   newContent,
		SHA256:    newHash,
		LineCount: newLines,
		Note:      note,
		Timestamp: now,
	})
	// Cap in-memory history at 25 revisions per script (always preserve v1 baseline).
	if len(entry.history) > 25 {
		trimmed := make([]versionRecord, 0, 25)
		trimmed = append(trimmed, entry.history[0])
		trimmed = append(trimmed, entry.history[len(entry.history)-24:]...)
		entry.history = trimmed
	}

	return PatchResult{
		ScriptID:     entry.current.ID,
		OldVersion:   oldVersion,
		NewVersion:   newVersion,
		OldSHA256:    oldHash,
		NewSHA256:    newHash,
		EditsApplied: len(edits),
		LineCount:    newLines,
		Diff:         diffText,
	}, nil
}

// Rollback restores a script to a previous version (or targetVersion if > 0).
func (m *Manager) Rollback(id string, targetVersion int) (Script, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.scripts[strings.TrimSpace(id)]
	if !ok {
		return Script{}, fmt.Errorf("%w: %s", ErrScriptNotFound, id)
	}
	if len(entry.history) < 2 && targetVersion <= 0 {
		return Script{}, fmt.Errorf("script %s is already at initial version %d", id, entry.current.Version)
	}

	var found *versionRecord
	if targetVersion <= 0 {
		rec := entry.history[len(entry.history)-2]
		found = &rec
	} else {
		for i := range entry.history {
			if entry.history[i].Version == targetVersion {
				rec := entry.history[i]
				found = &rec
				break
			}
		}
	}
	if found == nil {
		return Script{}, fmt.Errorf("version %d not found for script %s", targetVersion, id)
	}

	now := time.Now().UTC()
	nextVer := entry.current.Version + 1
	entry.current.Content = found.Content
	entry.current.SHA256 = found.SHA256
	entry.current.LineCount = found.LineCount
	entry.current.Version = nextVer
	entry.current.UpdatedAt = now

	entry.history = append(entry.history, versionRecord{
		Version:   nextVer,
		Content:   found.Content,
		SHA256:    found.SHA256,
		LineCount: found.LineCount,
		Note:      fmt.Sprintf("rolled back to v%d", found.Version),
		Timestamp: now,
	})

	return cloneScript(entry.current), nil
}

// History returns revision metadata for one script.
func (m *Manager) History(id string) ([]VersionMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	entry, ok := m.scripts[strings.TrimSpace(id)]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrScriptNotFound, id)
	}
	out := make([]VersionMeta, 0, len(entry.history))
	for _, h := range entry.history {
		out = append(out, VersionMeta{
			Version:   h.Version,
			SHA256:    h.SHA256,
			LineCount: h.LineCount,
			Note:      h.Note,
			Timestamp: h.Timestamp,
		})
	}
	return out, nil
}

// Delete removes a custom (non-builtin) script.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.scripts[strings.TrimSpace(id)]
	if !ok {
		return fmt.Errorf("%w: %s", ErrScriptNotFound, id)
	}
	if entry.current.Builtin {
		return ErrBuiltinDelete
	}
	delete(m.scripts, id)
	return nil
}

// ExportModifiedOrCustom returns any custom scripts or modified built-in scripts
// so the Android client can persist them locally across Render Free Tier restarts.
func (m *Manager) ExportModifiedOrCustom() []Script {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var out []Script
	for _, entry := range m.scripts {
		if !entry.current.Builtin || entry.current.Version > 1 {
			out = append(out, cloneScript(entry.current))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ImportSynced merges synced custom scripts from the Android client after a Render restart.
func (m *Manager) ImportSynced(items []Script) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	imported := 0
	now := time.Now().UTC()
	for _, s := range items {
		s.ID = strings.TrimSpace(s.ID)
		if !validIDRe.MatchString(s.ID) || strings.TrimSpace(s.Content) == "" {
			continue
		}
		s.Content = normalizeNewlines(s.Content)
		s.SHA256 = sha256Hex(s.Content)
		s.LineCount = countLines(s.Content)
		if s.UpdatedAt.IsZero() {
			s.UpdatedAt = now
		}

		if existing, ok := m.scripts[s.ID]; ok {
			// Only update if incoming version is newer and content differs.
			if s.SHA256 == existing.current.SHA256 || s.Version <= existing.current.Version {
				continue
			}
			existing.current.Content = s.Content
			existing.current.SHA256 = s.SHA256
			existing.current.LineCount = s.LineCount
			existing.current.Version = s.Version
			existing.current.UpdatedAt = s.UpdatedAt
			existing.history = append(existing.history, versionRecord{
				Version:   s.Version,
				Content:   s.Content,
				SHA256:    s.SHA256,
				LineCount: s.LineCount,
				Note:      "synced from client",
				Timestamp: now,
			})
			imported++
			continue
		}

		if s.Version <= 0 {
			s.Version = 1
		}
		s.Builtin = false
		if s.Category == "" {
			s.Category = inferCategory(s.ID)
		}
		if s.Language == "" {
			s.Language = inferLanguage(s.ID, s.Category)
		}
		m.scripts[s.ID] = &storedScript{
			current: cloneScript(s),
			history: []versionRecord{
				{
					Version:   s.Version,
					Content:   s.Content,
					SHA256:    s.SHA256,
					LineCount: s.LineCount,
					Note:      "synced custom script",
					Timestamp: now,
				},
			},
		}
		imported++
	}
	return imported
}

// ApplyFindReplaceText validates and applies all edits atomically onto src, returning updated text and a compact diff.
func ApplyFindReplaceText(src string, edits []FindReplaceEdit) (string, string, error) {
	working := normalizeNewlines(src)
	var diffBuf strings.Builder

	for i, ed := range edits {
		find := normalizeNewlines(ed.Find)
		repl := normalizeNewlines(ed.Replace)
		if find == "" {
			return "", "", fmt.Errorf("edit #%d has empty 'find' string", i+1)
		}

		expected := ed.ExpectedOccurrences
		if expected <= 0 {
			expected = 1
		}

		actual := strings.Count(working, find)
		if actual != expected {
			hint := buildMismatchHint(working, find)
			return "", "", fmt.Errorf("edit #%d failed: expected %d occurrence(s) of find block, found %d%s", i+1, expected, actual, hint)
		}

		if ed.Description != "" {
			fmt.Fprintf(&diffBuf, "@@ Edit #%d: %s @@\n", i+1, ed.Description)
		} else {
			fmt.Fprintf(&diffBuf, "@@ Edit #%d (%d match) @@\n", i+1, actual)
		}
		writeDiffBlock(&diffBuf, "-", find)
		writeDiffBlock(&diffBuf, "+", repl)

		working = strings.Replace(working, find, repl, expected)
	}

	return working, strings.TrimRight(diffBuf.String(), "\n"), nil
}

// buildMismatchHint finds the closest matching line so the AI can fix its find block on the next turn.
func buildMismatchHint(content, find string) string {
	firstLine := ""
	for _, ln := range strings.Split(find, "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			firstLine = t
			break
		}
	}
	if firstLine == "" {
		return ""
	}
	lines := strings.Split(content, "\n")
	for idx, ln := range lines {
		if strings.Contains(ln, firstLine) {
			start := idx - 1
			if start < 0 {
				start = 0
			}
			end := idx + 3
			if end > len(lines) {
				end = len(lines)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "; closest match near line %d:\n", idx+1)
			for j := start; j < end; j++ {
				fmt.Fprintf(&sb, "%4d | %s\n", j+1, lines[j])
			}
			return sb.String()
		}
	}
	return "; anchor line not found in file — call get_backend_script to inspect exact lines"
}

func writeDiffBlock(b *strings.Builder, prefix, block string) {
	lines := strings.Split(block, "\n")
	limit := len(lines)
	truncated := 0
	if limit > 30 {
		truncated = limit - 30
		limit = 30
	}
	for i := 0; i < limit; i++ {
		fmt.Fprintf(b, "%s %s\n", prefix, lines[i])
	}
	if truncated > 0 {
		fmt.Fprintf(b, "%s ... (%d more lines)\n", prefix, truncated)
	}
}

func matchesQuery(s Script, q string) bool {
	if strings.Contains(strings.ToLower(s.ID), q) ||
		strings.Contains(strings.ToLower(s.Title), q) ||
		strings.Contains(strings.ToLower(s.Description), q) {
		return true
	}
	for _, t := range s.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

func toMeta(s Script) ScriptMeta {
	tags := make([]string, len(s.Tags))
	copy(tags, s.Tags)
	return ScriptMeta{
		ID:          s.ID,
		Category:    s.Category,
		Language:    s.Language,
		Title:       s.Title,
		Description: s.Description,
		Tags:        tags,
		Version:     s.Version,
		Builtin:     s.Builtin,
		SHA256:      s.SHA256,
		LineCount:   s.LineCount,
		UpdatedAt:   s.UpdatedAt,
	}
}

func cloneScript(s Script) Script {
	cp := s
	if len(s.Tags) > 0 {
		cp.Tags = make([]string, len(s.Tags))
		copy(cp.Tags, s.Tags)
	}
	return cp
}

func normalizeNewlines(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func inferCategory(id string) string {
	lower := strings.ToLower(id)
	switch {
	case strings.HasSuffix(lower, ".js"):
		return "frida"
	case strings.HasSuffix(lower, ".py"):
		return "python"
	case strings.HasSuffix(lower, ".smali"):
		return "smali"
	default:
		return "frida"
	}
}

func inferLanguage(id, category string) string {
	lower := strings.ToLower(id)
	switch {
	case strings.HasSuffix(lower, ".js") || category == "frida":
		return "javascript"
	case strings.HasSuffix(lower, ".py") || category == "python":
		return "python"
	case strings.HasSuffix(lower, ".smali") || category == "smali":
		return "smali"
	default:
		return "bash"
	}
}
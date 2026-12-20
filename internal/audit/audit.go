// Package audit writes an append-only JSON lines log of review activity. The
// log records counts, identifiers and masked details, never code or secrets.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one audit line.
type Entry struct {
	Time     string `json:"time"`
	RunID    string `json:"run_id,omitempty"`
	Action   string `json:"action"`
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"`
	Mode     string `json:"mode,omitempty"`
	RuleID   string `json:"rule_id,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// Logger appends entries to a JSONL file or a writer.
type Logger struct {
	mu    sync.Mutex
	w     io.Writer
	f     *os.File
	RunID string
}

// NewFile opens (or creates) a JSONL audit log.
func NewFile(path, runID string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &Logger{w: f, f: f, RunID: runID}, nil
}

// NewWriter logs to any writer, useful for tests.
func NewWriter(w io.Writer, runID string) *Logger {
	return &Logger{w: w, RunID: runID}
}

// Log appends an entry. A nil logger is a no-op.
func (l *Logger) Log(e Entry) {
	if l == nil || l.w == nil {
		return
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339)
	}
	if e.RunID == "" {
		e.RunID = l.RunID
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = fmt.Fprintln(l.w, string(line))
}

// Close closes the underlying file, if any.
func (l *Logger) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	return l.f.Close()
}

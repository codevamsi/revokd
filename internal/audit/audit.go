// Package audit appends one JSON line per event. It never records secrets.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type Event struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	SessionID  string    `json:"session_id,omitempty"`
	GrantID    string    `json:"grant_id,omitempty"`
	Capability string    `json:"capability,omitempty"`
	Resource   string    `json:"resource,omitempty"`
	Access     []string  `json:"access,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

type Log struct {
	mu   sync.Mutex
	path string
}

func New(path string) *Log { return &Log{path: path} }

// Write appends the event. A failure to write is returned, not fatal.
func (l *Log) Write(e Event) error {
	if l == nil {
		return nil
	}
	e.At = time.Now().UTC()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// Read returns every event in the log. A missing file is an empty log.
func Read(path string) ([]Event, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var events []Event
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("audit log: %w", err)
		}
		events = append(events, e)
	}
	return events, scan.Err()
}

// Filter keeps events for one session and/or at or after since. Empty session
// and a zero since leave the corresponding filter off.
func Filter(events []Event, session string, since time.Time) []Event {
	var out []Event
	for _, e := range events {
		if session != "" && e.SessionID != session {
			continue
		}
		if !since.IsZero() && e.At.Before(since) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// WriteText prints one line per event for a person. Denials are marked DENY.
func WriteText(w io.Writer, events []Event) {
	if len(events) == 0 {
		fmt.Fprintln(w, "no events")
		return
	}
	for _, e := range events {
		fmt.Fprintln(w, format(e))
	}
}

func format(e Event) string {
	parts := []string{
		e.At.Local().Format("2006-01-02 15:04:05"),
		label(e.Kind),
	}
	if e.SessionID != "" {
		parts = append(parts, e.SessionID)
	}
	if e.Capability != "" {
		parts = append(parts, e.Capability)
	}
	if e.Resource != "" {
		parts = append(parts, e.Resource)
	}
	if len(e.Access) > 0 {
		parts = append(parts, strings.Join(e.Access, ","))
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	return strings.Join(parts, "  ")
}

func label(kind string) string {
	switch kind {
	case "grant.denied":
		return "DENY"
	case "grant.minted":
		return "GRANT"
	case "grant.revoked", "grant.expired":
		return "END"
	case "grant.auto_failed", "grant.revoke_failed":
		return "FAIL"
	case "session.new":
		return "SESSION"
	case "policy.invalid":
		return "POLICY"
	default:
		return kind
	}
}

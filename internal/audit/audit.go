// Package audit appends one JSON line per event. It never records secrets.
package audit

import (
	"encoding/json"
	"os"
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

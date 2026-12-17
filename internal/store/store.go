// Package store owns revokd's files under ~/.revokd: where they are and how they are
// read and written.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/almostkrishna/revokd/capability"
)

// Dir is the root of revokd's files. REVOKD_HOME overrides it, which tests use.
func Dir() string {
	if d := os.Getenv("REVOKD_HOME"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".revokd")
}

func SocketPath() string { return filepath.Join(Dir(), "revokd.sock") }
func AuditPath() string  { return filepath.Join(Dir(), "audit.jsonl") }
func StatePath() string  { return filepath.Join(Dir(), "state.json") }
func PolicyPath() string { return filepath.Join(Dir(), "policy.toml") }
func runDir() string     { return filepath.Join(Dir(), "run") }

// EnsureDirs creates the root and run directories, readable by the user only.
func EnsureDirs() error {
	for _, d := range []string{Dir(), runDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

var sessionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidSession rejects IDs that could escape the run directory.
func ValidSession(id string) error {
	if !sessionID.MatchString(id) {
		return fmt.Errorf("invalid session id %q", id)
	}
	return nil
}

// Run is what one session may use right now, keyed by capability name.
type Run map[string][]capability.Held

func runPath(session string) string { return filepath.Join(runDir(), session+".json") }

// RunFreshFor is how recently the daemon must have rewritten a run file for the
// shell side to trust it. A daemon that crashed cannot revoke what it minted, so a
// file older than this is ignored and the session falls back to the shadow.
const RunFreshFor = 90 * time.Second

// ReadRun returns an empty Run when the session has no file.
func ReadRun(session string) (Run, error) {
	return readRun(session, true)
}

// readRun ignores a file the daemon has not rewritten within RunFreshFor when
// fresh is set.
func readRun(session string, fresh bool) (Run, error) {
	if err := ValidSession(session); err != nil {
		return nil, err
	}
	info, err := os.Stat(runPath(session))
	if errors.Is(err, os.ErrNotExist) {
		return Run{}, nil
	}
	if err != nil {
		return nil, err
	}
	if fresh && time.Since(info.ModTime()) > RunFreshFor {
		return Run{}, nil
	}
	data, err := os.ReadFile(runPath(session))
	if err != nil {
		return nil, err
	}
	run := Run{}
	return run, json.Unmarshal(data, &run)
}

// WriteRun replaces the session's file, or removes it when nothing is held.
func WriteRun(session string, run Run) error {
	if err := ValidSession(session); err != nil {
		return err
	}
	if len(run) == 0 {
		err := os.Remove(runPath(session))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := writeJSON(runPath(session), run); err != nil {
		return err
	}
	// The content may be unchanged, and rename keeps the old mtime in that case.
	return os.Chtimes(runPath(session), time.Now(), time.Now())
}

// ClearRuns removes every run file. Used when the daemon starts.
func ClearRuns() error {
	if err := os.RemoveAll(runDir()); err != nil {
		return err
	}
	return os.MkdirAll(runDir(), 0o700)
}

// ReadState loads into v, leaving it untouched when there is no state file.
func ReadState(v any) error {
	data, err := os.ReadFile(StatePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func WriteState(v any) error { return writeJSON(StatePath(), v) }

// writeJSON writes through a temp file so readers never see a partial file.
func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

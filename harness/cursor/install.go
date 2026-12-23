package cursor

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// HooksPath is Cursor's user-level hooks file. REVOKD_CURSOR_HOOKS overrides it,
// which tests use.
func HooksPath() string {
	if p := os.Getenv("REVOKD_CURSOR_HOOKS"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cursor", "hooks.json")
}

// InstallHooks adds revokd's hook commands to a Cursor hooks file, keeping every
// command that is already there.
func InstallHooks(path, binary string) error {
	doc := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	doc["version"] = json.Number("1")
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
		doc["hooks"] = hooks
	}
	add(hooks, "preToolUse", map[string]any{
		"command":    quoteCommand(binary) + " hook cursor pre-tool",
		"matcher":    "Shell",
		"failClosed": true,
		"timeout":    300,
	})
	add(hooks, "beforeReadFile", map[string]any{
		"command":    quoteCommand(binary) + " hook cursor read-file",
		"failClosed": true,
	})
	add(hooks, "stop", map[string]any{"command": quoteCommand(binary) + " hook cursor stop"})
	add(hooks, "sessionEnd", map[string]any{"command": quoteCommand(binary) + " hook cursor session-end"})

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644)
}

// quoteCommand quotes a binary path for Cursor, which runs the command through a shell.
func quoteCommand(binary string) string {
	return "'" + strings.ReplaceAll(binary, "'", `'\''`) + "'"
}

// add appends an entry unless a command with the same text is already listed.
func add(hooks map[string]any, event string, entry map[string]any) {
	var list []any
	switch raw := hooks[event].(type) {
	case nil:
	case []any:
		list = raw
	default:
		return
	}
	for _, item := range list {
		existing, _ := item.(map[string]any)
		if existing["command"] == entry["command"] {
			if v, ok := entry["failClosed"]; ok {
				existing["failClosed"] = v
			}
			if v, ok := entry["timeout"]; ok {
				existing["timeout"] = v
			}
			hooks[event] = list
			return
		}
	}
	hooks[event] = append(list, entry)
}

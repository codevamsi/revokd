// Package cursor adapts revokd to Cursor's hooks. It reads a hook payload on stdin
// and writes Cursor's hook response on stdout.
package cursor

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Payload is the part of Cursor's hook input revokd uses. Every hook event
// carries the session and the workspace; shell events also carry the command.
type Payload struct {
	ConversationID string   `json:"conversation_id"`
	WorkspaceRoots []string `json:"workspace_roots"`
	Command        string   `json:"command"`
	ToolInput      struct {
		Command string `json:"command"`
	} `json:"tool_input"`
}

// Parse reads a hook payload. A payload that is not JSON comes back empty.
func Parse(r io.Reader) Payload {
	var p Payload
	json.NewDecoder(r).Decode(&p)
	return p
}

// Command is the shell command the event is about, from whichever field carries it.
func (p Payload) CommandText() string {
	// preToolUse carries the command inside tool_input; beforeShellExecution
	// carries it at the top level.
	if p.ToolInput.Command != "" {
		return p.ToolInput.Command
	}
	return p.Command
}

// Respond writes the hook's answer. pre-tool rewrites the shell command so it
// evaluates the session's env first; the other events only need to be recorded.
func Respond(w io.Writer, event string, p Payload) {
	switch event {
	case "pre-tool":
		if p.CommandText() == "" {
			fmt.Fprint(w, `{"permission":"allow"}`)
			return
		}
		// The env call is quoted as a single argument, so the command text cannot
		// escape it. Cursor substitutes this for the command the agent wrote.
		rewritten := fmt.Sprintf(`eval "$(%s env --session %s)"; %s`,
			quote(os.Args[0]), quote(p.ConversationID), p.CommandText())
		json.NewEncoder(w).Encode(map[string]any{
			"permission":    "allow",
			"updated_input": map[string]string{"command": rewritten},
		})
	case "stop", "session-end":
		fmt.Fprint(w, "{}")
	default:
		fmt.Fprintf(os.Stderr, "revokd: unknown hook event %q\n", event)
	}
}

// quote wraps s in single quotes for a POSIX shell.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

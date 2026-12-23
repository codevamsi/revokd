// Package cursor adapts revokd to Cursor's hooks. It reads a hook payload on stdin
// and writes Cursor's hook response on stdout.
package cursor

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/codevamsi/revokd/internal/cage"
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
// evaluates the session's env first, then runs the agent's command in the cage.
// The other events only need to be recorded.
func Respond(w io.Writer, event string, p Payload) {
	switch event {
	case "pre-tool":
		if p.CommandText() == "" {
			fmt.Fprint(w, `{"permission":"allow"}`)
			return
		}
		profile, err := cage.Ensure(p.ConversationID)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{
				"permission":    "deny",
				"agent_message": "revokd could not cage this session: " + err.Error(),
			})
			return
		}
		// Env is applied outside the cage so the shadow helpers can read the real
		// login files and hide them. The agent's command then runs inside the cage.
		inner := fmt.Sprintf(`eval "$(%s env --session %s)"; %s`,
			quote(os.Args[0]), quote(p.ConversationID), cage.Wrap(profile, p.CommandText()))
		json.NewEncoder(w).Encode(map[string]any{
			"permission":    "allow",
			"updated_input": map[string]string{"command": inner},
		})
	case "stop", "session-end":
		fmt.Fprint(w, "{}")
	default:
		fmt.Fprintf(os.Stderr, "revokd: unknown hook event %q\n", event)
	}
}

// ReadRequest is the part of a beforeReadFile payload revokd uses.
type ReadRequest struct {
	FilePath string `json:"file_path"`
}

// RespondRead denies a harness read of a saved login.
func RespondRead(w io.Writer, req ReadRequest) {
	if cage.Hidden(req.FilePath) {
		json.NewEncoder(w).Encode(map[string]string{
			"permission":   "deny",
			"user_message": "revokd: this session cannot read saved logins",
		})
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"permission": "allow"})
}

// quote wraps s in single quotes for a POSIX shell.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

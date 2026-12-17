package cursor

import (
	"bytes"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := `{"conversation_id":"abc","workspace_roots":["/work"],"tool_input":{"command":"git push"},"command":"git status"}`
	p := Parse(strings.NewReader(in))
	if p.ConversationID != "abc" || p.WorkspaceRoots[0] != "/work" {
		t.Fatalf("parsed %+v", p)
	}
	if p.CommandText() != "git push" {
		t.Errorf("tool input should win, got %q", p.CommandText())
	}

	only := Parse(strings.NewReader(`{"tool_input":{"command":"gh pr create"}}`))
	if only.CommandText() != "gh pr create" {
		t.Errorf("tool input should be used when there is no top-level command, got %q", only.CommandText())
	}
	if bad := Parse(strings.NewReader("not json")); bad.ConversationID != "" {
		t.Error("a bad payload should come back empty")
	}
}

func TestRespond(t *testing.T) {
	p := Parse(strings.NewReader(`{"conversation_id":"abc","tool_input":{"command":"git push origin 'a b'"}}`))

	var out bytes.Buffer
	Respond(&out, "pre-tool", p)
	if !strings.Contains(out.String(), `"permission":"allow"`) || !strings.Contains(out.String(), "git push origin 'a b'") {
		t.Fatalf("response %s", out.String())
	}
	if !strings.Contains(out.String(), `env --session 'abc'`) {
		t.Errorf("the session id should be quoted, got %s", out.String())
	}

	out.Reset()
	Respond(&out, "pre-tool", Parse(strings.NewReader(`{"conversation_id":"abc"}`)))
	if !strings.Contains(out.String(), `"permission":"allow"`) || strings.Contains(out.String(), "updated_input") {
		t.Errorf("a command-less event should pass through, got %s", out.String())
	}

	out.Reset()
	Respond(&out, "stop", p)
	if strings.TrimSpace(out.String()) != "{}" {
		t.Errorf("stop should answer {}, got %s", out.String())
	}
}

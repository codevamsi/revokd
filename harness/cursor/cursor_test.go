package cursor

import (
	"bytes"
	"encoding/json"
	"path/filepath"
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
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("REVOKD_HOME", filepath.Join(home, ".revokd"))
	p := Parse(strings.NewReader(`{"conversation_id":"abc","tool_input":{"command":"git push origin 'a b'"}}`))

	var out bytes.Buffer
	Respond(&out, "pre-tool", p)
	if !strings.Contains(out.String(), `"permission":"allow"`) || !strings.Contains(out.String(), "git push origin") {
		t.Fatalf("response %s", out.String())
	}
	if !strings.Contains(out.String(), `env --session 'abc'`) {
		t.Errorf("the session id should be quoted, got %s", out.String())
	}
	if !strings.Contains(out.String(), "sandbox-exec") {
		t.Errorf("the agent command should run in the cage, got %s", out.String())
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

func TestRespondRead(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("REVOKD_HOME", filepath.Join(home, ".revokd"))

	var out bytes.Buffer
	RespondRead(&out, ReadRequest{FilePath: filepath.Join(home, ".aws", "credentials")})
	var deny map[string]string
	if err := json.Unmarshal(out.Bytes(), &deny); err != nil || deny["permission"] != "deny" {
		t.Fatalf("saved login should be denied, got %s", out.String())
	}

	out.Reset()
	RespondRead(&out, ReadRequest{FilePath: filepath.Join(home, ".revokd", "policy.toml")})
	if err := json.Unmarshal(out.Bytes(), &deny); err != nil || deny["permission"] != "deny" {
		t.Fatalf("policy.toml should be denied, got %s", out.String())
	}

	out.Reset()
	RespondRead(&out, ReadRequest{FilePath: filepath.Join(home, "project", "README.md")})
	var allow map[string]string
	if err := json.Unmarshal(out.Bytes(), &allow); err != nil || allow["permission"] != "allow" {
		t.Fatalf("a project file should be allowed, got %s", out.String())
	}
}

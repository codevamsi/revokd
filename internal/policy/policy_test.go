package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultAllowsTheWorkspaceRepoOnly(t *testing.T) {
	p := Default(0)
	cases := []struct {
		name      string
		workspace string
		resource  string
		access    []string
		allowed   bool
	}{
		{"workspace repo, write", "me/app", "me/app", []string{"contents:write", "pull_requests:write"}, true},
		{"workspace repo, different case", "me/app", "Me/App", []string{"issues:read"}, true},
		{"read is included in write", "me/app", "me/app", []string{"contents:read"}, true},
		{"another repo", "me/app", "me/other", []string{"contents:read"}, false},
		{"no workspace repo", "", "me/app", []string{"contents:read"}, false},
		{"permission outside the default", "me/app", "me/app", []string{"administration:write"}, false},
		{"nothing asked for", "me/app", "me/app", nil, false},
		{"bad level", "me/app", "me/app", []string{"contents:admin"}, false},
	}
	for _, c := range cases {
		err := p.Check(c.workspace, c.resource, c.access)
		if (err == nil) != c.allowed {
			t.Errorf("%s: allowed=%v, err=%v", c.name, c.allowed, err)
		}
	}
	if got := p.AutoAccess("me/app"); len(got) != 3 {
		t.Errorf("auto access = %v", got)
	}
	if p.AutoAccess("") != nil {
		t.Error("a workspace without a repo has no automatic access")
	}
}

func TestFileWidensAndNarrows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.toml")
	os.WriteFile(path, []byte(strings.TrimSpace(`
# wider than the default
[github]
idle_ttl = "5m"

[[github.allow]]
repo = "@workspace"
access = ["contents:read"]

[[github.allow]]
repo = "me/*"
access = ["contents:read"]

[[github.allow]]
repo = "me/tools"
access = ["contents:write"]
`)+"\n"), 0o600)

	p, err := Load(path, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if p.IdleTTL != 5*time.Minute {
		t.Errorf("idle ttl = %s", p.IdleTTL)
	}
	if err := p.Check("me/app", "me/app", []string{"contents:write"}); err == nil {
		t.Error("the workspace rule is read-only, so write must be denied")
	}
	if err := p.Check("me/app", "me/other", []string{"contents:read"}); err != nil {
		t.Errorf("owner wildcard should allow a read: %v", err)
	}
	if err := p.Check("me/app", "me/tools", []string{"contents:write"}); err != nil {
		t.Errorf("the specific rule should allow a write: %v", err)
	}
	if err := p.Check("me/app", "other/tools", []string{"contents:read"}); err == nil {
		t.Error("a repo outside every rule must be denied")
	}
	if got := p.AutoAccess("me/app"); len(got) != 1 || got[0] != "contents:read" {
		t.Errorf("automatic access should follow the first matching rule, got %v", got)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.toml")
	p, err := Load(missing, 0)
	if err != nil || p.Source != "default" || p.IdleTTL != 15*time.Minute {
		t.Fatalf("missing file: %+v (%v)", p, err)
	}

	broken := filepath.Join(dir, "broken.toml")
	os.WriteFile(broken, []byte("[github]\nidle_ttl = \"soon\"\n"), 0o600)
	if _, err := Load(broken, 0); err == nil {
		t.Fatal("a bad duration must be an error")
	}
	os.WriteFile(broken, []byte("allow = true\n"), 0o600)
	if _, err := Load(broken, 0); err == nil {
		t.Fatal("a line outside a section must be an error")
	}
}

func TestCovers(t *testing.T) {
	have := []string{"contents:write", "issues:read"}
	cases := []struct {
		want   []string
		covers bool
	}{
		{[]string{"contents:read"}, true},
		{[]string{"contents:write", "issues:read"}, true},
		{[]string{"issues:write"}, false},
		{[]string{"pull_requests:read"}, false},
	}
	for _, c := range cases {
		if got := Covers(have, c.want); got != c.covers {
			t.Errorf("Covers(%v, %v) = %v", have, c.want, got)
		}
	}
}

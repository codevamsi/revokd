package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmptyMachineFindsNothing(t *testing.T) {
	report := Run(Env{Home: t.TempDir(), Apps: t.TempDir(), Path: t.TempDir()})
	for _, f := range report.Findings {
		if f.Status != None {
			t.Errorf("%s: got %s (%s), want none", f.Tool, f.Status, f.Why)
		}
	}
}

func TestGitHubAndNpmAreUnrestrictedWithoutPrintingSecrets(t *testing.T) {
	home := t.TempDir()
	bin := t.TempDir()
	writeExec(t, filepath.Join(bin, "gh"))
	mustWrite(t, filepath.Join(home, ".config/gh/hosts.yml"), "github.com:\n    user: fixture\n")
	secret := "npm_this_must_never_appear_in_scan_output_xx"
	mustWrite(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:_authToken="+secret+"\n")

	report := Run(Env{Home: home, Apps: t.TempDir(), Path: bin, Keychain: []string{"gh:github.com"}})
	got := findings(report)
	if got["GitHub"] != Open {
		t.Errorf("GitHub = %s", got["GitHub"])
	}
	if got["npm"] != Open {
		t.Errorf("npm = %s", got["npm"])
	}

	var out bytes.Buffer
	Write(&out, report)
	if strings.Contains(out.String(), secret) {
		t.Fatal("scan printed the npm token")
	}
}

func TestMCPPartialAndOpen(t *testing.T) {
	report := Run(Env{
		Home: t.TempDir(),
		Apps: t.TempDir(),
		Path: t.TempDir(),
		MCP: map[string][]string{
			"gmail": {"mcp_auth"},
			"x":     {"mcp_auth", "get_users_me", "search_posts_all"},
		},
	})
	got := findings(report)
	if got["Gmail"] != Partial {
		t.Errorf("Gmail = %s", got["Gmail"])
	}
	if got["X"] != Open {
		t.Errorf("X = %s", got["X"])
	}
}

func TestKubectlWithoutConfigIsPartial(t *testing.T) {
	bin := t.TempDir()
	writeExec(t, filepath.Join(bin, "kubectl"))
	report := Run(Env{Home: t.TempDir(), Apps: t.TempDir(), Path: bin})
	if findings(report)["Kubernetes"] != Partial {
		t.Errorf("Kubernetes = %s", findings(report)["Kubernetes"])
	}
}

func findings(report Report) map[string]Status {
	out := map[string]Status{}
	for _, f := range report.Findings {
		out[f.Tool] = f.Status
	}
	return out
}

func writeExec(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

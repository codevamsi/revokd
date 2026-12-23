package cage

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHidden(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("REVOKD_HOME", filepath.Join(home, ".revokd"))

	yes := []string{
		filepath.Join(home, "Library/Keychains/login.keychain-db"),
		filepath.Join(home, ".aws/credentials"),
		filepath.Join(home, ".config/gh/hosts.yml"),
		filepath.Join(home, ".ssh/id_ed25519"),
		filepath.Join(home, ".npmrc"),
		filepath.Join(home, ".revokd/run/other.json"),
		"/Library/Keychains/System.keychain",
	}
	no := []string{
		filepath.Join(home, "project/README.md"),
		filepath.Join(home, ".config/gh-other/file"),
		filepath.Join(home, ".revokd/policy.toml"),
	}
	for _, p := range yes {
		if !Hidden(p) {
			t.Errorf("should hide %s", p)
		}
	}
	for _, p := range no {
		if Hidden(p) {
			t.Errorf("should not hide %s", p)
		}
	}
}

func TestProfileHidesLoginsAndKeepsThisRunFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("REVOKD_HOME", filepath.Join(home, ".revokd"))
	text := Profile(home, "sess1")
	for _, want := range []string{
		filepath.Join(home, "Library/Keychains"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".config/gh"),
		filepath.Join(home, ".revokd/run"),
		filepath.Join(home, ".revokd/run/sess1.json"),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("profile missing %s:\n%s", want, text)
		}
	}
}

func TestCageBlocksSavedLoginAndAllowsWorkspace(t *testing.T) {
	if _, err := os.Stat(sandboxExec); err != nil {
		t.Skip("sandbox-exec is not on this machine")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("REVOKD_HOME", filepath.Join(home, ".revokd"))
	mustWrite(t, filepath.Join(home, ".aws/credentials"), "secret")
	mustWrite(t, filepath.Join(home, ".revokd/run/sess1.json"), "{}")
	mustWrite(t, filepath.Join(home, ".revokd/run/other.json"), "token")
	work := filepath.Join(home, "project")
	mustWrite(t, filepath.Join(work, "README.md"), "ok")

	profile, err := Ensure("sess1")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sandboxExec, "-f", profile, "/bin/cat", filepath.Join(home, ".aws/credentials")).CombinedOutput(); err == nil {
		t.Fatalf("caged cat of credentials succeeded: %s", out)
	}
	if out, err := exec.Command(sandboxExec, "-f", profile, "/bin/cat", filepath.Join(home, ".revokd/run/other.json")).CombinedOutput(); err == nil {
		t.Fatalf("caged cat of another session run file succeeded: %s", out)
	}
	out, err := exec.Command(sandboxExec, "-f", profile, "/bin/cat", filepath.Join(home, ".revokd/run/sess1.json")).CombinedOutput()
	if err != nil {
		t.Fatalf("this session's run file should stay readable: %v\n%s", err, out)
	}
	out, err = exec.Command(sandboxExec, "-f", profile, "/bin/cat", filepath.Join(work, "README.md")).CombinedOutput()
	if err != nil || string(out) != "ok" {
		t.Fatalf("workspace read failed: %v\n%s", err, out)
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

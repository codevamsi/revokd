package github

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codevamsi/revokd/capability"
)

func TestTriggered(t *testing.T) {
	g := New(nil)
	yes := []string{
		"git push",
		"git",
		"gh pr create",
		"cd /tmp && git status",
		"echo $(git rev-parse HEAD)",
		"env FOO=1 git push",
		"git-credential-manager",
	}
	no := []string{"echo hello", "digit", "github", "echo ghee", "cat digits.txt", "echo $GIT_DIR"}
	for _, c := range yes {
		if !g.Triggered(c) {
			t.Errorf("should trigger: %q", c)
		}
	}
	for _, c := range no {
		if g.Triggered(c) {
			t.Errorf("should not trigger: %q", c)
		}
	}
}

func TestNamedResourceAndAccess(t *testing.T) {
	g := New(nil)
	cases := map[string]string{
		"gh issue create --repo me/other":          "me/other",
		"gh api -R me/other /repos/me/other":       "me/other",
		"gh issue list --repo=me/other":            "me/other",
		"git push https://github.com/me/other.git": "me/other",
		"gh issue list":                            "",
	}
	for command, want := range cases {
		if got := g.NamedResource(command); got != want {
			t.Errorf("NamedResource(%q) = %q, want %q", command, got, want)
		}
	}
	if got := g.CommandAccess("gh issue create --repo me/other"); len(got) != 1 || got[0] != "issues:write" {
		t.Errorf("issue command access = %v", got)
	}
}

func TestParseRemote(t *testing.T) {
	cases := map[string]string{
		"https://github.com/me/app.git":            "me/app",
		"https://github.com/me/app":                "me/app",
		"https://x-access-token@github.com/me/app": "me/app",
		"git@github.com:me/app.git":                "me/app",
		"ssh://git@github.com/me/app.git":          "me/app",
		"https://github.com/me/app.js.git":         "me/app.js",
		"https://gitlab.com/me/app.git":            "",
		"https://github.com/me":                    "",
		"https://evil.example/github.com/me/app":   "",
	}
	for url, want := range cases {
		got, ok := ParseRemote(url)
		if got != want || ok != (want != "") {
			t.Errorf("ParseRemote(%q) = %q, %v; want %q", url, got, ok, want)
		}
	}
}

func TestGitCredential(t *testing.T) {
	held := []capability.Held{
		{Resource: "me/app", Secret: "token-app"},
		{Resource: "me/lib", Secret: "token-lib"},
	}
	cases := []struct {
		name  string
		op    string
		input string
		want  string // substring of stdout; empty means stdout must be empty
	}{
		{"granted repo", "get", "protocol=https\nhost=github.com\npath=me/app.git\n", "password=token-app"},
		{"second grant", "get", "host=github.com\npath=me/lib\n", "password=token-lib"},
		{"case differs", "get", "host=github.com\npath=Me/App.git\n", "password=token-app"},
		{"lfs suffix", "get", "host=github.com\npath=me/app.git/info/lfs\n", "password=token-app"},
		{"repo without a grant", "get", "host=github.com\npath=me/secret.git\n", ""},
		{"prefix of a granted repo", "get", "host=github.com\npath=me/app-private.git\n", ""},
		{"another host", "get", "host=gitlab.com\npath=me/app.git\n", ""},
		{"no path", "get", "host=github.com\n", ""},
		{"store is ignored", "store", "host=github.com\npath=me/app.git\n", ""},
	}
	for _, c := range cases {
		var out, errOut bytes.Buffer
		GitCredential(held, c.op, strings.NewReader(c.input), &out, &errOut)
		if c.want == "" && out.Len() != 0 {
			t.Errorf("%s: expected no credential, got %q", c.name, out.String())
		}
		if c.want != "" && !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: got %q, want it to contain %q", c.name, out.String(), c.want)
		}
	}

	var out, errOut bytes.Buffer
	GitCredential(held, "get", strings.NewReader("host=github.com\npath=me/secret.git\n"), &out, &errOut)
	if !strings.Contains(errOut.String(), "revokd request github me/secret") {
		t.Errorf("a refusal should name the request command, got %q", errOut.String())
	}
}

// The shell keeps its env between commands and the snippet is evaluated before each one,
// so evaluating it twice must leave the same git config as evaluating it once.
func TestMain(m *testing.M) {
	// The shell snippet shells out to revokd. The compiled test binary stands in
	// for it, answering only the git-shadow subcommand.
	if len(os.Args) > 2 && os.Args[1] == "git-shadow" {
		path, err := GitShadow(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(path)
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == "gh-shadow" {
		path, err := GHShadow()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(path)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestGitShadowStripsCredentialHelpers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, ".gitconfig"))
	os.WriteFile(os.Getenv("GIT_CONFIG_GLOBAL"), []byte(strings.Join([]string{
		"[user]",
		"\tname = Pat",
		"[credential]",
		"\thelper =",
		"\thelper = !/usr/bin/gh auth git-credential",
		"[credential \"https://github.com\"]",
		"\thelper = osxkeychain",
		"[core]",
		"\tquotePath = false",
		"",
	}, "\n")), 0o600)

	copy, err := GitShadow("global")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(copy)
	out, _ := exec.Command("git", "config", "--file", copy, "--list").Output()
	text := string(out)
	if strings.Contains(text, "helper") {
		t.Errorf("the copy still has a credential helper:\n%s", text)
	}
	for _, want := range []string{"user.name=Pat", "core.quotepath=false"} {
		if !strings.Contains(text, want) {
			t.Errorf("the copy lost %q:\n%s", want, text)
		}
	}

	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	if missing, err := GitShadow("system"); err != nil || missing != os.DevNull {
		t.Errorf("an absent config should shadow to /dev/null, got %q (%v)", missing, err)
	}
}

func TestShellEnvIsIdempotentAndShadows(t *testing.T) {
	g := New(nil)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	snippet := g.ShellEnv([]capability.Held{
		{Resource: "me/lib", Secret: "token-lib"},
		{Resource: "me/app", Secret: "token-app", Default: true},
	}, self)

	// A system config with its own helper stands in for what a user machine has
	// installed. The snippet has to leave exactly one helper: revokd's.
	script := `export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.quotePath GIT_CONFIG_VALUE_0=false
export GIT_CONFIG_SYSTEM="$SYS" GIT_CONFIG_GLOBAL=/dev/null
printf '[credential]\n\thelper = osxkeychain\n' > "$SYS"
eval "$SNIPPET"; eval "$SNIPPET"
echo "count=$GIT_CONFIG_COUNT base=$REVOKD_GIT_BASE"
echo "token=$GH_TOKEN"
echo "existing=$(git config --get core.quotePath)"
echo "helpers=$(git config --get-all credential.helper | tr '\n' '|')"
echo "usepath=$(git config --get credential.useHttpPath)"
echo "rewrite=$(git config --get-all url.https://github.com/.insteadOf | tr '\n' '|')"`
	for _, shell := range []string{"sh", "zsh", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		cmd := exec.Command(shell, "-c", script)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"SNIPPET=" + snippet, "SYS=" + filepath.Join(t.TempDir(), "system.gitconfig"),
			"PATH=/opt/homebrew/bin:/usr/bin:/bin", "HOME=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", shell, err, out)
		}
		for _, want := range []string{
			"count=5",
			"token=token-app",
			"existing=false",
			"helpers=!'" + self + "' git-credential",
			"usepath=true",
			"rewrite=git@github.com:|ssh://git@github.com/|",
		} {
			if !strings.Contains(string(out), want) {
				t.Errorf("%s: missing %q in:\n%s", shell, want, out)
			}
		}
	}

	active := g.ShellEnv([]capability.Held{
		{Resource: "me/app", Secret: "token-app", Default: true},
		{Resource: "me/other", Secret: "token-other", Active: true},
	}, self)
	if !strings.Contains(active, "GH_TOKEN='token-other'") {
		t.Errorf("an active grant should win over the workspace grant, got:\n%s", active)
	}

	if shadow := g.ShellEnv(nil, self); !strings.Contains(shadow, "GH_TOKEN='"+noGrant+"'") {
		t.Errorf("with no grants gh must get the placeholder, got:\n%s", shadow)
	}
	if shadow := g.ShellEnv(nil, self); !strings.Contains(shadow, "gh-shadow") {
		t.Errorf("the snippet must point gh at a shadowed config, got:\n%s", shadow)
	}
}

func TestGHShadowStripsTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "gh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte("git_protocol: https\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := "gho_this_must_never_appear_in_the_shadow_copy"
	hosts := "github.com:\n    user: pat\n    oauth_token: " + secret + "\n"
	if err := os.WriteFile(filepath.Join(dir, "hosts.yml"), []byte(hosts), 0o600); err != nil {
		t.Fatal(err)
	}
	copy, err := GHShadow()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(copy)
	got, err := os.ReadFile(filepath.Join(copy, "hosts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), secret) || strings.Contains(string(got), "oauth_token") {
		t.Fatalf("shadowed hosts.yml still has a token:\n%s", got)
	}
	if !strings.Contains(string(got), "user: pat") {
		t.Fatalf("shadowed hosts.yml lost the user:\n%s", got)
	}
}

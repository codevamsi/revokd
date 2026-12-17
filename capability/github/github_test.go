package github

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"github.com/itskrishna21/revokd/capability"
)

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
func TestShellEnvIsIdempotentAndShadows(t *testing.T) {
	g := New(nil)
	snippet := g.ShellEnv([]capability.Held{
		{Resource: "me/lib", Secret: "token-lib"},
		{Resource: "me/app", Secret: "token-app", Default: true},
	}, "/opt/revokd bin/revokd")

	script := `export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.quotePath GIT_CONFIG_VALUE_0=false
eval "$SNIPPET"; eval "$SNIPPET"
echo "count=$GIT_CONFIG_COUNT"
echo "token=$GH_TOKEN"
echo "existing=$(git config --get core.quotePath)"
echo "helpers=$(git config --get-all credential.https://github.com.helper | tr '\n' '|')"
echo "usepath=$(git config --get credential.https://github.com.useHttpPath)"
echo "rewrite=$(git config --get-all url.https://github.com/.insteadOf | tr '\n' '|')"`
	for _, shell := range []string{"sh", "zsh", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		cmd := exec.Command(shell, "-c", script)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"SNIPPET=" + snippet, "PATH=/usr/bin:/bin:/opt/homebrew/bin", "HOME=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", shell, err, out)
		}
		for _, want := range []string{
			"count=7",
			"token=token-app",
			"existing=false",
			"helpers=|!'/opt/revokd bin/revokd' git-credential|",
			"usepath=true",
			"rewrite=git@github.com:|ssh://git@github.com/|",
		} {
			if !strings.Contains(string(out), want) {
				t.Errorf("%s: missing %q in:\n%s", shell, want, out)
			}
		}
	}

	if shadow := g.ShellEnv(nil, "/x/revokd"); !strings.Contains(shadow, "GH_TOKEN='"+noGrant+"'") {
		t.Errorf("with no grants gh must get the placeholder, got:\n%s", shadow)
	}
}

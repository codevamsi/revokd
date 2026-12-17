package github

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/itskrishna21/revokd/capability"
)

// noGrant stands in for GH_TOKEN when the session holds nothing, so gh fails
// instead of falling back to the user's own login.
const noGrant = "revokd-no-grant"

// ShellEnv hides the user's GitHub login from git and gh and presents the held grants.
// gh reads one token, so it gets the workspace repo's grant. git asks the credential
// helper per repository.
func (g *GitHub) ShellEnv(held []capability.Held, self string) string {
	token := noGrant
	for _, h := range held {
		if token == noGrant || h.Default {
			token = h.Secret
		}
	}
	// Env-level git config sits above the user's own files. The empty helper values
	// drop every helper configured so far for these hosts, including the user's.
	config := [][2]string{
		{"credential.https://github.com.helper", ""},
		{"credential.https://github.com.helper", "!" + quote(self) + " git-credential"},
		{"credential.https://github.com.useHttpPath", "true"},
		{"credential.https://gist.github.com.helper", ""},
		{"url.https://github.com/.insteadOf", "git@github.com:"},
		{"url.https://github.com/.insteadOf", "ssh://git@github.com/"},
	}
	var b strings.Builder
	// The shell keeps its env between commands, so remember where our entries start
	// instead of appending a fresh set every time.
	b.WriteString(`: "${REVOKD_GIT_BASE:=${GIT_CONFIG_COUNT:-0}}"` + "\n")
	b.WriteString("export REVOKD_GIT_BASE GIT_TERMINAL_PROMPT=0\n")
	fmt.Fprintf(&b, "export GIT_CONFIG_COUNT=$((REVOKD_GIT_BASE+%d))\n", len(config))
	for i, kv := range config {
		fmt.Fprintf(&b, "export \"GIT_CONFIG_KEY_$((REVOKD_GIT_BASE+%d))\"=%s \"GIT_CONFIG_VALUE_$((REVOKD_GIT_BASE+%d))\"=%s\n",
			i, quote(kv[0]), i, quote(kv[1]))
	}
	fmt.Fprintf(&b, "export GH_TOKEN=%s\n", quote(token))
	return b.String()
}

// quote wraps s in single quotes for a POSIX shell.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// GitCredential answers git's credential helper protocol from the held grants.
// It prints a credential only for a repository the session holds a grant for.
func GitCredential(held []capability.Held, op string, in io.Reader, out, errOut io.Writer) {
	if op != "get" {
		return
	}
	var host, path string
	scan := bufio.NewScanner(in)
	for scan.Scan() {
		key, value, _ := strings.Cut(scan.Text(), "=")
		switch key {
		case "host":
			host = value
		case "path":
			path = value
		}
	}
	if host != "github.com" {
		return
	}
	// The path is owner/repo, possibly with .git and a suffix such as /info/lfs.
	parts := strings.SplitN(path, "/", 3)
	if len(parts) < 2 {
		return
	}
	repo := parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
	for _, h := range held {
		if strings.EqualFold(h.Resource, repo) {
			fmt.Fprintf(out, "username=x-access-token\npassword=%s\n", h.Secret)
			return
		}
	}
	fmt.Fprintf(errOut, "revokd: this session has no grant for %s.\n"+
		"revokd: ask for one with: revokd request github %s --access contents:read\n", repo, repo)
}

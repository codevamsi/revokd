package github

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/codevamsi/revokd/capability"
)

// noGrant stands in for GH_TOKEN when the session holds nothing, so gh fails
// instead of falling back to the user's own login.
const noGrant = "revokd-no-grant"

// ShellEnv hides the user's GitHub login from git and gh and presents the held grants.
// gh reads one token, so it gets the workspace repo's grant. git asks the credential
// helper per repository.
//
// Git walks every configured credential helper and stops at the first one that
// answers, and env-level config can only add helpers, not remove the ones in the
// user's files. So the snippet points git at a copy of those files with every
// credential helper removed, then adds revokd's own.
func (g *GitHub) ShellEnv(held []capability.Held, self string) string {
	token := noGrant
	for _, h := range held {
		if h.Active {
			token = h.Secret
			break
		}
	}
	if token == noGrant {
		for _, h := range held {
			if token == noGrant || h.Default {
				token = h.Secret
			}
		}
	}
	config := [][2]string{
		{"credential.helper", "!" + quote(self) + " git-credential"},
		{"credential.useHttpPath", "true"},
		{"url.https://github.com/.insteadOf", "git@github.com:"},
		{"url.https://github.com/.insteadOf", "ssh://git@github.com/"},
	}
	var b strings.Builder
	// The shell keeps its env between commands, so remember where our entries start
	// instead of appending a fresh set every time.
	b.WriteString(`: "${REVOKD_GIT_BASE:=${GIT_CONFIG_COUNT:-0}}"` + "\n")
	b.WriteString("export REVOKD_GIT_BASE GIT_TERMINAL_PROMPT=0\n")
	// Done once per shell: later commands in the same session keep the exports.
	fmt.Fprintf(&b, `if [ -z "$REVOKD_GIT_SHADOWED" ]; then
  export REVOKD_GIT_SHADOWED=1
  export GIT_CONFIG_SYSTEM=$(%s git-shadow system)
  export GIT_CONFIG_GLOBAL=$(%s git-shadow global)
fi
`, quote(self), quote(self))
	// Every command, so a shell that was shadowed before gh-shadow existed still
	// gets a config dir the cage can read.
	fmt.Fprintf(&b, "export GH_CONFIG_DIR=$(%s gh-shadow)\n", quote(self))
	fmt.Fprintf(&b, "export GIT_CONFIG_COUNT=$((REVOKD_GIT_BASE+%d))\n", len(config))
	for i, kv := range config {
		fmt.Fprintf(&b, "export \"GIT_CONFIG_KEY_$((REVOKD_GIT_BASE+%d))\"=%s \"GIT_CONFIG_VALUE_$((REVOKD_GIT_BASE+%d))\"=%s\n",
			i, quote(kv[0]), i, quote(kv[1]))
	}
	fmt.Fprintf(&b, "export GH_TOKEN=%s\n", quote(token))
	return b.String()
}

// GitShadow copies the system or global git config to a temp file with every
// credential helper removed, and prints the copy's path. Git then reads the copy
// instead of the original, so only revokd's helper can answer.
func GitShadow(scope string) (string, error) {
	flag := "--" + scope
	if scope != "system" && scope != "global" {
		return "", fmt.Errorf("git-shadow scope must be system or global")
	}
	origin, err := exec.Command("git", "config", flag, "--list", "--show-origin", "-z").Output()
	if err != nil || len(origin) == 0 || os.Getenv("GIT_CONFIG_"+strings.ToUpper(scope)) == os.DevNull {
		return os.DevNull, nil // nothing there to hide
	}
	// Each record is "file:<path>\0<key>\n<value>\0", and only the first record
	// carries the path. git writes the separator as a real NUL byte.
	records := strings.Split(string(origin), "\x00")
	_, path, _ := strings.Cut(records[0], ":")
	src, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	dst, err := os.CreateTemp("", "revokd-gitconfig-")
	if err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(src)))
	skipping := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			// A subsection such as [credential "https://github.com"] holds helpers too.
			skipping = strings.HasPrefix(trimmed, "[credential]") || strings.HasPrefix(trimmed, "[credential ")
			if skipping {
				continue
			}
		}
		if skipping && strings.HasPrefix(trimmed, "helper") {
			continue
		}
		fmt.Fprintln(dst, line)
	}
	dst.Close()
	return dst.Name(), nil
}

// GHShadow copies the user's gh config to a temp dir with tokens removed, and
// prints the copy's path. gh still starts, and cannot fall back to a saved token.
func GHShadow() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dst, err := os.MkdirTemp("", "revokd-ghconfig-")
	if err != nil {
		return "", err
	}
	src := filepath.Join(home, ".config", "gh")
	for _, name := range []string{"config.yml", "hosts.yml"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		if name == "hosts.yml" {
			data = stripGHTokens(data)
		}
		if err := os.WriteFile(filepath.Join(dst, name), data, 0o600); err != nil {
			return "", err
		}
	}
	return dst, nil
}

func stripGHTokens(data []byte) []byte {
	var b strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		key, _, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok {
			switch strings.ToLower(key) {
			case "oauth_token", "oauth_refresh_token", "token":
				continue
			}
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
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

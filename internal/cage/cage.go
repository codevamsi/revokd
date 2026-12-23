// Package cage keeps a harness session from reading the machine's saved logins.
// The human's own terminal is not caged. A command the agent starts is.
package cage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/codevamsi/revokd/internal/store"
)

// sandboxExec is the macOS tool that applies a seatbelt profile.
const sandboxExec = "/usr/bin/sandbox-exec"

// dirs are saved-login directories, relative to the home folder.
var dirs = []string{
	"Library/Keychains",
	".ssh",
	".aws",
	".kube",
	".gnupg",
	".config/gh",
	".config/gcloud",
	".config/stripe",
	".config/glab-cli",
	"Library/Application Support/com.vercel.cli",
}

// files are saved-login files, relative to the home folder.
var files = []string{
	".npmrc",
	".netrc",
	".git-credentials",
	".docker/config.json",
	".cursor/mcp.json",
}

// ProfilePath is the seatbelt profile for one session.
func ProfilePath(session string) string {
	return filepath.Join(store.Dir(), "cage", session+".sb")
}

// Ensure writes the session's profile and returns its path.
func Ensure(session string) (string, error) {
	if err := store.ValidSession(session); err != nil {
		return "", err
	}
	if _, err := os.Stat(sandboxExec); err != nil {
		return "", fmt.Errorf("sandbox-exec is required to cage a harness session")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(store.Dir(), "cage"), 0o700); err != nil {
		return "", err
	}
	path := ProfilePath(session)
	if err := os.WriteFile(path, []byte(Profile(home, session)), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// Profile is the seatbelt text for one session. It hides saved logins and other
// sessions' run files, and leaves this session's run file readable.
func Profile(home, session string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	deny := func(kind, path string) {
		fmt.Fprintf(&b, "(deny file-read* (%s %q))\n", kind, path)
		fmt.Fprintf(&b, "(deny file-write* (%s %q))\n", kind, path)
	}
	deny("subpath", resolve("/Library/Keychains"))
	for _, rel := range dirs {
		deny("subpath", resolve(filepath.Join(home, rel)))
	}
	for _, rel := range files {
		deny("literal", resolve(filepath.Join(home, rel)))
	}
	runDir := resolve(filepath.Join(store.Dir(), "run"))
	deny("subpath", runDir)
	if session != "" {
		fmt.Fprintf(&b, "(allow file-read* (literal %q))\n", filepath.Join(runDir, session+".json"))
	}
	deny("literal", resolve(store.PolicyPath()))
	return b.String()
}

// Hidden reports whether a harness read of path would reach a saved login.
func Hidden(path string) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	abs := resolve(path)
	if under(abs, resolve("/Library/Keychains")) {
		return true
	}
	for _, rel := range dirs {
		if under(abs, resolve(filepath.Join(home, rel))) {
			return true
		}
	}
	for _, rel := range files {
		if abs == resolve(filepath.Join(home, rel)) {
			return true
		}
	}
	if abs == resolve(store.PolicyPath()) {
		return true
	}
	return under(abs, resolve(filepath.Join(store.Dir(), "run")))
}

// Wrap runs command inside the session cage. The caller must already have
// applied the session env, because the shadow helpers need to read the real
// login files in order to hide them.
func Wrap(profile, command string) string {
	return fmt.Sprintf("%s -f %s /bin/zsh -c %s", sandboxExec, quote(profile), quote(command))
}

func under(path, root string) bool {
	if path == root {
		return true
	}
	return strings.HasPrefix(path, root+string(os.PathSeparator))
}

// resolve returns the real path seatbelt will see. On macOS, /var is a symlink
// to /private/var, and a deny of the symlink path does not match.
func resolve(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	dir, base := filepath.Split(abs)
	if dir == "" || dir == abs {
		return abs
	}
	return filepath.Join(resolve(filepath.Clean(dir)), base)
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

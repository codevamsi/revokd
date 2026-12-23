package cursor

import (
	"os"
	"strings"
	"testing"
)

func TestInstallHooksKeepsExistingCommands(t *testing.T) {
	path := t.TempDir() + "/hooks.json"
	os.WriteFile(path, []byte(`{
  "version": 1,
  "hooks": {
    "preToolUse": [
      { "command": "/usr/bin/beacon pre-tool", "matcher": "Shell", "timeout": 30 }
    ],
    "stop": [
      { "command": "/usr/bin/beacon stop" }
    ]
  }
}`), 0o644)

	if err := InstallHooks(path, "/opt/revokd"); err != nil {
		t.Fatal(err)
	}
	if err := InstallHooks(path, "/opt/revokd"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	text := string(data)
	for _, want := range []string{
		"/usr/bin/beacon pre-tool",
		"/usr/bin/beacon stop",
		"'/opt/revokd' hook cursor pre-tool",
		"'/opt/revokd' hook cursor read-file",
		"'/opt/revokd' hook cursor stop",
		"'/opt/revokd' hook cursor session-end",
		`"failClosed": true`,
		`"timeout": 30`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s in:\n%s", want, text)
		}
	}
	if strings.Count(text, "'/opt/revokd' hook cursor pre-tool") != 1 {
		t.Error("installing twice should not duplicate a command")
	}
}

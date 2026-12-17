// Package secret stores secrets in the macOS Keychain through the security tool.
package secret

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// ErrNotFound is returned when the Keychain has no such item.
var ErrNotFound = errors.New("secret not found")

// Store is the interface the rest of revokd uses, so tests can swap in memory.
type Store interface {
	Get(account string) (string, error)
	Set(account, value string) error
	Delete(account string) error
}

// Keychain keeps every item under one service name.
type Keychain struct{ Service string }

// Values are stored base64-encoded so they pass through the security tool's
// command parser unchanged.

func (k Keychain) Get(account string) (string, error) {
	out, err := exec.Command("security", "find-generic-password", "-s", k.Service, "-a", account, "-w").Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 44 {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("keychain get %s: %w", account, err)
	}
	value, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return "", fmt.Errorf("keychain get %s: %w", account, err)
	}
	return string(value), nil
}

// Set passes the secret on stdin, so it never shows up in a process's arguments.
func (k Keychain) Set(account, value string) error {
	if strings.ContainsAny(k.Service+account, " \t\n\"'\\") {
		return fmt.Errorf("keychain set: unsupported character in %q or %q", k.Service, account)
	}
	cmd := exec.Command("security", "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n",
		k.Service, account, base64.StdEncoding.EncodeToString([]byte(value))))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain set %s: %w: %s", account, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (k Keychain) Delete(account string) error {
	err := exec.Command("security", "delete-generic-password", "-s", k.Service, "-a", account).Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 44 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("keychain delete %s: %w", account, err)
	}
	return nil
}

// Memory is an in-process Store for tests.
type Memory map[string]string

func (m Memory) Get(account string) (string, error) {
	v, ok := m[account]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}
func (m Memory) Set(account, value string) error { m[account] = value; return nil }
func (m Memory) Delete(account string) error     { delete(m, account); return nil }

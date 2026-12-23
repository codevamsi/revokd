// Package capability defines what a service must provide to plug into revokd.
package capability

import (
	"context"
	"time"
)

// Credential is what a provider hands back when a grant is minted.
type Credential struct {
	Secret    string
	ExpiresAt time.Time
}

// Held is one live grant as the session's shell sees it. It is what the run file stores.
type Held struct {
	Resource string   `json:"resource"`
	Access   []string `json:"access"`
	Secret   string   `json:"secret"`
	// Default marks the grant for the workspace's own resource.
	Default bool `json:"default"`
	// Active marks the grant this command should present, when the command
	// named a resource other than the workspace default.
	Active bool `json:"active,omitempty"`
}

// Capability is one service, such as GitHub.
type Capability interface {
	Name() string
	// DefaultResource says what "@workspace" means for this service, for example the
	// repository behind the workspace's origin remote.
	DefaultResource(workspace string) (string, error)
	// NamedResource is a resource the command itself names, or "" to use the default.
	NamedResource(command string) string
	// CommandAccess is the access a named-resource command likely needs.
	CommandAccess(command string) []string
	// Triggered reports whether a shell command is about to need this service.
	Triggered(command string) bool
	Mint(ctx context.Context, resource string, access []string) (Credential, error)
	Revoke(ctx context.Context, secret string) error
	// ShellEnv returns shell text that hides the user's own login and presents the held
	// grants. With no grants it returns the shadow alone.
	ShellEnv(held []Held, self string) string
}

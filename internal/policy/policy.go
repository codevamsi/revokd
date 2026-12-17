// Package policy decides whether a session may be granted what it asks for.
// Only the built-in default exists so far: the workspace's own resource, with
// contents, pull requests and issues at read or write.
package policy

import (
	"fmt"
	"strings"
)

var defaultAccess = map[string]bool{"contents": true, "pull_requests": true, "issues": true}

// ParseAccess splits "contents:write" into its name and level.
func ParseAccess(a string) (name, level string, err error) {
	name, level, ok := strings.Cut(a, ":")
	if !ok || name == "" || (level != "read" && level != "write") {
		return "", "", fmt.Errorf("access %q must look like name:read or name:write", a)
	}
	return name, level, nil
}

// Check returns nil when the request is inside the policy. workspaceResource is what
// the capability resolved for the session's workspace; it may be empty.
func Check(workspaceResource, resource string, access []string) error {
	if len(access) == 0 {
		return fmt.Errorf("no access requested")
	}
	if workspaceResource == "" || !strings.EqualFold(resource, workspaceResource) {
		return fmt.Errorf("policy allows only this workspace's resource (%s), not %s",
			orNone(workspaceResource), resource)
	}
	for _, a := range access {
		name, _, err := ParseAccess(a)
		if err != nil {
			return err
		}
		if !defaultAccess[name] {
			return fmt.Errorf("policy does not allow %q", name)
		}
	}
	return nil
}

// Covers reports whether a grant holding have satisfies a request for want.
// Write includes read.
func Covers(have, want []string) bool {
	levels := map[string]string{}
	for _, a := range have {
		if name, level, err := ParseAccess(a); err == nil {
			levels[name] = level
		}
	}
	for _, a := range want {
		name, level, err := ParseAccess(a)
		if err != nil {
			return false
		}
		got, ok := levels[name]
		if !ok || (level == "write" && got != "write") {
			return false
		}
	}
	return true
}

func orNone(s string) string {
	if s == "" {
		return "none found"
	}
	return s
}

// Package prompt asks the human, on this Mac, before a session gets access
// the policy does not already allow.
package prompt

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Ask shows a dialog and reports whether the human chose Allow.
// Deny is the default button. A closed or failed dialog counts as Deny.
func Ask(resource string, access []string) bool {
	body := fmt.Sprintf("Allow this session to use GitHub?\n\n%s\n%s\n\nCursor is asking for this. Access ends when the session ends.",
		resource, formatAccess(access))
	script := fmt.Sprintf(`button returned of (display dialog %s with title "revokd" buttons {"Deny", "Allow"} default button "Deny" with icon caution)`, strconv.Quote(body))
	out, err := exec.Command("osascript", "-e", script).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "Allow"
}

func formatAccess(access []string) string {
	parts := make([]string, 0, len(access))
	for _, a := range access {
		name, level, ok := strings.Cut(a, ":")
		if !ok {
			parts = append(parts, a)
			continue
		}
		parts = append(parts, name+": "+level)
	}
	return strings.Join(parts, ", ")
}

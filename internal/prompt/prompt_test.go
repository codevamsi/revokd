package prompt

import "testing"

func TestFormatAccess(t *testing.T) {
	got := formatAccess([]string{"issues:write", "contents:read"})
	if got != "issues: write, contents: read" {
		t.Fatalf("got %q", got)
	}
}

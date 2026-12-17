package policy

import "testing"

func TestCheck(t *testing.T) {
	cases := []struct {
		name      string
		workspace string
		resource  string
		access    []string
		allowed   bool
	}{
		{"workspace repo, write", "me/app", "me/app", []string{"contents:write", "pull_requests:write"}, true},
		{"workspace repo, different case", "me/app", "Me/App", []string{"issues:read"}, true},
		{"another repo", "me/app", "me/other", []string{"contents:read"}, false},
		{"no workspace repo", "", "me/app", []string{"contents:read"}, false},
		{"permission outside the default", "me/app", "me/app", []string{"administration:write"}, false},
		{"workflows are outside the default", "me/app", "me/app", []string{"workflows:write"}, false},
		{"nothing asked for", "me/app", "me/app", nil, false},
		{"bad level", "me/app", "me/app", []string{"contents:admin"}, false},
		{"missing level", "me/app", "me/app", []string{"contents"}, false},
	}
	for _, c := range cases {
		err := Check(c.workspace, c.resource, c.access)
		if (err == nil) != c.allowed {
			t.Errorf("%s: allowed=%v, err=%v", c.name, c.allowed, err)
		}
	}
}

func TestCovers(t *testing.T) {
	have := []string{"contents:write", "issues:read"}
	cases := []struct {
		want   []string
		covers bool
	}{
		{[]string{"contents:read"}, true},
		{[]string{"contents:write", "issues:read"}, true},
		{[]string{"issues:write"}, false},
		{[]string{"pull_requests:read"}, false},
	}
	for _, c := range cases {
		if got := Covers(have, c.want); got != c.covers {
			t.Errorf("Covers(%v, %v) = %v", have, c.want, got)
		}
	}
}

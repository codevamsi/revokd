// Package policy decides whether a session may be granted what it asks for.
// With no policy file the default applies: the workspace's own resource, with
// contents, pull requests and issues at read or write.
package policy

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Rule allows one repository pattern a set of access levels.
type Rule struct {
	Repo   string
	Access []string
}

// Policy is the whole of what sessions may be granted.
type Policy struct {
	IdleTTL time.Duration
	Rules   []Rule
	Source  string // "default" or the file path, for display
}

// Default is the policy used when there is no file.
func Default(idleTTL time.Duration) Policy {
	if idleTTL <= 0 {
		idleTTL = 15 * time.Minute
	}
	return Policy{
		IdleTTL: idleTTL,
		Source:  "default",
		Rules: []Rule{{
			Repo:   "@workspace",
			Access: []string{"contents:write", "pull_requests:write", "issues:write"},
		}},
	}
}

// Load reads a policy file. A missing file gives the default. A file that cannot
// be read gives an error, so a typo denies everything rather than widening access.
func Load(path string, idleTTL time.Duration) (Policy, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Default(idleTTL), nil
	}
	if err != nil {
		return Policy{}, err
	}
	p, err := parse(string(data), idleTTL)
	if err != nil {
		return Policy{}, fmt.Errorf("%s: %w", path, err)
	}
	p.Source = path
	return p, nil
}

// Check returns nil when some rule covers the resource and every access asked for.
// workspace is what "@workspace" means for this session; it may be empty.
func (p Policy) Check(workspace, resource string, access []string) error {
	if len(access) == 0 {
		return fmt.Errorf("no access requested")
	}
	for _, a := range access {
		if _, _, err := ParseAccess(a); err != nil {
			return err
		}
	}
	for _, rule := range p.Rules {
		if matches(rule.Repo, workspace, resource) && Covers(rule.Access, access) {
			return nil
		}
	}
	return fmt.Errorf("policy does not allow %s on %s", strings.Join(access, ", "), resource)
}

// AutoAccess is what a session gets for its workspace resource without asking.
// It is the first rule that matches that resource, and nil when none does.
func (p Policy) AutoAccess(workspace string) []string {
	if workspace == "" {
		return nil
	}
	for _, rule := range p.Rules {
		if matches(rule.Repo, workspace, workspace) {
			return rule.Access
		}
	}
	return nil
}

// matches reports whether a repo pattern covers a resource. "@workspace" means the
// session's own repository, and "owner/*" means every repository of that owner.
func matches(pattern, workspace, resource string) bool {
	switch {
	case pattern == "@workspace":
		return workspace != "" && strings.EqualFold(resource, workspace)
	case strings.HasSuffix(pattern, "/*"):
		owner, _, _ := strings.Cut(resource, "/")
		return owner != "" && strings.EqualFold(owner, strings.TrimSuffix(pattern, "/*"))
	default:
		return strings.EqualFold(pattern, resource)
	}
}

// ParseAccess splits "contents:write" into its name and level.
func ParseAccess(a string) (name, level string, err error) {
	name, level, ok := strings.Cut(a, ":")
	if !ok || name == "" || (level != "read" && level != "write") {
		return "", "", fmt.Errorf("access %q must look like name:read or name:write", a)
	}
	return name, level, nil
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

// parse reads the small subset of TOML that a policy file uses. Anything else is
// an error naming the line, so an unsupported construct is never silently ignored.
func parse(data string, idleTTL time.Duration) (Policy, error) {
	p := Policy{IdleTTL: idleTTL}
	if p.IdleTTL <= 0 {
		p.IdleTTL = 15 * time.Minute
	}
	section := ""
	for number, raw := range strings.Split(data, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lineNo := number + 1
		switch {
		case line == "[github]":
			section = "github"
		case line == "[[github.allow]]":
			p.Rules = append(p.Rules, Rule{})
			section = "allow"
		case strings.Contains(line, "="):
			key, value, _ := strings.Cut(line, "=")
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if err := p.apply(section, key, value); err != nil {
				return Policy{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
		default:
			return Policy{}, fmt.Errorf("line %d: cannot read %q", lineNo, strings.TrimSpace(raw))
		}
	}
	for _, rule := range p.Rules {
		if rule.Repo == "" || len(rule.Access) == 0 {
			return Policy{}, fmt.Errorf("an allow rule needs a repo and an access list")
		}
	}
	return p, nil
}

func (p *Policy) apply(section, key, value string) error {
	switch section {
	case "github":
		if key != "idle_ttl" {
			return fmt.Errorf("unknown setting %q", key)
		}
		d, err := time.ParseDuration(unquote(value))
		if err != nil || d <= 0 {
			return fmt.Errorf("idle_ttl %q is not a duration such as 15m", value)
		}
		p.IdleTTL = d
		return nil
	case "allow":
		rule := &p.Rules[len(p.Rules)-1]
		switch key {
		case "repo":
			rule.Repo = unquote(value)
			return nil
		case "access":
			access, err := parseList(value)
			if err != nil {
				return err
			}
			for _, a := range access {
				if _, _, err := ParseAccess(a); err != nil {
					return err
				}
			}
			rule.Access = access
			return nil
		default:
			return fmt.Errorf("unknown setting %q", key)
		}
	default:
		return fmt.Errorf("a setting must come under [github] or [[github.allow]]")
	}
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// parseList reads `["a", "b"]`. Arrays stay on one line.
func parseList(s string) ([]string, error) {
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("access must be a list, for example [\"contents:read\"]")
	}
	s = strings.TrimSpace(s[1 : len(s)-1])
	if s == "" {
		return nil, fmt.Errorf("access list is empty")
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		item := unquote(strings.TrimSpace(part))
		if item == "" {
			return nil, fmt.Errorf("access list has an empty entry")
		}
		out = append(out, item)
	}
	return out, nil
}

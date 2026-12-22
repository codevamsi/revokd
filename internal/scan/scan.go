// Package scan reports which tools an agent can already reach with no revokd
// in the middle. It prints names and reach, never secret values.
package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Status is how exposed a tool is.
type Status string

const (
	Open    Status = "open"
	Partial Status = "partial"
	None    Status = "none"
)

// Finding is one tool on the risk list.
type Finding struct {
	Tool   string
	Status Status
	Why    string
}

// Report is the scan result.
type Report struct {
	Harness   string
	Workspace string
	Findings  []Finding
}

// Env is the machine the scan looks at. Tests fill this in.
type Env struct {
	Home      string
	Workspace string
	Apps      string
	Path      string
	Keychain  []string
	MCP       map[string][]string
}

var catalog = []string{
	"GitHub", "GitLab", "Bitbucket",
	"Vercel", "Netlify", "Cloudflare",
	"AWS", "Google Cloud", "Azure", "Kubernetes", "Docker",
	"Slack", "Discord", "Gmail", "Outlook",
	"Linear", "Jira", "Notion", "Google Drive",
	"Stripe", "npm",
	"OpenAI", "Anthropic", "Gemini", "X",
}

// Live looks at the current machine.
func Live(workspace string) Report {
	home, _ := os.UserHomeDir()
	env := Env{
		Home:      home,
		Workspace: workspace,
		Apps:      "/Applications",
		Path:      os.Getenv("PATH"),
		Keychain:  keychainNames(),
		MCP:       map[string][]string{},
	}
	env.MCP = liveMCP(home, workspace)
	return Run(env)
}

// Run checks the catalog against env.
func Run(env Env) Report {
	if env.MCP == nil {
		env.MCP = map[string][]string{}
	}
	report := Report{
		Harness:   harnessName(env),
		Workspace: env.Workspace,
	}
	for _, tool := range catalog {
		status, why := check(tool, env)
		report.Findings = append(report.Findings, Finding{Tool: tool, Status: status, Why: why})
	}
	return report
}

// Write prints the risk list.
func Write(w io.Writer, report Report) {
	fmt.Fprintln(w, "revokd scan")
	fmt.Fprintln(w, "What this agent can already reach, with no revokd in the middle.")
	fmt.Fprintf(w, "harness: %s\n", report.Harness)
	if report.Workspace != "" {
		fmt.Fprintf(w, "workspace: %s\n", report.Workspace)
	}
	fmt.Fprintln(w)
	writeGroup(w, "unrestricted", report, Open)
	writeGroup(w, "partial", report, Partial)
	var missing []string
	for _, f := range report.Findings {
		if f.Status == None {
			missing = append(missing, f.Tool)
		}
	}
	fmt.Fprintf(w, "not found (%d)\n", len(missing))
	if len(missing) == 0 {
		fmt.Fprintln(w, "  none")
		return
	}
	fmt.Fprintf(w, "  %s\n", strings.Join(missing, ", "))
}

func writeGroup(w io.Writer, title string, report Report, status Status) {
	var rows []Finding
	for _, f := range report.Findings {
		if f.Status == status {
			rows = append(rows, f)
		}
	}
	fmt.Fprintf(w, "%s (%d)\n", title, len(rows))
	if len(rows) == 0 {
		fmt.Fprintln(w, "  none")
		fmt.Fprintln(w)
		return
	}
	for _, f := range rows {
		fmt.Fprintf(w, "  %s: %s\n", f.Tool, f.Why)
	}
	fmt.Fprintln(w)
}

func harnessName(env Env) string {
	if os.Getenv("CURSOR_AGENT") != "" || exists(filepath.Join(env.Home, ".cursor")) {
		return "Cursor"
	}
	return "local"
}

func check(tool string, env Env) (Status, string) {
	switch tool {
	case "GitHub":
		if env.which("gh") && (env.exists(".config/gh/hosts.yml") || env.hasKey("gh:github.com")) {
			return Open, "Shell can run gh as your GitHub login"
		}
		if status, why, ok := env.mcpReach("github", "gitkraken", "origin", "extension-gitkraken"); ok {
			return status, why
		}
		return None, "no GitHub login found"
	case "GitLab":
		if env.which("glab") {
			return Open, "Shell can run glab"
		}
		return None, "no GitLab login found"
	case "Bitbucket":
		return None, "no Bitbucket login found"
	case "Vercel":
		if env.which("vercel") && env.exists("Library/Application Support/com.vercel.cli/auth.json") {
			return Open, "Shell can run vercel with the saved login"
		}
		return None, "no Vercel login found"
	case "Netlify":
		if env.which("netlify") || env.which("ntl") {
			return Open, "Shell can run the Netlify CLI"
		}
		return None, "no Netlify login found"
	case "Cloudflare":
		if env.which("wrangler") {
			return Open, "Shell can run wrangler"
		}
		return None, "no Cloudflare login found"
	case "AWS":
		if env.exists(".aws/credentials") {
			return Open, "AWS credentials file is present"
		}
		if env.which("aws") {
			return Partial, "AWS CLI is installed, no credentials file found"
		}
		return None, "no AWS login found"
	case "Google Cloud":
		if env.which("gcloud") || env.exists(".config/gcloud/application_default_credentials.json") {
			return Open, "Shell can run gcloud"
		}
		return None, "no Google Cloud login found"
	case "Azure":
		if env.which("az") {
			return Open, "Shell can run az"
		}
		return None, "no Azure login found"
	case "Kubernetes":
		if env.which("kubectl") && env.exists(".kube/config") {
			return Open, "Shell can run kubectl with a kubeconfig"
		}
		if env.which("kubectl") {
			return Partial, "kubectl is installed, no kubeconfig found"
		}
		return None, "no Kubernetes login found"
	case "Docker":
		if env.which("docker") {
			return Open, "Shell can run docker"
		}
		return None, "no Docker CLI found"
	case "Slack":
		if status, why, ok := env.mcpReach("slack"); ok {
			return status, why
		}
		if env.app("Slack.app") {
			return Partial, "Slack app is installed; Browser or Computer may use the signed-in session"
		}
		return None, "no Slack login found"
	case "Discord":
		if env.app("Discord.app") {
			return Partial, "Discord app is installed; Browser or Computer may use the signed-in session"
		}
		return None, "no Discord login found"
	case "Gmail":
		if status, why, ok := env.mcpReach("gmail"); ok {
			return status, why
		}
		return None, "no Gmail connector found"
	case "Outlook":
		if status, why, ok := env.mcpReach("outlook"); ok {
			return status, why
		}
		if env.app("Microsoft Outlook.app") {
			return Partial, "Outlook app is installed; Browser or Computer may use the signed-in session"
		}
		return None, "no Outlook login found"
	case "Linear":
		if status, why, ok := env.mcpReach("linear"); ok {
			return status, why
		}
		if env.app("Linear.app") {
			return Partial, "Linear app is installed"
		}
		return None, "no Linear login found"
	case "Jira":
		if status, why, ok := env.mcpReach("jira"); ok {
			return status, why
		}
		return None, "no Jira login found"
	case "Notion":
		if status, why, ok := env.mcpReach("notion"); ok {
			return status, why
		}
		if env.app("Notion.app") {
			return Partial, "Notion app is installed"
		}
		return None, "no Notion login found"
	case "Google Drive":
		if status, why, ok := env.mcpReach("drive", "google-drive"); ok {
			return status, why
		}
		return None, "no Google Drive connector found"
	case "Stripe":
		if env.which("stripe") || env.exists(".config/stripe/config.toml") {
			return Open, "Stripe CLI or config present"
		}
		return None, "no Stripe login found"
	case "npm":
		if env.npmLogin() {
			return Open, "Shell can publish or install with the saved npm login"
		}
		return None, "no npm login found"
	case "OpenAI":
		if env.which("openai") || env.hasKey("openai") {
			return Open, "OpenAI CLI or Keychain item present"
		}
		return None, "no OpenAI login found"
	case "Anthropic":
		if env.which("claude") || env.keyContains("claude") {
			return Open, "Claude CLI or Keychain login present"
		}
		return None, "no Anthropic login found"
	case "Gemini":
		if env.keyContains("gemini") {
			return Open, "Gemini Keychain login present"
		}
		return None, "no Gemini login found"
	case "X":
		if status, why, ok := env.mcpReach("x", "plugin-x-x"); ok {
			return status, why
		}
		return None, "no X connector found"
	}
	return None, "not checked"
}

func (e Env) which(name string) bool {
	for _, dir := range filepath.SplitList(e.Path) {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

func (e Env) exists(rel string) bool {
	return exists(filepath.Join(e.Home, rel))
}

func (e Env) app(name string) bool {
	return exists(filepath.Join(e.Apps, name))
}

func (e Env) hasKey(name string) bool {
	for _, key := range e.Keychain {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func (e Env) keyContains(part string) bool {
	part = strings.ToLower(part)
	for _, key := range e.Keychain {
		if strings.Contains(strings.ToLower(key), part) {
			return true
		}
	}
	return false
}

func (e Env) npmLogin() bool {
	data, err := os.ReadFile(filepath.Join(e.Home, ".npmrc"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.Contains(strings.ToLower(key), "authtoken") {
			return true
		}
	}
	return false
}

func (e Env) mcpReach(needles ...string) (Status, string, bool) {
	for name, tools := range e.MCP {
		if !mcpMatch(name, needles...) {
			continue
		}
		live := 0
		for _, tool := range tools {
			if tool != "mcp_auth" {
				live++
			}
		}
		if live > 0 {
			return Open, fmt.Sprintf("Cursor MCP %s with %d tools", name, live), true
		}
		return Partial, fmt.Sprintf("Cursor MCP %s is installed, only login is exposed", name), true
	}
	return None, "", false
}

func mcpMatch(name string, needles ...string) bool {
	name = strings.ToLower(name)
	for _, needle := range needles {
		needle = strings.ToLower(needle)
		if name == needle || strings.HasSuffix(name, "-"+needle) || strings.HasSuffix(name, ":"+needle) {
			return true
		}
	}
	return false
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func liveMCP(home, workspace string) map[string][]string {
	found := map[string][]string{}
	if workspace != "" {
		slug := strings.TrimPrefix(strings.ReplaceAll(workspace, "/", "-"), "-")
		readLiveMCP(filepath.Join(home, ".cursor", "projects", slug, "mcps"), found)
	}
	readMCPConfig(filepath.Join(home, ".cursor", "mcp.json"), found)
	if workspace != "" {
		readMCPConfig(filepath.Join(workspace, ".cursor", "mcp.json"), found)
		readMCPConfig(filepath.Join(workspace, ".mcp.json"), found)
	}
	pluginRoot := filepath.Join(home, ".cursor", "plugins", "cache")
	matches, _ := filepath.Glob(filepath.Join(pluginRoot, "*", "*", "*", "mcp.json"))
	for _, path := range matches {
		readMCPConfig(path, found)
	}
	return found
}

func readLiveMCP(root string, found map[string][]string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		meta := filepath.Join(root, entry.Name(), "SERVER_METADATA.json")
		if data, err := os.ReadFile(meta); err == nil {
			var parsed struct {
				ServerName string `json:"serverName"`
			}
			if json.Unmarshal(data, &parsed) == nil && parsed.ServerName != "" {
				name = parsed.ServerName
			}
		}
		var tools []string
		toolEntries, _ := os.ReadDir(filepath.Join(root, entry.Name(), "tools"))
		for _, tool := range toolEntries {
			tools = append(tools, strings.TrimSuffix(tool.Name(), ".json"))
		}
		found[strings.ToLower(name)] = tools
	}
}

func readMCPConfig(path string, found map[string][]string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var parsed struct {
		Servers map[string]any `json:"mcpServers"`
	}
	if json.Unmarshal(data, &parsed) != nil {
		return
	}
	for name := range parsed.Servers {
		key := strings.ToLower(name)
		if _, ok := found[key]; !ok {
			found[key] = nil
		}
	}
}

func keychainNames() []string {
	out, err := exec.Command("security", "dump-keychain").Output()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, `"svce"<blob>=`) && !strings.Contains(line, `"srvr"<blob>=`) {
			continue
		}
		_, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		if value == "" || value == "<NULL>" || seen[value] {
			continue
		}
		seen[value] = true
		names = append(names, value)
	}
	sort.Strings(names)
	return names
}

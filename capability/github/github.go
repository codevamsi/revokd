// Package github is the GitHub capability. It mints repository-scoped user access
// tokens through a GitHub App the user owns, so every token acts as the user.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codevamsi/revokd/capability"
	"github.com/codevamsi/revokd/internal/policy"
	"github.com/codevamsi/revokd/internal/secret"
)

// Account is the Keychain item holding the root credentials.
const Account = "github"

// Root is what connecting GitHub leaves behind.
type Root struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
}

type GitHub struct {
	secrets secret.Store
	api     string
	web     string
	client  *http.Client

	mu        sync.Mutex
	userToken string
	userExp   time.Time
}

func New(secrets secret.Store) *GitHub {
	return &GitHub{
		secrets: secrets,
		api:     "https://api.github.com",
		web:     "https://github.com",
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (g *GitHub) Name() string { return "github" }

// Triggered matches a command that is about to call git or gh. A bare occurrence
// inside another word, such as "digit", does not count.
func (g *GitHub) Triggered(command string) bool {
	return toolPattern.MatchString(command)
}

var toolPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?:git|gh)(?:$|[^A-Za-z0-9_])`)

func (g *GitHub) root() (Root, error) {
	var r Root
	raw, err := g.secrets.Get(Account)
	if err != nil {
		return r, fmt.Errorf("github is not connected: %w", err)
	}
	return r, json.Unmarshal([]byte(raw), &r)
}

// send makes one JSON request and returns the status and decoded body.
func (g *GitHub) send(ctx context.Context, method, url string, basic *Root, body, out any) (int, error) {
	var payload bytes.Buffer
	if err := json.NewEncoder(&payload).Encode(body); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, &payload)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if basic != nil {
		req.SetBasicAuth(basic.ClientID, basic.ClientSecret)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		// A body that is empty or not JSON leaves out untouched; the status tells the story.
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

// parentToken returns the user's unscoped token, refreshing it when it is close to expiry.
// GitHub rotates the refresh token on every use, so the new one is saved before returning.
func (g *GitHub) parentToken(ctx context.Context) (string, Root, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	root, err := g.root()
	if err != nil {
		return "", root, err
	}
	if g.userToken != "" && time.Until(g.userExp) > 2*time.Minute {
		return g.userToken, root, nil
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
		Description  string `json:"error_description"`
	}
	_, err = g.send(ctx, "POST", g.web+"/login/oauth/access_token", nil, map[string]string{
		"client_id":     root.ClientID,
		"client_secret": root.ClientSecret,
		"grant_type":    "refresh_token",
		"refresh_token": root.RefreshToken,
	}, &out)
	if err != nil {
		return "", root, err
	}
	if out.AccessToken == "" || out.RefreshToken == "" {
		return "", root, fmt.Errorf("github refused the refresh (%s %s); reconnect github", out.Error, out.Description)
	}
	root.RefreshToken = out.RefreshToken
	saved, _ := json.Marshal(root)
	if err := g.secrets.Set(Account, string(saved)); err != nil {
		return "", root, fmt.Errorf("could not save the rotated refresh token: %w", err)
	}
	g.userToken = out.AccessToken
	g.userExp = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	return g.userToken, root, nil
}

// Mint issues a user access token limited to one repository and the given permissions.
func (g *GitHub) Mint(ctx context.Context, resource string, access []string) (capability.Credential, error) {
	var cred capability.Credential
	owner, repo, ok := strings.Cut(resource, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return cred, fmt.Errorf("github resource %q must look like owner/repo", resource)
	}
	permissions := map[string]string{}
	for _, a := range access {
		name, level, err := policy.ParseAccess(a)
		if err != nil {
			return cred, err
		}
		permissions[name] = level
	}
	parent, root, err := g.parentToken(ctx)
	if err != nil {
		return cred, err
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
		Message   string    `json:"message"`
	}
	status, err := g.send(ctx, "POST", g.api+"/applications/"+root.ClientID+"/token/scoped", &root, map[string]any{
		"access_token": parent,
		"target":       owner,
		"repositories": []string{repo},
		"permissions":  permissions,
	}, &out)
	if err != nil {
		return cred, err
	}
	if status != http.StatusOK || out.Token == "" {
		return cred, fmt.Errorf("github would not mint a token for %s (%d): %s", resource, status, out.Message)
	}
	return capability.Credential{Secret: out.Token, ExpiresAt: out.ExpiresAt}, nil
}

// Revoke ends one token. A token GitHub no longer knows counts as revoked.
func (g *GitHub) Revoke(ctx context.Context, token string) error {
	root, err := g.root()
	if err != nil {
		return err
	}
	var out struct {
		Message string `json:"message"`
	}
	status, err := g.send(ctx, "DELETE", g.api+"/applications/"+root.ClientID+"/token", &root,
		map[string]string{"access_token": token}, &out)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusNotFound, http.StatusUnprocessableEntity:
		return nil
	}
	return fmt.Errorf("github would not revoke the token (%d): %s", status, out.Message)
}

var (
	repoFlag = regexp.MustCompile(`(?:^|[\s])(?:--repo|-R)(?:=|\s+)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`)
	ghURL    = regexp.MustCompile(`github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`)
)

// NamedResource is the repo named by --repo, -R, or a github.com URL.
func (g *GitHub) NamedResource(command string) string {
	if m := repoFlag.FindStringSubmatch(command); m != nil {
		return strings.TrimSuffix(m[1], ".git")
	}
	if m := ghURL.FindStringSubmatch(command); m != nil {
		return strings.TrimSuffix(m[1], ".git")
	}
	return ""
}

// CommandAccess is the access a command on a named repo likely needs.
func (g *GitHub) CommandAccess(command string) []string {
	switch {
	case strings.Contains(command, "issue"):
		return []string{"issues:write"}
	case strings.Contains(command, "pr ") || strings.Contains(command, "pull"):
		return []string{"pull_requests:write"}
	case strings.Contains(command, "push"):
		return []string{"contents:write"}
	default:
		return []string{"contents:read"}
	}
}

// DefaultResource is the repository behind the workspace's origin remote.
func (g *GitHub) DefaultResource(workspace string) (string, error) {
	out, err := exec.Command("git", "-C", workspace, "remote", "get-url", "origin").Output()
	if err != nil {
		return "", fmt.Errorf("no origin remote in %s", workspace)
	}
	repo, ok := ParseRemote(strings.TrimSpace(string(out)))
	if !ok {
		return "", fmt.Errorf("origin of %s is not a github.com repository", workspace)
	}
	return repo, nil
}

var remote = regexp.MustCompile(`^(?:https://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+)/([^/]+?)(?:\.git)?/?$`)

// ParseRemote turns a GitHub remote URL into owner/repo.
func ParseRemote(url string) (string, bool) {
	m := remote.FindStringSubmatch(url)
	if m == nil {
		return "", false
	}
	return m[1] + "/" + m[2], true
}

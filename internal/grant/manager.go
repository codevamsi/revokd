// Package grant tracks sessions and the credentials issued to them, and ends
// those credentials when they are released, idle, expired, or left over.
package grant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codevamsi/revokd/capability"
	"github.com/codevamsi/revokd/internal/audit"
	"github.com/codevamsi/revokd/internal/policy"
	"github.com/codevamsi/revokd/internal/prompt"
	"github.com/codevamsi/revokd/internal/secret"
	"github.com/codevamsi/revokd/internal/store"
)

type Session struct {
	ID        string    `json:"id"`
	Harness   string    `json:"harness"`
	Workspace string    `json:"workspace"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Grant is the metadata of one live credential. The secret is held separately.
type Grant struct {
	ID          string    `json:"id"`
	SessionID   string    `json:"session_id"`
	Capability  string    `json:"capability"`
	Resource    string    `json:"resource"`
	Access      []string  `json:"access"`
	Origin      string    `json:"origin"`
	Default     bool      `json:"default"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsed    time.Time `json:"last_used"`
	ProviderExp time.Time `json:"provider_exp"`
}

// approval is one Allow or Deny the human already gave this session.
type approval struct {
	Capability string
	Resource   string
	Access     []string
}

type Manager struct {
	caps    map[string]capability.Capability
	mirror  secret.Store // copy of live secrets, so a restarted daemon can revoke leftovers
	log     *audit.Log
	idleTTL time.Duration
	// Ask is the human prompt. Tests replace it. Nil means the Mac dialog.
	Ask func(resource string, access []string) bool

	mu        sync.Mutex
	sessions  map[string]*Session
	grants    map[string]*Grant // live grants only
	secrets   map[string]string
	allowed   map[string][]approval
	denied    map[string][]approval
	active    map[string]string // session -> resource this command should present
	prompting sync.Mutex
}

func NewManager(caps []capability.Capability, mirror secret.Store, log *audit.Log, idleTTL time.Duration) *Manager {
	m := &Manager{
		caps:     map[string]capability.Capability{},
		mirror:   mirror,
		log:      log,
		idleTTL:  idleTTL,
		sessions: map[string]*Session{},
		grants:   map[string]*Grant{},
		secrets:  map[string]string{},
		allowed:  map[string][]approval{},
		denied:   map[string][]approval{},
		active:   map[string]string{},
	}
	for _, c := range caps {
		m.caps[c.Name()] = c
	}
	return m
}

func mirrorAccount(grantID string) string { return "grant." + grantID }

// Prepare registers the session and grants the default for every capability the command
// is about to use. It never fails the command: a capability that cannot be granted is
// skipped, and the command then fails on its own with a clear refusal.
func (m *Manager) Prepare(ctx context.Context, harness, sessionID, workspace, command string) {
	if err := m.Touch(harness, sessionID, workspace); err != nil {
		return
	}
	if capName, resource, access, reason, ok := parseRequest(command); ok {
		if _, err := m.Request(ctx, sessionID, capName, resource, access, "request", reason); err != nil {
			m.log.Write(audit.Event{Kind: "grant.auto_failed", SessionID: sessionID, Capability: capName,
				Resource: resource, Detail: err.Error()})
		}
		m.mu.Lock()
		m.active[sessionID] = resource
		_ = m.writeRun(sessionID)
		m.mu.Unlock()
		return
	}
	pol, err := m.currentPolicy()
	if err != nil {
		m.log.Write(audit.Event{Kind: "policy.invalid", Detail: err.Error()})
	}
	for name, c := range m.caps {
		if err != nil || !c.Triggered(command) {
			continue
		}
		workspaceResource, resErr := c.DefaultResource(workspace)
		resource := workspaceResource
		named := c.NamedResource(command)
		if named != "" {
			resource = named
		} else if resErr != nil {
			continue
		}
		origin := "auto"
		var access []string
		if named == "" || strings.EqualFold(resource, workspaceResource) {
			access = pol.AutoAccess(workspaceResource)
			if access == nil {
				continue
			}
		} else {
			access = c.CommandAccess(command)
			if pol.Check(workspaceResource, resource, access) != nil {
				origin = "request"
			}
		}
		if _, err := m.Request(ctx, sessionID, name, resource, access, origin, oneLine(command)); err != nil {
			// The refusal is already audited inside Request; this records only the failures
			// that happened before a decision, such as the provider being unreachable.
			m.log.Write(audit.Event{Kind: "grant.auto_failed", SessionID: sessionID, Capability: name,
				Resource: resource, Detail: err.Error()})
		}
		m.mu.Lock()
		m.active[sessionID] = resource
		m.mu.Unlock()
	}
	// Rewriting the run file on every command is what tells the shell side the daemon
	// is alive. A file left untouched belongs to a daemon that can no longer revoke.
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.writeRun(sessionID)
}

// Touch registers a session or refreshes it. The workspace comes from the harness,
// never from the agent.
func (m *Manager) Touch(harness, sessionID, workspace string) error {
	if err := store.ValidSession(sessionID); err != nil {
		return err
	}
	if !filepath.IsAbs(workspace) {
		return fmt.Errorf("workspace %q must be an absolute path", workspace)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	s, ok := m.sessions[sessionID]
	if !ok {
		s = &Session{ID: sessionID, Harness: harness, FirstSeen: now}
		m.sessions[sessionID] = s
		m.log.Write(audit.Event{Kind: "session.new", SessionID: sessionID, Detail: harness + " " + workspace})
	}
	s.Workspace = workspace
	s.LastSeen = now
	return nil
}

// Request grants access if policy allows it, or if the human allows it for this
// session. A live grant that already covers the request is reused.
func (m *Manager) Request(ctx context.Context, sessionID, capName, resource string, access []string, origin, reason string) (Grant, error) {
	m.mu.Lock()
	session, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return Grant{}, fmt.Errorf("unknown session %q", sessionID)
	}
	c, ok := m.caps[capName]
	if !ok {
		m.mu.Unlock()
		return Grant{}, fmt.Errorf("unknown capability %q", capName)
	}
	// A workspace without a usable default simply has no default; policy then denies.
	workspaceResource, _ := c.DefaultResource(session.Workspace)
	pol, err := m.currentPolicy()
	if err != nil {
		m.log.Write(audit.Event{Kind: "policy.invalid", Detail: err.Error()})
		m.mu.Unlock()
		return Grant{}, err
	}
	if err := pol.Check(workspaceResource, resource, access); err != nil {
		if m.covers(m.denied[sessionID], capName, resource, access) {
			m.log.Write(audit.Event{Kind: "grant.denied", SessionID: sessionID, Capability: capName,
				Resource: resource, Access: access, Detail: "human denied this session"})
			m.mu.Unlock()
			return Grant{}, fmt.Errorf("denied for this session")
		}
		if !m.covers(m.allowed[sessionID], capName, resource, access) {
			m.mu.Unlock()
			m.prompting.Lock()
			allowed := m.ask(resource, access)
			m.prompting.Unlock()
			m.mu.Lock()
			if _, ok := m.sessions[sessionID]; !ok {
				m.mu.Unlock()
				return Grant{}, fmt.Errorf("unknown session %q", sessionID)
			}
			if !allowed {
				m.denied[sessionID] = append(m.denied[sessionID], approval{Capability: capName, Resource: resource, Access: access})
				m.log.Write(audit.Event{Kind: "grant.denied", SessionID: sessionID, Capability: capName,
					Resource: resource, Access: access, Detail: "human denied this session"})
				m.mu.Unlock()
				return Grant{}, fmt.Errorf("denied for this session")
			}
			m.allowed[sessionID] = append(m.allowed[sessionID], approval{Capability: capName, Resource: resource, Access: access})
		}
	}
	defer m.mu.Unlock()

	var old *Grant
	for _, g := range m.grants {
		if g.SessionID == sessionID && g.Capability == capName && strings.EqualFold(g.Resource, resource) {
			if policy.Covers(g.Access, access) {
				g.LastUsed = time.Now()
				return *g, m.persist()
			}
			old = g
		}
	}

	cred, err := c.Mint(ctx, resource, access)
	if err != nil {
		return Grant{}, err
	}
	now := time.Now()
	g := &Grant{
		ID: newID(), SessionID: sessionID, Capability: capName, Resource: resource, Access: access,
		Origin: origin, Default: strings.EqualFold(resource, workspaceResource),
		CreatedAt: now, LastUsed: now, ProviderExp: cred.ExpiresAt,
	}
	// The mirror goes first: a secret we could not record is one we could not revoke later.
	if err := m.mirror.Set(mirrorAccount(g.ID), cred.Secret); err != nil {
		revokeErr := c.Revoke(ctx, cred.Secret)
		return Grant{}, errors.Join(fmt.Errorf("could not record the new grant: %w", err), revokeErr)
	}
	m.grants[g.ID] = g
	m.secrets[g.ID] = cred.Secret
	m.log.Write(audit.Event{Kind: "grant.minted", SessionID: sessionID, GrantID: g.ID, Capability: capName,
		Resource: resource, Access: access, Detail: origin + ": " + reason})
	if old != nil {
		// The wider grant replaces the narrower one. If this fails the reaper retries.
		_ = m.end(ctx, old, "replaced", true)
	}
	return *g, errors.Join(m.persist(), m.writeRun(sessionID))
}

// Release revokes live grants. An empty sessionID means every session; an empty
// grantID means every grant in scope. It returns how many were ended.
func (m *Manager) Release(ctx context.Context, sessionID, grantID, reason string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	ended := 0
	for _, g := range m.sorted() {
		if (sessionID != "" && g.SessionID != sessionID) || (grantID != "" && g.ID != grantID) {
			continue
		}
		if err := m.end(ctx, g, reason, true); err != nil {
			errs = append(errs, err)
			continue
		}
		ended++
	}
	if grantID != "" && ended == 0 && len(errs) == 0 {
		return 0, fmt.Errorf("no live grant %q", grantID)
	}
	if reason == "session_end" || reason == "shutdown" || reason == "restart" {
		if sessionID == "" {
			m.allowed = map[string][]approval{}
			m.denied = map[string][]approval{}
			m.active = map[string]string{}
		} else {
			delete(m.allowed, sessionID)
			delete(m.denied, sessionID)
			delete(m.active, sessionID)
		}
	}
	return ended, errors.Join(errs...)
}

// List returns live grants, oldest first. An empty sessionID lists every session.
func (m *Manager) List(sessionID string) []Grant {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Grant{}
	for _, g := range m.sorted() {
		if sessionID == "" || g.SessionID == sessionID {
			out = append(out, *g)
		}
	}
	return out
}

// Counts reports how many sessions and live grants exist.
func (m *Manager) Counts() (sessions, grants int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions), len(m.grants)
}

// Reap ends grants that have sat idle past the timeout or that the provider has expired.
// The timeout comes from the policy file, so an edit takes effect on the next pass.
func (m *Manager) Reap(ctx context.Context) {
	idle := m.IdleTTL()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, g := range m.sorted() {
		switch {
		case !g.ProviderExp.IsZero() && now.After(g.ProviderExp):
			_ = m.end(ctx, g, "expired", false)
		case now.Sub(g.LastUsed) > idle:
			_ = m.end(ctx, g, "idle", true)
		}
	}
}

// IdleTTL reports the timeout the policy currently sets. A file that cannot be
// parsed keeps the daemon's own timeout, so grants still expire.
func (m *Manager) IdleTTL() time.Duration {
	if p, err := m.currentPolicy(); err == nil {
		return p.IdleTTL
	}
	return m.idleTTL
}

// currentPolicy reads the policy file. A missing file gives the built-in default.
func (m *Manager) currentPolicy() (policy.Policy, error) {
	return policy.Load(store.PolicyPath(), m.idleTTL)
}

// Recover runs once at startup. Grants a previous daemon left behind are revoked;
// any that cannot be revoked now stay tracked so the reaper retries them.
func (m *Manager) Recover(ctx context.Context) error {
	var left []Grant
	if err := store.ReadState(&left); err != nil {
		return err
	}
	if err := store.ClearRuns(); err != nil {
		return err
	}
	m.mu.Lock()
	for i := range left {
		g := left[i]
		secretValue, err := m.mirror.Get(mirrorAccount(g.ID))
		if err != nil {
			continue // nothing to revoke it with; the provider's own expiry ends it
		}
		m.grants[g.ID] = &g
		m.secrets[g.ID] = secretValue
	}
	m.mu.Unlock()
	_, err := m.Release(ctx, "", "", "restart")
	return err
}

// end revokes one grant and forgets it. Callers hold the lock.
func (m *Manager) end(ctx context.Context, g *Grant, reason string, callProvider bool) error {
	if callProvider {
		if err := m.caps[g.Capability].Revoke(ctx, m.secrets[g.ID]); err != nil {
			m.log.Write(audit.Event{Kind: "grant.revoke_failed", SessionID: g.SessionID, GrantID: g.ID,
				Capability: g.Capability, Resource: g.Resource, Detail: reason + ": " + err.Error()})
			return err
		}
	}
	delete(m.grants, g.ID)
	delete(m.secrets, g.ID)
	kind := "grant.revoked"
	if reason == "expired" {
		kind = "grant.expired"
	}
	m.log.Write(audit.Event{Kind: kind, SessionID: g.SessionID, GrantID: g.ID, Capability: g.Capability,
		Resource: g.Resource, Access: g.Access, Detail: reason})
	return errors.Join(m.mirror.Delete(mirrorAccount(g.ID)), m.persist(), m.writeRun(g.SessionID))
}

func (m *Manager) sorted() []*Grant {
	out := make([]*Grant, 0, len(m.grants))
	for _, g := range m.grants {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (m *Manager) persist() error {
	live := []Grant{}
	for _, g := range m.sorted() {
		live = append(live, *g)
	}
	return store.WriteState(live)
}

// writeRun rewrites what the session's shell may use. Newest grants come first so a
// replacement wins over the grant it replaces.
func (m *Manager) writeRun(sessionID string) error {
	run := store.Run{}
	live := m.sorted()
	for i := len(live) - 1; i >= 0; i-- {
		g := live[i]
		if g.SessionID == sessionID {
			run[g.Capability] = append(run[g.Capability], capability.Held{
				Resource: g.Resource, Access: g.Access, Secret: m.secrets[g.ID], Default: g.Default,
				Active: m.active[sessionID] != "" && strings.EqualFold(g.Resource, m.active[sessionID]),
			})
		}
	}
	return store.WriteRun(sessionID, run)
}

// oneLine keeps a command out of the audit log when it would span lines, since the
// log is one JSON object per line.
func oneLine(command string) string {
	if strings.ContainsAny(command, "\r\n") {
		return "(multiline command)"
	}
	return command
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Manager) ask(resource string, access []string) bool {
	if m.Ask != nil {
		return m.Ask(resource, access)
	}
	return prompt.Ask(resource, access)
}

func (m *Manager) covers(list []approval, capName, resource string, access []string) bool {
	for _, a := range list {
		if a.Capability == capName && strings.EqualFold(a.Resource, resource) && policy.Covers(a.Access, access) {
			return true
		}
	}
	return false
}

// parseRequest reads `revokd request <capability> <resource> --access a,b`.
func parseRequest(command string) (capName, resource string, access []string, reason string, ok bool) {
	fields := strings.Fields(command)
	for i := 0; i < len(fields)-3; i++ {
		if fields[i] != "request" {
			continue
		}
		capName, resource = fields[i+1], fields[i+2]
		for j := i + 3; j < len(fields); j++ {
			switch {
			case fields[j] == "--access" && j+1 < len(fields):
				access = strings.Split(fields[j+1], ",")
				j++
			case strings.HasPrefix(fields[j], "--access="):
				access = strings.Split(strings.TrimPrefix(fields[j], "--access="), ",")
			case fields[j] == "--reason" && j+1 < len(fields):
				reason = strings.Trim(fields[j+1], `"'`)
				j++
			}
		}
		if capName != "" && resource != "" && len(access) > 0 {
			return capName, resource, access, reason, true
		}
	}
	return "", "", nil, "", false
}

package grant

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codevamsi/revokd/capability"
	"github.com/codevamsi/revokd/internal/secret"
	"github.com/codevamsi/revokd/internal/store"
)

// fake is a capability that mints numbered secrets and remembers what it revoked.
type fake struct {
	minted    int
	revoked   map[string]bool
	revokeErr error
	expiresIn time.Duration
	named     string
}

func (f *fake) Name() string                              { return "fake" }
func (f *fake) DefaultResource(string) (string, error)    { return "me/app", nil }
func (f *fake) NamedResource(string) string               { return f.named }
func (f *fake) CommandAccess(string) []string             { return []string{"contents:read"} }
func (f *fake) Triggered(command string) bool             { return strings.Contains(command, "git") }
func (f *fake) ShellEnv([]capability.Held, string) string { return "" }
func (f *fake) Mint(context.Context, string, []string) (capability.Credential, error) {
	f.minted++
	return capability.Credential{Secret: fmt.Sprintf("secret-%d", f.minted), ExpiresAt: time.Now().Add(f.expiresIn)}, nil
}
func (f *fake) Revoke(_ context.Context, s string) error {
	if f.revokeErr != nil {
		return f.revokeErr
	}
	f.revoked[s] = true
	return nil
}

func setup(t *testing.T, idleTTL time.Duration) (*Manager, *fake, secret.Memory) {
	t.Helper()
	t.Setenv("REVOKD_HOME", t.TempDir())
	if err := store.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	f := &fake{revoked: map[string]bool{}, expiresIn: time.Hour}
	mirror := secret.Memory{}
	m := NewManager([]capability.Capability{f}, mirror, nil, idleTTL)
	m.Ask = func(string, []string) bool { return false }
	if err := m.Touch("test", "s1", "/work/app"); err != nil {
		t.Fatal(err)
	}
	return m, f, mirror
}

var ctx = context.Background()

func TestPrepareGrantsOnlyForTriggeredCommands(t *testing.T) {
	m, f, _ := setup(t, time.Hour)

	m.Prepare(ctx, "test", "s1", "/work/app", "echo hello")
	if f.minted != 0 || len(m.List("")) != 0 {
		t.Fatal("a command that uses nothing should mint nothing")
	}

	m.Prepare(ctx, "test", "s1", "/work/app", "git push origin main")
	live := m.List("")
	if len(live) != 1 || !live[0].Default || live[0].Origin != "auto" || f.minted != 1 {
		t.Fatalf("a git command should mint the default grant, got %+v (minted %d)", live, f.minted)
	}

	m.Prepare(ctx, "test", "s1", "/work/app", "git status")
	if f.minted != 1 {
		t.Error("a second command should reuse the live grant")
	}

	first, _ := os.Stat(filepath.Join(os.Getenv("REVOKD_HOME"), "run", "s1.json"))
	time.Sleep(20 * time.Millisecond)
	m.Prepare(ctx, "test", "s1", "/work/app", "git status")
	second, _ := os.Stat(filepath.Join(os.Getenv("REVOKD_HOME"), "run", "s1.json"))
	if !second.ModTime().After(first.ModTime()) {
		t.Error("prepare should refresh the run file even when the grant is reused")
	}

	m.Prepare(ctx, "test", "nope", "relative/path", "git push")
	if f.minted != 1 {
		t.Error("a session that cannot be registered should not mint")
	}
}

func TestRequestInsideAndOutsidePolicy(t *testing.T) {
	m, f, mirror := setup(t, time.Hour)

	if _, err := m.Request(ctx, "s1", "fake", "me/other", []string{"contents:read"}, "request", ""); err == nil {
		t.Error("a repo outside the workspace must be denied")
	}
	if _, err := m.Request(ctx, "s1", "fake", "me/app", []string{"administration:write"}, "request", ""); err == nil {
		t.Error("a permission outside the default must be denied")
	}
	if _, err := m.Request(ctx, "nope", "fake", "me/app", []string{"contents:read"}, "request", ""); err == nil {
		t.Error("an unknown session must be denied")
	}
	if f.minted != 0 {
		t.Fatalf("denied requests must not mint, minted %d", f.minted)
	}

	g, err := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:write"}, "request", "")
	if err != nil {
		t.Fatal(err)
	}
	if !g.Default {
		t.Error("the workspace repo's grant should be marked default")
	}
	if mirror["grant."+g.ID] != "secret-1" {
		t.Error("the live secret should be mirrored for restart cleanup")
	}
	run, _ := store.ReadRun("s1")
	if len(run["fake"]) != 1 || run["fake"][0].Secret != "secret-1" {
		t.Errorf("run file should hold the grant, got %+v", run)
	}
	if other, _ := store.ReadRun("s2"); len(other) != 0 {
		t.Errorf("another session must see nothing, got %+v", other)
	}
}

func TestPolicyFileIsApplied(t *testing.T) {
	m, f, _ := setup(t, time.Hour)
	os.WriteFile(store.PolicyPath(), []byte(strings.TrimSpace(`
[github]
idle_ttl = "1m"

[[github.allow]]
repo = "@workspace"
access = ["contents:read"]
`)+"\n"), 0o600)

	if _, err := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:write"}, "request", ""); err == nil {
		t.Fatal("a write must be denied when the file allows only a read")
	}
	if _, err := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", ""); err != nil {
		t.Fatal(err)
	}
	m.Prepare(ctx, "test", "s1", "/work/app", "git status")
	if f.minted != 1 {
		t.Errorf("the automatic grant should reuse the read grant, minted %d", f.minted)
	}
	if m.IdleTTL() != time.Minute {
		t.Errorf("idle timeout = %s", m.IdleTTL())
	}

	os.WriteFile(store.PolicyPath(), []byte("this is not a policy\n"), 0o600)
	if _, err := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", ""); err == nil {
		t.Fatal("a policy file that cannot be read must deny the request")
	}
}

func TestRequestReusesAndReplaces(t *testing.T) {
	m, f, _ := setup(t, time.Hour)
	first, _ := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", "")

	same, _ := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", "")
	if same.ID != first.ID || f.minted != 1 {
		t.Errorf("a covered request should reuse the grant: ids %s/%s, minted %d", first.ID, same.ID, f.minted)
	}

	wider, _ := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:write"}, "request", "")
	if wider.ID == first.ID || f.minted != 2 {
		t.Fatal("a wider request should mint a new grant")
	}
	if !f.revoked["secret-1"] {
		t.Error("the narrower grant should be revoked once replaced")
	}
	if live := m.List("s1"); len(live) != 1 || live[0].ID != wider.ID {
		t.Errorf("only the wider grant should remain, got %+v", live)
	}
}

func TestReleaseAndRevokeFailure(t *testing.T) {
	m, f, mirror := setup(t, time.Hour)
	m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", "")

	f.revokeErr = errors.New("provider down")
	if n, err := m.Release(ctx, "s1", "", "released"); err == nil || n != 0 {
		t.Errorf("a failed revoke must be reported, got n=%d err=%v", n, err)
	}
	if len(m.List("")) != 1 || len(mirror) != 1 {
		t.Error("a grant that could not be revoked must stay tracked")
	}

	f.revokeErr = nil
	if n, err := m.Release(ctx, "s1", "", "released"); err != nil || n != 1 {
		t.Fatalf("release: n=%d err=%v", n, err)
	}
	if !f.revoked["secret-1"] || len(m.List("")) != 0 || len(mirror) != 0 {
		t.Error("release should revoke at the provider and forget the grant")
	}
	if run, _ := store.ReadRun("s1"); len(run) != 0 {
		t.Errorf("the run file should be gone, got %+v", run)
	}
	if _, err := m.Release(ctx, "", "missing", "manual"); err == nil {
		t.Error("revoking an unknown grant id should say so")
	}
}

func TestReapEndsIdleAndExpired(t *testing.T) {
	m, f, _ := setup(t, time.Minute)
	g, _ := m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", "")

	m.Reap(ctx)
	if len(m.List("")) != 1 {
		t.Fatal("a fresh grant must survive the reaper")
	}

	m.grants[g.ID].LastUsed = time.Now().Add(-2 * time.Minute)
	m.Reap(ctx)
	if len(m.List("")) != 0 || !f.revoked["secret-1"] {
		t.Error("an idle grant should be revoked")
	}

	m.Touch("test", "s2", "/work/app")
	g2, _ := m.Request(ctx, "s2", "fake", "me/app", []string{"contents:read"}, "request", "")
	m.grants[g2.ID].ProviderExp = time.Now().Add(-time.Second)
	m.Reap(ctx)
	if len(m.List("")) != 0 {
		t.Error("a grant past the provider's expiry should be dropped")
	}
	if f.revoked["secret-2"] {
		t.Error("an already expired grant needs no revoke call")
	}
}

func TestAskAllowsOncePerSession(t *testing.T) {
	m, f, _ := setup(t, time.Hour)
	asked := 0
	m.Ask = func(resource string, access []string) bool {
		asked++
		if resource != "me/other" {
			t.Errorf("asked for %s", resource)
		}
		return true
	}

	g, err := m.Request(ctx, "s1", "fake", "me/other", []string{"contents:read"}, "request", "")
	if err != nil {
		t.Fatal(err)
	}
	if g.Resource != "me/other" || f.minted != 1 || asked != 1 {
		t.Fatalf("allow should mint once, grant=%+v minted=%d asked=%d", g, f.minted, asked)
	}

	if _, err := m.Release(ctx, "s1", "", "turn_end"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Request(ctx, "s1", "fake", "me/other", []string{"contents:read"}, "request", ""); err != nil {
		t.Fatal(err)
	}
	if asked != 1 {
		t.Fatalf("the same session should not be asked again, asked %d", asked)
	}

	if _, err := m.Release(ctx, "s1", "", "session_end"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Request(ctx, "s1", "fake", "me/other", []string{"contents:read"}, "request", ""); err != nil {
		t.Fatal(err)
	}
	if asked != 2 {
		t.Fatalf("a new session turn after session_end should ask again, asked %d", asked)
	}
}

func TestAskDenyDoesNotMint(t *testing.T) {
	m, f, _ := setup(t, time.Hour)
	asked := 0
	m.Ask = func(string, []string) bool {
		asked++
		return false
	}
	if _, err := m.Request(ctx, "s1", "fake", "me/other", []string{"contents:read"}, "request", ""); err == nil {
		t.Fatal("deny must refuse the grant")
	}
	if _, err := m.Request(ctx, "s1", "fake", "me/other", []string{"contents:read"}, "request", ""); err == nil {
		t.Fatal("a denied session must stay denied")
	}
	if f.minted != 0 || asked != 1 {
		t.Fatalf("deny should mint nothing and ask once, minted=%d asked=%d", f.minted, asked)
	}
}

func TestPrepareAsksForNamedRepo(t *testing.T) {
	m, f, _ := setup(t, time.Hour)
	f.named = "me/other"
	m.Ask = func(resource string, access []string) bool {
		return resource == "me/other" && len(access) == 1 && access[0] == "contents:read"
	}
	m.Prepare(ctx, "test", "s1", "/work/app", "git push")
	live := m.List("s1")
	if len(live) != 1 || live[0].Resource != "me/other" {
		t.Fatalf("named repo should be granted after Allow, got %+v", live)
	}
	run, _ := store.ReadRun("s1")
	if len(run["fake"]) != 1 || !run["fake"][0].Active {
		t.Fatalf("the named grant should be active, got %+v", run)
	}
}

func TestRecoverRevokesLeftovers(t *testing.T) {
	m, f, mirror := setup(t, time.Hour)
	m.Request(ctx, "s1", "fake", "me/app", []string{"contents:read"}, "request", "")

	// A new daemon starts with the same files and Keychain but no memory.
	restarted := NewManager([]capability.Capability{f}, mirror, nil, time.Hour)
	if err := restarted.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if !f.revoked["secret-1"] {
		t.Error("the leftover grant should be revoked at startup")
	}
	if len(restarted.List("")) != 0 || len(mirror) != 0 {
		t.Error("nothing should remain after recovery")
	}
	if run, _ := store.ReadRun("s1"); len(run) != 0 {
		t.Errorf("stale run files should be cleared, got %+v", run)
	}
}

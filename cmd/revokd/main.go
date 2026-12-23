// Command revokd is both the daemon and its command line.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/codevamsi/revokd/capability"
	"github.com/codevamsi/revokd/capability/github"
	"github.com/codevamsi/revokd/harness/cursor"
	"github.com/codevamsi/revokd/internal/audit"
	"github.com/codevamsi/revokd/internal/daemon"
	"github.com/codevamsi/revokd/internal/grant"
	"github.com/codevamsi/revokd/internal/policy"
	"github.com/codevamsi/revokd/internal/scan"
	"github.com/codevamsi/revokd/internal/secret"
	"github.com/codevamsi/revokd/internal/service"
	"github.com/codevamsi/revokd/internal/store"
)

const usage = `revokd gives an agent session narrow, short-lived credentials.

For you:
  revokd scan                        show what an agent can already reach, with no revokd in the middle
  revokd setup                       install the background service, the Cursor hooks, and connect GitHub
  revokd connect github              connect GitHub on its own
  revokd daemon [--idle-ttl 15m]     run the daemon in the foreground
  revokd status                      show what the daemon is doing
  revokd policy                      show the access policy in effect
  revokd grants [--all]              list live grants (this session, or all)
  revokd log [--session id] [--since 24h]  print the audit log
  revokd revoke <grant-id> | --all   end grants in any session

For the agent, inside a session:
  revokd request <capability> <resource> --access name:level[,name:level] [--reason text]
  revokd release [grant-id]          end this session's grants

Plumbing, called by hooks:
  revokd hook cursor <event>        answer one Cursor hook event
  revokd env --session <id>         print the shell env for a session
  revokd git-credential <operation> git credential helper
  revokd gh-shadow                  print a gh config dir with tokens removed
`

var keychain = secret.Keychain{Service: "revokd"}

// capabilities lists every service revokd knows. New ones are added here.
func capabilities() []capability.Capability {
	return []capability.Capability{github.New(keychain)}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	commands := map[string]func([]string) error{
		"scan":           runScan,
		"setup":          runSetup,
		"connect":        connect,
		"daemon":         runDaemon,
		"status":         status,
		"policy":         showPolicy,
		"grants":         grants,
		"log":            showLog,
		"revoke":         revoke,
		"request":        request,
		"release":        release,
		"hook":           hook,
		"env":            env,
		"git-credential": gitCredential,
		"git-shadow":     gitShadow,
		"gh-shadow":      ghShadow,
	}
	run, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "revokd:", err)
		os.Exit(1)
	}
}

func runScan(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: revokd scan")
	}
	workspace, err := os.Getwd()
	if err != nil {
		return err
	}
	scan.Write(os.Stdout, scan.Live(workspace))
	return nil
}

func runSetup([]string) error {
	binary, err := service.InstallBinary()
	if err != nil {
		return err
	}
	if err := service.InstallService(binary); err != nil {
		return err
	}
	if err := cursor.InstallHooks(cursor.HooksPath(), binary); err != nil {
		return err
	}
	fmt.Printf("revokd is running in the background, and Cursor will call it.\nPolicy file, if you want one: %s\n", store.PolicyPath())
	return connect([]string{"github"})
}

func connect(args []string) error {
	if len(args) != 1 || args[0] != "github" {
		return errors.New("usage: revokd connect github")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	err := github.New(keychain).Connect(ctx)
	if errors.Is(err, github.ErrAlreadyConnected) {
		fmt.Println("GitHub is already connected")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Println("GitHub is connected")
	return nil
}

func showPolicy([]string) error {
	p, err := policy.Load(store.PolicyPath(), 15*time.Minute)
	if err != nil {
		return err
	}
	fmt.Printf("source: %s\nidle timeout: %s\n", p.Source, p.IdleTTL)
	if len(p.Rules) == 0 {
		fmt.Println("allows nothing")
		return nil
	}
	for _, rule := range p.Rules {
		fmt.Printf("allow %s: %s\n", rule.Repo, strings.Join(rule.Access, ", "))
	}
	return nil
}

func runDaemon(args []string) error {
	flags := flag.NewFlagSet("daemon", flag.ExitOnError)
	idleTTL := flags.Duration("idle-ttl", 15*time.Minute, "end a grant after this long without use")
	flags.Parse(args)

	if err := store.EnsureDirs(); err != nil {
		return err
	}
	caps := capabilities()
	names := []string{}
	for _, c := range caps {
		names = append(names, c.Name())
	}
	manager := grant.NewManager(caps, keychain, audit.New(store.AuditPath()), *idleTTL)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "revokd: listening on %s (idle timeout %s)\n", store.SocketPath(), *idleTTL)
	return daemon.Serve(ctx, manager, names)
}

func status([]string) error {
	var s daemon.Status
	if err := daemon.Call("/v1/status", struct{}{}, &s, time.Minute); err != nil {
		return err
	}
	fmt.Printf("running, pid %d\ncapabilities: %s\nsessions: %d\nlive grants: %d\nidle timeout: %s\n",
		s.PID, strings.Join(s.Capabilities, ", "), s.Sessions, s.Grants, s.IdleTTL)
	return nil
}

// session is the ID the harness hook exported into this shell.
func session() (string, error) {
	id := os.Getenv("REVOKD_SESSION")
	if id == "" {
		return "", errors.New("REVOKD_SESSION is not set; this command runs inside an agent session")
	}
	return id, nil
}

func request(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: revokd request <capability> <resource> --access name:level[,name:level] [--reason text]")
	}
	flags := flag.NewFlagSet("request", flag.ExitOnError)
	access := flags.String("access", "", "comma-separated, for example contents:read,pull_requests:write")
	reason := flags.String("reason", "", "why the session needs it, for the audit log")
	flags.Parse(args[2:])
	if *access == "" {
		return errors.New("--access is required, for example --access contents:read")
	}
	id, err := session()
	if err != nil {
		return err
	}
	var g grant.Grant
	err = daemon.Call("/v1/grant.request", daemon.GrantRequest{
		SessionID: id, Capability: args[0], Resource: args[1],
		Access: strings.Split(*access, ","), Reason: *reason,
	}, &g, 5*time.Minute)
	if err != nil {
		return err
	}
	fmt.Printf("granted %s on %s (%s), grant %s\n", strings.Join(g.Access, ","), g.Resource, g.Capability, g.ID)
	return nil
}

func release(args []string) error {
	id, err := session()
	if err != nil {
		return err
	}
	req := daemon.ReleaseRequest{SessionID: id, Reason: "released"}
	if len(args) > 0 {
		req.GrantID = args[0]
	}
	var out daemon.ReleaseResponse
	if err := daemon.Call("/v1/grant.release", req, &out, time.Minute); err != nil {
		return err
	}
	fmt.Printf("revoked %d grant(s)\n", out.Revoked)
	return nil
}

func revoke(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: revokd revoke <grant-id> | --all")
	}
	req := daemon.ReleaseRequest{Reason: "manual"}
	if args[0] != "--all" {
		req.GrantID = args[0]
	}
	var out daemon.ReleaseResponse
	if err := daemon.Call("/v1/grant.release", req, &out, time.Minute); err != nil {
		return err
	}
	fmt.Printf("revoked %d grant(s)\n", out.Revoked)
	return nil
}

func showLog(args []string) error {
	flags := flag.NewFlagSet("log", flag.ExitOnError)
	sessionID := flags.String("session", "", "only this session")
	since := flags.String("since", "", "only events this recent, for example 24h")
	flags.Parse(args)
	var cutoff time.Time
	if *since != "" {
		d, err := time.ParseDuration(*since)
		if err != nil {
			return fmt.Errorf("--since must be a duration, for example 24h")
		}
		cutoff = time.Now().Add(-d)
	}
	events, err := audit.Read(store.AuditPath())
	if err != nil {
		return err
	}
	audit.WriteText(os.Stdout, audit.Filter(events, *sessionID, cutoff))
	return nil
}

func grants(args []string) error {
	req := daemon.ListRequest{}
	if len(args) == 0 || args[0] != "--all" {
		id, err := session()
		if err != nil {
			return fmt.Errorf("%w (use --all to list every session)", err)
		}
		req.SessionID = id
	}
	var out daemon.ListResponse
	if err := daemon.Call("/v1/grant.list", req, &out, time.Minute); err != nil {
		return err
	}
	if len(out.Grants) == 0 {
		fmt.Println("no live grants")
		return nil
	}
	for _, g := range out.Grants {
		fmt.Printf("%s  %s  %s  %s  idle %s  session %s\n", g.ID, g.Capability, g.Resource,
			strings.Join(g.Access, ","), time.Since(g.LastUsed).Round(time.Second), g.SessionID)
	}
	return nil
}

// hook answers one harness hook event. It reads the payload on stdin and writes the
// harness's response on stdout. For Cursor's pre-tool it also asks the daemon to
// prepare the session, but a daemon that is down must not block the command.
func hook(args []string) error {
	if len(args) != 2 || args[0] != "cursor" {
		return errors.New("usage: revokd hook cursor <pre-tool|read-file|stop|session-end>")
	}
	if args[1] == "read-file" {
		var req cursor.ReadRequest
		_ = json.NewDecoder(os.Stdin).Decode(&req)
		cursor.RespondRead(os.Stdout, req)
		return nil
	}
	payload := cursor.Parse(os.Stdin)
	if args[1] == "pre-tool" && payload.ConversationID != "" && len(payload.WorkspaceRoots) > 0 {
		// Prepare mints when it needs to, so it gets longer than a plain call.
		_ = daemon.Call("/v1/prepare", daemon.PrepareRequest{
			Harness: "cursor", SessionID: payload.ConversationID,
			Workspace: payload.WorkspaceRoots[0], Command: payload.CommandText(),
		}, &struct{}{}, 5*time.Minute)
	}
	if args[1] == "stop" || args[1] == "session-end" {
		reason := "turn_end"
		if args[1] == "session-end" {
			reason = "session_end"
		}
		_ = daemon.Call("/v1/grant.release", daemon.ReleaseRequest{SessionID: payload.ConversationID, Reason: reason},
			&daemon.ReleaseResponse{}, 15*time.Second)
	}
	cursor.Respond(os.Stdout, args[1], payload)
	return nil
}

// env prints shell text for `eval`. It only reads the session's run file, so it works
// in a sandboxed shell and when the daemon is down; with nothing held it prints the
// shadow alone.
func env(args []string) error {
	flags := flag.NewFlagSet("env", flag.ExitOnError)
	id := flags.String("session", "", "the harness session ID")
	flags.Parse(args)
	run, err := store.ReadRun(*id)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Printf("export REVOKD_SESSION='%s'\n", *id)
	for _, c := range capabilities() {
		fmt.Print(c.ShellEnv(run[c.Name()], self))
	}
	return nil
}

func ghShadow(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: revokd gh-shadow")
	}
	path, err := github.GHShadow()
	if err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}

func gitShadow(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: revokd git-shadow <system|global>")
	}
	path, err := github.GitShadow(args[0])
	if err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}

func gitCredential(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: revokd git-credential <operation>")
	}
	run, err := store.ReadRun(os.Getenv("REVOKD_SESSION"))
	if err != nil {
		return err
	}
	github.GitCredential(run["github"], args[0], os.Stdin, os.Stdout, os.Stderr)
	return nil
}

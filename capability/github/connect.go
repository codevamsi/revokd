package github

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"time"

	"github.com/almostkrishna/revokd/internal/secret"
)

// ErrAlreadyConnected is returned when GitHub was connected before.
var ErrAlreadyConnected = errors.New("GitHub is already connected")

// Connect walks the user through registering a GitHub App and authorizing it,
// then stores the credentials in the secret store. It opens a browser and waits
// until the user finishes or ctx ends.
func (g *GitHub) Connect(ctx context.Context) error {
	if _, err := g.secrets.Get(Account); err == nil {
		return ErrAlreadyConnected
	} else if !errors.Is(err, secret.ErrNotFound) {
		return err
	}
	return g.runConnect(ctx, func(url string) error {
		fmt.Fprintf(os.Stderr, "revokd: opening %s\n", url)
		return exec.Command("open", url).Start()
	})
}

// runConnect serves the pages the browser is redirected through. open is called
// with the first page, which sends the user to GitHub.
func (g *GitHub) runConnect(ctx context.Context, open func(string) error) error {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	base := "http://" + listener.Addr().String()
	buf := make([]byte, 16)
	rand.Read(buf)
	flow := &connectFlow{g: g, base: base, state: hex.EncodeToString(buf), done: make(chan error, 1)}

	server := &http.Server{Handler: flow.routes()}
	go server.Serve(listener)
	defer server.Shutdown(context.Background())

	if err := open(base + "/"); err != nil {
		fmt.Fprintf(os.Stderr, "revokd: open this page to connect GitHub: %s\n", base+"/")
	}
	fmt.Fprintln(os.Stderr, "revokd: waiting for you to create the app, install it, and authorize it")
	select {
	case err := <-flow.done:
		// The browser is still reading the last page. Give that write a moment
		// before the server shuts down.
		time.Sleep(200 * time.Millisecond)
		return err
	case <-ctx.Done():
		return fmt.Errorf("timed out waiting for GitHub authorization")
	}
}

// connectFlow is one run of the browser handshake.
type connectFlow struct {
	g     *GitHub
	base  string
	state string
	done  chan error

	clientID     string
	clientSecret string
	slug         string
}

func (f *connectFlow) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.start)
	mux.HandleFunc("/callback", f.created)
	mux.HandleFunc("/setup", f.installed)
	mux.HandleFunc("/oauth/callback", f.authorized)
	return mux
}

func (f *connectFlow) start(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	manifest, _ := json.Marshal(map[string]any{
		"name":         "revokd",
		"url":          "https://revok.dev",
		"description":  "Short-lived credentials for agent sessions.",
		"public":       false,
		"redirect_url": f.base + "/callback",
		"setup_url":    f.base + "/setup",
		"callback_urls": []string{
			f.base + "/oauth/callback",
		},
		"hook_attributes":          map[string]any{"url": "https://revok.dev/hook", "active": false},
		"request_oauth_on_install": false,
		"default_permissions": map[string]string{
			"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read",
		},
		"default_events": []string{},
	})
	literal, _ := json.Marshal(string(manifest))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><html><body>
<h1>Connect revokd to GitHub</h1>
<p>This registers a GitHub App you own, installs it, and authorizes it. You confirm each step on GitHub.</p>
<form id="f" method="post" action="https://github.com/settings/apps/new?state=%s">
<input type="hidden" name="manifest" id="m">
<button type="submit">Continue to GitHub</button>
</form>
<script>document.getElementById("m").value = %s; document.getElementById("f").submit();</script>
</body></html>`, f.state, literal)
}

func (f *connectFlow) created(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("state") != f.state {
		http.Error(w, "the GitHub redirect did not match this connection attempt", http.StatusBadRequest)
		return
	}
	var app struct {
		Slug         string `json:"slug"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		Message      string `json:"message"`
	}
	status, err := f.g.send(r.Context(), "POST",
		f.g.api+"/app-manifests/"+r.URL.Query().Get("code")+"/conversions", nil, map[string]any{}, &app)
	if err != nil || status >= 300 || app.ClientID == "" {
		f.fail(w, fmt.Errorf("GitHub did not return the new app (%d): %s", status, app.Message))
		return
	}
	f.clientID, f.clientSecret, f.slug = app.ClientID, app.ClientSecret, app.Slug
	http.Redirect(w, r, f.g.web+"/apps/"+app.Slug+"/installations/new", http.StatusFound)
}

// installed runs after the user installs the app. GitHub redirects here, and so
// does the page we show if that redirect does not happen.
func (f *connectFlow) installed(w http.ResponseWriter, r *http.Request) {
	if f.clientID == "" {
		http.Error(w, "create the GitHub App first", http.StatusBadRequest)
		return
	}
	q := url.Values{
		"client_id":    {f.clientID},
		"redirect_uri": {f.base + "/oauth/callback"},
		"state":        {f.state},
	}.Encode()
	http.Redirect(w, r, f.g.web+"/login/oauth/authorize?"+q, http.StatusFound)
}

func (f *connectFlow) authorized(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("state") != f.state {
		http.Error(w, "the GitHub redirect did not match this connection attempt", http.StatusBadRequest)
		return
	}
	if f.clientID == "" {
		http.Error(w, "create the GitHub App first", http.StatusBadRequest)
		return
	}
	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
		Description  string `json:"error_description"`
	}
	_, err := f.g.send(r.Context(), "POST", f.g.web+"/login/oauth/access_token", nil, map[string]string{
		"client_id":     f.clientID,
		"client_secret": f.clientSecret,
		"code":          r.URL.Query().Get("code"),
	}, &tok)
	if err != nil || tok.RefreshToken == "" {
		f.fail(w, fmt.Errorf("GitHub did not authorize revokd (%s %s)", tok.Error, tok.Description))
		return
	}
	saved, _ := json.Marshal(Root{ClientID: f.clientID, ClientSecret: f.clientSecret, RefreshToken: tok.RefreshToken})
	if err := f.g.secrets.Set(Account, string(saved)); err != nil {
		f.fail(w, fmt.Errorf("could not store the GitHub credentials: %w", err))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><html><body><h1>GitHub is connected.</h1><p>You can close this tab.</p></body></html>")
	f.done <- nil
}

func (f *connectFlow) fail(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusBadGateway)
	select {
	case f.done <- err:
	default:
	}
}

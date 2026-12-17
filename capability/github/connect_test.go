package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/almostkrishna/revokd/internal/secret"
)

func TestConnectSavesTheRefreshToken(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/conversions"):
			json.NewEncoder(w).Encode(map[string]string{
				"slug": "revokd", "client_id": "Iv1.test", "client_secret": "secret",
			})
		case r.URL.Path == "/login/oauth/access_token":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["code"] != "oauth-code" || body["client_secret"] != "secret" {
				http.Error(w, "unexpected token exchange", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ghu_parent", "refresh_token": "ghr_refresh", "expires_in": 28800,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	mem := secret.Memory{}
	g := New(mem)
	g.api = fake.URL
	g.web = fake.URL

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	err := g.runConnect(ctx, func(page string) error {
		go func() {
			res, err := http.Get(page)
			if err != nil {
				t.Errorf("start page: %v", err)
				return
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			_, state, ok := strings.Cut(string(body), "state=")
			if !ok {
				t.Errorf("start page has no state: %s", body)
				return
			}
			state = strings.FieldsFunc(state, func(r rune) bool { return r == '"' || r == '&' || r == ' ' })[0]

			created, err := noRedirect.Get(page + "callback?code=manifest-code&state=" + state)
			if err != nil {
				t.Errorf("callback: %v", err)
				return
			}
			created.Body.Close()
			if loc := created.Header.Get("Location"); !strings.Contains(loc, "/apps/revokd/installations/new") {
				t.Errorf("expected the install page, got %q", loc)
			}

			installed, err := noRedirect.Get(page + "setup")
			if err != nil {
				t.Errorf("setup: %v", err)
				return
			}
			installed.Body.Close()
			if loc := installed.Header.Get("Location"); !strings.Contains(loc, "/login/oauth/authorize") {
				t.Errorf("expected the authorize page, got %q", loc)
			}

			done, err := http.Get(page + "oauth/callback?code=oauth-code&state=" + state)
			if err != nil {
				t.Errorf("oauth: %v", err)
				return
			}
			doneBody, _ := io.ReadAll(done.Body)
			done.Body.Close()
			if !strings.Contains(string(doneBody), "GitHub is connected") {
				t.Errorf("oauth page: %s", doneBody)
			}
		}()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := mem.Get(Account)
	if err != nil {
		t.Fatal(err)
	}
	var root Root
	json.Unmarshal([]byte(raw), &root)
	if root.ClientID != "Iv1.test" || root.ClientSecret != "secret" || root.RefreshToken != "ghr_refresh" {
		t.Fatalf("stored %+v", root)
	}

	if err := g.Connect(context.Background()); !errors.Is(err, ErrAlreadyConnected) {
		t.Fatalf("a second connect should report that GitHub is connected, got %v", err)
	}
}

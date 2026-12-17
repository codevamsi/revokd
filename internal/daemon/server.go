// Package daemon is revokd's local API: JSON over HTTP on a unix socket.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/itskrishna21/revokd/internal/grant"
	"github.com/itskrishna21/revokd/internal/store"
)

const reapEvery = 30 * time.Second

type PrepareRequest struct {
	Harness   string `json:"harness"`
	SessionID string `json:"session_id"`
	Workspace string `json:"workspace"`
	Command   string `json:"command"`
}

type TouchRequest struct {
	Harness   string `json:"harness"`
	SessionID string `json:"session_id"`
	Workspace string `json:"workspace"`
}

type GrantRequest struct {
	SessionID  string   `json:"session_id"`
	Capability string   `json:"capability"`
	Resource   string   `json:"resource"`
	Access     []string `json:"access"`
	Reason     string   `json:"reason"`
}

type ReleaseRequest struct {
	SessionID string `json:"session_id"`
	GrantID   string `json:"grant_id"`
	Reason    string `json:"reason"`
}

type ReleaseResponse struct {
	Revoked int `json:"revoked"`
}

type ListRequest struct {
	SessionID string `json:"session_id"`
}

type ListResponse struct {
	Grants []grant.Grant `json:"grants"`
}

type Status struct {
	PID          int      `json:"pid"`
	Capabilities []string `json:"capabilities"`
	Sessions     int      `json:"sessions"`
	Grants       int      `json:"grants"`
	IdleTTL      string   `json:"idle_ttl"`
}

// Serve runs until ctx is cancelled, then revokes every live grant before returning.
func Serve(ctx context.Context, m *grant.Manager, capabilities []string, idleTTL time.Duration) error {
	if err := store.EnsureDirs(); err != nil {
		return err
	}
	sock := store.SocketPath()
	if conn, err := net.Dial("unix", sock); err == nil {
		conn.Close()
		return fmt.Errorf("revokd is already running on %s", sock)
	}
	os.Remove(sock) // a socket nobody answers on is left over from a dead daemon
	listener, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer os.Remove(sock)
	if err := os.Chmod(sock, 0o600); err != nil {
		return err
	}
	if err := m.Recover(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "revokd: cleaning up leftover grants:", err)
	}

	mux := http.NewServeMux()
	handle(mux, "/v1/prepare", func(ctx context.Context, r PrepareRequest) (any, error) {
		m.Prepare(ctx, r.Harness, r.SessionID, r.Workspace, r.Command)
		return struct{}{}, nil
	})
	handle(mux, "/v1/session.touch", func(_ context.Context, r TouchRequest) (any, error) {
		return struct{}{}, m.Touch(r.Harness, r.SessionID, r.Workspace)
	})
	handle(mux, "/v1/grant.request", func(ctx context.Context, r GrantRequest) (any, error) {
		return m.Request(ctx, r.SessionID, r.Capability, r.Resource, r.Access, "request", r.Reason)
	})
	handle(mux, "/v1/grant.release", func(ctx context.Context, r ReleaseRequest) (any, error) {
		n, err := m.Release(ctx, r.SessionID, r.GrantID, r.Reason)
		return ReleaseResponse{Revoked: n}, err
	})
	handle(mux, "/v1/grant.list", func(_ context.Context, r ListRequest) (any, error) {
		return ListResponse{Grants: m.List(r.SessionID)}, nil
	})
	handle(mux, "/v1/status", func(context.Context, struct{}) (any, error) {
		sessions, grants := m.Counts()
		return Status{PID: os.Getpid(), Capabilities: capabilities, Sessions: sessions, Grants: grants,
			IdleTTL: idleTTL.String()}, nil
	})

	server := &http.Server{Handler: mux}
	go func() {
		tick := time.NewTicker(reapEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				m.Reap(ctx)
			}
		}
	}()
	go func() {
		<-ctx.Done()
		server.Close()
	}()

	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// ctx is cancelled by now, so the final revocations get their own deadline.
	final, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = m.Release(final, "", "", "shutdown")
	return err
}

// handle registers one JSON-in, JSON-out endpoint. Errors come back as {"error": "..."}.
func handle[Req any](mux *http.ServeMux, path string, fn func(context.Context, Req) (any, error)) {
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		var req Req
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": "bad request: " + err.Error()})
			return
		}
		out, err := fn(r.Context(), req)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(out)
	})
}

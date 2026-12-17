package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/almostkrishna/revokd/internal/store"
)

// Call sends one request to the running daemon and decodes its answer into out.
// limit bounds how long it may take, which the hook uses so a slow daemon cannot
// stall the agent's command.
func Call(path string, req, out any, limit time.Duration) error {
	client := &http.Client{
		Timeout: limit,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", store.SocketPath())
			},
		},
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	resp, err := client.Post("http://revokd"+path, "application/json", bytes.NewReader(body))
	if err != nil {
		var netErr *net.OpError
		if errors.As(err, &netErr) && netErr.Op == "dial" {
			return fmt.Errorf("revokd is not running (start it with: revokd daemon)")
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var fail struct {
			Error string `json:"error"`
		}
		json.NewDecoder(resp.Body).Decode(&fail)
		return errors.New(fail.Error)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

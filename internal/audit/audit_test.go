package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadMissingFileIsEmpty(t *testing.T) {
	events, err := Read(filepath.Join(t.TempDir(), "missing.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("got %d events", len(events))
	}
}

func TestFilterAndWriteText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	old := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	lines := []string{
		`{"at":"2026-12-22T10:00:00Z","kind":"grant.minted","session_id":"s1","capability":"github","resource":"me/app","access":["contents:write"],"detail":"auto"}`,
		`{"at":"2026-12-23T10:00:00Z","kind":"grant.denied","session_id":"s1","capability":"github","resource":"me/other","access":["contents:read"],"detail":"policy does not allow contents:read on me/other"}`,
		`{"at":"2026-12-23T10:00:00Z","kind":"grant.revoked","session_id":"s2","capability":"github","resource":"me/app","detail":"turn_end"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	events, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("got %d events", len(events))
	}

	got := Filter(events, "s1", newer)
	if len(got) != 1 || got[0].Kind != "grant.denied" {
		t.Fatalf("session+since filter: %+v", got)
	}
	got = Filter(events, "", old)
	if len(got) != 3 {
		t.Fatalf("since the first event should keep all, got %d", len(got))
	}

	var buf bytes.Buffer
	WriteText(&buf, Filter(events, "s1", time.Time{}))
	text := buf.String()
	if !strings.Contains(text, "DENY") || !strings.Contains(text, "GRANT") {
		t.Fatalf("denials and grants should be labelled:\n%s", text)
	}
	if strings.Contains(text, "s2") {
		t.Fatalf("session filter leaked another session:\n%s", text)
	}

	buf.Reset()
	WriteText(&buf, nil)
	if strings.TrimSpace(buf.String()) != "no events" {
		t.Fatalf("empty log: %q", buf.String())
	}
}

# revokd

revokd.dev

revokd is the connector between an agent and the tools it needs. The agent has access only while it needs it.

## Scan

See what an agent can already reach, with no revokd in the middle:

```
revokd scan
```

This needs no setup and prints no secret values.

## Install

On a Mac, with Homebrew:

```
brew install codevamsi/revokd/revokd
revokd setup
```

Without Homebrew, download the Mac binary from the [releases](https://github.com/codevamsi/revokd/releases) page, put it on your PATH, and run `revokd setup`. If macOS kills that file, run `xattr -d com.apple.quarantine` on it.

`setup` starts the background service, adds the Cursor hooks, and connects GitHub. That is the only prompt. After an upgrade, run `revokd setup` again.

## Log

See what a session was granted, denied, or had taken away:

```
revokd log
revokd log --session <id>
revokd log --since 24h
```

Each line is one event: time, GRANT, DENY, or END, the session, the resource, and why access ended. Denials print as `DENY`. The log stays in `~/.revokd/audit.jsonl` on this machine.

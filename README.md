<h1><img src="logo/logo-128.png" width="48" height="48" alt="" align="middle" /> revokd</h1>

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

`setup` starts the background service, adds the Cursor hooks, and connects GitHub. After an upgrade, run `revokd setup` again.

## After setup

Cursor asks revokd before the agent runs a command. The agent can still work in the project. GitHub works when revokd allows it, for the repo the session is in.

If a command needs another repo, revokd asks you once for that session: Allow or Deny. The agent cannot edit the allow list.

The agent cannot read saved logins on this Mac: GitHub, SSH keys, cloud keys, and the Keychain. Your own Terminal is unchanged.

Access ends when the agent's turn ends, or after 15 minutes without use.

## Grants

See what a session has right now:

```
revokd grants --all
```

End them with:

```
revokd revoke --all
```

`revokd status` shows whether revokd is running.

## Policy

See what sessions are allowed:

```
revokd policy
```

With no file, a session may read and write the repo it is in: code, pull requests, and issues. A repo named in `~/.revokd/policy.toml` is allowed with no ask. Anything else asks you.

## Log

See what a session was granted, denied, or had taken away:

```
revokd log
revokd log --session <id>
revokd log --since 24h
```

Each line is one event: time, GRANT, DENY, or END, the session, the resource, and why access ended. Denials print as `DENY`. The log stays in `~/.revokd/audit.jsonl` on this machine.

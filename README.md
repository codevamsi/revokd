# revokd

revok.dev

revokd is the connector between an agent and the tools it needs. The agent has access only while it needs it.

## Install

On a Mac, with Homebrew:

```
brew install almostkrishna/revokd/revokd
revokd setup
```

Without Homebrew, download the Mac binary from the [releases](https://github.com/almostkrishna/revokd/releases) page, put it on your PATH, and run `revokd setup`. If macOS kills that file, run `xattr -d com.apple.quarantine` on it.

`setup` starts the background service, adds the Cursor hooks, and connects GitHub. That is the only prompt. After an upgrade, run `revokd setup` again.

# AGENTS.md

`pocketsshd-static` — a small, rootless, same-user SSH server written in Go for
disposable development nodes. It replaces stock OpenSSH `sshd` with one static
binary that needs no root, no Linux capabilities, and no `setuid`/`setgid`, and
serves only the uid/gid it was started as. It provides remote `exec`, an
interactive login shell with PTY, SFTP, and TCP forwarding (`-L` and `-R`); it
is not an overlay or a VPN. Protocol is `2`; the release version lives in
`VERSION` and is embedded with `go:embed` in `version.go`.

## Layout

- Root = docs (`README.md`, `DESIGN.md`, `ROADMAP.md`, `AGENTS.md`),
  `VERSION`, `version.go`, `Makefile`, `go.mod`/`go.sum`, `.gitignore`,
  `.github/workflows/{ci,release}.yml`, generated `bin/`.
- `cmd/pocketsshd/` — CLI entry point: `serve`, `keygen`, `version`, and
  `completion`; wires flags into `server.Config` and `limits.Limits`, installs
  SIGINT/SIGTERM handling, warns when running as root. The zsh completion
  script is embedded from `cmd/pocketsshd/completions/_pocketsshd`.
- `internal/keys` — generate/persist/load the ed25519 host key (PKCS#8 PEM so
  `ssh-keygen -lf` works); in-memory ephemeral key generation.
- `internal/auth` — parse OpenSSH `authorized_keys` files and inline public
  keys into a SHA256 fingerprint set; build the `ssh.ServerConfig` (public-key
  only, `SSH-2.0-pocketsshd`).
- `internal/policy` — immutable forwarding destination policy; returns a
  normalized dial address or an error before any socket is dialed/bound.
- `internal/session` — serve `session` channels: `exec`, interactive `shell`,
  `subsystem=sftp`, `pty-req`, `window-change`, `env`, `signal`; reject `x11-req`
  and agent forwarding; strip client env to an allowlist.
- `internal/sftp` — SFTP subsystem through `github.com/pkg/sftp`, working
  directory set to home (path root, not chroot).
- `internal/forward` — `direct-tcpip` (`-L`), `tcpip-forward` /
  `cancel-tcpip-forward` (`-R`), and bidirectional `Splice`; enforces `policy`.
- `internal/limits` — `Limits` struct (`MaxConns`, `MaxChannels`,
  `IdleTimeout`) and non-positive defaults.
- `internal/server` — build server config, load host key/auth/policy, resolve
  home, listen (TCP, explicit listener, or systemd `LISTEN_PID`/`LISTEN_FDS`),
  enforce connection/channel limits and idle deadline, dispatch channels and
  global requests (`keepalive@openssh.com` accepted).
- `internal/*/*_test.go` — Go unit/integration tests; `e2e/e2e_test.go` —
  binary/CLI + OpenSSH client end-to-end suite behind `//go:build e2e`.
- `bin/` is generated and gitignored; `dist/` in CI is generated.

## Commands

- `make build` — static build:
  `CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o bin/pocketsshd ./cmd/pocketsshd`.
- `make test` — `go test ./...`; `make test-race` — `go test -race ./...`.
- `make e2e` — depends on `build`, then
  `POCKETSSHD_E2E=1 go test -tags=e2e -count=1 ./e2e`.
- `make lint` — fails if `gofmt -l .` is non-empty, then `go vet ./...`.
- `make verify` — builds and fails if `readelf -d bin/pocketsshd` reports any
  `NEEDED` (dynamic dependency).
- `make check` — builds and runs `bin/pocketsshd version --json`.
- `make clean` — `rm -rf bin`.
- CI (`.github/workflows/ci.yml`) runs: `go mod verify`, gofmt check, `go vet
  ./...`, `go test -race -count=1 ./...`, `make build`, `make e2e`, static-link
  check, `go mod tidy` drift check on `go.mod`/`go.sum`, and `version --json`.
  Use `go test -race -count=1 ./...` as the local full unit/integration gate.
- Go deps are only `github.com/creack/pty`,
  `github.com/pkg/sftp`, and `golang.org/x/crypto` (plus `kr/fs` and `x/sys`
  indirect). No vendoring. Go version in `go.mod` is `1.26.5`; CI uses
  `GOTOOLCHAIN: auto` and `go-version-file: go.mod`.

## Testing

- In-package Go tests cover pure helpers and integration through a real SSH
  client against an in-process server: `auth` parsing/union/errors,
  `policy` default/wildcard/explicit/bind/invalid, `session` helpers (winsize
  clamp, env allowlist, login argv, pty/window payloads), and `server`
  exec/exit status/env/SFTP/auth/forwarding/PTY/shell/limits/channel rejection.
  The server tests need a usable `/bin/sh` and Linux PTY/devpts. `cmd` tests
  check that the embedded zsh completion script covers registered flags and
  passes `zsh -n` when zsh is on `PATH`.
- `e2e/` is opt-in and binary-level: `requireE2E` skips unless
  `POCKETSSHD_E2E=1`; `binaryPath` defaults to `../bin/pocketsshd` (override with
  `POCKETSSHD_BIN`). Tests spawn the compiled binary with `serve`, exercise
  ephemeral/persistent host keys, inline/required authorized keys, completion
  output, and the real OpenSSH client (`ssh`/`ssh-keygen`, skipped if not on
  `PATH`).
- Prefer extending in-package integration tests for protocol behavior and the
  e2e suite for CLI/process/OpenSSH-client behavior.
- Policy expectations are load-bearing: empty `--allow` yields `Default()` which
  allows any destination (`0.0.0.0:*`); `0.0.0.0` is a wildcard; `localhost`,
  `127.0.0.1`, and `::1` are equivalent while other `127/8` addresses stay
  distinct; IPv6 specs are bracketed. Do not silently change these.

## Conventions

- CLI is frozen (see `DESIGN.md`): `serve`, `keygen --out <file>`, `version
  [--json]`, `completion zsh`. `version --json` must print exactly
  `{"version":"<VERSION>","protocol":2,"features":["exec","shell","sftp","pty","direct-tcpip","tcpip-forward"]}`.
  Add a new protocol feature only by updating `features` and protocol
  documentation together.
- `completion zsh` prints the embedded zsh completion script to stdout; this is
  the only supported shell. When adding or renaming a CLI flag, update
  `cmd/pocketsshd/completions/_pocketsshd`; the unit test checks that every
  flag registered in `main.go` is covered.
- `serve` flags: `--listen` (default `127.0.0.1:2222`), `--host-key`,
  repeatable `--authorized-key`, `--authorized-keys-file` (at least one source
  required; both unions), `--sftp` (default true), `--enable-shell` (default
  true; maps inverted to `DisableShell`), `--shell` (default `/bin/sh`),
  repeatable `--allow`, `--socket-activation`, `--idle-timeout`, `--max-conns`
  (default 64), `--max-channels` (default 16), and `--home` (default `$HOME`,
  falling back to `os.Getwd()`, validated as a directory).
- Auth is public-key only: match `ssh.FingerprintSHA256` against parsed keys;
  options before keys are ignored; password/keyboard-interactive are never
  configured. An empty key set is an error.
- Forwarding must call `policy.Allow` / `policy.AllowBind` before any dial or
  bind. `Direct` rejects with `Prohibited` on policy failure and
  `ConnectionFailed` on dial failure. `-R` binds only after `AllowBind`; port 0
  binds an ephemeral port and returns the actual port in the reply. Closing a
  connection closes all its remote-forward listeners.
- Session behavior: `exec` runs `<shell> -c <cmd>`, `shell` runs `<shell> -l`
  with `argv[0]` set to `-<basename>`; both start in `Home` as the process uid.
  Client env is allowed only for `TERM`, `LANG`, `TZ`, `COLORTERM`, and `LC_*`;
  base env is a minimal `PATH`, `HOME`, `SHELL`, `USER`/`LOGNAME` (+ host `LANG`,
  `TZ`). `pty-req` is refused when shell is disabled or duplicated;
  `window-change` requires a prior `pty-req` in the request loop and resizes the
  PTY. Exit status is sent as `exit-status`; signal requests signal the child
  process group.
- PTY terminal modes in `pty-req` are intentionally ignored; only size and
  `TERM` are applied. `window-change` resizes later. Linux only.
- SFTP is rooted at `Home` via `WithServerWorkingDirectory` only; it is not
  chrooted and absolute paths remain reachable as the serving uid.
- Logging uses `log/slog`; libraries return errors and `cmd` prints `pocketsshd:
  <err>` and exits 1. Avoid adding a logging framework.
- Do not introduce root/capability/setuid behavior or multi-user support; those
  violate the core constraint. Do not add UDP/ICMP, X11/agent forwarding, PAM,
  password auth, or a Go dependency on `sshnet`.

## Gotchas

- No `--host-key` => ephemeral in-memory ed25519 key with a warning and
  fingerprint in logs; clients cannot pin it across restarts.
- Interactive shell/PTY requires a shell binary and mounted devpts (`/dev/ptmx`,
  `/dev/pts`). Without them, exec/shell-without-PTY, SFTP, and forwarding still
  work (if shell disabled or absent, those paths fail).
- `--enable-shell=false` disables `shell` AND `pty-req`, but leaves `exec`,
  SFTP, and forwarding enabled.
- Running as root only logs a warning; the process still serves the root uid
  it was started as.
- Default forwarding policy is unrestricted (`0.0.0.0:*`). `DESIGN.md` line
  ~174 still says "By default only loopback destinations are reachable" — that
  sentence is stale; trust `policy.Default()` and `README.md`.
- `DESIGN.md`'s frozen `serve` usage omits the implemented `--home` flag
  (`cmd/pocketsshd/main.go`); keep docs/code in sync if touching the CLI.
- `--listen` is ignored when `--socket-activation` is set and the environment
  matches `LISTEN_PID == os.Getpid()` with `LISTEN_FDS >= 1`; otherwise it falls
  back to `--listen`.
- Idle timeout wraps the connection's Read/Write with deadlines; handshake has
  a fixed 30s deadline regardless of `--idle-timeout`.
- Max connection semaphore is acquired before spawning the per-connection
  goroutine; max channels counts only accepted `session` and `direct-tcpip`
  channels and rejects excess with `ResourceShortage`. Unknown channel types are
  rejected; unknown global requests are refused.
- `VERSION` is the single source of version truth (embedded). Bump `VERSION`,
  not literals; release workflow triggers on `v*` tags and publishes
  `pocketsshd-linux-amd64`, `pocketsshd-linux-arm64`, and `SHA256SUMS`.
- README quick start artifacts (`host_ed25519`, `authorized_keys`) and build
  outputs are gitignored; do not commit them.
- `internal/session/pty.go` drains PTY output for up to 2s before sending exit
  status; keep that drain to avoid truncating output on channel close.
- `--shell` is used for both `exec` and interactive shell; `SHELL` in the child
  environment is set to the configured shell, not the client's.
- Policy parsing lowercases hosts and normalizes `localhost` dials to
  `127.0.0.1`; keep IPv6 brackets trimmed consistently.
- Go tests use `t.TempDir()` and ephemeral listeners/ports; e2e uses
  `POCKETSSHD_BIN` and free ports. Avoid fixed ports in tests.

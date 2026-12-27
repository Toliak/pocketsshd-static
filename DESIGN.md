# pocketsshd-static Design

`pocketsshd` is a small, rootless, same-user SSH server written in Go. It is a
focused replacement for stock OpenSSH `sshd` on a "park" of disposable
development nodes. It is not an overlay or a VPN: it knows nothing about nodes,
parks, or routing between them.

This document describes the design for the current release (see `VERSION`),
protocol `2`.

## Problem and motivation

Disposable dev nodes usually get SSH access through the system `sshd`. That
brings a large surface area and an operational model that assumes root: host
keys under `/etc`, PAM, account databases, privilege separation, and
`setuid`/`setgid` helpers. On a park of short-lived, same-user nodes this is
both more machinery than needed and hard to run inside a plain user namespace.

`pocketsshd` provides the small subset of SSH that those nodes actually use —
remote command execution, an interactive shell, SFTP, and TCP forwarding —
while running entirely as the single uid/gid it was started as. There is no
uid 0, no capability, and no setuid or setgid step. The result is one static
binary that can serve exactly one user; interactive sessions need a shell and
a devpts mount at runtime.

## Constraints

- Must run with no root, no uid 0 inside a user namespace, no Linux
  capabilities, and no `setuid`/`setgid`.
- Serves only the single uid/gid the process was started as.
- One static binary, built with `CGO_ENABLED=0`. Interactive sessions need a
  shell binary and a devpts mount at runtime; PTY support targets Linux.
- Same-user only: the SSH username is cosmetic and ignored; every session runs
  as the process uid.
- Version: see `VERSION`, protocol `2`.
- No Go dependency on the sibling `sshnet` module, and it does not import it.

## Out of scope

The following are intentionally not implemented:

- X11 forwarding and SSH agent forwarding.
- PAM, password, and keyboard-interactive authentication.
- Multi-user operation (one uid/gid per process).
- UDP and ICMP forwarding.
- Non-Linux PTY support.
- Sibling-container isolation, node-to-node routing, and creating or managing
  containers and VMs.

Chroot confinement and per-key `authorized_keys` options (`command=`,
`restrict`, and so on) are not implemented yet; whether to add them is
undecided.

## Architecture and components

The module is organized into small packages with narrow responsibilities. The
CLI in `cmd` wires them together; the server package owns the SSH connection
lifecycle and dispatches accepted channels and global requests.

| Package | Responsibility |
| --- | --- |
| `keys` | Generate, persist, and load the ed25519 host key. Keys are PKCS#8 PEM so OpenSSH tooling such as `ssh-keygen -lf` can read them. |
| `auth` | Parse OpenSSH `authorized_keys` files and inline public-key strings and expose a fingerprint set. Only public-key auth is configured. |
| `policy` | Hold the destination policy for forwarding and answer allow/deny for a requested `host:port` before any dial or bind. |
| `session` | Serve `session` channels: `exec` and an interactive login `shell`, with a PTY when `pty-req` was sent; `subsystem=sftp`. Reject `x11-req` and agent forwarding. |
| `forward` | Implement `direct-tcpip` (client `-L`) and `tcpip-forward` / `cancel-tcpip-forward` (client `-R`), enforcing policy. |
| `sftp` | Serve SFTP through `github.com/pkg/sftp`, rooted at the user's home directory. |
| `limits` | Enforce maximum connections, maximum channels per connection, and the optional idle timeout. |
| `server` | Build the `ssh.ServerConfig`, accept connections, apply limits, and route channels and global requests. |
| `cmd` | Command-line entry point for `serve`, `keygen`, `version`, and `completion`. |

Data flow: `cmd` parses flags and loads keys and authorized fingerprints; the
`server` package accepts SSH connections, authenticates against `auth`, applies
`limits`, and hands each channel to `session`, `forward`, or `sftp`. All
forwarding decisions pass through `policy` first.

## Frozen CLI contract

The command-line interface for v1 is fixed as follows.

### `serve`

```
pocketsshd serve --listen <addr> [--host-key <file>] \
  [--authorized-key <key>]... [--authorized-keys-file <file>] \
  [--sftp] [--enable-shell] [--shell <path>] [--allow <host:port>]... \
  [--socket-activation] [--idle-timeout <dur>] [--max-conns <n>] \
  [--max-channels <n>] [--home <dir>]
```

- `--listen` defaults to `127.0.0.1:2222`.
- `--host-key` is an ed25519 private key in PKCS#8 PEM. When omitted,
  `pocketsshd` generates an ephemeral in-memory host key and logs a warning
  with its fingerprint. The fingerprint changes on every restart.
- `--authorized-key` is a repeatable inline OpenSSH public key; options in front
  of the key are ignored.
- `--authorized-keys-file` is an OpenSSH `authorized_keys` file; options in front
  of keys are ignored. At least one of `--authorized-key` or
  `--authorized-keys-file` is required, and when both are given all keys are
  accepted.
- `--sftp` enables the `sftp` subsystem (default `true`).
- `--enable-shell` allows interactive `shell` and `pty-req` requests (default
  `true`). When `false`, `exec`, SFTP, and forwarding still work, but `shell`
  and `pty-req` are refused.
- `--shell` selects the shell binary used for `exec` and the interactive shell
  (default `/bin/sh`).
- `--allow` is repeatable and takes `host:port`; the port may be `*`.
  - When no `--allow` is given, the default policy allows any destination:
    `0.0.0.0:*`.
  - The host `0.0.0.0` is a wildcard matching any destination host.
  - `localhost`, `127.0.0.1`, and `::1` are treated as equivalent. Other
    `127/8` addresses such as `127.10.3.1` remain distinct.
  - IPv6 destinations are bracketed, for example `[::1]:*`.
- `--socket-activation` reads systemd-style `LISTEN_PID` and `LISTEN_FDS` from
  the environment and serves the passed file descriptors.
- `--idle-timeout`, `--max-conns`, and `--max-channels` bound idle time and
  concurrency.

### `keygen`

```
pocketsshd keygen --out <file>
```

Writes a new ed25519 private key with mode `0600` and prints its
`SHA256:...` fingerprint.

### `version`

```
pocketsshd version [--json]
```

Prints human-readable text, or with `--json` exactly:

```json
{"version":"<VERSION>","protocol":2,"features":["exec","shell","sftp","pty","direct-tcpip","tcpip-forward"]}
```

### `completion`

```
pocketsshd completion zsh
```

Writes a zsh completion script to stdout. Only `zsh` is supported; a missing
or unsupported shell argument is an error and exits `1`.

## Protocol behavior

- Channel types:
  - `session` — `exec`, `shell`, and `subsystem=sftp`, plus `pty-req` and
    `window-change` when a PTY is requested. `x11-req` and agent forwarding are
    rejected.
  - `direct-tcpip` — the server side of `ssh -L`.
- Global requests:
  - `tcpip-forward` and `cancel-tcpip-forward` — the server side of `ssh -R`.
  - `keepalive@openssh.com`.
  - Everything else is rejected.
- `exec` runs `<shell> -c <cmd>` and `shell` runs `<shell> -l`, both as the
  server uid with the working directory set to the home directory.
- A `pty-req` allocates a pseudo-terminal: its window size and `TERM` are
  applied, but the RFC 4254 encoded terminal modes are ignored. Later
  `window-change` requests resize the terminal. Without a `pty-req`, `exec`
  and `shell` use plain pipes, so `ssh -T` works.
- The environment is minimal plus a small allowlist of client variables:
  `TERM`, `LANG`, `LC_*`, `TZ`, and `COLORTERM`. Client-supplied `PATH`,
  `LD_*`, `BASH_ENV`, and similar variables are refused.
- Forwarding is checked against the destination policy before any dial or
  bind. A refused destination never receives a socket. For `-R`, the requested
  bind address must also match the policy.
- SFTP is served through `github.com/pkg/sftp`, rooted at the home directory.
  This is a path root, not a chroot.
- Limits cover maximum connections, maximum channels per connection, and an
  optional idle timeout.
- Socket activation reads `LISTEN_PID` and `LISTEN_FDS`, matching the systemd
  file-descriptor passing convention.

## Security model

- **Public-key only.** Authentication accepts keys whose
  `ssh.FingerprintSHA256` appears in the configured `authorized_keys`. No
  password or keyboard-interactive method is configured, so those methods are
  refused.
- **Policy before dial.** Every forwarding destination and every `-R` bind
  address is validated against `policy` before a socket is created. By default
  only loopback destinations are reachable.
- **No root, no capabilities.** The process never assumes uid 0, never uses
  Linux capabilities, and never calls `setuid`/`setgid`. It runs as the uid/gid
  it was started with.
- **Same-uid.** The SSH username is ignored. Sessions execute as the process
  uid, and SFTP exposes that uid's filesystem view.
- **No added privilege.** A PTY only adds terminal capabilities (job control,
  window size); `exec` already runs arbitrary commands as the server uid, so an
  interactive shell grants nothing new.
- **Minimal environment.** Client environment variables are filtered through
  an allowlist so that library paths and shell startup hooks cannot be
  injected.

## Known limitations

- Client terminal modes from `pty-req` are not applied; the pty uses the
  kernel's default termios and programs such as shells, readline, and editors
  configure their own. Client `stty` settings are therefore not forwarded.
- Interactive sessions need a shell binary and a mounted devpts (`/dev/ptmx`,
  `/dev/pts`) at runtime; a `scratch` image needs those added explicitly.
- No chroot. `exec`, `shell`, and SFTP are limited only by uid ownership and
  permissions, and SFTP rooting is a path convention, not kernel enforcement.
- No per-key `authorized_keys` options. `command=`, `restrict`, and similar
  options are ignored; every authorized key gets the same access.
- No PAM, password, second factor, or account management.
- No agent or X11 forwarding.
- No sophisticated rate limiting or auditing; only connection, channel, and
  optional idle limits apply.
- A single uid/gid per process; multiple users require multiple instances.
- TCP only. Forwarding handles TCP streams, not UDP or ICMP.
- No sibling-container isolation and no node-to-node routing; those are out of
  scope by design.

## Relationship to sshnet

`pocketsshd` is a standalone repository. It has no Go dependency on `sshnet` and
does not import it. A future park orchestrator in `sshnet` may invoke the
`pocketsshd` binary as a separate process, but the boundary is the frozen CLI
above, not a shared library.

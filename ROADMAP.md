# pocketsshd-static Roadmap

Target: the current release in `VERSION`, protocol `2`. Items are not committed beyond that
scope.

## v0.2 scope (implemented)

- [x] `exec` sessions via `<shell> -c`, running as the server uid.
- [x] Interactive login `shell` (`<shell> -l`) with a PTY when `pty-req` is
      sent, including `window-change` resizing.
- [x] `direct-tcpip` forwarding (client `-L`).
- [x] `tcpip-forward` / `cancel-tcpip-forward` (client `-R`).
- [x] SFTP subsystem through `github.com/pkg/sftp`, rooted at the home
      directory.
- [x] Static build with `CGO_ENABLED=0`; interactive sessions need a shell and
      a devpts mount at runtime.
- [x] Socket activation via `LISTEN_PID`/`LISTEN_FDS`.
- [x] Ephemeral in-memory host key when `--host-key` is omitted.
- [x] Opt-in binary-level e2e suite for the compiled CLI and OpenSSH client.

## Phases

All phases below are implemented. Verified against the OpenSSH client (`ssh`,
`scp`, `sftp`, `-L`, `-R`, interactive shell) plus Go integration tests.

| Phase | Focus | Deliverable |
| --- | --- | --- |
| W0 | Scaffold | Module layout, `cmd` skeleton, `version`, build target. |
| W1 | Identity and policy | `keys`, `auth`, destination `policy`, fingerprint comparison. |
| W2 | Sessions | `server` and `limits`, `session` channel with `exec` only. |
| W3 | SFTP | `sftp` subsystem rooted at the home directory. |
| W4 | Forwarding | `forward` package for `direct-tcpip` and `tcpip-forward`. |
| W5 | Packaging | Static `CGO_ENABLED=0` binary and socket activation. |
| W6 | Shell | Interactive `shell` and `pty-req`/`window-change` via `creack/pty`. |

## Not implemented

Intentionally out of scope:

- X11 forwarding and SSH agent forwarding.
- PAM, password, and keyboard-interactive authentication.
- Multi-user operation.
- UDP and ICMP forwarding.
- Non-Linux PTY support.

Chroot confinement and per-key `authorized_keys` options are undecided and not
implemented.

## sshnet integration

Integration with the `sshnet` park orchestrator is a separate, later project.
It will invoke the `pocketsshd` binary as a separate process through the frozen
CLI. `pocketsshd` is a standalone repository with no Go dependency on `sshnet`.

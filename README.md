# pocketsshd-static

`pocketsshd` is a small, rootless, same-user SSH server written in Go for
disposable development nodes. It replaces stock OpenSSH `sshd` with a single
static binary that needs no root, no capabilities, and no setuid, and that
serves only the uid/gid it was started as. It provides remote `exec`, an
interactive login shell (with PTY), SFTP, and TCP forwarding (`-L` and `-R`);
it is not an overlay or a VPN.

## Build

```sh
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o bin/pocketsshd ./cmd/pocketsshd
```

The result is a static binary. Interactive sessions additionally need a shell
binary (`--shell`, default `/bin/sh`) and a mounted devpts (`/dev/ptmx` and
`/dev/pts`) at runtime; without them, only `exec`, SFTP, and forwarding work.

## Quick start

Run these from the `pocketsshd-static` directory. The default listen address is
`127.0.0.1:2222`.

Generate a persistent host key and note the printed `SHA256:...` fingerprint:

```sh
./bin/pocketsshd keygen --out host_ed25519
```

Generating a key is optional. If `--host-key` is omitted, `pocketsshd` creates
an ephemeral in-memory host key and logs its fingerprint. The fingerprint
changes on every restart, so clients cannot pin it.

Create `authorized_keys` from an existing client key. This derives the public
key from a private key with `ssh-keygen`:

```sh
ssh-keygen -y -f ~/.ssh/id_ed25519 > authorized_keys
```

Alternatively, if you already have the public key:

```sh
cp ~/.ssh/id_ed25519.pub authorized_keys
```

Start the server. SFTP is enabled by default; pass `--sftp=false` to disable it:

```sh
./bin/pocketsshd serve \
  --host-key host_ed25519 \
  --authorized-keys-file authorized_keys \
  --sftp
```

Alternatively, pass public keys directly with repeatable `--authorized-key`
flags. Shell quoting is required because a key contains spaces:

```sh
./bin/pocketsshd serve \
  --host-key host_ed25519 \
  --authorized-key "$(cat ~/.ssh/id_ed25519.pub)" \
  --sftp
```

`--authorized-key` and `--authorized-keys-file` may be combined; all configured
keys are accepted. At least one of the two flags is required.

Connect and run a command. The SSH username is cosmetic and ignored:

```sh
ssh -p 2222 -i ~/.ssh/id_ed25519 user@127.0.0.1 'uname -a'
```

Open an SFTP session:

```sh
sftp -P 2222 -i ~/.ssh/id_ed25519 user@127.0.0.1
```

Open an interactive login shell. The client requests a PTY automatically:

```sh
ssh -p 2222 -i ~/.ssh/id_ed25519 user@127.0.0.1
```

Pick a different shell, or disable interactive shell and PTY requests while
leaving `exec`, SFTP, and forwarding enabled:

```sh
./bin/pocketsshd serve ... --shell /bin/bash
./bin/pocketsshd serve ... --enable-shell=false
```

Forward a local port (`-L`): the server dials `127.0.0.1:80` when you connect
to local port `8080`.

```sh
ssh -p 2222 -i ~/.ssh/id_ed25519 -L 8080:127.0.0.1:80 user@127.0.0.1
```

Forward a remote port (`-R`): the server listens on its own `127.0.0.1:9000`
and forwards to `127.0.0.1:3000` on the client side.

```sh
ssh -p 2222 -i ~/.ssh/id_ed25519 -R 9000:127.0.0.1:3000 user@127.0.0.1
```

By default all forwarding destinations are allowed. Use repeatable
`--allow <host:port>` flags (port may be `*`) to restrict forwarding to a
list, for example `--allow 10.0.0.5:5432`. The host `0.0.0.0` matches any
destination.

## Shell completion

Generate a zsh completion script and place it on your `fpath`:

```sh
mkdir -p ~/.zsh/completions
./bin/pocketsshd completion zsh > ~/.zsh/completions/_pocketsshd
```

In `~/.zshrc`, make sure that directory is on `fpath` before the completion
system is initialized:

```zsh
fpath=(~/.zsh/completions $fpath)
autoload -Uz compinit && compinit
```

Alternatively, load it for the current shell after completion is initialized:

```zsh
eval "$(./bin/pocketsshd completion zsh)"
```

## Not implemented

The following are intentionally out of scope:

- X11 forwarding.
- PAM and password (and keyboard-interactive) authentication.
- Multi-user operation (one uid/gid per process).
- UDP and ICMP forwarding.
- Non-Linux PTY support.

Chroot confinement and per-key `authorized_keys` options (`command=`,
`restrict`, ...) are not implemented yet; whether to add them is undecided.

## Testing

Run the fast Go suite:

```sh
go test -race -count=1 ./...
```

Run the opt-in binary-level e2e suite. It builds `bin/pocketsshd`, starts the
compiled server, and exercises the CLI and SSH protocol end to end:

```sh
make e2e
```

## systemd --user with socket activation

With socket activation, systemd owns the listening socket and passes it to
`pocketsshd` through `LISTEN_PID`/`LISTEN_FDS`.

Create `~/.config/systemd/user/pocketsshd.socket`:

```ini
[Socket]
ListenStream=127.0.0.1:2222

[Install]
WantedBy=sockets.target
```

Create `~/.config/systemd/user/pocketsshd.service`:

```ini
[Service]
ExecStart=%h/bin/pocketsshd serve \
  --socket-activation \
  --host-key %h/.config/pocketsshd/host_ed25519 \
  --authorized-keys-file %h/.ssh/authorized_keys \
  --sftp
Restart=on-failure
```

Enable and start it:

```sh
systemctl --user daemon-reload
systemctl --user enable --now pocketsshd.socket
```

View logs with `journalctl --user -u pocketsshd`.

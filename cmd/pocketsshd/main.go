// Command pocketsshd is a small, rootless, same-user SSH server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	pocketsshd "github.com/toliak/pocketsshd-static"
	"github.com/toliak/pocketsshd-static/internal/keys"
	"github.com/toliak/pocketsshd-static/internal/limits"
	"github.com/toliak/pocketsshd-static/internal/server"
)

const protocol = 2

var features = []string{"exec", "shell", "sftp", "pty", "direct-tcpip", "tcpip-forward"}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "keygen":
		keygen(os.Args[2:])
	case "version":
		printVersion(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `pocketsshd <command>

commands:
  serve    run the SSH server
  keygen   generate an ed25519 host key and print its fingerprint
  version  print version and capabilities

run "pocketsshd <command> -h" for flags`)
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:2222", "listen address")
	hostKey := fs.String("host-key", "", "ed25519 host key path (omit for an ephemeral in-memory key)")
	authKeysFile := fs.String("authorized-keys-file", "", "authorized_keys file path")
	var authKeys stringList
	fs.Var(&authKeys, "authorized-key", "authorized OpenSSH public key (repeatable)")
	enableSFTP := fs.Bool("sftp", true, "enable the sftp subsystem")
	enableShell := fs.Bool("enable-shell", true, "allow interactive shell and PTY requests")
	shell := fs.String("shell", "/bin/sh", "shell binary used for exec and the interactive shell")
	socketActivation := fs.Bool("socket-activation", false, "use a systemd socket-activated listener")
	idle := fs.Duration("idle-timeout", 0, "per-connection idle timeout (0 disables)")
	maxConns := fs.Int("max-conns", 64, "maximum concurrent connections")
	maxChannels := fs.Int("max-channels", 16, "maximum channels per connection")
	home := fs.String("home", "", "home directory for sessions and sftp (defaults to $HOME)")
	var allow stringList
	fs.Var(&allow, "allow", "allowed destination host:port (repeatable; port may be '*')")
	_ = fs.Parse(args)

	if *authKeysFile == "" && len(authKeys) == 0 {
		fatal(fmt.Errorf("serve: at least one of --authorized-key or --authorized-keys-file is required"))
	}
	if os.Geteuid() == 0 {
		slog.Warn("pocketsshd is running as root; it is designed for a single non-root user")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err := server.Serve(ctx, server.Config{
		HostKey:            *hostKey,
		AuthorizedKeysFile: *authKeysFile,
		AuthorizedKeys:     authKeys,
		Listen:             *listen,
		SocketActivation:   *socketActivation,
		EnableSFTP:         *enableSFTP,
		DisableShell:       !*enableShell,
		Shell:              *shell,
		Allow:              allow,
		Home:               *home,
		Limits: limits.Limits{
			MaxConns:    *maxConns,
			MaxChannels: *maxChannels,
			IdleTimeout: *idle,
		},
	})
	if err != nil {
		fatal(err)
	}
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "private key output path")
	_ = fs.Parse(args)
	if *out == "" {
		fatal(fmt.Errorf("keygen: --out is required"))
	}
	fp, err := keys.Generate(*out)
	if err != nil {
		fatal(err)
	}
	fmt.Println(fp)
}

func printVersion(args []string) {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	_ = fs.Parse(args)
	if *asJSON {
		b, err := json.Marshal(struct {
			Version  string   `json:"version"`
			Protocol int      `json:"protocol"`
			Features []string `json:"features"`
		}{pocketsshd.Version, protocol, features})
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(b))
		return
	}
	fmt.Printf("pocketsshd %s (protocol %d)\n", pocketsshd.Version, protocol)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "pocketsshd:", err)
	os.Exit(1)
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ", ") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

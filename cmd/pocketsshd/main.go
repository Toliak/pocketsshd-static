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
	"time"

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
	case "completion":
		completion(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `pocketsshd <command>

commands:
  serve       run the SSH server
  keygen      generate an ed25519 host key and print its fingerprint
  version     print version and capabilities
  completion  print shell completion scripts

run "pocketsshd <command> -h" for flags`)
}

type serveOptions struct {
	listen           string
	hostKey          string
	authKeysFile     string
	authKeys         stringList
	enableSFTP       bool
	enableShell      bool
	shell            string
	socketActivation bool
	idle             time.Duration
	maxConns         int
	maxChannels      int
	home             string
	allow            stringList
}

func serveFlagSet(o *serveOptions) *flag.FlagSet {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	fs.StringVar(&o.listen, "listen", "127.0.0.1:2222", "listen address")
	fs.StringVar(&o.hostKey, "host-key", "", "ed25519 host key path (omit for an ephemeral in-memory key)")
	fs.StringVar(&o.authKeysFile, "authorized-keys-file", "", "authorized_keys file path")
	fs.Var(&o.authKeys, "authorized-key", "authorized OpenSSH public key (repeatable)")
	fs.BoolVar(&o.enableSFTP, "sftp", true, "enable the sftp subsystem")
	fs.BoolVar(&o.enableShell, "enable-shell", true, "allow interactive shell and PTY requests")
	fs.StringVar(&o.shell, "shell", "/bin/sh", "shell binary used for exec and the interactive shell")
	fs.BoolVar(&o.socketActivation, "socket-activation", false, "use a systemd socket-activated listener")
	fs.DurationVar(&o.idle, "idle-timeout", 0, "per-connection idle timeout (0 disables)")
	fs.IntVar(&o.maxConns, "max-conns", 64, "maximum concurrent connections")
	fs.IntVar(&o.maxChannels, "max-channels", 16, "maximum channels per connection")
	fs.StringVar(&o.home, "home", "", "home directory for sessions and sftp (defaults to $HOME)")
	fs.Var(&o.allow, "allow", "allowed destination host:port (repeatable; port may be '*')")
	return fs
}

func serve(args []string) {
	var o serveOptions
	_ = serveFlagSet(&o).Parse(args)

	if o.authKeysFile == "" && len(o.authKeys) == 0 {
		fatal(fmt.Errorf("serve: at least one of --authorized-key or --authorized-keys-file is required"))
	}
	if os.Geteuid() == 0 {
		slog.Warn("pocketsshd is running as root; it is designed for a single non-root user")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err := server.Serve(ctx, server.Config{
		HostKey:            o.hostKey,
		AuthorizedKeysFile: o.authKeysFile,
		AuthorizedKeys:     o.authKeys,
		Listen:             o.listen,
		SocketActivation:   o.socketActivation,
		EnableSFTP:         o.enableSFTP,
		DisableShell:       !o.enableShell,
		Shell:              o.shell,
		Allow:              o.allow,
		Home:               o.home,
		Limits: limits.Limits{
			MaxConns:    o.maxConns,
			MaxChannels: o.maxChannels,
			IdleTimeout: o.idle,
		},
	})
	if err != nil {
		fatal(err)
	}
}

type keygenOptions struct {
	out string
}

func keygenFlagSet(o *keygenOptions) *flag.FlagSet {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	fs.StringVar(&o.out, "out", "", "private key output path")
	return fs
}

func keygen(args []string) {
	var o keygenOptions
	_ = keygenFlagSet(&o).Parse(args)
	if o.out == "" {
		fatal(fmt.Errorf("keygen: --out is required"))
	}
	fp, err := keys.Generate(o.out)
	if err != nil {
		fatal(err)
	}
	fmt.Println(fp)
}

type versionOptions struct {
	asJSON bool
}

func versionFlagSet(o *versionOptions) *flag.FlagSet {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	fs.BoolVar(&o.asJSON, "json", false, "print JSON")
	return fs
}

func printVersion(args []string) {
	var o versionOptions
	_ = versionFlagSet(&o).Parse(args)
	if o.asJSON {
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

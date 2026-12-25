// Package server accepts SSH connections and dispatches session and forwarding
// channels. It is single-user by construction: every session runs as the uid
// that started the process.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/toliak/pocketsshd-static/internal/auth"
	"github.com/toliak/pocketsshd-static/internal/forward"
	"github.com/toliak/pocketsshd-static/internal/keys"
	"github.com/toliak/pocketsshd-static/internal/limits"
	"github.com/toliak/pocketsshd-static/internal/policy"
	"github.com/toliak/pocketsshd-static/internal/session"
)

// Config describes one pocketsshd instance.
type Config struct {
	HostKey            string
	AuthorizedKeysFile string
	AuthorizedKeys     []string
	Listen             string
	Listener           net.Listener
	SocketActivation   bool
	EnableSFTP         bool
	DisableShell       bool
	Shell              string
	Allow              []string
	Home               string
	Limits             limits.Limits
	Log                *slog.Logger
}

// Serve runs until ctx is cancelled or the listener fails.
func Serve(ctx context.Context, cfg Config) error {
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}

	signer, err := hostKeySigner(cfg, log)
	if err != nil {
		return err
	}
	allowed, err := auth.LoadAuthorizedKeys(cfg.AuthorizedKeysFile, cfg.AuthorizedKeys)
	if err != nil {
		return err
	}
	pol, err := policy.Parse(cfg.Allow)
	if err != nil {
		return err
	}
	lim := cfg.Limits.Defaults()

	home := cfg.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		home, _ = os.Getwd()
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		return fmt.Errorf("home directory %q is not usable", home)
	}

	ln, err := listen(cfg)
	if err != nil {
		return err
	}
	defer ln.Close()

	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopped:
		}
	}()

	log.Info("pocketsshd listening", "addr", ln.Addr().String(), "sftp", cfg.EnableSFTP, "shell", !cfg.DisableShell, "home", home)

	sess := &session.Handler{Home: home, EnableSFTP: cfg.EnableSFTP, DisableShell: cfg.DisableShell, Shell: cfg.Shell, Log: log}
	scfg := auth.ServerConfig(signer, allowed)
	sem := make(chan struct{}, lim.MaxConns)

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			log.Warn("accept failed", "err", err)
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			serveConn(c, scfg, sess, pol, lim, log)
		}(conn)
	}
	wg.Wait()
	return nil
}

func serveConn(c net.Conn, scfg *ssh.ServerConfig, sess *session.Handler, pol *policy.Policy, lim limits.Limits, log *slog.Logger) {
	defer c.Close()
	if lim.IdleTimeout > 0 {
		c = &deadlineConn{Conn: c, timeout: lim.IdleTimeout}
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(c, scfg)
	if err != nil {
		log.Debug("handshake failed", "err", err)
		return
	}
	defer sc.Close()
	_ = c.SetDeadline(time.Time{})
	log.Info("connection", "remote", sc.RemoteAddr().String(), "user", sc.User())

	fwd := forward.New(sc, pol, 5*time.Second, log)
	defer fwd.Close()

	go func() {
		for req := range reqs {
			switch {
			case req.Type == "keepalive@openssh.com":
				_ = req.Reply(true, nil)
			case fwd.HandleRequest(req):
			default:
				_ = req.Reply(false, nil)
			}
		}
	}()

	var active atomic.Int32
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			if int(active.Add(1)) > lim.MaxChannels {
				active.Add(-1)
				_ = nc.Reject(ssh.ResourceShortage, "too many channels")
				continue
			}
			ch, creqs, err := nc.Accept()
			if err != nil {
				active.Add(-1)
				continue
			}
			go func() {
				defer active.Add(-1)
				sess.Handle(ch, creqs)
			}()
		case "direct-tcpip":
			if int(active.Add(1)) > lim.MaxChannels {
				active.Add(-1)
				_ = nc.Reject(ssh.ResourceShortage, "too many channels")
				continue
			}
			go func() {
				defer active.Add(-1)
				fwd.Direct(nc)
			}()
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

func hostKeySigner(cfg Config, log *slog.Logger) (ssh.Signer, error) {
	if cfg.HostKey != "" {
		return keys.LoadSigner(cfg.HostKey)
	}
	signer, err := keys.GenerateSigner()
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral host key: %w", err)
	}
	log.Warn("no --host-key configured; using an ephemeral in-memory host key; the fingerprint will change on restart",
		"fingerprint", ssh.FingerprintSHA256(signer.PublicKey()))
	return signer, nil
}

func listen(cfg Config) (net.Listener, error) {
	if cfg.Listener != nil {
		return cfg.Listener, nil
	}
	if cfg.SocketActivation {
		if ln, ok, err := systemdListener(); err != nil {
			return nil, err
		} else if ok {
			return ln, nil
		}
	}
	if cfg.Listen == "" {
		return nil, errors.New("listen address is required")
	}
	return net.Listen("tcp", cfg.Listen)
}

func systemdListener() (net.Listener, bool, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, false, nil
	}
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n < 1 {
		return nil, false, nil
	}
	f := os.NewFile(uintptr(3), "systemd-listen-fd")
	if f == nil {
		return nil, false, errors.New("invalid LISTEN_FD")
	}
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, false, fmt.Errorf("file listener: %w", err)
	}
	return ln, true, nil
}

type deadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c *deadlineConn) Read(b []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(b)
}

func (c *deadlineConn) Write(b []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(b)
}

package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/toliak/pocketsshd-static/internal/keys"
	"github.com/toliak/pocketsshd-static/internal/limits"
	"github.com/toliak/pocketsshd-static/internal/server"
)

type testServer struct {
	addr   string
	home   string
	client *ssh.Client
}

func generateSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return s
}

func startServer(t *testing.T, sftpEnabled bool, allow []string, opts ...func(*server.Config)) *testServer {
	t.Helper()
	return startServerWith(t, sftpEnabled, allow, nil, opts...)
}

func startServerWith(t *testing.T, sftpEnabled bool, allow []string, setup func(*server.Config, ssh.Signer, string), opts ...func(*server.Config)) *testServer {
	t.Helper()
	home := t.TempDir()

	hostKeyPath := filepath.Join(home, "host_key")
	if _, err := keys.Generate(hostKeyPath); err != nil {
		t.Fatalf("host key: %v", err)
	}

	clientSigner := generateSigner(t)
	authPath := filepath.Join(home, "authorized_keys")
	if err := os.WriteFile(authPath, ssh.MarshalAuthorizedKey(clientSigner.PublicKey()), 0o600); err != nil {
		t.Fatalf("authorized_keys: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	cfg := server.Config{
		HostKey:            hostKeyPath,
		AuthorizedKeysFile: authPath,
		Listener:           ln,
		EnableSFTP:         sftpEnabled,
		Allow:              allow,
		Home:               home,
		Limits:             limits.Limits{MaxConns: 8, MaxChannels: 8},
	}
	if setup != nil {
		setup(&cfg, clientSigner, authPath)
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(ctx, cfg)
	}()

	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		cancel()
		<-done
		t.Fatalf("dial: %v", err)
	}

	t.Cleanup(func() {
		_ = client.Close()
		cancel()
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server returned: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})

	return &testServer{addr: ln.Addr().String(), home: home, client: client}
}

func TestExecExitStatus(t *testing.T) {
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	err = sess.Run("exit 7")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if ee.ExitStatus() != 7 {
		t.Fatalf("exit status = %d, want 7", ee.ExitStatus())
	}
}

func TestExecEnvAllowlist(t *testing.T) {
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.Setenv("LANG", "C"); err != nil {
		t.Fatalf("LANG should be accepted: %v", err)
	}
	if err := sess.Setenv("PATH", "/tmp/evil"); err == nil {
		t.Fatal("PATH should be refused")
	}
	out, err := sess.Output("printf %s \"$LANG\"")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if string(out) != "C" {
		t.Fatalf("LANG = %q, want C", out)
	}
}

func TestDirectTCPIPAllowed(t *testing.T) {
	echo := startEcho(t)
	s := startServer(t, false, []string{echo})
	conn, err := s.client.Dial("tcp", echo)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
}

func TestDirectTCPIPDenied(t *testing.T) {
	echo := startEcho(t)
	s := startServer(t, false, []string{"127.0.0.1:1"})
	if conn, err := s.client.Dial("tcp", echo); err == nil {
		_ = conn.Close()
		t.Fatal("dial to a non-allowed destination should fail")
	}
}

func TestRemoteForward(t *testing.T) {
	s := startServer(t, false, []string{"127.0.0.1:*"})
	ln, err := s.client.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	dialer, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial remote forward: %v", err)
	}
	defer dialer.Close()
	_ = dialer.SetDeadline(time.Now().Add(3 * time.Second))

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		c, err := ln.Accept()
		accepted <- acceptResult{c, err}
	}()

	var conn net.Conn
	select {
	case r := <-accepted:
		if r.err != nil {
			t.Fatalf("accept: %v", r.err)
		}
		conn = r.conn
	case <-time.After(5 * time.Second):
		t.Fatal("accept timed out")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := dialer.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q, want hello", buf)
	}

	if _, err := conn.Write([]byte("world")); err != nil {
		t.Fatalf("write back: %v", err)
	}
	buf = make([]byte, 5)
	if _, err := io.ReadFull(dialer, buf); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(buf) != "world" {
		t.Fatalf("got %q, want world", buf)
	}
}

func TestSFTP(t *testing.T) {
	s := startServer(t, true, nil)
	sc, err := sftp.NewClient(s.client)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	defer sc.Close()

	path := filepath.Join(s.home, "note.txt")
	f, err := sc.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := f.Write([]byte("hello sftp")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	r, err := sc.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(b) != "hello sftp" {
		t.Fatalf("content = %q", b)
	}
}

func TestSFTPDisabled(t *testing.T) {
	s := startServer(t, false, nil)
	if sc, err := sftp.NewClient(s.client); err == nil {
		_ = sc.Close()
		t.Fatal("sftp should be refused when disabled")
	}
}

func TestAuthInlineKey(t *testing.T) {
	s := startServerWith(t, false, nil, func(cfg *server.Config, signer ssh.Signer, _ string) {
		cfg.AuthorizedKeysFile = ""
		cfg.AuthorizedKeys = []string{string(ssh.MarshalAuthorizedKey(signer.PublicKey()))}
	})
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()
	out, err := sess.Output("printf inline")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if string(out) != "inline" {
		t.Fatalf("output = %q, want inline", out)
	}
}

func TestAuthUnionFileAndInline(t *testing.T) {
	inlineSigner := generateSigner(t)
	s := startServerWith(t, false, nil, func(cfg *server.Config, _ ssh.Signer, _ string) {
		cfg.AuthorizedKeys = []string{string(ssh.MarshalAuthorizedKey(inlineSigner.PublicKey()))}
	})

	client, err := ssh.Dial("tcp", s.addr, &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(inlineSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("inline key dial: %v", err)
	}
	_ = client.Close()
}

func TestAuthRejected(t *testing.T) {
	s := startServer(t, false, nil)
	other := generateSigner(t)
	client, err := ssh.Dial("tcp", s.addr, &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(other)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err == nil {
		_ = client.Close()
		t.Fatal("unauthorized key should be rejected")
	}
}

func TestUnknownChannelRejected(t *testing.T) {
	s := startServer(t, false, nil)
	ch, _, err := s.client.OpenChannel("session-x", nil)
	if err == nil {
		_ = ch.Close()
		t.Fatal("unknown channel type should be rejected")
	}
}

func requireShell(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
}

func requirePTY(t *testing.T) {
	t.Helper()
	requireShell(t)
	f, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	_ = f.Close()
}

func readUntil(t *testing.T, r io.Reader, want string, d time.Duration) {
	t.Helper()
	type result struct {
		out string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var buf []byte
		tmp := make([]byte, 256)
		for !strings.Contains(string(buf), want) {
			n, err := r.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if err != nil {
				ch <- result{string(buf), err}
				return
			}
			if len(buf) > 1<<16 {
				break
			}
		}
		ch <- result{string(buf), nil}
	}()
	select {
	case res := <-ch:
		if !strings.Contains(res.out, want) {
			t.Fatalf("output %q missing %q (err=%v)", res.out, want, res.err)
		}
	case <-time.After(d):
		t.Fatalf("timed out waiting for %q", want)
	}
}

func TestExecPTY(t *testing.T) {
	requirePTY(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	out, err := sess.Output("tty")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := strings.TrimSpace(string(out)); !strings.HasPrefix(got, "/dev/pts/") {
		t.Fatalf("tty = %q, want /dev/pts/...", got)
	}
}

func TestExecPTYSize(t *testing.T) {
	requirePTY(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	out, err := sess.Output("stty size")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "24 80" {
		t.Fatalf("stty size = %q, want %q", got, "24 80")
	}
}

func TestWindowChangeBuffered(t *testing.T) {
	requirePTY(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	if err := sess.WindowChange(40, 120); err != nil {
		t.Fatalf("window change: %v", err)
	}
	out, err := sess.Output("stty size")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "40 120" {
		t.Fatalf("stty size = %q, want %q", got, "40 120")
	}
}

func TestShellPTY(t *testing.T) {
	requirePTY(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	if _, err := io.WriteString(stdin, "echo SHELL_MARKER\nexit\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stdin.Close()
	readUntil(t, stdout, "SHELL_MARKER", 5*time.Second)
	if err := sess.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

func TestShellNoPTY(t *testing.T) {
	requireShell(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	if _, err := io.WriteString(stdin, "echo NO_PTY_MARKER\nexit\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stdin.Close()
	readUntil(t, stdout, "NO_PTY_MARKER", 5*time.Second)
	if err := sess.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

func TestShellExitStatus(t *testing.T) {
	requireShell(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	if _, err := io.WriteString(stdin, "exit 7\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stdin.Close()

	err = sess.Wait()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 7 {
		t.Fatalf("expected exit status 7, got %v", err)
	}
}

func TestShellDisabled(t *testing.T) {
	s := startServer(t, false, nil, func(c *server.Config) { c.DisableShell = true })
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.Shell(); err == nil {
		t.Fatal("shell should be refused when disabled")
	}
}

func TestDuplicatePTYReq(t *testing.T) {
	requirePTY(t)
	s := startServer(t, false, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("first pty: %v", err)
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("second pty-req should be rejected")
	}
}

func TestSubsystemAfterPTYReq(t *testing.T) {
	requirePTY(t)
	s := startServer(t, true, nil)
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty: %v", err)
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp after pty-req: %v", err)
	}
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

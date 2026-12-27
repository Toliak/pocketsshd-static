//go:build e2e

package e2e_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const e2eEnv = "POCKETSSHD_E2E"

type runningServer struct {
	logPath string
}

func requireE2E(t *testing.T) {
	t.Helper()
	if os.Getenv(e2eEnv) != "1" {
		t.Skipf("set %s=1 to run e2e tests (make e2e)", e2eEnv)
	}
}

func binaryPath(t *testing.T) string {
	t.Helper()
	path := os.Getenv("POCKETSSHD_BIN")
	if path == "" {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatalf("getwd: %v", err)
		}
		path = filepath.Join(filepath.Dir(wd), "bin", "pocketsshd")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("binary %q unavailable (run make build): %v", path, err)
	}
	return path
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return addr
}

func newClientSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("client signer: %v", err)
	}
	return signer
}

func clientKey(t *testing.T, dir string) (ssh.Signer, string) {
	t.Helper()
	signer := newClientSigner(t)
	path := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o600); err != nil {
		t.Fatalf("authorized_keys: %v", err)
	}
	return signer, path
}

func startServe(t *testing.T, args ...string) *runningServer {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	cmd := exec.Command(binaryPath(t), append([]string{"serve"}, args...)...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start serve: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		_ = logFile.Close()
	})
	return &runningServer{logPath: logPath}
}

func (s *runningServer) log(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(s.logPath)
	if err != nil {
		t.Fatalf("read server log: %v", err)
	}
	return string(b)
}

func dialSSH(t *testing.T, addr string, signer ssh.Signer) *ssh.Client {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: "tester",
			Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				if got := key.Type(); got != ssh.KeyAlgoED25519 {
					return fmt.Errorf("host key type = %q, want %q", got, ssh.KeyAlgoED25519)
				}
				return nil
			},
			Timeout: time.Second,
		})
		if err == nil {
			t.Cleanup(func() { _ = client.Close() })
			return client
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("dial %s: %v", addr, lastErr)
	return nil
}

func TestServeEphemeralHostKey(t *testing.T) {
	requireE2E(t)
	dir := t.TempDir()
	signer, authPath := clientKey(t, dir)
	addr := freeAddr(t)
	srv := startServe(t, "--listen", addr, "--authorized-keys-file", authPath, "--home", dir)

	client := dialSSH(t, addr, signer)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	out, err := sess.CombinedOutput("printf hello")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := string(out); got != "hello" {
		t.Fatalf("output = %q, want %q", got, "hello")
	}

	log := srv.log(t)
	if !strings.Contains(log, "no --host-key configured") {
		t.Fatalf("missing ephemeral host key warning in log:\n%s", log)
	}
	if !strings.Contains(log, "SHA256:") {
		t.Fatalf("missing fingerprint in log:\n%s", log)
	}
}

func TestKeygenAndServePersistentHostKey(t *testing.T) {
	requireE2E(t)
	bin := binaryPath(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host_ed25519")
	out, err := exec.Command(bin, "keygen", "--out", keyPath).CombinedOutput()
	if err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	if fp := strings.TrimSpace(string(out)); !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fingerprint = %q, want SHA256 prefix", fp)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat host key: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("host key mode = %o, want 600", got)
	}

	signer, authPath := clientKey(t, dir)
	addr := freeAddr(t)
	srv := startServe(t, "--listen", addr, "--host-key", keyPath, "--authorized-keys-file", authPath, "--home", dir)
	client := dialSSH(t, addr, signer)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	out, err = sess.CombinedOutput("printf hello")
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := string(out); got != "hello" {
		t.Fatalf("output = %q, want %q", got, "hello")
	}
	if log := srv.log(t); strings.Contains(log, "ephemeral") {
		t.Fatalf("persistent key was not used:\n%s", log)
	}
}

func TestServeMissingHostKeyFails(t *testing.T) {
	requireE2E(t)
	dir := t.TempDir()
	_, authPath := clientKey(t, dir)
	cmd := exec.Command(
		binaryPath(t),
		"serve",
		"--listen", "127.0.0.1:0",
		"--host-key", filepath.Join(dir, "missing_host_key"),
		"--authorized-keys-file", authPath,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("serve succeeded with missing host key:\n%s", out)
	}
	if !strings.Contains(string(out), "read key") {
		t.Fatalf("output = %q, want read key error", out)
	}
}

func TestServeInlineAuthorizedKeys(t *testing.T) {
	requireE2E(t)
	dir := t.TempDir()
	inlineSigner := newClientSigner(t)
	secondSigner := newClientSigner(t)
	unauthorized := newClientSigner(t)
	fileSigner, authPath := clientKey(t, dir)
	addr := freeAddr(t)
	startServe(t,
		"--listen", addr,
		"--authorized-keys-file", authPath,
		"--authorized-key", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(inlineSigner.PublicKey()))),
		"--authorized-key", "no-pty "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(secondSigner.PublicKey()))),
		"--home", dir,
	)

	for name, signer := range map[string]ssh.Signer{
		"file":   fileSigner,
		"inline": inlineSigner,
		"second": secondSigner,
	} {
		t.Run(name, func(t *testing.T) {
			client := dialSSH(t, addr, signer)
			sess, err := client.NewSession()
			if err != nil {
				t.Fatalf("session: %v", err)
			}
			defer sess.Close()
			out, err := sess.CombinedOutput("printf hello")
			if err != nil {
				t.Fatalf("exec: %v", err)
			}
			if got := string(out); got != "hello" {
				t.Fatalf("output = %q, want %q", got, "hello")
			}
		})
	}

	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(unauthorized)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err == nil {
		_ = client.Close()
		t.Fatal("unauthorized key should be rejected")
	}
}

func TestServeRequiresAuthorizedKeySource(t *testing.T) {
	requireE2E(t)
	dir := t.TempDir()
	cmd := exec.Command(
		binaryPath(t),
		"serve",
		"--listen", "127.0.0.1:0",
		"--home", dir,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("serve succeeded without authorized keys:\n%s", out)
	}
	if !strings.Contains(string(out), "--authorized-key") {
		t.Fatalf("output = %q, want authorized key error", out)
	}
}

func TestCompletionZsh(t *testing.T) {
	requireE2E(t)
	bin := binaryPath(t)

	out, err := exec.Command(bin, "completion", "zsh").CombinedOutput()
	if err != nil {
		t.Fatalf("completion zsh: %v\n%s", err, out)
	}
	script := string(out)
	if !strings.HasPrefix(script, "#compdef pocketsshd\n") {
		t.Fatalf("completion output starts with %q, want #compdef pocketsshd", script[:min(len(script), 40)])
	}
	for _, want := range []string{"serve", "keygen", "version", "completion", "--authorized-key", "--allow", "--json"} {
		if !strings.Contains(script, want) {
			t.Fatalf("completion output is missing %q", want)
		}
	}

	for _, args := range [][]string{
		{"completion"},
		{"completion", "fish"},
		{"completion", "zsh", "extra"},
	} {
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err == nil {
			t.Fatalf("%v succeeded:\n%s", args, out)
		}
		if !strings.Contains(string(out), "completion:") {
			t.Fatalf("%v output = %q, want completion error", args, out)
		}
	}
}

func TestOpenSSHClientExec(t *testing.T) {
	requireE2E(t)
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh client is not available")
	}
	keygenPath, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not available")
	}

	bin := binaryPath(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host_ed25519")
	if out, err := exec.Command(bin, "keygen", "--out", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}

	clientKeyPath := filepath.Join(dir, "client_ed25519")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, keygenPath, "-q", "-t", "ed25519", "-N", "", "-f", clientKeyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(clientKeyPath + ".pub")
	if err != nil {
		t.Fatalf("read client public key: %v", err)
	}
	authPath := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authPath, pub, 0o600); err != nil {
		t.Fatalf("authorized_keys: %v", err)
	}

	addr := freeAddr(t)
	startServe(t, "--listen", addr, "--host-key", keyPath, "--authorized-keys-file", authPath, "--home", dir)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		ctx,
		sshPath,
		"-p", port,
		"-i", clientKeyPath,
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=5",
		"tester@"+host,
		"printf", "hello",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "hello" {
		t.Fatalf("output = %q, want %q", got, "hello")
	}
}

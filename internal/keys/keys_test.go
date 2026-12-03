package keys_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/toliak/pocketsshd-static/internal/keys"
)

func TestGenerateSignerIsEphemeralEd25519(t *testing.T) {
	signer, err := keys.GenerateSigner()
	if err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	if got := signer.PublicKey().Type(); got != ssh.KeyAlgoED25519 {
		t.Fatalf("key type = %q, want %q", got, ssh.KeyAlgoED25519)
	}
	if fp := ssh.FingerprintSHA256(signer.PublicKey()); !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fingerprint = %q, want SHA256 prefix", fp)
	}
}

func TestGenerateWritesReadableKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host_key")
	fp, err := keys.Generate(path)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %o, want 600", got)
	}
	signer, err := keys.LoadSigner(path)
	if err != nil {
		t.Fatalf("load signer: %v", err)
	}
	if got := ssh.FingerprintSHA256(signer.PublicKey()); got != fp {
		t.Fatalf("fingerprint = %q, want %q", got, fp)
	}
}

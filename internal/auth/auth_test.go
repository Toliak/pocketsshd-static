package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return s
}

func TestParseAuthorizedKeys(t *testing.T) {
	key := newSigner(t).PublicKey()
	fp := ssh.FingerprintSHA256(key)
	line := ssh.MarshalAuthorizedKey(key)

	for _, data := range [][]byte{
		line,
		append([]byte("no-pty,command=\"/bin/true\" "), line...),
		append([]byte("# comment\n\n"), line...),
	} {
		allowed, err := ParseAuthorizedKeys(data)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !allowed[fp] {
			t.Errorf("fingerprint %s missing", fp)
		}
	}
}

func TestParseAuthorizedKeysEmpty(t *testing.T) {
	if _, err := ParseAuthorizedKeys([]byte("# only a comment\n\n")); err == nil {
		t.Fatal("expected error for empty key set")
	}
	if _, err := ParseAuthorizedKeys([]byte("not a key\n")); err == nil {
		t.Fatal("expected error for malformed line")
	}
}

func TestLoadAuthorizedKeys(t *testing.T) {
	fileKey := newSigner(t).PublicKey()
	inlineKey := newSigner(t).PublicKey()
	inlineKeyWithOptions := newSigner(t).PublicKey()
	unauthorized := newSigner(t).PublicKey()

	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(fileKey), 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}

	allowed, err := LoadAuthorizedKeys(path, []string{
		string(ssh.MarshalAuthorizedKey(fileKey)),
		string(ssh.MarshalAuthorizedKey(inlineKey)),
		"no-pty,command=\"/bin/true\" " + string(ssh.MarshalAuthorizedKey(inlineKeyWithOptions)),
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, key := range []ssh.PublicKey{fileKey, inlineKey, inlineKeyWithOptions} {
		if !allowed[ssh.FingerprintSHA256(key)] {
			t.Errorf("fingerprint %s missing", ssh.FingerprintSHA256(key))
		}
	}
	if allowed[ssh.FingerprintSHA256(unauthorized)] {
		t.Error("unauthorized fingerprint present")
	}
}

func TestLoadAuthorizedKeysInlineOnly(t *testing.T) {
	key := newSigner(t).PublicKey()
	allowed, err := LoadAuthorizedKeys("", []string{string(ssh.MarshalAuthorizedKey(key))})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !allowed[ssh.FingerprintSHA256(key)] {
		t.Errorf("fingerprint %s missing", ssh.FingerprintSHA256(key))
	}
}

func TestLoadAuthorizedKeysErrors(t *testing.T) {
	if _, err := LoadAuthorizedKeys("", nil); err == nil {
		t.Fatal("expected error when no key sources are configured")
	}
	if _, err := LoadAuthorizedKeys("", []string{"not a key"}); err == nil {
		t.Fatal("expected error for invalid inline key")
	}
	if _, err := LoadAuthorizedKeys(filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestPublicKeyCallback(t *testing.T) {
	host := newSigner(t)
	good := newSigner(t).PublicKey()
	bad := newSigner(t).PublicKey()

	cfg := ServerConfig(host, map[string]bool{ssh.FingerprintSHA256(good): true})
	if _, err := cfg.PublicKeyCallback(nil, good); err != nil {
		t.Fatalf("authorized key rejected: %v", err)
	}
	if _, err := cfg.PublicKeyCallback(nil, bad); err == nil {
		t.Fatal("unauthorized key accepted")
	}
}

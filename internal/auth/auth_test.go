package auth

import (
	"crypto/ed25519"
	"crypto/rand"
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

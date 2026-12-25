package auth

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// AuthorizedKeys loads an OpenSSH authorized_keys file and returns the set of
// SHA256 fingerprints it permits. Options in front of a key are ignored.
func AuthorizedKeys(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read authorized_keys: %w", err)
	}
	return ParseAuthorizedKeys(data)
}

// LoadAuthorizedKeys combines keys from an optional authorized_keys file and
// inline authorized_keys strings into one fingerprint set.
func LoadAuthorizedKeys(file string, inline []string) (map[string]bool, error) {
	allowed := make(map[string]bool)
	if file != "" {
		keys, err := AuthorizedKeys(file)
		if err != nil {
			return nil, err
		}
		for fp := range keys {
			allowed[fp] = true
		}
	}
	for i, s := range inline {
		keys, err := ParseAuthorizedKeys([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("authorized-key %d: %w", i+1, err)
		}
		for fp := range keys {
			allowed[fp] = true
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("no authorized keys configured")
	}
	return allowed, nil
}

// ParseAuthorizedKeys parses authorized_keys content into a fingerprint set.
func ParseAuthorizedKeys(data []byte) (map[string]bool, error) {
	allowed := make(map[string]bool)
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("authorized_keys line %d: %w", i+1, err)
		}
		allowed[ssh.FingerprintSHA256(key)] = true
	}
	if len(allowed) == 0 {
		return nil, errors.New("authorized_keys: no keys found")
	}
	return allowed, nil
}

// ServerConfig returns a config that accepts only public keys whose SHA256
// fingerprint is in allowed. Password and keyboard-interactive auth are never
// configured, so the SSH library refuses them.
func ServerConfig(hostKey ssh.Signer, allowed map[string]bool) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-pocketsshd",
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			fp := ssh.FingerprintSHA256(key)
			if !allowed[fp] {
				return nil, fmt.Errorf("unauthorized key %s", fp)
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostKey)
	return cfg
}

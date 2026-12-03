// Package policy decides which destinations a node may dial (ssh -L) or bind
// (ssh -R). It is the only thing that keeps pocketsshd from acting as a proxy
// into anything beyond the local services it is configured to expose.
package policy

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const anyHost = "0.0.0.0"

type rule struct {
	host string
	port string // "*" or a decimal port
}

// Policy is an immutable set of host:port rules.
type Policy struct {
	rules []rule
}

// Default allows any destination host:port.
func Default() *Policy {
	return &Policy{rules: []rule{
		{host: anyHost, port: "*"},
	}}
}

// Parse builds a policy from "host:port" specs, where port may be "*".
// An empty spec list yields Default.
func Parse(specs []string) (*Policy, error) {
	if len(specs) == 0 {
		return Default(), nil
	}
	p := &Policy{}
	for _, spec := range specs {
		host, port, err := net.SplitHostPort(spec)
		if err != nil {
			return nil, fmt.Errorf("allow %q: %w", spec, err)
		}
		if host == "" {
			return nil, fmt.Errorf("allow %q: empty host", spec)
		}
		if port != "*" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("allow %q: invalid port", spec)
			}
			port = strconv.Itoa(n)
		}
		p.rules = append(p.rules, rule{host: strings.ToLower(host), port: port})
	}
	return p, nil
}

// Allow reports whether host:port may be dialed and returns the normalized
// address to connect to.
func (p *Policy) Allow(host string, port uint32) (string, error) {
	host = strings.Trim(host, "[]")
	if !p.match(host, port) {
		return "", fmt.Errorf("destination %s:%d is not allowed", host, port)
	}
	return net.JoinHostPort(normalizeDialHost(host), strconv.FormatUint(uint64(port), 10)), nil
}

// AllowBind reports whether host:port may be bound for a remote forward. Port
// 0 means "any free port" and only requires the host to match.
func (p *Policy) AllowBind(host string, port uint32) error {
	host = strings.Trim(host, "[]")
	if port == 0 {
		if !p.matchHost(host) {
			return fmt.Errorf("bind %s is not allowed", host)
		}
		return nil
	}
	if !p.match(host, port) {
		return fmt.Errorf("bind %s:%d is not allowed", host, port)
	}
	return nil
}

func (p *Policy) match(host string, port uint32) bool {
	want := strconv.FormatUint(uint64(port), 10)
	for _, r := range p.rules {
		if !r.matchHost(host) {
			continue
		}
		if r.port == "*" || r.port == want {
			return true
		}
	}
	return false
}

func (p *Policy) matchHost(host string) bool {
	for _, r := range p.rules {
		if r.matchHost(host) {
			return true
		}
	}
	return false
}

func (r rule) matchHost(host string) bool {
	if r.host == anyHost {
		return true
	}
	return sameHost(r.host, host)
}

// sameHost treats localhost/127.0.0.1/::1 as one name, but keeps other 127/8
// addresses (for example 127.10.3.1) distinct so per-node aliases stay
// separate.
func sameHost(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	na, nb := loopbackName(a), loopbackName(b)
	return na != "" && na == nb
}

func loopbackName(h string) string {
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1":
		return "loopback"
	}
	return ""
}

func normalizeDialHost(h string) string {
	if strings.EqualFold(h, "localhost") {
		return "127.0.0.1"
	}
	return h
}

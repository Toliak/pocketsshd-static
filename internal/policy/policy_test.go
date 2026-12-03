package policy

import "testing"

func TestDefaultAllowsAnyDestination(t *testing.T) {
	p, err := Parse(nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, host := range []string{"127.0.0.1", "localhost", "::1", "127.10.3.1", "10.0.0.1", "example.com"} {
		if _, err := p.Allow(host, 8080); err != nil {
			t.Errorf("Allow(%q): %v", host, err)
		}
	}
}

func TestWildcardRule(t *testing.T) {
	p, err := Parse([]string{"0.0.0.0:*"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, host := range []string{"127.0.0.1", "10.9.9.9", "example.com"} {
		if _, err := p.Allow(host, 8080); err != nil {
			t.Errorf("Allow(%q): %v", host, err)
		}
	}
	if err := p.AllowBind("10.9.9.9", 8080); err != nil {
		t.Errorf("AllowBind: %v", err)
	}
}

func TestExplicitRules(t *testing.T) {
	p, err := Parse([]string{"127.10.3.1:8080", "[::1]:*"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := p.Allow("127.10.3.1", 8080); err != nil {
		t.Errorf("expected allow: %v", err)
	}
	if _, err := p.Allow("127.10.3.1", 8081); err == nil {
		t.Error("port mismatch should be denied")
	}
	if _, err := p.Allow("10.9.9.9", 8080); err == nil {
		t.Error("unlisted host should be denied")
	}
	if _, err := p.Allow("::1", 65000); err != nil {
		t.Errorf("wildcard port should allow: %v", err)
	}
}

func TestAllowBind(t *testing.T) {
	p, err := Parse([]string{"127.10.3.1:8080"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := p.AllowBind("127.10.3.1", 8080); err != nil {
		t.Errorf("exact bind: %v", err)
	}
	if err := p.AllowBind("127.10.3.1", 0); err != nil {
		t.Errorf("ephemeral bind on allowed host: %v", err)
	}
	if err := p.AllowBind("127.10.3.1", 8081); err == nil {
		t.Error("unlisted port should be denied")
	}
	if err := p.AllowBind("127.0.0.9", 0); err == nil {
		t.Error("unlisted host should be denied")
	}
}

func TestParseInvalid(t *testing.T) {
	for _, spec := range []string{"127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", ":8080"} {
		if _, err := Parse([]string{spec}); err == nil {
			t.Errorf("Parse(%q) should fail", spec)
		}
	}
}

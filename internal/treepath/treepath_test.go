package treepath

import (
	"strings"
	"testing"
)

func TestValue(t *testing.T) {
	for in, want := range map[string]string{"true": "true", " false ": "false", "3600": "3600", "0": "0", "-5": "-5", `"off"`: `"off"`} {
		got, err := Value([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("Value(%s) = %s, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "null", "1.5", "1e3", "-0", "01", `"Off"`, `"o ff"`, `"o\\u0066f"`, `["off"]`, `{}`, `"off`, "1234567890123456789", `"` + strings.Repeat("a", 33) + `"`} {
		if _, err := Value([]byte(in)); err == nil {
			t.Errorf("Value(%s) accepted", in)
		}
	}
}

func TestParseRefusesTricks(t *testing.T) {
	bad := []string{"", "/", "fleet/", "/fleet", "fleet//hosts", "fleet/./hosts", "fleet/../audit", "..", ".", "fleet/hosts/..",
		"fleet/hosts/%2e%2e", "fleet/hosts/a%2Fb", "fleet\\hosts", "fleet/hosts/web 01", "fleet/hosts/web-01 ", " fleet", "FLEET", "secrets",
		"fleet/hosts/wéb-01", "fleet/hosts/.hidden", "fleet/hosts/-x", "fleet/hosts/_x", "fleet/a/b/c/d/e/f/g/h/i/j", "fleet\x00", "fleet/hosts\n",
		"fleet/hosts/web-01​", "fleet/hosts/a/b/c/d/e/f/g/h/i"}
	for _, s := range bad {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) accepted", s)
		}
	}
	good := []string{"fleet", "fleet/hosts/web-01", "catalogue/client-a/policy/default_seconds", "approvals/tree/01ARZ3NDEKTSV4RRFFQ69G5FAV", "catalogue/acme/rules/web/api/scopes/cf.read/auto", "audit", "seal/buckets/close-all"}
	for _, s := range good {
		p, err := Parse(s)
		if err != nil || p.String() != s {
			t.Errorf("Parse(%q) = %v, %v", s, p, err)
		}
	}
}

func TestCoversWholeSegments(t *testing.T) {
	g, _ := Parse("fleet/hosts/web-0")
	for s, want := range map[string]bool{"fleet/hosts/web-0": true, "fleet/hosts/web-0/version": true, "fleet/hosts/web-01": false, "fleet/hosts": false, "fleet/hosts/web": false, "hosts/web-0": false} {
		q, err := Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if g.Covers(q) != want {
			t.Errorf("fleet/hosts/web-0 covers %s: got %v", s, !want)
		}
	}
	if (Path{}).Covers(g) {
		t.Error("an empty path covers nothing")
	}
}

func TestMatch(t *testing.T) {
	p, _ := Parse("catalogue/acme/policy/default_seconds")
	if !p.Match("catalogue/*/policy/default_seconds") || p.Match("catalogue/*/policy") || p.Match("catalogue/*/policy/*/x") || p.Match("fleet/*/policy/default_seconds") {
		t.Error("Match")
	}
}

func TestOldValue(t *testing.T) {
	for in, want := range map[string]string{"null": "null", " null ": "null", "true": "true", "12": "12", `"off"`: `"off"`} {
		if got, err := OldValue([]byte(in)); err != nil || string(got) != want {
			t.Errorf("OldValue(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"nil", "NULL", `"null x"`, "[]", "{}"} {
		if _, err := OldValue([]byte(in)); err == nil {
			t.Errorf("OldValue(%q) accepted", in)
		}
	}
	// A new value is never null.
	if _, err := Value([]byte("null")); err == nil {
		t.Error("Value accepts null")
	}
}

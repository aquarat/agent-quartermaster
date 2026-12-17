package cfscope

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The owner's answers on #25 (comment 441): every guard rail can be passed for one exact call
// on a card of its own, unless the configuration says not; cf.admin runs without them unless
// the configuration keeps them; the guard-bypassing shapes are cf.admin's; calls that create
// or return a credential stay exact-call only, those never listed before included.

func TestGuardTable(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range Guards {
		if seen[g.Name] || g.Protects == "" || strings.HasSuffix(g.Protects, ".") {
			t.Errorf("guard %+v", g)
		}
		seen[g.Name] = true
	}
	for _, n := range []string{"ruleset-protected-hostname", "redacted-write", "ruleset-create-kind", "ruleset-create-first", "access-protected-hostname", "protected-hostname"} {
		if g, ok := Guard(n); !ok || !g.Never {
			t.Errorf("%s: %+v", n, g)
		}
	}
	cfg := matchCfg()
	cfg.GuardsNotRequestable = []string{"bogus"}
	if _, err := NewCatalogue(cfg); err == nil {
		t.Fatal("unknown guard accepted")
	}
}

func TestCallOverride(t *testing.T) {
	c := mustCat(t, matchCfg())
	rs := "/zones/" + tZone + "/rulesets/phases/http_request_transform/entrypoint"
	r, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{"method": "PUT", "path": rs, "override": "ruleset-protected-hostname+Ruleset-Keep-Rules+ruleset-keep-rules"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.ScopeParams != "method=PUT;override=ruleset-keep-rules+ruleset-protected-hostname;path="+rs {
		t.Fatalf("scope_params %q", r.ScopeParams)
	}
	if ov := CallOverrides(r); len(ov) != 2 || !ov["ruleset-protected-hostname"] || !ov["ruleset-keep-rules"] {
		t.Fatalf("overrides %v", ov)
	}
	notes := strings.Join(r.Notes, " ")
	if !strings.Contains(notes, "GUARD RAIL PASSED for this call: ruleset-protected-hostname. It protects: zone rules never newly match") || !strings.Contains(notes, "at most 15 minutes") {
		t.Fatalf("notes %q", notes)
	}
	if _, err := c.Reparse(api.CFScopeCall, r.ScopeParams, api.CFModeProxy); err != nil {
		t.Fatal(err)
	}
	if len(CallOverrides(grant(t, c, api.CFScopeAdmin, nil))) != 0 {
		t.Fatal("cf.admin has call overrides")
	}
	for _, bad := range []map[string]string{
		{"method": "PUT", "path": rs, "override": "no-such-guard"},
		{"method": "GET", "path": rs, "override": "ruleset-keep-rules"}, // a read passes no guard
		{"method": "PUT", "path": rs, "override": ""},
	} {
		if _, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: bad}); err == nil && bad["override"] != "" {
			t.Errorf("%v accepted", bad)
		}
	}
	// The hint: the guard (with those a grant already passes) for this call.
	cl := call("PUT", rs)
	if h := c.OverrideHint(cl, "ruleset-keep-rules", map[string]bool{"dns-protected": true}); h != "cf.call method=PUT;override=dns-protected+ruleset-keep-rules;path="+rs {
		t.Fatalf("hint %q", h)
	}
	// The operator can make guards non-requestable, one by one or all.
	for _, list := range [][]string{{"ruleset-protected-hostname"}, {AllGuards}} {
		cfg := matchCfg()
		cfg.GuardsNotRequestable = list
		c2 := mustCat(t, cfg)
		if c2.GuardRequestable("ruleset-protected-hostname") {
			t.Fatalf("%v: still requestable", list)
		}
		if _, err := c2.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{"method": "PUT", "path": rs, "override": "ruleset-protected-hostname"}}); err == nil || !strings.Contains(err.Error(), "non-requestable") {
			t.Fatalf("%v: %v", list, err)
		}
		if h := c2.OverrideHint(cl, "ruleset-protected-hostname", nil); h != "" {
			t.Fatalf("%v: hint %q", list, h)
		}
		if got := c2.GuardRequestable("ruleset-keep-rules"); got != (list[0] != AllGuards) {
			t.Fatalf("%v: keep-rules requestable %v", list, got)
		}
	}
}

func TestAdminGuardRailsSetting(t *testing.T) {
	if mustCat(t, matchCfg()).AdminGuardRails() {
		t.Fatal("guard rails kept for cf.admin by default")
	}
	cfg := matchCfg()
	cfg.AdminGuardRails = true
	if !mustCat(t, cfg).AdminGuardRails() {
		t.Fatal("admin_guard_rails ignored")
	}
}

// Credentials never on the former list are exact-call only now, cf.admin's too, and none is a
// route of a named scope (which would lose it).
func TestNewCredentialsExactCallOnly(t *testing.T) {
	c := mustCat(t, matchCfg())
	admin := grant(t, c, api.CFScopeAdmin, nil)
	if len(builtinCredentials) < 10 {
		t.Fatalf("%d", len(builtinCredentials))
	}
	for _, e := range builtinCredentials {
		cl := sample(e.denyEntry)
		x, ok := c.ExactCallOnly(cl)
		if !ok || x.Kind != ExactCredential || !strings.Contains(x.Note(), "Ending the grant does not revoke it") {
			t.Errorf("%s %s: %+v", cl.Method, cl.Path, x)
		}
		if _, ok := c.Match(admin, cl); ok {
			t.Errorf("cf.admin made %s %s", cl.Method, cl.Path)
		}
		if h := c.NeedsScope(cl); h != "cf.call method="+cl.Method+";path="+cl.Path {
			t.Errorf("%s %s: hint %q", cl.Method, cl.Path, h)
		}
	}
	for _, p := range []string{"/accounts/" + tAcct + "/stream/keys", "/accounts/" + tAcct + "/images/v1/keys/k1"} {
		if _, ok := c.ExactCallOnly(call("PUT", p)); !ok {
			t.Errorf("%s not exact-call only", p)
		}
	}
}

// No route of a named scope is on the new credential list: a named scope would lose it. Both
// directions: every spelling of every route (each literal alternative, "a|b"), and every call
// an entry covers (each method, the path and below) looked up among all named routes.
func TestNewCredentialsNotInNamedScopes(t *testing.T) {
	c := mustCat(t, matchCfg())
	fill := map[string]string{"acct": tAcct, "zone": tZone, "tunnel": tTunnel, "db": tDB, "dbname": "app-db", "phase": "http_ratelimit"}
	var spell func(segs []tseg, acc []string, out *[]string)
	spell = func(segs []tseg, acc []string, out *[]string) {
		if len(segs) == 0 {
			*out = append(*out, "/"+strings.Join(acc, "/"))
			return
		}
		s := segs[0]
		switch {
		case s.lits != nil:
			for _, l := range s.lits {
				spell(segs[1:], append(acc[:len(acc):len(acc)], l), out)
			}
		case s.rest:
			spell(segs[1:], append(acc[:len(acc):len(acc)], "k"), out)
		default:
			v := fill[s.ph]
			if v == "" {
				v = "abc"
			}
			spell(segs[1:], append(acc[:len(acc):len(acc)], v), out)
		}
	}
	n := 0
	for scope, rs := range scopeRoutes {
		for _, rd := range rs {
			var paths []string
			spell(rd.segs, nil, &paths)
			for _, p := range paths {
				for _, m := range rd.methods {
					n++
					cl := call(m, p)
					for _, e := range builtinCredentials {
						if e.matches(cl.Method, decodedLower(cl.Segments)) {
							t.Errorf("%s route %s %s (%s) is on the new credential list (%s)", scope, m, rd.tmpl, p, e.text())
						}
					}
				}
			}
		}
	}
	if n < 200 {
		t.Fatalf("only %d route spellings checked", n)
	}
	for _, e := range builtinCredentials {
		base := sample(e.denyEntry)
		if strings.HasPrefix(base.Path, "/zones/x1") {
			base = call(base.Method, "/zones/"+tZone+strings.TrimPrefix(base.Path, "/zones/x1"))
		}
		for _, m := range CallMethods {
			for _, suffix := range []string{"", "/k1", "/k1/k2"} {
				cl := call(m, base.Path+suffix)
				if !e.matches(cl.Method, decodedLower(cl.Segments)) {
					continue
				}
				if rd, _, ok := c.annotate(cl); ok {
					t.Errorf("%s %s (entry %s) is a named scope's route %s", m, cl.Path, e.text(), rd.tmpl)
				}
			}
		}
	}
}

// exact_call_only_shapes keeps the guard-bypassing shapes for a card of their own.
func TestExactCallOnlyShapesSetting(t *testing.T) {
	batch := call("POST", "/zones/"+tZone+"/dns_records/batch")
	c := mustCat(t, matchCfg())
	if _, ok := c.ExactCallOnly(batch); ok {
		t.Fatal("a shape is exact-call only by default")
	}
	if _, ok := c.Match(grant(t, c, api.CFScopeAdmin, nil), batch); !ok {
		t.Fatal("cf.admin cannot make a DNS batch")
	}
	// GraphQL stays: the item's account boundary, not a guard rail.
	if x, ok := c.ExactCallOnly(call("POST", "/graphql")); !ok || x.Kind != ExactBoundary {
		t.Fatalf("graphql %+v", x)
	}
	cfg := matchCfg()
	cfg.ExactCallOnlyShapes = true
	c = mustCat(t, cfg)
	if x, ok := c.ExactCallOnly(batch); !ok || x.Kind != ExactUnguarded {
		t.Fatalf("%+v", x)
	}
	if _, ok := c.Match(grant(t, c, api.CFScopeAdmin, nil), batch); ok {
		t.Fatal("cf.admin made a DNS batch with exact_call_only_shapes")
	}
}

package cfscope

import (
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// The account reads an OpenTofu snapshot of the account root makes (Forgejo #27): GET only,
// configuration under cf.read, personal data and webhook URLs under cf.read.private; each
// refused under the other scope, and the hint names the scope that has it.
func TestReadAccountRoutes(t *testing.T) {
	c := mustCat(t, matchCfg())
	rd := grant(t, c, api.CFScopeRead, nil)
	priv := grant(t, c, api.CFScopeReadPrivate, nil)
	const (
		hexID   = "2c0fc9fa937b11eaa1b71c4d701ab86e"
		uuid    = "0da2b59e-f118-439d-8097-bdfb215203c9"
		sitekey = "0x4AAF00AAAABn0R22HWm-YUc"
	)
	a := "/accounts/" + tAcct
	cases := []struct {
		path   string
		scope  string
		redact []string
	}{
		{"/rulesets", api.CFScopeRead, nil},
		{"/rulesets/" + hexID, api.CFScopeRead, nil},
		{"/rulesets/phases/http_request_firewall_custom/entrypoint", api.CFScopeRead, nil},
		{"/rulesets/phases/http_request_firewall_managed/entrypoint", api.CFScopeRead, nil}, // any phase, read-only
		{"/rules/lists", api.CFScopeRead, nil},
		{"/rules/lists/" + hexID, api.CFScopeRead, nil},
		{"/rules/lists/" + hexID + "/items", api.CFScopeRead, nil},
		{"/rules/lists/" + hexID + "/items/" + hexID, api.CFScopeRead, nil},
		{"/workers/scripts/hello/schedules", api.CFScopeRead, nil},
		{"/workers/services/hello", api.CFScopeRead, nil},
		{"/workers/domains/" + hexID, api.CFScopeRead, nil},
		{"/pages/projects/site/domains/www.example.com", api.CFScopeRead, nil},
		{"/challenges/widgets", api.CFScopeRead, []string{RedactTurnstile}},
		{"/challenges/widgets/" + sitekey, api.CFScopeRead, []string{RedactTurnstile}},
		{"/members", api.CFScopeReadPrivate, nil},
		{"/members/" + hexID, api.CFScopeReadPrivate, nil},
		{"/alerting/v3/policies", api.CFScopeReadPrivate, nil},
		{"/alerting/v3/policies/" + uuid, api.CFScopeReadPrivate, nil},
		{"/alerting/v3/destinations/webhooks", api.CFScopeReadPrivate, nil},
		{"/alerting/v3/destinations/webhooks/" + uuid, api.CFScopeReadPrivate, nil},
	}
	for _, tc := range cases {
		p := a + tc.path
		g, other := rd, priv
		if tc.scope == api.CFScopeReadPrivate {
			g, other = priv, rd
		}
		m, ok := c.Match(g, call("GET", p))
		if !ok || m.Scope != tc.scope || m.Write || !slices.Equal(m.Redact, tc.redact) {
			t.Errorf("GET %s: %+v %v", tc.path, m, ok)
		}
		if m, ok := c.Match(other, call("GET", p)); ok {
			t.Errorf("GET %s under %s: %+v", tc.path, other.Scope.Name, m)
		}
		if h := c.NeedsScope(call("GET", p)); h != tc.scope {
			t.Errorf("GET %s: hint %q, want %s", tc.path, h, tc.scope)
		}
		// Another account's: never (the item's boundary).
		if _, ok := c.Match(g, call("GET", "/accounts/"+strings.Repeat("e", 32)+tc.path)); ok {
			t.Errorf("GET %s: another account", tc.path)
		}
		// Writes: never under either read scope.
		for _, meth := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			for _, gr := range []*Resolved{rd, priv} {
				if m, ok := c.Match(gr, call(meth, p)); ok {
					t.Errorf("%s %s matched under %s: %+v", meth, tc.path, gr.Scope.Name, m)
				}
			}
		}
	}
	// What stays out: a Worker's source, a widget's secret rotation, list bulk operations,
	// ruleset versions, anything below a single object.
	for _, p := range []string{
		"/workers/scripts/hello",
		"/workers/scripts/hello/content",
		"/workers/scripts/hello/content/v2",
		"/workers/scripts/hello/subdomain",
		"/challenges/widgets/" + sitekey + "/rotate_secret",
		"/rules/lists/bulk_operations/" + hexID,
		"/rulesets/" + hexID + "/versions",
		"/members/" + hexID + "/x",
		"/alerting/v3/policies/" + uuid + "/test",
		"/alerting/v3/destinations/pagerduty",
		"/rules/lists/a.b",
	} {
		for _, gr := range []*Resolved{rd, priv} {
			if m, ok := c.Match(gr, call("GET", a+p)); ok {
				t.Errorf("GET %s matched under %s: %+v", p, gr.Scope.Name, m)
			}
		}
	}
}

// Pages under the read scopes. cf.read, approved without a tap, lists the projects reduced to
// what names them (Cloudflare's list answers whole projects) and reads their custom domains.
// The single project, its deployments and its build logs carry environment variables, bindings,
// build configuration and build output: cf.read.private's.
func TestReadPagesRoutes(t *testing.T) {
	c := mustCat(t, matchCfg())
	rd := grant(t, c, api.CFScopeRead, nil)
	priv := grant(t, c, api.CFScopeReadPrivate, nil)
	pp := "/accounts/" + tAcct + "/pages/projects"
	if m, ok := c.Match(rd, call("GET", pp)); !ok || m.Scope != api.CFScopeRead || !slices.Equal(m.Redact, []string{RedactPagesProjects}) {
		t.Errorf("list under cf.read: %+v %v", m, ok)
	}
	if h := c.NeedsScope(call("GET", pp)); h != api.CFScopeRead {
		t.Errorf("list: hint %q", h)
	}
	// cf.admin (an owner tap) gets the list as Cloudflare answers it.
	if m, ok := c.Match(grant(t, c, api.CFScopeAdmin, nil), call("GET", pp)); !ok || m.Redact != nil {
		t.Errorf("list under cf.admin: %+v %v", m, ok)
	}
	for _, p := range []string{"/site/domains", "/site/domains/www.example.com"} {
		if _, ok := c.Match(rd, call("GET", pp+p)); !ok {
			t.Errorf("GET %s under cf.read", p)
		}
	}
	for _, p := range []string{"/site", "/site/deployments", "/site/deployments/abc", "/site/deployments/abc/history/logs"} {
		if m, ok := c.Match(rd, call("GET", pp+p)); ok {
			t.Errorf("GET %s under cf.read: %+v", p, m)
		}
		if m, ok := c.Match(priv, call("GET", pp+p)); !ok || m.Scope != api.CFScopeReadPrivate || m.Write {
			t.Errorf("GET %s under cf.read.private: %+v %v", p, m, ok)
		}
		// The hint is the lowest-risk scope that has the path, never the automatic one.
		if h := c.NeedsScope(call("GET", pp+p)); h != "cf.pages project=site" {
			t.Errorf("GET %s: hint %q", p, h)
		}
	}
	// Nothing else of a project under either read scope.
	for _, p := range []string{"/site/upload-token", "/site/deployments/abc/retry", "/site/deployments/abc/history", "/site/deployments/abc/history/logs/x"} {
		for _, gr := range []*Resolved{rd, priv} {
			if m, ok := c.Match(gr, call("GET", pp+p)); ok {
				t.Errorf("GET %s matched under %s: %+v", p, gr.Scope.Name, m)
			}
		}
	}
}

// The two GETs on the preset or the built-in exact-call-only list (members, a single Turnstile
// widget) are the named scopes' only while the preset is off and the owner lists them nowhere;
// cf.admin still cannot read a widget (exact-call only), a cf.call grant for it still can.
func TestReadAccountOverPreset(t *testing.T) {
	a := "/accounts/" + tAcct
	widget := call("GET", a+"/challenges/widgets/0x4AAF00AAAABn0R22HWm-YUc")
	member := call("GET", a+"/members/2c0fc9fa937b11eaa1b71c4d701ab86e")
	members := call("GET", a+"/members")

	// Preset on: denied for every grant, and no hint.
	c := mustCat(t, presetCfg())
	for _, cl := range []Call{widget, member, members} {
		if d := c.CheckDeny(cl); !d.Denied || d.Source != DenyPreset {
			t.Errorf("preset on: %s not denied: %+v", cl.Path, d)
		}
		for _, s := range []string{api.CFScopeRead, api.CFScopeReadPrivate} {
			if _, ok := c.Match(grant(t, c, s, nil), cl); ok {
				t.Errorf("preset on: %s matched under %s", cl.Path, s)
			}
		}
		if h := c.NeedsScope(cl); h != "" {
			t.Errorf("preset on: %s hint %q", cl.Path, h)
		}
	}

	// Preset off: the widget is cf.read's, members cf.read.private's.
	c = mustCat(t, matchCfg())
	if _, ok := c.Match(grant(t, c, api.CFScopeRead, nil), widget); !ok {
		t.Error("widget under cf.read")
	}
	if _, ok := c.Match(grant(t, c, api.CFScopeReadPrivate, nil), member); !ok {
		t.Error("member under cf.read.private")
	}
	// cf.admin: still not the widget (built-in exact-call only); members as before.
	admin := grant(t, c, api.CFScopeAdmin, nil)
	if m, ok := c.Match(admin, widget); ok {
		t.Errorf("cf.admin read a widget: %+v", m)
	}
	if m, ok := c.Match(admin, member); !ok || m.Redact != nil {
		t.Errorf("cf.admin member: %+v %v", m, ok)
	}
	// cf.call for the widget: the global redaction only (the route's is cf.read's).
	cg := grant(t, c, api.CFScopeCall, map[string]string{api.CFParamMethod: "GET", api.CFParamPath: widget.Path})
	if m, ok := c.Match(cg, widget); !ok || m.Redact != nil {
		t.Errorf("cf.call widget: %+v %v", m, ok)
	}
	// The other widget calls on the credential list stay cf.call's.
	rot := call("POST", a+"/challenges/widgets/0x4AAF00AAAABn0R22HWm-YUc/rotate_secret")
	if h := c.NeedsScope(rot); !strings.HasPrefix(h, api.CFScopeCall+" ") {
		t.Errorf("rotate_secret hint %q", h)
	}

	// The owner's own entries win: exact_call_only, deny, and each scope's extra_deny.
	for name, mod := range map[string]func(*config.Cloudflare){
		"exact_call_only": func(cfg *config.Cloudflare) {
			cfg.ExactCallOnly = []string{"GET /accounts/{acct}/challenges/widgets/{x}", "GET /accounts/{acct}/members"}
		},
		"deny": func(cfg *config.Cloudflare) {
			cfg.Deny = []string{"GET /accounts/{acct}/challenges/widgets/{x}", "GET /accounts/{acct}/members"}
		},
		"extra_deny": func(cfg *config.Cloudflare) {
			cfg.Scopes[api.CFScopeRead] = config.CFScopeOverride{ExtraDeny: []string{"GET /accounts/{acct}/challenges/widgets/{x}"}}
			cfg.Scopes[api.CFScopeReadPrivate] = config.CFScopeOverride{ExtraDeny: []string{"GET /accounts/{acct}/members"}}
		},
	} {
		cfg := matchCfg()
		mod(cfg)
		c := mustCat(t, cfg)
		if _, ok := c.Match(grant(t, c, api.CFScopeRead, nil), widget); ok {
			t.Errorf("%s: widget still under cf.read", name)
		}
		for _, cl := range []Call{member, members} {
			if _, ok := c.Match(grant(t, c, api.CFScopeReadPrivate, nil), cl); ok {
				t.Errorf("%s: %s still under cf.read.private", name, cl.Path)
			}
		}
		if h := c.NeedsScope(widget); h == api.CFScopeRead {
			t.Errorf("%s: widget hint %q", name, h)
		}
	}
}

// Only the routes the owner agreed in #27 may cover a call of the preset or of the built-in
// exact-call-only list: GETs of cf.read (with a redaction) or cf.read.private. Every other
// route spelling stays clear of both lists, as before.
func TestOverPresetRoutes(t *testing.T) {
	allowed := map[string][]string{
		api.CFScopeRead + " /accounts/{acct}/challenges/widgets/{id}": {"GET /accounts/*/challenges/widgets/*"},
		api.CFScopeReadPrivate + " /accounts/{acct}/members":          {"* /accounts/*/members (and below)"},
		api.CFScopeReadPrivate + " /accounts/{acct}/members/{id}":     {"* /accounts/*/members (and below)"},
	}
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
	seen := 0
	for scope, rs := range scopeRoutes {
		for _, rd := range rs {
			key := scope + " " + rd.tmpl
			if len(rd.overPreset) > 0 {
				seen++
				if !slices.Equal(rd.overPreset, allowed[key]) || !slices.Equal(rd.methods, []string{"GET"}) {
					t.Errorf("%s: overPreset %q not agreed", key, rd.overPreset)
				}
				if scope == api.CFScopeRead && len(rd.redact) == 0 {
					t.Errorf("%s: cf.read over the preset without a redaction", key)
				}
			}
			var paths []string
			spell(rd.segs, nil, &paths)
			for _, p := range paths {
				for _, m := range rd.methods {
					cl := call(m, p)
					_, exact := builtinExact(cl)
					if (inPreset(cl) || exact) && len(rd.overPreset) == 0 {
						t.Errorf("%s %s (%s) is on the preset or the exact-call-only list", m, key, p)
					}
					// An overPreset route names exactly the entries that list its calls: none
					// stale, none missing (a missing one would leave the route unusable).
					if len(rd.overPreset) > 0 && !slices.Equal(dedup(listedBy(cl)), rd.overPreset) {
						t.Errorf("%s %s (%s): listed by %q, route names %q", m, key, p, listedBy(cl), rd.overPreset)
					}
				}
			}
		}
	}
	if seen != len(allowed) {
		t.Fatalf("%d overPreset routes, want %d", seen, len(allowed))
	}
}

func dedup(s []string) []string {
	var out []string
	for _, x := range s {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// An overPreset route covers only the entries it names: an entry added to either list later
// that also lists one of its calls takes the call back from the scope (and the hint falls back
// to cf.call), rather than being passed over unseen.
func TestOverPresetOnlyNamedEntries(t *testing.T) {
	saved := builtinCredentials
	t.Cleanup(func() { builtinCredentials = saved })
	builtinCredentials = append(append([]exactEntry{}, saved...),
		ex(cred, "GET", "/accounts/*/members/*", exact, "test: a member's credential"),
		ex(cred, "GET", "/accounts/*/challenges/widgets/*", exact, "test: the widget again"))
	c := mustCat(t, matchCfg())
	a := "/accounts/" + tAcct
	member := call("GET", a+"/members/2c0fc9fa937b11eaa1b71c4d701ab86e")
	if m, ok := c.Match(grant(t, c, api.CFScopeReadPrivate, nil), member); ok {
		t.Errorf("member under cf.read.private past an entry the route does not name: %+v", m)
	}
	if h := c.NeedsScope(member); !strings.HasPrefix(h, api.CFScopeCall+" ") {
		t.Errorf("member hint %q", h)
	}
	// The list is listed by the preset entry alone, which the route names.
	if _, ok := c.Match(grant(t, c, api.CFScopeReadPrivate, nil), call("GET", a+"/members")); !ok {
		t.Error("members list under cf.read.private")
	}
	// The same entry text twice (as the widget is on both lists) is still the named entry.
	if _, ok := c.Match(grant(t, c, api.CFScopeRead, nil), call("GET", a+"/challenges/widgets/0x4AAF00AAAABn0R22HWm-YUc")); !ok {
		t.Error("widget under cf.read")
	}
}

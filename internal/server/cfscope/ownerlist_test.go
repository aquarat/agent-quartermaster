package cfscope

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// Forgejo #25: aqmas has no deny-list of its own. On a new installation nothing is refused
// outright; the former list is a preset; the owner's entries refuse under every grant.

func callGrant(t *testing.T, c *Catalogue, method, path string) *Resolved {
	t.Helper()
	return grant(t, c, api.CFScopeCall, map[string]string{api.CFParamMethod: method, api.CFParamPath: path})
}

// sample is a call an entry covers: "*" segments filled in, a method it takes.
func sample(e denyEntry) Call {
	segs := make([]string, len(e.pat))
	for i, p := range e.pat {
		segs[i] = p
		if p == "*" {
			segs[i] = "x1"
			if i == 1 && e.pat[0] == "accounts" {
				segs[i] = tAcct
			}
		}
	}
	m := "POST"
	if e.methods != nil && !strings.HasPrefix(e.methods[0], "!") {
		m = e.methods[0]
	}
	return call(m, "/"+strings.Join(segs, "/"))
}

func TestFreshInstallNothingDenied(t *testing.T) {
	c := mustCat(t, matchCfg())
	if c.PresetOn() {
		t.Fatal("preset on without deny_preset on a new installation")
	}
	admin := grant(t, c, api.CFScopeAdmin, nil)
	for _, e := range presetList {
		cl := sample(e)
		if dv := c.CheckDeny(cl); dv.Denied {
			t.Errorf("%s %s denied: %+v", cl.Method, cl.Path, dv)
		}
		hint := c.NeedsScope(cl)
		if _, exactOnly := c.ExactCallOnly(cl); exactOnly {
			// Only a grant for this exact call: never cf.admin.
			if _, ok := c.Match(admin, cl); ok {
				t.Errorf("cf.admin made exact-call-only %s %s", cl.Method, cl.Path)
			}
			want := "cf.call method=" + cl.Method + ";path=" + cl.Path
			if cl.Method == "GET" && cl.Path == "/accounts/"+tAcct+"/challenges/widgets/x1" {
				want = api.CFScopeRead // its secret redacted, cf.read reads it (Forgejo #27)
			}
			if hint != want {
				t.Errorf("%s %s: hint %q want %q", cl.Method, cl.Path, hint, want)
			}
		} else {
			if _, ok := c.Match(admin, cl); !ok {
				t.Errorf("cf.admin cannot make %s %s", cl.Method, cl.Path)
			}
			if hint != api.CFScopeAdmin {
				t.Errorf("%s %s: hint %q", cl.Method, cl.Path, hint)
			}
		}
		// Every one of them can be asked for as itself, and that grant makes exactly it.
		g := callGrant(t, c, cl.Method, cl.Path)
		if m, ok := c.Match(g, cl); !ok || m.Scope != api.CFScopeCall {
			t.Errorf("cf.call cannot make %s %s: %+v", cl.Method, cl.Path, m)
		}
		other := cl
		other.Method = "PATCH"
		if cl.Method == "PATCH" {
			other.Method = "PUT"
		}
		if _, ok := c.Match(g, other); ok {
			t.Errorf("cf.call for %s %s made %s", cl.Method, cl.Path, other.Method)
		}
		below := call(cl.Method, cl.Path+"/more")
		if _, ok := c.Match(g, below); ok {
			t.Errorf("cf.call for %s %s made a call below it", cl.Method, cl.Path)
		}
	}
	// The item's account boundary is not a list entry and stays.
	if dv := c.CheckDeny(call("GET", "/accounts/ffffffffffffffffffffffffffffffff/tokens")); !dv.Denied || dv.Source != DenyAccount {
		t.Fatalf("another account: %+v", dv)
	}
}

func TestPresetSetting(t *testing.T) {
	for _, tc := range []struct {
		setting string
		legacy  bool
		want    bool
	}{
		{"", false, false}, {"", true, true},
		{config.DenyPresetOn, false, true}, {config.DenyPresetOn, true, true},
		{config.DenyPresetOff, false, false}, {config.DenyPresetOff, true, false},
	} {
		cfg := matchCfg()
		cfg.DenyPreset = tc.setting
		c := mustCat(t, cfg)
		c.SetLegacyPreset(tc.legacy)
		dv := c.CheckDeny(call("GET", "/user/tokens"))
		if c.PresetOn() != tc.want || dv.Denied != tc.want {
			t.Errorf("%q legacy=%v: preset %v denied %+v", tc.setting, tc.legacy, c.PresetOn(), dv)
		}
		if tc.want && (dv.Source != DenyPreset || dv.Entry != "* /user/tokens (and below)" || !strings.Contains(dv.Message(), `preset entry "* /user/tokens (and below)"`)) {
			t.Errorf("preset refusal %+v: %s", dv, dv.Message())
		}
	}
	cfg := matchCfg()
	cfg.ProxyTokenCredential = "cf-proxy-token"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.DenyPreset = "maybe"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "deny_preset") {
		t.Fatalf("deny_preset = maybe: %v", err)
	}
}

func TestOwnerDenyBeatsEveryGrant(t *testing.T) {
	cfg := matchCfg()
	cfg.Deny = []string{"POST /zones/{zone}/rulesets", "* /accounts/{acct}/r2/temp-access-credentials"}
	c := mustCat(t, cfg)
	create := call("POST", "/zones/"+tZone+"/rulesets")
	dv := c.CheckDeny(create)
	if !dv.Denied || dv.Source != DenyOwner || dv.Entry != "POST /zones/{zone}/rulesets" {
		t.Fatalf("%+v", dv)
	}
	if msg := dv.Message(); !strings.Contains(msg, `the owner's deny-list has this: entry "POST /zones/{zone}/rulesets"`) {
		t.Fatalf("message %q", msg)
	}
	for _, g := range []*Resolved{
		grant(t, c, api.CFScopeAdmin, nil),
		grant(t, c, api.CFScopeRulesets, map[string]string{"zone": "example.com"}),
	} {
		if _, ok := c.Match(g, create); ok {
			t.Errorf("%s passed an owner's entry", g.Scope.Name)
		}
	}
	if h := c.NeedsScope(create); h != "" {
		t.Fatalf("hint for a denied call %q", h)
	}
	// Not even as itself: the request is refused, naming the entry.
	_, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{api.CFParamMethod: "POST", api.CFParamPath: create.Path}})
	if err == nil || !strings.Contains(err.Error(), `entry "POST /zones/{zone}/rulesets"`) {
		t.Fatalf("cf.call for a denied call: %v", err)
	}
	if _, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{api.CFParamMethod: "POST", api.CFParamPath: "/accounts/" + tAcct + "/r2/temp-access-credentials"}}); err == nil {
		t.Fatal("cf.call for a denied credential call")
	}
	cfg.Deny = []string{"/no-method"}
	if _, err := NewCatalogue(cfg); err == nil {
		t.Fatal("bad deny entry accepted")
	}
}

func TestCallScope(t *testing.T) {
	c := mustCat(t, matchCfg())
	for _, sc := range c.API().Scopes {
		if sc.Name == api.CFScopeCall {
			t.Fatal("cf.call in the pinned scope list")
		}
	}
	info := c.API().Call
	if info == nil || info.Name != api.CFScopeCall || info.AutoApprove || info.StandingAllowed || info.MaxTTL != hour || len(info.Modes) != 1 || info.Modes[0] != api.CFModeProxy {
		t.Fatalf("catalogue call %+v", info)
	}
	sc, _ := c.Lookup(api.CFScopeCall)
	if sc.AutoApprove || sc.StandingAllowed || sc.Risk != api.CFRiskAdmin {
		t.Fatalf("%+v", sc)
	}
	tokens := "/user/tokens"
	g := callGrant(t, c, "post", tokens)
	if g.ScopeParams != "method=POST;path=/user/tokens" {
		t.Fatalf("scope_params %q", g.ScopeParams)
	}
	if len(g.Notes) != 2 || !strings.Contains(g.Notes[1], "Ending the grant does not revoke it") {
		t.Fatalf("notes %q", g.Notes)
	}
	if _, err := c.Reparse(api.CFScopeCall, g.ScopeParams, api.CFModeProxy); err != nil {
		t.Fatal(err)
	}
	m, ok := c.Match(g, Call{Method: "POST", Path: tokens, Segments: SplitPath(tokens), Query: "a=b"})
	if !ok || m.Scope != api.CFScopeCall || !m.Write {
		t.Fatalf("%+v %v", m, ok)
	}
	if _, ok := c.Match(g, call("POST", "/User/Tokens")); ok {
		t.Fatal("cf.call matched another spelling")
	}
	// A call a named scope covers keeps its guard rails and snapshot under cf.call.
	dns := "/zones/" + tUnconf + "/dns_records/abc"
	if m, ok := c.Match(callGrant(t, c, "PUT", dns), call("PUT", dns)); !ok || m.Guard != GuardDNS || m.Snapshot != SnapDNSRecord {
		t.Fatalf("annotated %+v %v", m, ok)
	}
	for _, bad := range []map[string]string{
		{"method": "HEAD", "path": tokens},
		{"method": "GET"},
		{"method": "GET", "path": "/zones/x%2Fy"},
		{"method": "GET", "path": "/zones/../user"},
		{"method": "GET", "path": "/zones?x=1"},
		{"method": "GET", "path": "zones"},
		{"method": "GET", "path": "/zones/"},
		{"method": "GET", "path": "/user/tokens/verify"},
		{"method": "GET", "path": "/accounts/ffffffffffffffffffffffffffffffff/tokens"},
		{"method": "GET", "path": "/" + strings.Repeat("a", 253)},
		{"method": "GET", "path": tokens, "zone": "example.com"},
	} {
		if _, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: bad}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Mode: api.CFModeToken, Params: map[string]string{"method": "GET", "path": tokens}}); err == nil {
		t.Fatal("cf.call in token mode")
	}
	// Configuration narrows it or turns it off.
	cfg := matchCfg()
	cfg.Scopes[api.CFScopeCall] = config.CFScopeOverride{MaxTTLSeconds: 600, ExtraDeny: []string{"DELETE /zones"}}
	c2 := mustCat(t, cfg)
	if sc, _ := c2.Lookup(api.CFScopeCall); sc.MaxTTL != 600 || sc.DefaultTTL != 600 {
		t.Fatalf("narrowed %+v", sc)
	}
	if _, err := c2.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{"method": "DELETE", "path": "/zones/" + tZone}}); err == nil || !strings.Contains(err.Error(), "deny-list for scope cf.call") {
		t.Fatalf("extra_deny of cf.call: %v", err)
	}
	cfg.Scopes[api.CFScopeCall] = config.CFScopeOverride{MaxTTLSeconds: 2 * hour}
	if _, err := NewCatalogue(cfg); err == nil {
		t.Fatal("cf.call widened")
	}
	cfg.Scopes[api.CFScopeCall] = config.CFScopeOverride{Disabled: true}
	c3 := mustCat(t, cfg)
	if _, ok := c3.Lookup(api.CFScopeCall); ok || c3.API().Call != nil {
		t.Fatal("cf.call offered while disabled")
	}
	if h := c3.NeedsScope(call("POST", tokens)); h != "" {
		t.Fatalf("hint without cf.call %q", h)
	}
}

func TestExactCallOnlyConfigurable(t *testing.T) {
	temp := call("POST", "/accounts/"+tAcct+"/r2/temp-access-credentials")
	jobs := call("POST", "/zones/"+tZone+"/logpush/jobs")
	cfg := matchCfg()
	cfg.ExactCallOnly = []string{"POST /zones/{zone}/logpush"}
	c := mustCat(t, cfg)
	admin := grant(t, c, api.CFScopeAdmin, nil)
	if x, ok := c.ExactCallOnly(jobs); !ok || x.Kind != ExactOwner || x.Entry != "POST /zones/{zone}/logpush" {
		t.Fatalf("%+v", x)
	}
	if _, ok := c.Match(admin, jobs); ok {
		t.Fatal("cf.admin made an owner's exact-call-only call")
	}
	if _, ok := c.Match(admin, temp); ok {
		t.Fatal("cf.admin made temporary R2 credentials")
	}
	cfg.NoBuiltinExactCallOnly = true
	c = mustCat(t, cfg)
	admin = grant(t, c, api.CFScopeAdmin, nil)
	if _, ok := c.Match(admin, temp); !ok {
		t.Fatal("no_builtin_exact_call_only ignored")
	}
	if _, ok := c.Match(admin, jobs); ok {
		t.Fatal("the owner's entry dropped with the built-in ones")
	}
	cfg.ExactCallOnly = []string{"POST"}
	if _, err := NewCatalogue(cfg); err == nil {
		t.Fatal("bad exact_call_only entry accepted")
	}
}

// Every built-in exact-call-only entry was on the former built-in deny-list: taking the preset
// off never lets cf.admin make one of them.
func TestBuiltinExactOnlyWasDenied(t *testing.T) {
	for _, e := range builtinExactOnly {
		if cl := sample(e.denyEntry); !inPreset(cl) {
			t.Errorf("%s (%s %s) is not in the preset", e.text(), cl.Method, cl.Path)
		}
		if e.kind != ExactCredential && e.kind != ExactUnguarded && e.kind != ExactBoundary {
			t.Errorf("%s: kind %q", e.text(), e.kind)
		}
	}
	if len(Preset()) != len(presetList) || Preset()[0].Entry != "* /user/tokens (and below)" {
		t.Fatalf("%+v", Preset()[0])
	}
}

// An owner's entry that no call can have (copied with /client/v4, a query, percent-encoding)
// would refuse nothing while the owner relies on it: deny, exact_call_only and cf.call's
// extra_deny refuse it at start. Other scopes' extra_deny, older than the check, still start.
func TestOwnerEntryMustBeAbleToMatch(t *testing.T) {
	for _, bad := range []string{
		"GET /client/v4/user/tokens",
		"GET /zones/{zone}/settings?x=1",
		"GET /user/%74okens",
		"GET /user/tokens extra",
		"GET /zones/foo*",
		"GET /zones/#x",
	} {
		cfg := matchCfg()
		cfg.Deny = []string{bad}
		if _, err := NewCatalogue(cfg); err == nil {
			t.Errorf("deny %q accepted", bad)
		}
		cfg = matchCfg()
		cfg.ExactCallOnly = []string{bad}
		if _, err := NewCatalogue(cfg); err == nil {
			t.Errorf("exact_call_only %q accepted", bad)
		}
		cfg = matchCfg()
		cfg.Scopes[api.CFScopeCall] = config.CFScopeOverride{ExtraDeny: []string{bad}}
		if _, err := NewCatalogue(cfg); err == nil {
			t.Errorf("cf.call extra_deny %q accepted", bad)
		}
	}
	cfg := matchCfg()
	cfg.Deny = []string{"GET /zones/{zone_id}/dns_records", "* /accounts/*/workers/scripts/{script_name}/content", "DELETE /zones/{zone}/rulesets/{ruleset_id}"}
	cfg.Scopes[api.CFScopeDNSEdit] = config.CFScopeOverride{ExtraDeny: []string{"GET /zones/x?y"}}
	c := mustCat(t, cfg)
	if dv := c.CheckDeny(call("GET", "/zones/"+tZone+"/dns_records/abc")); !dv.Denied || dv.Entry != "GET /zones/{zone_id}/dns_records" {
		t.Fatalf("%+v", dv)
	}
}

// What a call creates or returns is a fact about the call: the cf.call card says it also when
// the owner's exact_call_only lists the call, and when the built-in list is left out.
func TestCallCardNamesTheCredential(t *testing.T) {
	const credential = "Ending the grant does not revoke it"
	notes := func(c *Catalogue, method, path string) string {
		return strings.Join(callGrant(t, c, method, path).Notes, " ")
	}
	cfg := matchCfg()
	cfg.NoBuiltinExactCallOnly = true
	if n := notes(mustCat(t, cfg), "POST", "/user/tokens"); !strings.Contains(n, credential) || !strings.Contains(n, "a new API token") {
		t.Errorf("no_builtin_exact_call_only: %q", n)
	}
	cfg = matchCfg()
	cfg.ExactCallOnly = []string{"POST /user"}
	if n := notes(mustCat(t, cfg), "POST", "/user/tokens"); !strings.Contains(n, credential) || !strings.Contains(n, `entry "POST /user"`) {
		t.Errorf("owner's entry: %q", n)
	}
	c := mustCat(t, matchCfg())
	if n := notes(c, "POST", "/zones/"+tZone+"/access/service_tokens"); !strings.Contains(n, credential) || !strings.Contains(n, "zone-level Access service token") {
		t.Errorf("zone-level service token: %q", n)
	}
	if n := notes(c, "GET", "/zones/"+tZone+"/settings"); strings.Contains(n, credential) {
		t.Errorf("an ordinary call: %q", n)
	}
}

// What the owner's extra_deny keeps from cf.admin, a grant for that exact call does not make
// either: an owner who wrote it before cf.call existed is not widened by the upgrade.
func TestCallHonoursAdminExtraDeny(t *testing.T) {
	del := "/zones/" + tZone + "/dns_records/abc"
	g := callGrant(t, mustCat(t, matchCfg()), "DELETE", del)
	cfg := matchCfg()
	cfg.Scopes[api.CFScopeAdmin] = config.CFScopeOverride{ExtraDeny: []string{"DELETE /zones/{zone}/dns_records"}}
	c := mustCat(t, cfg)
	if _, ok := c.Match(g, call("DELETE", del)); ok {
		t.Fatal("cf.call made what cf.admin's extra_deny lists")
	}
	if msg, ok := c.GrantExtraDenied(api.CFScopeCall, call("DELETE", del)); !ok || !strings.Contains(msg, `scope cf.admin has this: entry "DELETE /zones/{zone}/dns_records"`) {
		t.Fatalf("%v %q", ok, msg)
	}
	if _, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{"method": "DELETE", "path": del}}); err == nil || !strings.Contains(err.Error(), "cf.admin") {
		t.Fatalf("cf.call requested for it: %v", err)
	}
	if h := c.NeedsScope(call("DELETE", del)); strings.HasPrefix(h, api.CFScopeCall) || h == api.CFScopeAdmin {
		t.Fatalf("hint %q", h)
	}
	// Another method, and a named scope's own grant, are untouched.
	if _, ok := c.GrantExtraDenied(api.CFScopeCall, call("PUT", del)); ok {
		t.Fatal("PUT refused")
	}
	if _, ok := c.GrantExtraDenied(api.CFScopeDNSEdit, call("DELETE", del)); ok {
		t.Fatal("cf.dns.edit refused by cf.admin's list")
	}
}

// With the preset off, cf.admin makes neither a Worker tail (its URL streams live requests to
// whoever holds it) nor a GraphQL query (it may name any account the parent token reaches):
// only a grant for that exact call does, on a card that says so.
func TestTailsAndGraphQLExactCallOnly(t *testing.T) {
	c := mustCat(t, matchCfg())
	admin := grant(t, c, api.CFScopeAdmin, nil)
	for _, cl := range []Call{
		call("POST", "/accounts/"+tAcct+"/workers/scripts/shop/tails"),
		call("GET", "/accounts/"+tAcct+"/workers/scripts/shop/tails"),
		call("DELETE", "/accounts/"+tAcct+"/workers/scripts/shop/tails/abc"),
		call("POST", "/accounts/"+tAcct+"/workers/tails"),
		call("POST", "/graphql"),
		call("POST", "/zones/"+tZone+"/access/service_tokens/abc/rotate"),
	} {
		if _, ok := c.Match(admin, cl); ok {
			t.Errorf("cf.admin made %s %s", cl.Method, cl.Path)
		}
		if h, want := c.NeedsScope(cl), "cf.call method="+cl.Method+";path="+cl.Path; h != want {
			t.Errorf("%s %s: hint %q", cl.Method, cl.Path, h)
		}
		if m, ok := c.Match(callGrant(t, c, cl.Method, cl.Path), cl); !ok || m.Scope != api.CFScopeCall {
			t.Errorf("cf.call cannot make %s %s", cl.Method, cl.Path)
		}
	}
	if n := strings.Join(callGrant(t, c, "POST", "/graphql").Notes, " "); !strings.Contains(n, "account boundary does not check the query") {
		t.Errorf("graphql card: %q", n)
	}
}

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
			if want := "cf.call method=" + cl.Method + ";path=" + cl.Path; hint != want {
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
		if e.kind != ExactCredential && e.kind != ExactUnguarded {
			t.Errorf("%s: kind %q", e.text(), e.kind)
		}
	}
	if len(Preset()) != len(presetList) || Preset()[0].Entry != "* /user/tokens (and below)" {
		t.Fatalf("%+v", Preset()[0])
	}
}

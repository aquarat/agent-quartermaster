package cfscope

import (
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The zone configuration reads an OpenTofu snapshot makes (Forgejo #19): GET only under
// cf.read, on configured zones only; certificate packs and custom hostnames with their
// domain-validation values redacted.
func TestReadZoneSnapshotRoutes(t *testing.T) {
	c := mustCat(t, matchCfg())
	rd := grant(t, c, api.CFScopeRead, nil)
	admin := grant(t, c, api.CFScopeAdmin, nil)
	const pack = "3822ff90-ea29-44df-9e55-21300bb9419b"
	const host = "0d89c70d-ad9f-4843-b99f-6cc0252067e9"
	const hexID = "023e105f4ecef8ad9ca31a8372d0c353"
	cases := []struct {
		path   string
		redact []string
	}{
		{"/dnssec", nil},
		{"/url_normalization", nil},
		{"/argo/tiered_caching", nil},
		{"/cache/tiered_cache_smart_topology_enable", nil},
		{"/pagerules/" + hexID, nil},
		{"/workers/routes/" + hexID, nil},
		{"/custom_hostnames/fallback_origin", nil},
		{"/ssl/certificate_packs", []string{RedactDCV}},
		{"/ssl/certificate_packs/" + pack, []string{RedactDCV}},
		{"/custom_hostnames", []string{RedactDCV}},
		{"/custom_hostnames/" + host, []string{RedactDCV}},
	}
	for _, tc := range cases {
		p := "/zones/" + tZone + tc.path
		m, ok := c.Match(rd, call("GET", p))
		if !ok || m.Scope != api.CFScopeRead || m.Write || m.Vars["zone"] != tZone || !slices.Equal(m.Redact, tc.redact) {
			t.Errorf("GET %s: %+v %v", tc.path, m, ok)
		}
		if h := c.NeedsScope(call("GET", p)); h != api.CFScopeRead {
			t.Errorf("GET %s: hint %q", tc.path, h)
		}
		// Any configured zone; never an unconfigured one (only cf.admin reaches those).
		if _, ok := c.Match(rd, call("GET", "/zones/"+tZoneB+tc.path)); !ok {
			t.Errorf("GET %s: zone B", tc.path)
		}
		un := call("GET", "/zones/"+tUnconf+tc.path)
		if _, ok := c.Match(rd, un); ok {
			t.Errorf("GET %s: unconfigured zone", tc.path)
		}
		if h := c.NeedsScope(un); h != api.CFScopeAdmin {
			t.Errorf("GET %s: unconfigured hint %q", tc.path, h)
		}
		// Writes: never cf.read.
		for _, meth := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			if m, ok := c.Match(rd, call(meth, p)); ok {
				t.Errorf("%s %s matched %+v", meth, tc.path, m)
			}
		}
		// cf.admin (an owner tap) gets the answer unredacted.
		if m, ok := c.Match(admin, call("GET", p)); !ok || m.Redact != nil {
			t.Errorf("admin GET %s: %+v %v", tc.path, m, ok)
		}
	}
	// The preset still refuses every write on certificate packs, custom hostnames (the
	// fallback origin included) and page rules, also for cf.admin.
	c = mustCat(t, presetCfg())
	admin = grant(t, c, api.CFScopeAdmin, nil)
	for _, d := range []struct{ m, p string }{
		{"POST", "/ssl/certificate_packs/order"},
		{"PATCH", "/ssl/certificate_packs/" + pack},
		{"DELETE", "/ssl/certificate_packs/" + pack},
		{"POST", "/custom_hostnames"},
		{"PATCH", "/custom_hostnames/" + host},
		{"DELETE", "/custom_hostnames/" + host},
		{"PUT", "/custom_hostnames/fallback_origin"},
		{"PATCH", "/pagerules/" + hexID},
	} {
		cl := call(d.m, "/zones/"+tZone+d.p)
		if dv := c.CheckDeny(cl); !dv.Denied {
			t.Errorf("%s %s not denied", d.m, d.p)
		}
		if _, ok := c.Match(admin, cl); ok {
			t.Errorf("admin passed %s %s", d.m, d.p)
		}
	}
	// Ids are checked: no dots, at most 64 characters, nothing below a single object.
	for _, p := range []string{
		"/ssl/certificate_packs/a.b",
		"/ssl/certificate_packs/" + strings.Repeat("a", 65),
		"/custom_hostnames/" + host + "/x",
		"/pagerules/" + hexID + "/x",
		"/dnssec/zsk",
	} {
		if _, ok := c.Match(rd, call("GET", "/zones/"+tZone+p)); ok {
			t.Errorf("GET %s matched", p)
		}
	}
}

// Issue #24: cf.read has the four ruleset writes Cloudflare documents dry_run on, only with the
// raw query exactly dry_run=true, with the cf.rulesets annotations.
func TestReadRulesetDryRuns(t *testing.T) {
	c := mustCat(t, matchCfg())
	rd := grant(t, c, api.CFScopeRead, nil)
	admin := grant(t, c, api.CFScopeAdmin, nil)
	dry := func(method, path, query string) Call {
		cl := call(method, path)
		cl.Query = query
		return cl
	}
	z := "/zones/" + tZone + "/rulesets"
	for _, w := range []struct{ m, p, snap string }{
		{"PUT", z + "/phases/http_request_dynamic_redirect/entrypoint", SnapRulesetEntrypoint},
		{"POST", z, SnapRulesetEntrypoint},
		{"POST", z + "/abc/rules", SnapRuleset},
		{"PUT", z + "/abc", SnapRuleset},
	} {
		m, ok := c.Match(rd, dry(w.m, w.p, api.CFDryRunQuery))
		if !ok || m.Scope != api.CFScopeRead || !m.Write || !m.DryRunOnly || m.Snapshot != w.snap || m.Guard != GuardRuleset {
			t.Errorf("%s %s: %+v %v", w.m, w.p, m, ok)
		}
		if h := c.NeedsScope(dry(w.m, w.p, api.CFDryRunQuery)); h != api.CFScopeRead {
			t.Errorf("%s %s: hint %q", w.m, w.p, h)
		}
		for _, q := range []string{"", "dry_run=false", "dry_run=true&x=1", "x=1&dry_run=true", "dry_run=true&dry_run=true", "dry_run=TRUE", "dry%5Frun=true"} {
			if m, ok := c.Match(rd, dry(w.m, w.p, q)); ok {
				t.Errorf("%s %s?%s matched %+v", w.m, w.p, q, m)
			}
			if h := c.NeedsScope(dry(w.m, w.p, q)); !strings.HasPrefix(h, api.CFScopeRulesets) {
				t.Errorf("%s %s?%s: hint %q", w.m, w.p, q, h)
			}
		}
		// cf.admin keeps the annotations, as for a write it may make.
		if m, ok := c.Match(admin, dry(w.m, w.p, api.CFDryRunQuery)); !ok || m.DryRunOnly || m.Snapshot != w.snap || m.Guard != GuardRuleset {
			t.Errorf("admin %s %s: %+v %v", w.m, w.p, m, ok)
		}
	}
	for _, w := range []struct{ m, p string }{
		{"PATCH", z + "/abc/rules/r1"},
		{"DELETE", z + "/abc/rules/r1"},
		{"DELETE", z + "/abc"},
		{"PUT", z + "/phases/http_request_origin/entrypoint"},
		{"PUT", "/zones/" + tUnconf + "/rulesets/abc"},
		{"POST", "/zones/" + tZone + "/dns_records"},
		{"PATCH", "/zones/" + tZone + "/settings/ssl"},
	} {
		if m, ok := c.Match(rd, dry(w.m, w.p, api.CFDryRunQuery)); ok {
			t.Errorf("%s %s matched %+v", w.m, w.p, m)
		}
	}
}

func TestCFDryRun(t *testing.T) {
	for q, want := range map[string]bool{
		"dry_run=true": true, "per_page=5&dry_run=true": true, "dry_run=true&dry_run=true": true,
		"": false, "dry_run=false": false, "dry_run=true&dry_run=false": false, "dry_run=TRUE": false,
		"dry_run": false, "xdry_run=true": false, "dry_run=true1": false,
		// Read as Cloudflare reads it (decoded): a real write is never marked as a dry run.
		"dry_run=%74rue": true, "dry_run=true&dry%5Frun=false": false, "dry_run=true&dry%5frun=true": false,
		"dry_run=true&Dry_Run=false": false, "dry_run=true&DRY_RUN=true": false, "dry_run=true+": false,
		"dry_run=true&dry_run=%zz": false, "%zz=1&dry_run=true": false, "dry_run=true&": true,
	} {
		if got := api.CFDryRun(q); got != want {
			t.Errorf("%q: %v", q, got)
		}
	}
}

// A call is a dry run to aqmasd only when its query asks for one and it is a zone ruleset write
// (where Cloudflare documents dry_run): on every other call the parameter says nothing about
// whether Cloudflare writes.
func TestDryRunOnlyZoneRulesetWrites(t *testing.T) {
	c := mustCat(t, matchCfg())
	q := func(method, path, query string) Call {
		cl := call(method, path)
		cl.Query = query
		return cl
	}
	z := "/zones/" + tZone + "/rulesets"
	for _, w := range []struct{ m, p string }{
		{"PUT", z + "/phases/http_request_dynamic_redirect/entrypoint"},
		{"POST", z},
		{"POST", z + "/abc/rules"},
		{"PATCH", z + "/abc/rules/r1"},
		{"DELETE", z + "/abc/rules/r1"},
		{"PUT", z + "/abc"},
		{"PUT", "/zones/" + tUnconf + "/rulesets/abc"}, // cf.admin reaches unconfigured zones
	} {
		if !c.DryRun(q(w.m, w.p, api.CFDryRunQuery)) || !c.DryRun(q(w.m, w.p, "x=1&dry_run=true")) {
			t.Errorf("%s %s: not a dry run", w.m, w.p)
		}
		for _, query := range []string{"", "dry_run=false", "dry_run=true&dry%5Frun=false", "Dry_Run=true"} {
			if c.DryRun(q(w.m, w.p, query)) {
				t.Errorf("%s %s?%s: a dry run", w.m, w.p, query)
			}
		}
	}
	for _, w := range []struct{ m, p string }{
		{"GET", z + "/abc"},
		{"POST", "/zones/" + tZone + "/dns_records"},
		{"DELETE", "/zones/" + tZone + "/dns_records/abc"},
		{"PATCH", "/zones/" + tZone + "/settings/ssl"},
		{"POST", "/zones/" + tZone + "/purge_cache"},
		{"PUT", "/accounts/" + tAcct + "/cfd_tunnel/" + tTunnel + "/configurations"},
		{"PUT", "/accounts/" + tAcct + "/workers/scripts/api"},
		{"PUT", "/accounts/" + tAcct + "/rulesets/abc"}, // no route, so no snapshots to compare
		{"POST", "/accounts/" + tAcct + "/access/apps"},
		{"DELETE", "/user/tokens/abc"},
	} {
		if c.DryRun(q(w.m, w.p, api.CFDryRunQuery)) {
			t.Errorf("%s %s: a dry run", w.m, w.p)
		}
	}
}

// Every route redaction is one cfproxy knows (it refuses an answer with an unknown one).
func TestRouteRedactions(t *testing.T) {
	for scope, rs := range scopeRoutes {
		for _, r := range rs {
			for _, n := range r.redact {
				if !slices.Contains(Redactions, n) {
					t.Errorf("%s %s: unknown redaction %q", scope, r.tmpl, n)
				}
			}
		}
	}
}

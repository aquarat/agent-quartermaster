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
	// The deny-list still refuses every write on certificate packs, custom hostnames (the
	// fallback origin included) and page rules, also for cf.admin.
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

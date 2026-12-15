//go:build linux

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/testutil/fakecf"
)

// Everything the token reaches, offered by default (issue 21, decision 261215-140000-01). The
// failures that must not happen: a zone the token gains later served without a tap, a
// discovered list that is not what the owner signed, a list Cloudflare answered in part read
// as "the zone is gone", a proposed name the configuration refuses.

func TestCFObjName(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":            "example.com",
		"Home_Tunnel":            "home-tunnel",
		"  My   DB!! ":           "my-db",
		"--x--":                  "x",
		"__":                     "",
		"Ünïcode zone":           "n-code-zone",
		"a.b-c":                  "a.b-c",
		strings.Repeat("a", 300): strings.Repeat("a", 253),
	} {
		if got := cfObjName(in); got != want {
			t.Errorf("cfObjName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCFProposeNames(t *testing.T) {
	const (
		t1 = "11111111-0000-0000-0000-000000000001"
		t2 = "22222222-0000-0000-0000-000000000002"
		t3 = "33333333-0000-0000-0000-000000000003"
		t4 = "44444444-0000-0000-0000-000000000004"
	)
	listed := []api.CFNamed{{Name: "Home Tunnel", ID: t1}, {Name: "home_tunnel", ID: t2}, {Name: "__", ID: t3}, {Name: "office", ID: t4}}
	named := []api.CFNamed{{Name: "office", ID: t4}}
	got := cfProposeNames("tunnel", listed, named)
	want := []api.CFNamed{{Name: "home-tunnel", ID: t1}, {Name: "home-tunnel-22222222", ID: t2}, {Name: "tunnel-33333333", ID: t3}}
	if !slices.Equal(got, want) {
		t.Fatalf("proposed %+v, want %+v", got, want)
	}
	// A configured name another object already uses gets the ID appended.
	got = cfProposeNames("tunnel", []api.CFNamed{{Name: "office", ID: t1}}, named)
	if len(got) != 1 || got[0].Name != "office-11111111" {
		t.Fatalf("taken name: %+v", got)
	}
	// Every proposal passes the configuration's own checks, together with what is named.
	w := api.CFWebConfig{AccountID: cfWebAcct, Tunnels: append(slices.Clone(named), cfProposeNames("tunnel", listed, named)...), Scopes: map[string]api.CFWebScope{}}
	s := &Server{}
	if _, err := s.cfConfFromWeb(normalCFWeb(w)); err != nil {
		t.Fatalf("proposed names refused: %v", err)
	}
}

func TestCFCompare(t *testing.T) {
	z := func(n, id string) api.CFNamed { return api.CFNamed{Name: n, ID: id} }
	za, zb, zc := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	d := &api.CFDiscovery{AccountID: cfWebAcct, Zones: []api.CFNamed{z("Example.com", za), z("example.org", zc)}, Tunnels: []api.CFNamed{}, D1Databases: []api.CFNamed{}, Partial: []string{}}
	conf := &api.CFWebConfig{AccountID: cfWebAcct, Zones: []api.CFNamed{z("main", za), z("old", zb)}}
	cfCompare(d, conf)
	if !slices.Equal(d.New.Zones, []api.CFNamed{z("example.org", zc)}) || !slices.Equal(d.Gone.Zones, []api.CFNamed{z("old", zb)}) || d.New.Tunnels == nil || d.Gone.D1Databases == nil {
		t.Fatalf("compare: new %+v gone %+v", d.New, d.Gone)
	}
	// A list Cloudflare answered in part: nothing in it is gone.
	d.Partial = []string{"zones"}
	cfCompare(d, conf)
	if len(d.Gone.Zones) != 0 || len(d.New.Zones) != 1 {
		t.Fatalf("partial: new %+v gone %+v", d.New, d.Gone)
	}
	// Setup, or a configuration of another account: everything is new, nothing gone.
	d.Partial = []string{}
	for _, c := range []*api.CFWebConfig{nil, {AccountID: strings.Repeat("e", 32), Zones: conf.Zones}} {
		cfCompare(d, c)
		if !slices.Equal(d.New.Zones, []api.CFNamed{z("example.com", za), z("example.org", zc)}) || len(d.Gone.Zones) != 0 {
			t.Fatalf("against %+v: new %+v gone %+v", c, d.New, d.Gone)
		}
	}
}

// cfListFull reads every page, and says so only when Cloudflare's answer shows it is all.
func TestCFListFull(t *testing.T) {
	type answer struct {
		total    int  // items in the list
		pages    bool // result_info has total_pages
		count    bool // result_info has total_count
		maxPer   int  // Cloudflare serves at most this many per page, whatever is asked (0: as asked)
		failPage int  // this page is refused (429)
		extra    int  // total_count says this many more than the list has
	}
	var a answer
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if a.maxPer > 0 {
			per = min(per, a.maxPer)
		}
		if page == a.failPage {
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "result": nil})
			return
		}
		items := []any{}
		for i := (page - 1) * per; i < min(page*per, a.total); i++ {
			items = append(items, map[string]any{"id": fmt.Sprint(i)})
		}
		ri := map[string]any{"page": page, "per_page": per}
		if a.pages {
			ri["total_pages"] = (a.total + per - 1) / per
		}
		if a.count {
			ri["total_count"] = a.total + a.extra
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": items, "result_info": ri})
	}))
	defer srv.Close()
	s := &Server{}
	s.cf.opts.HTTPClient = srv.Client()
	for _, c := range []struct {
		a     answer
		limit int
		st    int
		n     int
		full  bool
	}{
		{answer{total: 7, pages: true}, 200, 200, 7, true},
		{answer{total: 120, pages: true}, 200, 200, 120, true},
		{answer{total: 100, count: true}, 200, 200, 100, true},  // exact pages, counted
		{answer{total: 100}, 200, 200, 50, false},               // a full page, no count: cannot tell
		{answer{total: 30}, 200, 200, 30, true},                 // a short page ends it
		{answer{total: 0}, 200, 200, 0, true},                   // an empty list
		{answer{total: 0, count: true, pages: true}, 200, 200, 0, true},
		{answer{total: 260, pages: true}, 200, 200, 250, false}, // more than an item may name
		// Cloudflare serves fewer per page than asked: when it counts, a short page is not the
		// last (else what is configured on later pages would look gone).
		{answer{total: 45, count: true, maxPer: 20}, 200, 200, 45, true},
		{answer{total: 45, pages: true, maxPer: 20}, 200, 200, 45, true},
		// A count that says more than the pages give: not known to be all.
		{answer{total: 30, count: true, extra: 5}, 200, 200, 30, false},
		// A page refused: what came before it, with the refusal's status, not full.
		{answer{total: 120, pages: true, failPage: 2}, 200, 429, 50, false},
		{answer{total: 120, pages: true, failPage: 1}, 200, 429, 0, false},
	} {
		a, calls = c.a, 0
		st, items, full := s.cfListFull(t.Context(), srv.URL, "tok", "/zones?account.id=x", 50, c.limit)
		if st != c.st || len(items) != c.n || full != c.full {
			t.Errorf("%+v: status %d, %d items, full %v (want %d, %d, %v) in %d calls", c.a, st, len(items), full, c.st, c.n, c.full, calls)
		}
	}
}

// An item takes everything its token reaches; a zone the token gains later is shown by Look
// up and served only after a Configure (one tap); a zone it loses shows as gone.
func TestCFItemsEverythingByDefault(t *testing.T) {
	c := newCFItems(t)
	attempt, chk, st := c.check(cfItemA, cfTokA)
	mustStatus(t, "check", st, 200)
	var d api.CFDiscovery
	mustStatus(t, "discover", c.web("POST", "/api/ui/cloudflare/items/discover", map[string]any{"set_id": cfItemA, "attempt_id": attempt, "account_id": cfAcct1}, &d), 200)
	want := []api.CFNamed{{Name: "example.com", ID: cfZone1}, {Name: "example.net", ID: cfZone1b}}
	if !slices.Equal(d.New.Zones, want) || len(d.Gone.Zones) != 0 || len(d.Partial) != 0 || len(d.New.Tunnels) != 0 {
		t.Fatalf("discovery at setup: new %+v gone %+v partial %v", d.New, d.Gone, d.Partial)
	}
	// The page's default: every listed object under its proposed name.
	conf := &api.CFWebConfig{AccountID: cfAcct1, Zones: d.New.Zones, Tunnels: d.New.Tunnels, D1Databases: d.New.D1Databases, Scopes: map[string]api.CFWebScope{}}
	signed, _, st := c.change(api.CFItemChange{Action: "setup", SetID: cfItemA, AttemptID: attempt, AccountID: cfAcct1, Acknowledged: chk.Dangerous, Config: conf,
		OrgID: vOrg, Service: "cloudflare", ServiceTitle: "Cloudflare", Name: "main", Title: "Item main", Auto: []string{api.CFScopeRead, api.CFScopeCachePurge}})
	mustStatus(t, "setup", st, 200)
	// The signed text carries the list itself: fixed at the tap.
	if s, _ := signed["new"].(string); !strings.Contains(s, cfZone1) || !strings.Contains(s, cfZone1b) {
		t.Fatalf("the signed configuration does not list the zones: %v", signed["new"])
	}
	// Every scope is offered; high-risk ones and cf.admin still wait for a tap.
	for _, sc := range []struct {
		scope  string
		params map[string]string
	}{{api.CFScopeAdmin, nil}, {"cf.dns.edit", map[string]string{"zone": "example.net"}}, {"cf.access.apps", nil}} {
		rc, st := c.request(c.agent, pathA, sc.scope, sc.params)
		mustStatus(t, "request "+sc.scope, st, 201)
		if rc.Status != api.StatusPending {
			t.Fatalf("%s approved without a tap: %+v", sc.scope, rc)
		}
	}
	g := c.grant(c.agent, pathA, api.CFScopeRead, nil)

	// The token gains a zone: not served, not nameable.
	const zone3 = "3333333333333333333333333333333d"
	c.fake.mu.Lock()
	c.fake.zones = append(c.fake.zones, cfMultiZone{zone3, "example.org", cfAcct1})
	c.fake.mu.Unlock()
	if _, st := c.request(c.agent, pathA, "cf.dns.edit", map[string]string{"zone": "example.org"}); st == 201 {
		t.Fatal("a zone the token gained later can be named before a Configure")
	}
	if st, _, _ := c.proxied(c.agent, g, pathA, "GET", "/zones/"+zone3+"/dns_records"); st == 200 {
		t.Fatal("a zone the token gained later is served before a Configure")
	}
	lookup := func() *api.CFDiscovery {
		t.Helper()
		c.s.cf.lookMu.Lock()
		c.s.cf.lastLook = time.Time{}
		c.s.cf.lookMu.Unlock()
		x := c.s.cfItems().bySet[cfItemA]
		_, out, st := c.change(api.CFItemChange{Action: "lookup", SetID: cfItemA, TokenRevision: x.Revision, AccountID: cfAcct1})
		mustStatus(t, "lookup", st, 200)
		if out.Lookup == nil {
			t.Fatal("no lookup")
		}
		return out.Lookup
	}
	l := lookup()
	if !slices.Equal(l.New.Zones, []api.CFNamed{{Name: "example.org", ID: zone3}}) || len(l.Gone.Zones) != 0 {
		t.Fatalf("lookup after a zone was added: new %+v gone %+v", l.New, l.Gone)
	}
	// Configure adds it (the owner's tap); then it is nameable.
	x := c.s.cfItems().bySet[cfItemA]
	next := *x.Web
	next.Zones = append(slices.Clone(next.Zones), l.New.Zones...)
	_, _, st = c.change(api.CFItemChange{Action: "configure", SetID: cfItemA, ChainSHA: x.SHA, Config: &next})
	mustStatus(t, "configure", st, 200)
	// Adding a zone widens the auto-approved cf.read: the grant made before it ends.
	if st, _, _ := c.proxied(c.agent, g, pathA, "GET", "/zones/"+zone3+"/dns_records"); st != 403 {
		t.Fatalf("a grant made before the zone was added serves it: %d", st)
	}
	if _, st := c.request(c.agent, pathA, "cf.dns.edit", map[string]string{"zone": "example.org"}); st != 201 {
		t.Fatalf("the added zone cannot be named: %d", st)
	}
	if l := lookup(); len(l.New.Zones) != 0 || len(l.Gone.Zones) != 0 {
		t.Fatalf("lookup after the Configure: new %+v gone %+v", l.New, l.Gone)
	}

	// The token loses a zone: Look up shows it as gone, the configuration keeps it.
	c.fake.mu.Lock()
	c.fake.zones = slices.DeleteFunc(c.fake.zones, func(z cfMultiZone) bool { return z.id == cfZone1b })
	c.fake.mu.Unlock()
	if l := lookup(); !slices.Equal(l.Gone.Zones, []api.CFNamed{{Name: "example.net", ID: cfZone1b}}) || len(l.New.Zones) != 0 {
		t.Fatalf("lookup after a zone was lost: new %+v gone %+v", l.New, l.Gone)
	}
	if x := c.s.cfItems().bySet[cfItemA]; len(x.Web.Zones) != 3 {
		t.Fatalf("a Look up changed the configuration: %+v", x.Web.Zones)
	}
}

// The personal item, against the interop fake: discovery offers every zone, tunnel and
// database under names the configuration takes, and Look up compares with what is named.
func TestCFWebEverythingByDefault(t *testing.T) {
	f, err := fakecf.New(fakecf.Options{Tokens: []string{cfWebTokenA}, AccountID: cfWebAcct, AccountName: "Example account",
		Zones: []fakecf.Named{{Name: "example.com", ID: cfWebZone}, {Name: "example.org", ID: cfWebZone2}}, Tunnels: []fakecf.Named{{Name: "Home_Tunnel", ID: cfWebTunnel}},
		D1: []fakecf.Named{{Name: "App DB", ID: cfWebD1}}})
	requireNoError(t, err)
	srv := httptest.NewServer(f)
	t.Cleanup(func() { srv.Close(); f.Close() })
	c := &cfWeb{vaultEnv: newVaultWith(t, func(o *Options) { o.CloudflareBase = srv.URL + "/client/v4" }), nt: &fakeNtfy{}}
	v := c.view()
	attempt, chk, st := c.check(cfWebTokenA)
	mustStatus(t, "check", st, 200)
	var d api.CFDiscovery
	mustStatus(t, "discover", c.web("POST", "/api/ui/cloudflare/discover", map[string]any{"attempt_id": attempt, "account_id": cfWebAcct}, &d), 200)
	if !slices.Equal(d.New.Zones, []api.CFNamed{{Name: "example.com", ID: cfWebZone}, {Name: "example.org", ID: cfWebZone2}}) ||
		!slices.Equal(d.New.Tunnels, []api.CFNamed{{Name: "home-tunnel", ID: cfWebTunnel}}) || !slices.Equal(d.New.D1Databases, []api.CFNamed{{Name: "app-db", ID: cfWebD1}}) || len(d.Partial) != 0 {
		t.Fatalf("discovery: new %+v partial %v notes %v", d.New, d.Partial, d.Notes)
	}
	conf := &api.CFWebConfig{AccountID: cfWebAcct, Zones: d.New.Zones, Tunnels: d.New.Tunnels, D1Databases: d.New.D1Databases, ProtectedAccessHostnames: []string{"id.example.com"}, Scopes: map[string]api.CFWebScope{}}
	_, _, st = c.change(api.CFChange{Action: "setup", PinnedSHA: v.PinnedSHA, AttemptID: attempt, AccountID: cfWebAcct, Config: conf, Acknowledged: chk.Dangerous})
	mustStatus(t, "setup", st, 200)

	f.AddZone(fakecf.Named{Name: "example.net", ID: strings.Repeat("e", 32)})
	v = c.view()
	_, out, st := c.change(api.CFChange{Action: "lookup", TokenRevision: v.TokenRevision, AccountID: cfWebAcct})
	mustStatus(t, "lookup", st, 200)
	if out.Lookup == nil || !slices.Equal(out.Lookup.New.Zones, []api.CFNamed{{Name: "example.net", ID: strings.Repeat("e", 32)}}) || len(out.Lookup.New.Tunnels) != 0 || len(out.Lookup.Gone.Zones) != 0 {
		t.Fatalf("lookup: %+v", out.Lookup)
	}
	if v := c.view(); len(v.Config.Zones) != 2 {
		t.Fatalf("a Look up changed the configuration: %+v", v.Config.Zones)
	}
}

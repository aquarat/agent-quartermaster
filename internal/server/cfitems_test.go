//go:build linux

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Cloudflare items in any organisation (decision 261205-093808-01). The failures that must not
// happen: a call approved for one item served with another item's token or account, a rule,
// window or auto cap of one item approving another's request, a host learning about items of
// organisations that do not admit it, a configuration change that bypasses the CA-signed chain.

const (
	cfAcct1   = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	cfAcct2   = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
	cfZone1   = "1111111111111111111111111111111a"
	cfZone2   = "2222222222222222222222222222222b"
	cfZone1b  = "1111111111111111111111111111111c"
	cfTokA    = "item-token-AAAA-0123456789abcdef0123"
	cfTokB    = "item-token-BBBB-0123456789abcdef0123"
	cfTokC    = "item-token-CCCC-0123456789abcdef0123"
	cfTokWide = "item-token-WIDE-0123456789abcdef0123"
	cfTokOdd  = "item-token-ODDN-0123456789abcdef0123" // reaches a second account whose name aqmas cannot show
	cfTokMany = "item-token-MANY-0123456789abcdef0123" // a user token with more zone pages than aqmas reads
	cfAcctOdd = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"
	cfOrgB    = "dddddddddddddddddddddddddddddddd"
	cfItemA   = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
	cfItemB   = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2"
	cfItemC   = "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3"
)

// cfMulti is a Cloudflare API with several accounts and tokens bound to them; it records
// which token every call used.
type cfMulti struct {
	mu    sync.Mutex
	toks  map[string]cfMultiTok
	names map[string]string
	zones []cfMultiZone
	calls []cfMultiCall
}
type cfMultiTok struct {
	id, kind string
	accts    []string
}
type cfMultiZone struct{ id, name, acct string }
type cfMultiCall struct{ method, path, query, token string }

func newCFMulti() *cfMulti {
	return &cfMulti{
		toks: map[string]cfMultiTok{
			cfTokA:    {"tok-a", "account", []string{cfAcct1}},
			cfTokC:    {"tok-c", "user", []string{cfAcct1}},
			cfTokB:    {"tok-b", "account", []string{cfAcct2}},
			cfTokWide: {"tok-w", "user", []string{cfAcct1, cfAcct2}},
			cfTokOdd:  {"tok-o", "user", []string{cfAcct1, cfAcctOdd}},
			cfTokMany: {"tok-m", "user", []string{cfAcct1}},
		},
		names: map[string]string{cfAcct1: "Acme", cfAcct2: "Client B", cfAcctOdd: "bad\x01name"},
		zones: []cfMultiZone{{cfZone1, "example.com", cfAcct1}, {cfZone1b, "example.net", cfAcct1}, {cfZone2, "example.com", cfAcct2}},
	}
}

func (f *cfMulti) reaches(t cfMultiTok, acct string) bool {
	for _, a := range t.accts {
		if a == acct {
			return true
		}
	}
	return false
}

func (f *cfMulti) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	f.calls = append(f.calls, cfMultiCall{r.Method, path, r.URL.RawQuery, tok})
	t, ok := f.toks[tok]
	reply := func(st int, result any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		json.NewEncoder(w).Encode(map[string]any{"success": st == 200, "errors": []any{}, "messages": []any{}, "result": result, "result_info": map[string]any{"page": 1, "total_pages": 1}})
	}
	if !ok {
		reply(401, nil)
		return
	}
	zone := func(z cfMultiZone) map[string]any {
		return map[string]any{"id": z.id, "name": z.name, "account": map[string]any{"id": z.acct, "name": f.names[z.acct]}}
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/user/tokens/verify":
		if t.kind != "user" {
			reply(401, nil)
			return
		}
		reply(200, map[string]any{"id": t.id, "status": "active"})
	case len(segs) == 4 && segs[0] == "accounts" && segs[2] == "tokens" && segs[3] == "verify":
		if t.kind != "account" || !f.reaches(t, segs[1]) {
			reply(401, nil)
			return
		}
		reply(200, map[string]any{"id": t.id, "status": "active"})
	case path == "/accounts":
		out := []any{}
		for _, a := range t.accts {
			out = append(out, map[string]any{"id": a, "name": f.names[a]})
		}
		reply(200, out)
	case path == "/user/tokens" || path == "/memberships":
		reply(403, nil)
	case path == "/zones" && tok == cfTokMany && r.URL.Query().Get("account.id") == "":
		out := []any{}
		for i := 0; i < 50; i++ {
			out = append(out, zone(f.zones[0]))
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": out, "result_info": map[string]any{"page": 1, "total_pages": 500}})
	case path == "/zones":
		out := []any{}
		want := r.URL.Query().Get("account.id")
		for _, z := range f.zones {
			if f.reaches(t, z.acct) && (want == "" || want == z.acct) {
				out = append(out, zone(z))
			}
		}
		reply(200, out)
	case len(segs) >= 2 && segs[0] == "zones":
		for _, z := range f.zones {
			if z.id == segs[1] && f.reaches(t, z.acct) {
				if len(segs) == 2 {
					reply(200, zone(z))
				} else {
					reply(200, []any{})
				}
				return
			}
		}
		reply(403, nil)
	case len(segs) >= 2 && segs[0] == "accounts":
		if !f.reaches(t, segs[1]) {
			reply(403, nil)
			return
		}
		if strings.HasSuffix(path, "/r2/buckets") {
			reply(200, map[string]any{"buckets": []any{}})
			return
		}
		reply(200, []any{})
	default:
		reply(200, []any{})
	}
}

func (f *cfMulti) take() []cfMultiCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

type cfItemsEnv struct {
	*vaultEnv
	fake *cfMulti
	srv  *httptest.Server
}

// newCFItems is a sealed broker with two organisations: client-a (admits "workload") and
// client-b (admits "other"), both listing on; both hosts are admitted to personal too.
func newCFItems(t *testing.T) *cfItemsEnv {
	t.Helper()
	f := newCFMulti()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	logs := &syncBuffer{}
	opt := func(o *Options) { o.CloudflareBase = srv.URL + "/client/v4" }
	e := newEnvWith(t, testConfig(t.TempDir()), func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		opt(o)
	})
	e.restartOpts = opt
	e.setupOwner()
	a, b := e.enrollHost("workload"), e.enrollHost("other")
	organise(t, e)
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + vOrg + `','client-a','Client A',1)`,
		`INSERT INTO org_policies VALUES('` + vOrg + `',1,3600,86400,1,3600,86400,1)`,
		`INSERT INTO org_approvers SELECT '` + vOrg + `',id,'approver',1 FROM people WHERE owner=1`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('` + vService + `','` + vOrg + `','paas','PaaS','application',1)`,
		`INSERT INTO org_hosts SELECT '` + vOrg + `',id,1,1 FROM hosts WHERE name='workload'`,
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + cfOrgB + `','client-b','Client B',1)`,
		`INSERT INTO org_policies VALUES('` + cfOrgB + `',1,3600,86400,1,3600,86400,1)`,
		`INSERT INTO org_approvers SELECT '` + cfOrgB + `',id,'approver',1 FROM people WHERE owner=1`,
		`INSERT INTO org_hosts SELECT '` + cfOrgB + `',id,1,1 FROM hosts WHERE name='other'`,
		`INSERT INTO org_flags VALUES('` + vOrg + `',1,1,0)`,
		`INSERT INTO org_flags VALUES('` + cfOrgB + `',1,1,0)`,
	} {
		_, err := e.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	fix := sealBuckets(t, e, logs)
	v := &vaultEnv{env: e, logs: logs, org: vOrg, service: vService, agent: e.agentClient(&a), other: e.agentClient(&b), fix: fix}
	return &cfItemsEnv{vaultEnv: v, fake: f, srv: srv}
}

// check pastes tok for the item set.
func (c *cfItemsEnv) check(set, tok string) (string, api.CFTokenCheck, int) {
	c.t.Helper()
	plain, _ := json.Marshal(map[string]string{"token": tok})
	attempt, enc, ct := c.sealUpload("cf-proxy", set, plain)
	var chk api.CFTokenCheck
	st := c.web("POST", "/api/ui/cloudflare/items/token/check", map[string]any{"set_id": set, "attempt_id": attempt, "enc": enc, "ciphertext": ct}, &chk)
	return attempt, chk, st
}

// change runs preview, challenge and the tap.
func (c *cfItemsEnv) change(ch api.CFItemChange) (map[string]any, api.CFItemApplied, int) {
	c.t.Helper()
	var p api.CFItemPreview
	if st := c.web("POST", "/api/ui/cloudflare/items/preview", ch, &p); st != 200 {
		return nil, api.CFItemApplied{}, st
	}
	if ch.Action == "setup" || ch.Action == "configure" {
		ch.Config = p.New
	}
	var r tapResp
	if st := c.web("POST", "/api/ui/cloudflare/items/challenge", ch, &r); st != 200 {
		return nil, api.CFItemApplied{}, st
	}
	var signed map[string]any
	requireNoError(c.t, json.Unmarshal([]byte(r.Canonical), &signed))
	if signed["object"] != "cloudflare-item" || signed["ends"] != p.Ends && ch.Action != "lookup" {
		c.t.Fatalf("signed text is not the preview: %s", r.Canonical)
	}
	as, pkt := c.fix.tapWith(c.t, c.s, c.auth, r)
	var out api.CFItemApplied
	st := c.web("POST", "/api/ui/cloudflare/items/finish", api.DecideRequest{ChallengeID: r.ChallengeID, Assertion: as, Open: pkt}, &out)
	return signed, out, st
}

func itemConf(acct, zone, zoneID string, protect ...string) *api.CFWebConfig {
	return &api.CFWebConfig{AccountID: acct, Zones: []api.CFNamed{{Name: zone, ID: zoneID}}, ProtectedDNSNames: protect, Scopes: map[string]api.CFWebScope{}}
}

// setup makes an item: org, service, name, token, account, config.
func (c *cfItemsEnv) setup(set, org, service, serviceTitle, name, tok, acct string, conf *api.CFWebConfig) api.CFItemApplied {
	c.t.Helper()
	attempt, chk, st := c.check(set, tok)
	mustStatus(c.t, "token check", st, 200)
	_, out, st := c.change(api.CFItemChange{Action: "setup", SetID: set, AttemptID: attempt, AccountID: acct, Acknowledged: chk.Dangerous, Config: conf,
		OrgID: org, Service: service, ServiceTitle: serviceTitle, Name: name, Title: "Item " + name, Auto: []string{api.CFScopeRead}})
	mustStatus(c.t, "setup "+name, st, 200)
	return out
}

// request asks for scope on item path as host c (its answer and status).
func (c *cfItemsEnv) request(h *http.Client, item, scope string, params map[string]string) (api.RequestCreated, int) {
	c.t.Helper()
	var rc api.RequestCreated
	st := c.host(h, "POST", "/v1/requests", api.AccessRequest{Kind: api.KindCloudflare, Reason: "test", Cloudflare: &api.CloudflareRequest{Scope: scope, Params: params, Item: item}}, &rc)
	return rc, st
}

// grant asks for scope on item and approves it with a tap when it waits; the grant id.
func (c *cfItemsEnv) grant(h *http.Client, item, scope string, params map[string]string) string {
	c.t.Helper()
	rc, st := c.request(h, item, scope, params)
	mustStatus(c.t, "request "+scope+" on "+item, st, 201)
	if rc.Item != item {
		c.t.Fatalf("the answer echoes %q, not %q", rc.Item, item)
	}
	if rc.Status == api.StatusPending {
		mustStatus(c.t, "approve", c.decideTap(c.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 3600}), 200)
	}
	var rs api.RequestStatus
	mustStatus(c.t, "status", c.host(h, "GET", "/v1/requests/"+rc.ID, nil, &rs), 200)
	if rs.Grant == nil || rs.Grant.Cloudflare == nil || rs.Grant.Cloudflare.Item != item {
		c.t.Fatalf("no grant for %s: %+v", item, rs)
	}
	return rs.Grant.ID
}

// proxied makes one call through the proxy: status, body, the item header.
func (c *cfItemsEnv) proxied(h *http.Client, grants, item, method, path string) (int, string, http.Header) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.env.agent.URL+"/cf/client/v4"+path, nil)
	req.Header.Set(api.CFGrantHeader, grants)
	if item != "" {
		req.Header.Set(api.CFItemHeader, item)
	}
	resp, err := h.Do(req)
	requireNoError(c.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

const (
	pathA = "client-a/cloudflare/main"
	pathB = "client-b/cloudflare/main"
	pathC = "client-a/dns/prod"
)

// threeItems sets up A (client-a, account 1, account-owned token), B (client-b, account 2,
// same names as A) and C (client-a, account 1 again, a user token): A and C share account 1.
func threeItems(t *testing.T) *cfItemsEnv {
	c := newCFItems(t)
	c.setup(cfItemA, vOrg, "cloudflare", "Cloudflare", "main", cfTokA, cfAcct1, itemConf(cfAcct1, "example.com", cfZone1, "id.example.com"))
	c.setup(cfItemB, cfOrgB, "cloudflare", "Cloudflare", "main", cfTokB, cfAcct2, itemConf(cfAcct2, "example.com", cfZone2))
	c.setup(cfItemC, vOrg, "dns", "DNS", "prod", cfTokC, cfAcct1, itemConf(cfAcct1, "example.net", cfZone1b, "id.example.com"))
	return c
}

func TestCFItemsOneItemPerCall(t *testing.T) {
	c := threeItems(t)
	// Every item's chain is signed and anchored.
	b, err := os.ReadFile(c.s.cfItemsAnchorPath())
	requireNoError(t, err)
	for _, set := range []string{cfItemA, cfItemB, cfItemC} {
		if !strings.Contains(string(b), set) {
			t.Fatalf("anchor lacks %s: %s", set, b)
		}
		if x := c.s.cfItems().bySet[set]; x == nil || x.Held != "" || x.rt == nil {
			t.Fatalf("item %s not served: %+v", set, x)
		}
	}
	ga := c.grant(c.agent, pathA, api.CFScopeRead, nil)
	gc := c.grant(c.agent, pathC, api.CFScopeRead, nil)
	gb := c.grant(c.other, pathB, api.CFScopeRead, nil)

	// A's grant is served with A's token, A's account, A's names.
	c.fake.take()
	st, body, h := c.proxied(c.agent, ga, pathA, "GET", "/zones")
	if st != 200 || h.Get(api.CFItemHeader) != pathA {
		t.Fatalf("A: %d %s %v", st, body, h)
	}
	for _, call := range c.fake.take() {
		if call.token != cfTokA {
			t.Fatalf("A's call used another token: %+v", call)
		}
		if call.path == "/zones" && !strings.Contains(call.query, "account.id="+cfAcct1) {
			t.Fatalf("GET /zones not limited to A's account: %+v", call)
		}
	}
	// The same zone name in B resolves in B, with B's token.
	st, _, _ = c.proxied(c.other, gb, "", "GET", "/zones/"+cfZone2+"/dns_records")
	calls := c.fake.take()
	if st != 200 || len(calls) == 0 || calls[len(calls)-1].token != cfTokB {
		t.Fatalf("B: %d %+v", st, calls)
	}
	// A's grant cannot reach B's zone (not A's name, not A's account).
	if st, _, _ := c.proxied(c.agent, ga, pathA, "GET", "/zones/"+cfZone2+"/dns_records"); st != 403 {
		t.Fatalf("A reached B's zone: %d", st)
	}
	for _, call := range c.fake.take() {
		if call.token == cfTokB {
			t.Fatal("B's token used for A")
		}
	}
	// Grants of two items in one call: mixed_items (an older CLI offers every grant).
	st, body, h = c.proxied(c.agent, ga+","+gc, "", "GET", "/zones")
	if st != 400 || h.Get(api.CFErrorHeader) != api.CFErrMixedItems {
		t.Fatalf("two items' grants: %d %s", st, body)
	}
	// A's grant offered for C: mixed_items; never served with C's token.
	if st, _, h := c.proxied(c.agent, ga, pathC, "GET", "/zones"); st != 400 || h.Get(api.CFErrorHeader) != api.CFErrMixedItems {
		t.Fatalf("A's grant for C: %d", st)
	}
	if len(c.fake.take()) != 0 {
		t.Fatal("a mixed call reached Cloudflare")
	}
	// Another host's grant is not this host's.
	if st, _, _ := c.proxied(c.agent, gb, "", "GET", "/zones"); st != 404 && st != 403 {
		t.Fatalf("other host's grant: %d", st)
	}
	// The synthetic /accounts names the item's account.
	st, body, _ = c.proxied(c.agent, gc, pathC, "GET", "/accounts")
	if st != 200 || !strings.Contains(body, cfAcct1) || strings.Contains(body, cfAcct2) {
		t.Fatalf("synthetic accounts: %d %s", st, body)
	}
}

func TestCFItemsResolution(t *testing.T) {
	c := threeItems(t)
	// Without a path, a host with two items is told to name one (an older CLI).
	if _, st := c.request(c.agent, "", api.CFScopeRead, nil); st != 404 {
		t.Fatalf("no path, two items: %d", st)
	}
	// "other" has exactly one item: an older CLI keeps working, the answer echoes it.
	rc, st := c.request(c.other, "", api.CFScopeRead, nil)
	if st != 201 || rc.Item != pathB {
		t.Fatalf("no path, one item: %d %+v", st, rc)
	}
	// A host never reaches an item of an organisation that does not admit it, by any name.
	for _, p := range []string{pathA, pathC, "client-a/cloudflare/nope"} {
		if _, st := c.request(c.other, p, api.CFScopeRead, nil); st != 404 {
			t.Fatalf("other asked for %s: %d", p, st)
		}
	}
	// The listing shows only the admitting organisations' items.
	var l api.CFItemList
	mustStatus(t, "items", c.host(c.other, "GET", "/v1/cf/items", nil, &l), 200)
	if len(l.Items) != 1 || l.Items[0].Path != pathB || l.Items[0].AccountID != cfAcct2 || len(l.Items[0].Zones) != 1 {
		t.Fatalf("other's items: %+v", l)
	}
	mustStatus(t, "items", c.host(c.agent, "GET", "/v1/cf/items", nil, &l), 200)
	if len(l.Items) != 2 {
		t.Fatalf("workload's items: %+v", l)
	}
	// aqmas ls: the use line names the path.
	cat, _ := c.hostCatalogue(c.other)
	found := false
	for _, cr := range cat.Credentials {
		if cr.Path == pathB {
			found = cr.Kind == "cloudflare-proxy" && strings.Contains(cr.Use, pathB) && cr.Cloudflare != nil
		}
		if strings.HasPrefix(cr.Path, "client-a/") {
			t.Fatalf("other sees %s", cr.Path)
		}
	}
	if !found {
		t.Fatalf("B not listed: %+v", cat)
	}
	// The catalogue is the item's, echoing its path.
	var cc api.CFCatalogue
	mustStatus(t, "catalogue", c.host(c.agent, "GET", "/v1/cf/catalogue?item="+pathC, nil, &cc), 200)
	if cc.Item != pathC || cc.AccountID != cfAcct1 || len(cc.Zones) != 1 || cc.Zones[0].Name != "example.net" {
		t.Fatalf("catalogue: %+v", cc)
	}
	// A Cloudflare item is never delivered: run/get refuse it (it has no env revision).
	if st := c.host(c.agent, "GET", "/v2/env/set?path="+pathA, nil, nil); st != 404 {
		t.Fatalf("a Cloudflare item has an env binding: %d", st)
	}
}

func TestCFItemsRulesPerItem(t *testing.T) {
	c := threeItems(t)
	params := map[string]string{"zone": "example.com"}
	// An "approve similar" rule made for A ...
	rc, st := c.request(c.agent, pathA, api.CFScopeDNSEdit, params)
	mustStatus(t, "request", st, 201)
	mustStatus(t, "approve with a rule", c.decideTap(c.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 3600, StandingHours: 2}), 200)
	// ... approves the same request for A again ...
	if rc2, _ := c.request(c.agent, pathA, api.CFScopeDNSEdit, params); rc2.Status != api.StatusApproved {
		t.Fatalf("the rule did not approve A's request: %+v", rc2)
	}
	// ... but never C's, though scope, parameters and account would match (C names
	// example.net; give C the same zone name to be sure the item is what differs).
	if rc3, st := c.request(c.agent, pathC, api.CFScopeDNSEdit, map[string]string{"zone": "example.net"}); st != 201 || rc3.Status != api.StatusPending {
		t.Fatalf("A's rule approved C's request: %d %+v", st, rc3)
	}
	// The auto cap counts per item.
	for i := 0; i < MaxAutoCFGrants; i++ {
		if rc, _ := c.request(c.agent, pathA, api.CFScopeRead, nil); rc.Status != api.StatusApproved {
			// the bucket was opened by the taps above; auto-approval works
			t.Fatalf("auto %d: %+v", i, rc)
		}
	}
	if _, st := c.request(c.agent, pathA, api.CFScopeRead, nil); st != http.StatusTooManyRequests {
		t.Fatalf("cap on A: %d", st)
	}
	// C's own bucket was never opened: its cf.read waits for a tap (A's open bucket does
	// not serve C), and A's cap does not refuse it.
	if rc, st := c.request(c.agent, pathC, api.CFScopeRead, nil); st != 201 || rc.Status != api.StatusPending {
		t.Fatalf("C's request: %d %+v", st, rc)
	}
}

func TestCFItemsTokenRules(t *testing.T) {
	c := newCFItems(t)
	// A user token reaching two accounts is refused, with the fix in words.
	if _, _, st := c.check(cfItemA, cfTokWide); st != 400 {
		t.Fatalf("wide token: %d", st)
	}
	// The personal service is not an item's.
	attempt, chk, st := c.check(cfItemA, cfTokA)
	mustStatus(t, "check", st, 200)
	pers, _ := c.s.store.Q().PersonalOrg(t.Context())
	if _, _, st := c.change(api.CFItemChange{Action: "setup", SetID: cfItemA, AttemptID: attempt, AccountID: cfAcct1, Acknowledged: chk.Dangerous, Config: itemConf(cfAcct1, "example.com", cfZone1),
		OrgID: pers, Service: "dns-cdn", Name: "two", Title: "Two"}); st != 400 {
		t.Fatalf("an item in personal/dns-cdn: %d", st)
	}
	// Nothing of the token is stored anywhere but the bucket.
	c.setup(cfItemA, vOrg, "cloudflare", "Cloudflare", "main", cfTokA, cfAcct1, itemConf(cfAcct1, "example.com", cfZone1))
	for _, ext := range []string{"", "-wal"} {
		if b, err := os.ReadFile(DBPath(c.cfg.DataDir) + ext); err == nil && strings.Contains(string(b), cfTokA) {
			t.Fatal("the token is in the database")
		}
	}
	if strings.Contains(c.logs.String(), cfTokA) || strings.Contains(c.seen.String(), cfTokA) {
		t.Fatal("the token leaked")
	}
}

func TestCFItemsSharedRails(t *testing.T) {
	c := threeItems(t)
	gc := c.grant(c.agent, pathC, api.CFScopeRead, nil)
	xa := c.s.cfItems().bySet[cfItemA]
	xc := c.s.cfItems().bySet[cfItemC]
	// A new item on account 1 must take the account's rails.
	const cfItemD = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4"
	attempt, chk, st := c.check(cfItemD, cfTokA)
	mustStatus(t, "check", st, 200)
	if _, _, st := c.change(api.CFItemChange{Action: "setup", SetID: cfItemD, AttemptID: attempt, AccountID: cfAcct1, Acknowledged: chk.Dangerous, Config: itemConf(cfAcct1, "example.com", cfZone1),
		OrgID: vOrg, Service: "cloudflare", Name: "loose", Title: "Loose"}); st != 400 {
		t.Fatalf("an item without the account's rails: %d", st)
	}
	// Changing A's rails writes C's chain too and ends C's grants.
	conf := *xa.Web
	conf.ProtectedDNSNames = []string{"id.example.com", "mail.example.com"}
	signed, _, st := c.change(api.CFItemChange{Action: "configure", SetID: cfItemA, ChainSHA: xa.SHA, Config: &conf})
	mustStatus(t, "configure rails", st, 200)
	if !strings.Contains(signed["shared"].(string), cfItemC) || signed["ends"] != cfItemEndsAccount {
		t.Fatalf("the text does not name C: %v", signed)
	}
	yc := c.s.cfItems().bySet[cfItemC]
	if yc.N != xc.N+1 || len(yc.Web.ProtectedDNSNames) != 2 || yc.Held != "" {
		t.Fatalf("C's rails: %+v", yc)
	}
	if st, _, _ := c.proxied(c.agent, gc, pathC, "GET", "/zones"); st != 403 {
		t.Fatalf("C's grant survived the rails change: %d", st)
	}
	// B (another account) is untouched.
	if c.s.cfItems().bySet[cfItemB].N != 1 {
		t.Fatal("B's chain moved")
	}
}

func TestCFItemsChainTamperHoldsOneItem(t *testing.T) {
	c := threeItems(t)
	// A writer of the database alone cannot change A's configuration: a forged row does not
	// verify (no SSH CA), and at the next start A is held, the others serve.
	_, err := c.s.store.DB().Exec(`DROP TRIGGER cf_item_configs_no_update`)
	requireNoError(t, err)
	wide := `{"account_id":"` + cfAcct1 + `","d1_databases":[],"email_forward_allow":[],"protected_access_hostnames":[],"protected_dns_names":[],"scopes":{},"traefik_origin":"","traefik_plain_origins":[],"tunnels":[],"worker_bindings":[],"zones":[{"id":"` + cfZone2 + `","name":"example.org"}]}`
	_, err = c.s.store.DB().Exec(`UPDATE cf_item_configs SET config=?,sha256=? WHERE set_id=?`, wide, cfSHA(wide), cfItemA)
	requireNoError(t, err)
	c.restart(c.logs)
	m := c.s.cfItems()
	if x := m.bySet[cfItemA]; x == nil || x.Held == "" || x.rt != nil {
		t.Fatalf("A not held: %+v", x)
	}
	for _, set := range []string{cfItemB, cfItemC} {
		if x := m.bySet[set]; x == nil || x.Held != "" {
			t.Fatalf("%s held too: %+v", set, x)
		}
	}
	if _, st := c.request(c.agent, pathA, api.CFScopeRead, nil); st != 409 {
		t.Fatalf("held A: %d", st)
	}
}

func TestCFItemsAnchorRollback(t *testing.T) {
	c := threeItems(t)
	xa := c.s.cfItems().bySet[cfItemA]
	conf := *xa.Web
	conf.Zones = append(conf.Zones, api.CFNamed{Name: "example.net", ID: cfZone1b})
	_, _, st := c.change(api.CFItemChange{Action: "configure", SetID: cfItemA, ChainSHA: xa.SHA, Config: &conf})
	mustStatus(t, "configure", st, 200)
	// An older database (the second row gone): A is held until confirmed, C and B serve.
	_, err := c.s.store.DB().Exec(`DROP TRIGGER cf_item_configs_no_delete`)
	requireNoError(t, err)
	_, err = c.s.store.DB().Exec(`DELETE FROM cf_item_configs WHERE set_id=? AND n=2`, cfItemA)
	requireNoError(t, err)
	c.restart(c.logs)
	x := c.s.cfItems().bySet[cfItemA]
	if x == nil || x.HeldKind != cfHeldAnchor {
		t.Fatalf("A not held for its anchor: %+v", x)
	}
	if c.s.cfItems().bySet[cfItemC].Held != "" {
		t.Fatal("C held for A's anchor")
	}
	// Confirm (one tap): served again, the anchor moves to what the database holds.
	_, _, st = c.change(api.CFItemChange{Action: "confirm", SetID: cfItemA})
	mustStatus(t, "confirm", st, 200)
	if x := c.s.cfItems().bySet[cfItemA]; x.Held != "" || x.N != 1 {
		t.Fatalf("A after confirm: %+v", x)
	}
	c.restart(c.logs)
	if x := c.s.cfItems().bySet[cfItemA]; x.Held != "" {
		t.Fatalf("A held again after confirm: %+v", x)
	}
}

func TestCFItemsAdminZoneOwnership(t *testing.T) {
	c := threeItems(t)
	// cf.admin on A may reach account 1's zones A does not name, never account 2's.
	rc, st := c.request(c.agent, pathA, api.CFScopeAdmin, nil)
	mustStatus(t, "admin request", st, 201)
	mustStatus(t, "approve admin", c.decideTap(c.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 600}), 200)
	var rs api.RequestStatus
	mustStatus(t, "status", c.host(c.agent, "GET", "/v1/requests/"+rc.ID, nil, &rs), 200)
	g := rs.Grant.ID
	if st, _, _ := c.proxied(c.agent, g, pathA, "GET", "/zones/"+cfZone1b+"/dns_records"); st != 200 {
		t.Fatalf("admin on its account's zone: %d", st)
	}
	if st, body, _ := c.proxied(c.agent, g, pathA, "GET", "/zones/"+cfZone2+"/dns_records"); st != 403 || !strings.Contains(body, "not in this item") {
		t.Fatalf("admin on another account's zone: %d %s", st, body)
	}
	// Upper case does not get around it.
	c.fake.take()
	if st, body, _ := c.proxied(c.agent, g, pathA, "GET", "/ZONES/"+cfZone2+"/dns_records"); st == 200 {
		t.Fatalf("admin on another account's zone in upper case: %d %s", st, body)
	}
	for _, call := range c.fake.take() {
		if strings.Contains(strings.ToLower(call.path), cfZone2+"/dns_records") {
			t.Fatalf("another account's zone reached Cloudflare: %+v", call)
		}
	}
}

func TestCFItemsRemove(t *testing.T) {
	c := threeItems(t)
	ga := c.grant(c.agent, pathA, api.CFScopeRead, nil)
	x := c.s.cfItems().bySet[cfItemA]
	_, _, st := c.change(api.CFItemChange{Action: "remove", SetID: cfItemA, ChainSHA: x.SHA})
	mustStatus(t, "remove", st, 200)
	if c.s.cfItems().bySet[cfItemA] != nil {
		t.Fatal("A still served")
	}
	if st, _, _ := c.proxied(c.agent, ga, pathA, "GET", "/zones"); st != 404 {
		t.Fatalf("A's grant after removal: %d", st)
	}
	var n int
	requireNoError(t, c.s.store.DB().QueryRow(`SELECT count(*) FROM cf_item_configs WHERE set_id=?`, cfItemA).Scan(&n))
	if n != 2 {
		t.Fatalf("the chain should end in a removal row: %d rows", n)
	}
	// The path is free again; a restart serves the rest.
	c.restart(c.logs)
	if c.s.cfItems().bySet[cfItemC] == nil || c.s.cfItems().bySet[cfItemC].Held != "" {
		t.Fatal("C after A's removal")
	}
}

func TestCFItemsBucketsAndSnapshots(t *testing.T) {
	c := threeItems(t)
	ga := c.grant(c.agent, pathA, api.CFScopeRead, nil)
	// The grant list names each grant's item (the CLI offers one item's grants per call).
	var gl api.GrantList
	mustStatus(t, "grants", c.host(c.agent, "GET", "/v1/grants?active=1", nil, &gl), 200)
	if len(gl.Grants) != 1 || gl.Grants[0].Item != pathA {
		t.Fatalf("grant list: %+v", gl)
	}
	// Snapshots are read through the grant's own item only.
	var sl api.CFSnapshotList
	if st := c.host(c.agent, "GET", "/v1/cf/snapshots?item="+pathA, nil, &sl); st != 200 {
		t.Fatalf("A's snapshots: %d", st)
	}
	if st := c.host(c.agent, "GET", "/v1/cf/snapshots?item="+pathC, nil, nil); st != 403 && st != 423 {
		t.Fatalf("C's snapshots with A's grant: %d", st)
	}
	if st := c.host(c.agent, "GET", "/v1/cf/snapshots?item="+pathB, nil, nil); st != 404 {
		t.Fatalf("B's snapshots from a host B's organisation does not admit: %d", st)
	}
	// The recovery drill opens every item's record bound to its own account, and a rekey of
	// client-a's scope re-seals both of its items' records.
	requireNoError(t, c.drill())
	mustStatus(t, "rekey", c.control(map[string]any{"action": "rekey", "scope": vOrg}, nil), 200)
	requireNoError(t, c.drill())
	if st, _, _ := c.proxied(c.agent, ga, pathA, "GET", "/zones"); st != 200 && st != 423 {
		t.Fatalf("A right after the rekey: %d", st)
	}
	ga = c.grant(c.agent, pathA, api.CFScopeDNSEdit, map[string]string{"zone": "example.com"}) // a tap opens A's bucket again
	c.fake.take()
	if st, _, _ := c.proxied(c.agent, ga, pathA, "GET", "/zones/"+cfZone1+"/dns_records"); st != 200 {
		t.Fatalf("A after the rekey: %d", st)
	}
	for _, call := range c.fake.take() {
		if call.token != cfTokA {
			t.Fatalf("A's token after the rekey: %+v", call)
		}
	}
	// A record moved to another item's bucket does not open there (bound to set and account).
	ra, err := c.s.store.Q().BucketByRef(t.Context(), "cf-proxy", cfItemA)
	requireNoError(t, err)
	rc, err := c.s.store.Q().BucketByRef(t.Context(), "cf-proxy", cfItemC)
	requireNoError(t, err)
	requireNoError(t, c.s.store.Q().UpdateBucketPayload(t.Context(), rc.ID, ra.Payload))
	if _, err := c.s.cfItemToken(t.Context(), cfItemC); err == nil {
		t.Fatal("A's record opened as C's")
	}
}

func TestCFItemsRailsHoldEndsGrants(t *testing.T) {
	c := threeItems(t)
	ctx := t.Context()
	ga := c.grant(c.agent, pathA, api.CFScopeRead, nil)
	old := c.s.cf.rt.Load()
	t.Cleanup(func() { c.s.cf.rt.Store(old) })
	// The personal item comes to account 1 with other rails (a reviewed file change): A and C
	// are held for their rails and what they had ends at once.
	personal := &config.Cloudflare{Enabled: true, AccountID: cfAcct1, ProtectedDNSNames: []string{"other.example.com"}}
	c.s.cf.rt.Store(&cfRuntime{conf: personal})
	c.s.cfPersonalChanged(ctx, nil, cfWebFrom(personal))
	for _, set := range []string{cfItemA, cfItemC} {
		if x := c.s.cfItems().bySet[set]; x.HeldKind != cfHeldRails {
			t.Fatalf("%s not held for its rails: %+v", set, x)
		}
	}
	if c.s.cfItems().bySet[cfItemB].Held != "" {
		t.Fatal("B (another account) held")
	}
	// The rails agree again before any Confirm: the hold lifts, the grant stays ended.
	c.s.cf.rt.Store(old)
	requireNoError(t, c.s.rebuildCFItems(ctx))
	if x := c.s.cfItems().bySet[cfItemA]; x.Held != "" {
		t.Fatalf("A still held: %+v", x)
	}
	if st, _, _ := c.proxied(c.agent, ga, pathA, "GET", "/zones"); st == 200 {
		t.Fatal("a grant revived when the rails agreed again")
	}
	// The same when only the rebuild sees the difference (a restart, a file change): the
	// first rebuild that holds an item ends its grants.
	gc := c.grant(c.agent, pathC, api.CFScopeRead, nil)
	c.s.cf.rt.Store(&cfRuntime{conf: personal})
	requireNoError(t, c.s.rebuildCFItems(ctx))
	c.s.cf.rt.Store(old)
	requireNoError(t, c.s.rebuildCFItems(ctx))
	if st, _, _ := c.proxied(c.agent, gc, pathC, "GET", "/zones"); st == 200 {
		t.Fatal("C's grant survived its rails hold")
	}
}

func TestCFItemsOneAccountEdges(t *testing.T) {
	c := newCFItems(t)
	// A second account whose name aqmas cannot show still counts.
	if _, _, st := c.check(cfItemA, cfTokOdd); st != 400 {
		t.Fatalf("a token reaching an unnamed second account: %d", st)
	}
	// More zone pages than aqmas reads: it cannot tell, so it refuses.
	if _, _, st := c.check(cfItemA, cfTokMany); st != 400 {
		t.Fatalf("a token with too many zones to check: %d", st)
	}
}

func TestCFItemsHeldWordsForHosts(t *testing.T) {
	c := threeItems(t)
	x := c.s.cfItems().bySet[cfItemB]
	secret := "its token reaches account " + cfAcct1 + ", not the item's"
	c.s.cfItemHoldToken(t.Context(), x, secret)
	c.seen.Reset()
	var rc api.RequestCreated
	st := c.host(c.other, "POST", "/v1/requests", api.AccessRequest{Kind: api.KindCloudflare, Reason: "t", Cloudflare: &api.CloudflareRequest{Scope: api.CFScopeRead, Item: pathB}}, &rc)
	if st != 409 {
		t.Fatalf("held B: %d", st)
	}
	var l api.CFItemList
	mustStatus(t, "items", c.host(c.other, "GET", "/v1/cf/items", nil, &l), 200)
	cat, _ := c.hostCatalogue(c.other)
	if len(l.Items) != 1 || l.Items[0].Held != cfHeldWords || strings.Contains(c.seen.String(), cfAcct1) {
		t.Fatalf("a host learned why: %+v / %+v", l, cat)
	}
	// The owner sees why.
	var v api.CFItemsView
	mustStatus(t, "view", c.web("GET", "/api/ui/cloudflare/items", nil, &v), 200)
	for _, it := range v.Items {
		if it.SetID == cfItemB && it.Held != secret {
			t.Fatalf("the owner's view: %+v", it)
		}
	}
}

// An item's description reaches hosts in aqmas cf items and aqmas ls, marked untrusted, only
// through the organisations that admit them (decision 261205-093808-01 items 9-10).
func TestCFItemsDescription(t *testing.T) {
	c := threeItems(t)
	ctx := context.Background()
	err := c.s.store.Tx(ctx, func(q *store.Q) error {
		_, err := q.WriteDescription(ctx, cfItemB, 1, describe.Description{Text: "Production DNS for client B.", Facts: []describe.Fact{{Label: "Cloudflare login", Value: "ops@example.com"}}}, store.DescriptionAuthor{}, c.s.now())
		return err
	})
	requireNoError(t, err)
	var l api.CFItemList
	mustStatus(t, "items", c.host(c.other, "GET", "/v1/cf/items", nil, &l), 200)
	if len(l.Items) != 1 || l.Items[0].Description == nil || !l.Items[0].Description.Untrusted || l.Items[0].Description.Description.Text != "Production DNS for client B." {
		t.Fatalf("other's item lacks its description: %+v", l)
	}
	cat, _ := c.hostCatalogue(c.other)
	for _, cr := range cat.Credentials {
		if cr.Path == pathB && (cr.Description == nil || !cr.Description.Untrusted) {
			t.Fatalf("aqmas ls lacks B's description: %+v", cr)
		}
	}
	// The workload host is not admitted to B's organisation: neither the item nor its
	// description reaches it.
	var w api.CFItemList // a fresh value: decoding into l would keep its Description
	mustStatus(t, "items", c.host(c.agent, "GET", "/v1/cf/items", nil, &w), 200)
	for _, it := range w.Items {
		if it.Path == pathB || it.Description != nil {
			t.Fatalf("workload sees %s / a description: %+v", it.Path, it)
		}
	}
}

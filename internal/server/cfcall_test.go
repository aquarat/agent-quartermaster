package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Forgejo #25: aqmas has no deny-list of its own (decision 261217-213025-01).

// On a sealed broker installed with this release, a call the former built-in list refused
// (temporary R2 credentials: a credential usable outside aqmas) is asked for as itself, shown
// on a red card that offers no "don't ask again", approved and made; cf.admin cannot make it;
// without a grant it is refused. Once the broker counts as upgraded, the preset applies.
func TestCFItemsCallRequestedApprovedMade(t *testing.T) {
	c := threeItems(t)
	temp := "/accounts/" + cfAcct1 + "/r2/temp-access-credentials"
	admin := c.grant(c.agent, pathA, api.CFScopeAdmin, nil)
	st, body, hdr := c.proxied(c.agent, admin, pathA, "POST", temp)
	if st != 403 || hdr.Get(api.CFErrorHeader) != api.CFErrNoGrant || hdr.Get(api.CFNeedsScopeHeader) != "cf.call method=POST;path="+temp {
		t.Fatalf("cf.admin on a credential call: %d %q %s", st, hdr.Get(api.CFNeedsScopeHeader), body)
	}
	params := map[string]string{api.CFParamMethod: "POST", api.CFParamPath: temp}
	rc, st := c.request(c.agent, pathA, api.CFScopeCall, params)
	mustStatus(t, "cf.call request", st, 201)
	if rc.Status != api.StatusPending {
		t.Fatalf("cf.call approved without a tap: %+v", rc)
	}
	var it api.PendingItem
	mustStatus(t, "card", c.webDo("GET", "/api/ui/requests/"+rc.ID, nil, &it), 200)
	pc := it.Cloudflare
	if it.Risk != "high" || pc.Risk != api.CFRiskAdmin || pc.StandingAllowed || pc.ScopeParams != "method=POST;path="+temp || it.TTLMax > 3600 {
		t.Fatalf("card %+v %+v", it, pc)
	}
	if notes := strings.Join(pc.Notes, " "); !strings.Contains(notes, "Ending the grant does not revoke it") || !strings.Contains(notes, "temporary R2 access keys") {
		t.Fatalf("card notes %q", pc.Notes)
	}
	if _, st := c.challenge("/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", StandingHours: 1}); st != 400 {
		t.Fatalf("don't ask again for cf.call: HTTP %d", st)
	}
	if _, st := c.challenge("/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 7200}); st != 400 {
		t.Fatalf("cf.call beyond an hour: HTTP %d", st)
	}
	mustStatus(t, "approve", c.decideTap(c.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 600}), 200)
	var rs api.RequestStatus
	mustStatus(t, "status", c.host(c.agent, "GET", "/v1/requests/"+rc.ID, nil, &rs), 200)
	if rs.Grant == nil || rs.Grant.Cloudflare.Scope != api.CFScopeCall {
		t.Fatalf("grant %+v", rs.Grant)
	}
	one := rs.Grant.ID
	c.fake.take()
	if st, body, _ := c.proxied(c.agent, one, pathA, "POST", temp); st != 200 {
		t.Fatalf("the granted call: %d %s", st, body)
	}
	if calls := c.fake.take(); len(calls) != 1 || !strings.HasSuffix(calls[0].path, temp) {
		t.Fatalf("upstream %+v", calls)
	}
	if st, _, hdr := c.proxied(c.agent, one, pathA, "GET", "/accounts/"+cfAcct1+"/r2/buckets"); st != 403 || hdr.Get(api.CFErrorHeader) != api.CFErrNoGrant {
		t.Fatalf("cf.call made another call: %d", st)
	}
	// The same request again is never approved by itself.
	if rc2, st := c.request(c.agent, pathA, api.CFScopeCall, params); st != 201 || rc2.Status != api.StatusPending {
		t.Fatalf("second cf.call request: %d %+v", st, rc2)
	}
	if st, _, hdr := c.proxied(c.agent, "", pathA, "POST", temp); st != 403 || hdr.Get(api.CFErrorHeader) != api.CFErrNoGrant {
		t.Fatalf("no grant: %d", st)
	}

	// A broker upgraded from an earlier release keeps the former list until the owner chooses.
	requireNoError(t, c.s.store.Q().SetCFDenyLegacy(context.Background(), true, time.Now()))
	c.restart(c.logs)
	admin = c.grant(c.agent, pathA, api.CFScopeAdmin, nil) // the tap opens the item's bucket again
	st, body, hdr = c.proxied(c.agent, admin+","+one, pathA, "POST", temp)
	if st != 403 || hdr.Get(api.CFErrorHeader) != api.CFErrDenied || !strings.Contains(body, "preset entry") {
		t.Fatalf("legacy preset: %d %s", st, body)
	}
	if _, st := c.request(c.agent, pathA, api.CFScopeCall, params); st != 400 {
		t.Fatalf("cf.call for a preset call: HTTP %d", st)
	}
}

// The same on a broker configured from the file (no organisations): the request, the card,
// the tap and the call through the real proxy; the owner's entry refuses cf.admin, naming it.
func TestCFCallFileConfigured(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.EscapedPath())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"errors":[],"messages":[],"result":{"ok":true}}`))
	}))
	defer upstream.Close()
	cfg := cfConfig(t, false)
	cfg.Cloudflare.APIBase = upstream.URL + "/client/v4"
	cfg.Cloudflare.AllowInsecureAPIBase = true
	cfg.Cloudflare.Deny = []string{"GET /user/tokens"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e := newEnvWith(t, cfg, func(o *Options) { o.HTTPClient = upstream.Client() })
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	call := func(method, path, grant string) (*http.Response, string) {
		req, _ := http.NewRequest(method, e.agent.URL+"/cf/client/v4"+path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		if grant != "" {
			req.Header.Set(api.CFGrantHeader, grant)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	tunnel := "/accounts/" + testAcct + "/cfd_tunnel/7e570b05-0000-4000-8000-000000000000/token"
	resp, body := call("GET", tunnel, "")
	if resp.StatusCode != 403 || resp.Header.Get(api.CFErrorHeader) != api.CFErrNoGrant || !strings.Contains(body, "no grant covers it: ask with cf.call") {
		t.Fatalf("no grant: %d %s", resp.StatusCode, body)
	}
	rc, st := e.cfRequest(c, api.CFScopeCall, map[string]string{"method": "GET", "path": tunnel}, "", 0)
	mustStatus(t, "request", st, 201)
	it := e.item(rc.ID)
	if it.Cloudflare.Risk != api.CFRiskAdmin || it.Cloudflare.StandingAllowed || it.TTLRequested != 900 || !strings.Contains(strings.Join(it.Cloudflare.Notes, " "), "run token") {
		t.Fatalf("card %+v %+v", it, it.Cloudflare)
	}
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve"}), 200)
	rs, _ := e.status(c, rc.ID, "")
	resp, body = call("GET", tunnel, rs.Grant.ID)
	if resp.StatusCode != 200 || resp.Header.Get(api.CFGrantUsedHeader) != rs.Grant.ID {
		t.Fatalf("granted call: %d %s", resp.StatusCode, body)
	}
	// The owner's entry: refused for cf.admin, naming the entry; not even asked for as itself.
	adm, _ := e.cfRequest(c, api.CFScopeAdmin, nil, "", 0)
	mustStatus(t, "approve admin", e.approve("/api/ui/requests/"+adm.ID, "decide", api.ChallengeRequest{Action: "approve"}), 200)
	ars, _ := e.status(c, adm.ID, "")
	resp, body = call("GET", "/user/tokens", ars.Grant.ID)
	if resp.StatusCode != 403 || resp.Header.Get(api.CFErrorHeader) != api.CFErrDenied || !strings.Contains(body, `the owner's deny-list has this: entry \"GET /user/tokens\"`) {
		t.Fatalf("owner's entry: %d %s", resp.StatusCode, body)
	}
	if _, st := e.cfRequest(c, api.CFScopeCall, map[string]string{"method": "GET", "path": "/user/tokens"}, "", 0); st != 400 {
		t.Fatalf("cf.call for a denied call: HTTP %d", st)
	}
	// Anything else cf.admin may make, the token permission groups included.
	if resp, body := call("GET", "/user/tokens/permission_groups", ars.Grant.ID); resp.StatusCode != 403 {
		t.Fatalf("below an owner's entry: %d %s", resp.StatusCode, body)
	}
	if resp, body := call("POST", "/zones", ars.Grant.ID); resp.StatusCode != 200 {
		t.Fatalf("zone creation with cf.admin: %d %s", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, s := range seen {
		if strings.Contains(s, "/user/tokens") {
			t.Fatalf("a denied call went upstream: %s", s)
		}
	}
}

// The store decides once whether a database was in use before #25: a new one was not.
func TestCFDenyLegacyMarker(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir + "/fresh.db")
	requireNoError(t, err)
	if v, err := st.Q().CFDenyLegacy(context.Background()); err != nil || v {
		t.Fatalf("fresh database: %v %v", v, err)
	}
	// Activity, then a reopen: still a new installation (the answer is never changed).
	requireNoError(t, st.Q().Audit(context.Background(), time.Now(), "test", "x", "y", ""))
	st.Close()
	st, err = store.Open(dir + "/fresh.db")
	requireNoError(t, err)
	if v, _ := st.Q().CFDenyLegacy(context.Background()); v {
		t.Fatal("a new installation became legacy")
	}
	// A database in use before the table existed is an upgrade.
	_, err = st.DB().Exec(`DROP TABLE cf_deny_legacy`)
	requireNoError(t, err)
	st.Close()
	st, err = store.Open(dir + "/fresh.db")
	requireNoError(t, err)
	defer st.Close()
	if v, _ := st.Q().CFDenyLegacy(context.Background()); !v {
		t.Fatal("an upgraded database is not legacy")
	}
}

// A card that passes a guard rail (the owner's answer on #25): short (at most 15 minutes),
// red, names the guard and what it protects, never "don't ask again"; a guard the operator
// made non-requestable cannot be asked for.
func TestCFCallGuardOverrideCard(t *testing.T) {
	cfg := cfConfig(t, false)
	cfg.Cloudflare.GuardsNotRequestable = []string{"dns-protected"}
	requireNoError(t, cfg.Validate())
	e := newCFEnv(t, cfg)
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	apps := "/accounts/" + testAcct + "/access/apps"
	params := map[string]string{"method": "POST", "path": apps, "override": "access-protected-hostname"}
	rc, st := e.cfRequest(c, "cf.call", params, "", 3600)
	mustStatus(t, "request", st, 201)
	e.pushes.waitFor(t, "wants to PASS GUARD RAIL access-protected-hostname for POST "+apps)
	it := e.item(rc.ID)
	if it.TTLRequested != 900 || it.TTLMax != 900 || it.Risk != "high" || it.Cloudflare.Risk != "admin" || it.Cloudflare.StandingAllowed {
		t.Fatalf("card %+v %+v", it, it.Cloudflare)
	}
	if notes := strings.Join(it.Cloudflare.Notes, " "); !strings.Contains(notes, "GUARD RAIL PASSED for this call: access-protected-hostname. It protects: the protected hostnames") {
		t.Fatalf("notes %q", notes)
	}
	if _, st := e.challenge("/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 1800}); st != 400 {
		t.Fatalf("beyond 15 minutes: HTTP %d", st)
	}
	if _, st := e.challenge("/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", StandingHours: 1}); st != 400 {
		t.Fatalf("don't ask again: HTTP %d", st)
	}
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 600}), 200)
	if _, st := e.cfRequest(c, "cf.call", map[string]string{"method": "POST", "path": "/zones/" + testZoneID + "/dns_records", "override": "dns-protected"}, "", 0); st != 400 {
		t.Fatalf("a non-requestable guard: HTTP %d", st)
	}
}

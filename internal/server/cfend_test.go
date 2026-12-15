package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// cfEnd is POST /v1/cf/grants/{id}/end[?item=PATH] as host c.
func (e *env) cfEnd(c *http.Client, id, item string) (api.CFGrantEnded, int) {
	e.t.Helper()
	u := e.agent.URL + "/v1/cf/grants/" + id + "/end"
	if item != "" {
		u += "?item=" + item
	}
	var out api.CFGrantEnded
	st, err := agentDo(e.t, c, "POST", u, struct{}{}, &out)
	if err != nil {
		e.t.Fatal(err)
	}
	return out, st
}

func (e *env) hostActiveGrants(c *http.Client) map[string]bool {
	e.t.Helper()
	var gl api.GrantList
	st, err := agentDo(e.t, c, "GET", e.agent.URL+"/v1/grants?active=1", nil, &gl)
	if err != nil || st != 200 {
		e.t.Fatalf("grants: %d %v", st, err)
	}
	out := map[string]bool{}
	for _, g := range gl.Grants {
		out[g.ID] = true
	}
	return out
}

func TestCFHostEndsProxyGrant(t *testing.T) {
	e := newCFEnv(t, cfConfig(t, true))
	e.setupOwner()
	a := e.agentClient(ptr(e.enrollHost("hosta")))
	b := e.agentClient(ptr(e.enrollHost("hostb")))
	params := map[string]string{"zone": "example.net"}
	approved := func(c *http.Client, scope string, standing int) (string, string) {
		rc, _ := e.cfRequest(c, scope, params, "", 3600)
		if rc.Status == api.StatusPending {
			mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 3600, StandingHours: standing}), 200)
		}
		rs, _ := e.status(c, rc.ID, "")
		if rs.Grant == nil {
			t.Fatalf("no grant: %+v", rs)
		}
		return rc.ID, rs.Grant.ID
	}
	req1, g1 := approved(a, "cf.dns.edit", 2) // with "approve similar for 2 hours"
	_, g2 := approved(a, "cf.rulesets", 0)
	_, gb := approved(b, "cf.rulesets", 0)
	ha, _ := e.s.Store().Q().ActiveHostByName(context.Background(), "hosta")
	src := cfGrantSource{s: e.s}

	// Another host's grant: not found, and untouched.
	if _, st := e.cfEnd(a, gb, ""); st != 404 {
		t.Fatalf("another host's grant: HTTP %d", st)
	}
	if !e.hostActiveGrants(b)[gb] {
		t.Fatal("another host's grant ended")
	}
	// Another item named: not found.
	if _, st := e.cfEnd(a, g1, "acme/cloudflare/main"); st != 404 {
		t.Fatalf("other item: HTTP %d", st)
	}
	if _, st := e.cfEnd(a, g1, "not-a-path"); st != 400 {
		t.Fatalf("bad item: HTTP %d", st)
	}

	// One grant, on its item: ended at once, no card.
	out, st := e.cfEnd(a, g1, cfProxyPath)
	mustStatus(t, "end", st, 200)
	if out.ID != g1 || out.Item != cfProxyPath || out.Scope != "cf.dns.edit" || out.ScopeParams != "zone=example.net" || out.Mode != "proxy" || out.Token != "" {
		t.Fatalf("answer %+v", out)
	}
	if len(e.state().Pending) != 0 {
		t.Fatal("ending made a card")
	}
	act := e.hostActiveGrants(a)
	if act[g1] || !act[g2] {
		t.Fatalf("active after end: %v", act)
	}
	if gs, _ := src.ProxyGrants(context.Background(), ha.ID, []string{g1}, e.clock.Now()); len(gs) != 0 {
		t.Fatal("ended grant still offered to the proxy")
	}
	if rs, _ := e.status(a, req1, ""); rs.Status != api.StatusRevoked || rs.Grant != nil {
		t.Fatalf("request after end %+v", rs)
	}
	en := e.audited("cf_grant_end", "grant:"+g1)
	if en == nil || en.Actor != "host:hosta" || !strings.HasPrefix(en.Detail, "cloudflare cf.dns.edit zone=example.net mode=proxy item="+cfProxyPath) {
		t.Fatalf("audit %+v", en)
	}
	// The owner's standing approval stays: ending only gives this grant back.
	if st := e.state(); len(st.Standing) != 1 {
		t.Fatalf("standing after end: %+v", st.Standing)
	}
	// Twice: no longer active.
	if _, st := e.cfEnd(a, g1, ""); st != 409 {
		t.Fatalf("second end: HTTP %d", st)
	}

	// Expired: not active, and not audited as ended.
	e.clock.Advance(3601 * time.Second)
	e.login()
	if _, st := e.cfEnd(a, g2, ""); st != 409 {
		t.Fatalf("expired: HTTP %d", st)
	}
	if e.audited("cf_grant_end", "grant:"+g2) != nil {
		t.Fatal("an expired grant audited as ended")
	}
}

func TestCFHostEndsTokenGrant(t *testing.T) {
	e := newCFEnv(t, cfConfig(t, true))
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	mint := func() *api.Grant {
		rc, _ := e.cfRequest(c, "cf.workers.deploy", map[string]string{"script": "api"}, "token", 1800)
		mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve"}), 200)
		rs, _ := e.status(c, rc.ID, "")
		if rs.Grant == nil || rs.Grant.Cloudflare.Token == "" {
			t.Fatalf("no token: %+v", rs)
		}
		return rs.Grant
	}
	g := mint()
	out, st := e.cfEnd(c, g.ID, "")
	mustStatus(t, "end", st, 200)
	if out.Mode != "token" || out.Token != api.CFEndTokenDeleted || !e.minter.wasDeleted(g.Cloudflare.TokenID) {
		t.Fatalf("answer %+v, deleted %v", out, e.minter.deleted)
	}
	if e.audited("cf_token_delete", "grant:"+g.ID) == nil || e.audited("cf_grant_end", "grant:"+g.ID) == nil {
		t.Fatal("not audited")
	}
	if sg, _ := e.s.Store().Q().GetGrant(context.Background(), g.ID); sg.TokenDeletedAt == nil || sg.RevokedAt == nil {
		t.Fatalf("grant after end %+v", sg)
	}

	// Cloudflare fails the delete: the grant ends anyway, the answer says pending, and the
	// sweeper deletes the token on its next run, as after the owner's revoke.
	g = mint()
	e.minter.set(func(m *fakeMinter) { m.deleteErr = errors.New("cloudflare down") })
	out, st = e.cfEnd(c, g.ID, "")
	mustStatus(t, "end with a failing delete", st, 200)
	if out.Token != api.CFEndTokenPending || e.hostActiveGrants(c)[g.ID] {
		t.Fatalf("answer %+v", out)
	}
	e.minter.set(func(m *fakeMinter) { m.deleteErr = nil })
	e.s.sweepTokens(context.Background())
	if !e.minter.wasDeleted(g.Cloudflare.TokenID) {
		t.Fatal("sweeper did not delete the ended grant's token")
	}

	// A mint in flight (the delivery claimed, the token not yet recorded): pending, since
	// deliverToken deletes the token once it finds the grant revoked.
	rc, _ := e.cfRequest(c, "cf.workers.deploy", map[string]string{"script": "api"}, "token", 1800)
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve"}), 200)
	sg, err := e.s.Store().Q().GrantByRequest(context.Background(), rc.ID)
	requireNoError(t, err)
	if won, err := e.s.Store().Q().MarkTokenDelivering(context.Background(), sg.ID, e.clock.Now()); err != nil || !won {
		t.Fatalf("claim: %v %v", won, err)
	}
	if out, st := e.cfEnd(c, sg.ID, ""); st != 200 || out.Token != api.CFEndTokenPending {
		t.Fatalf("mint in flight: %d %+v", st, out)
	}

	// A token grant never collected: nothing was minted.
	rc, _ = e.cfRequest(c, "cf.workers.deploy", map[string]string{"script": "api"}, "token", 1800)
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve"}), 200)
	sg, err = e.s.Store().Q().GrantByRequest(context.Background(), rc.ID)
	requireNoError(t, err)
	if out, st := e.cfEnd(c, sg.ID, ""); st != 200 || out.Token != api.CFEndTokenNone {
		t.Fatalf("uncollected: %d %+v", st, out)
	}
	if rs, _ := e.status(c, rc.ID, ""); rs.Status != api.StatusRevoked || rs.Grant != nil {
		t.Fatalf("ended grant still delivered: %+v", rs)
	}
}

// Items in organisations (sealed): a host ends its grants on one item only.
func TestCFItemsHostEndsGrants(t *testing.T) {
	c := threeItems(t)
	ga := c.grant(c.agent, pathA, api.CFScopeRead, nil)
	ga2 := c.grant(c.agent, pathA, api.CFScopeRead, nil)
	gc := c.grant(c.agent, pathC, api.CFScopeRead, nil)
	gb := c.grant(c.other, pathB, api.CFScopeRead, nil)
	end := func(h *http.Client, id, item string) int {
		u := "/v1/cf/grants/" + id + "/end"
		if item != "" {
			u += "?item=" + item
		}
		return c.host(h, "POST", u, struct{}{}, nil)
	}
	if st := end(c.agent, gc, pathA); st != 404 {
		t.Fatalf("C's grant named for A: HTTP %d", st)
	}
	if st := end(c.agent, gb, ""); st != 404 {
		t.Fatalf("another host's grant: HTTP %d", st)
	}
	mustStatus(t, "end A", end(c.agent, ga, pathA), 200)
	if st, _, _ := c.proxied(c.agent, ga, pathA, "GET", "/zones"); st == 200 {
		t.Fatal("ended grant still served")
	}
	for _, g := range []struct{ h, id, item string }{{"agent", ga2, pathA}, {"agent", gc, pathC}, {"other", gb, pathB}} {
		h := c.agent
		if g.h == "other" {
			h = c.other
		}
		if st, body, _ := c.proxied(h, g.id, g.item, "GET", "/zones"); st != 200 {
			t.Fatalf("%s's grant on %s stopped: %d %s", g.h, g.item, st, body)
		}
	}
	if !c.audited("cf_grant_end", "item="+pathA+" — ended by the host") {
		t.Fatal("not audited")
	}
}

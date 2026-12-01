//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// orgReqEnv is an organisation-scoped broker with "personal" (which admits "first") and
// "client-a" (which admits nobody), and "late", a host enrolled after the cutover and
// admitted nowhere.
type orgReqEnv struct {
	*env
	first, late *http.Client
	lateRow     int64
}

const orgReason = "the acme dev stack needs its own credentials"

func newOrgReqEnv(t *testing.T) *orgReqEnv {
	t.Helper()
	e := newEnv(t)
	e.setupOwner()
	first := e.enrollHost("first")
	organise(t, e)
	late := e.enrollHost("late")
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + vOrg + `','client-a','Client A',1)`,
		`INSERT INTO org_policies VALUES('` + vOrg + `',1,3600,86400,1,3600,86400,1)`,
		`INSERT INTO org_approvers SELECT '` + vOrg + `',id,'approver',1 FROM people WHERE owner=1`,
	} {
		_, err := e.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	x := &orgReqEnv{env: e, first: e.agentClient(&first), late: e.agentClient(&late)}
	requireNoError(t, e.s.store.DB().QueryRow(`SELECT id FROM hosts WHERE name='late' AND revoked_at IS NULL`).Scan(&x.lateRow))
	return x
}

// post sends one agent call and returns the status and the body.
func (x *orgReqEnv) post(c *http.Client, path string, body any) (int, []byte) {
	x.t.Helper()
	b, _ := json.Marshal(body)
	resp, err := c.Post(x.agent.URL+path, "application/json", bytes.NewReader(b))
	requireNoError(x.t, err)
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// ask is POST /v2/org-requests; it returns the status, the request and the error code.
func (x *orgReqEnv) ask(c *http.Client, slug string, create bool, title, reason string) (int, api.OrgRequest, string) {
	x.t.Helper()
	st, body := x.post(c, "/v2/org-requests", api.OrgRequestBody{Slug: slug, Create: create, Title: title, Reason: reason})
	var out api.OrgRequest
	var e api.Error
	if st == 200 {
		requireNoError(x.t, json.Unmarshal(body, &out))
	} else {
		_ = json.Unmarshal(body, &e)
	}
	return st, out, e.Code
}

func (x *orgReqEnv) poll(c *http.Client, id string) (int, api.OrgRequest) {
	x.t.Helper()
	var out api.OrgRequest
	st, err := agentDo(x.t, c, "GET", x.agent.URL+"/v2/org-requests/"+id, nil, &out)
	requireNoError(x.t, err)
	return st, out
}

func (x *orgReqEnv) catalogue() api.Catalogue {
	x.t.Helper()
	var c api.Catalogue
	mustStatus(x.t, "catalogue", x.webDo("GET", "/api/ui/catalogue", nil, &c), 200)
	return c
}

func (x *orgReqEnv) pending() []api.OwnerOrgRequest {
	x.t.Helper()
	var out api.OwnerOrgRequests
	mustStatus(x.t, "org requests", x.webDo("GET", "/api/ui/org-requests", nil, &out), 200)
	return out.Requests
}

// decideOrg signs one org_request (or org_host) decision; it returns the challenge status,
// then the decide status (0 when the challenge was refused), and the signed text.
func (x *orgReqEnv) decideOrg(object, id, action string, plan any, before func()) (int, int, string) {
	x.t.Helper()
	raw, _ := json.Marshal(plan)
	path := "/api/ui/catalogue/" + object + "/" + id
	var cr challengeResp
	if st := x.webDo("POST", path+"/challenge", api.ChallengeRequest{Action: action, Plan: string(raw)}, &cr); st != 200 {
		return st, 0, ""
	}
	sg, err := canon.Parse(cr.Canonical)
	requireNoError(x.t, err)
	if sg.Plan != string(raw) || sg.V != 2 {
		x.t.Fatalf("signed plan differs: %s", cr.Canonical)
	}
	if before != nil {
		before()
	}
	return 200, x.decide(path, "decide", cr, nil), cr.Canonical
}

func (x *orgReqEnv) createPlan(r api.OwnerOrgRequest, orgID, title string, pol api.DurationPolicy) api.OrgRequestCreatePlan {
	x.t.Helper()
	if r.HostNode == nil {
		x.t.Fatal("no host node")
	}
	return api.OrgRequestCreatePlan{Owner: x.catalogue().OwnerID, Request: r.Record(), Org: api.CatalogueNode{ID: orgID, Slug: r.Slug, Title: title, Revision: 0},
		Policy: pol, ResultRevision: 1, Host: *r.HostNode, Generation: 1, Auto: []api.AutoAccess{}}
}

func (x *orgReqEnv) audits(action string) []string {
	x.t.Helper()
	var out []string
	rows, err := x.s.store.DB().Query(`SELECT object||' '||detail FROM audit WHERE action=? ORDER BY id`, action)
	requireNoError(x.t, err)
	defer rows.Close()
	for rows.Next() {
		var s string
		requireNoError(x.t, rows.Scan(&s))
		out = append(out, s)
	}
	return out
}

// Whatever the slug, joined or proposed, the host gets the same answer at submission: a
// pending request. Nothing tells it whether an organisation of that name exists.
func TestOrgRequestNoExistenceOracle(t *testing.T) {
	x := newOrgReqEnv(t)
	type answer struct {
		st   int
		keys string
		r    api.OrgRequest
	}
	submit := func(slug string, create bool) answer {
		st, body := x.post(x.late, "/v2/org-requests", api.OrgRequestBody{Slug: slug, Create: create, Reason: orgReason})
		var raw map[string]any
		var r api.OrgRequest
		requireNoError(t, json.Unmarshal(body, &raw))
		requireNoError(t, json.Unmarshal(body, &r))
		return answer{st, strings.Join(sortedKeys(raw), ","), r}
	}
	// An organisation that exists (client-a, which does not admit late) and one that does not.
	cases := map[string]answer{
		"join existing":   submit("client-a", false),
		"join missing":    submit("no-such-org", false),
		"create existing": submit("personal", true),
		"create missing":  submit("brand-new", true),
	}
	var want *answer
	for name, a := range cases {
		if a.st != 200 || a.r.Status != api.OrgRequestPending || a.r.Org != "" || a.r.Reason != orgReason || a.r.Host != "late" || a.r.Ref != ref(a.r.ID) {
			t.Fatalf("%s: %d %+v", name, a.st, a.r)
		}
		if a.r.Expires-a.r.Created != OrgRequestTTL.Milliseconds() {
			t.Fatalf("%s: expiry %d", name, a.r.Expires-a.r.Created)
		}
		if a.r.Create && a.r.Title != a.r.Slug || !a.r.Create && a.r.Title != "" {
			t.Fatalf("%s: title %q", name, a.r.Title)
		}
		if want == nil {
			want = &a
		} else if a.keys != want.keys {
			t.Fatalf("%s: keys %s, want %s", name, a.keys, want.keys)
		}
	}
	// Bad input is refused the same way whatever exists.
	for _, c := range []api.OrgRequestBody{
		{Slug: "Client-A", Reason: orgReason},
		{Slug: "client-a", Reason: ""},
		{Slug: "client-a", Reason: "two\nlines"},
		{Slug: "client-a", Title: "A title", Reason: orgReason},
		{Slug: "x", Create: true, Title: " padded", Reason: orgReason},
		{Slug: "a/b", Reason: orgReason},
	} {
		if st, _ := agentErr(t, x.late, "POST", x.agent.URL+"/v2/org-requests", c); st != 400 {
			t.Fatalf("%+v: %d, want 400", c, st)
		}
	}
	// The audit says who asked what, the reason stays out of it.
	got := x.audits("org_request")
	if len(got) != 4 || strings.Contains(strings.Join(got, "\n"), orgReason) || !strings.Contains(got[0], "slug=client-a create=false") {
		t.Fatalf("audit %q", got)
	}
}

func sortedKeys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// 409 for an organisation the host is admitted to (it can list that one anyway) and for a
// second request about the same slug; 429 once the host has five things pending, counted
// together with its other requests.
func TestOrgRequestConflictsAndCap(t *testing.T) {
	x := newOrgReqEnv(t)
	if st, _, code := x.ask(x.first, "personal", false, "", orgReason); st != 409 || code != "conflict" {
		t.Fatalf("already admitted: %d %s", st, code)
	}
	if st, _, _ := x.ask(x.first, "personal", true, "", orgReason); st != 409 {
		t.Fatalf("already admitted, create: %d", st)
	}
	if st, _, _ := x.ask(x.first, "client-a", false, "", orgReason); st != 200 {
		t.Fatalf("first request: %d", st)
	}
	if st, _, code := x.ask(x.first, "client-a", true, "", orgReason); st != 409 || code != "conflict" {
		t.Fatalf("duplicate: %d %s", st, code)
	}
	// Three SSH requests and the organisation request: four pending.
	for i := range 3 {
		if _, _, st := x.request(x.first, "db-1", "alice", 300); st != 201 {
			t.Fatalf("ssh request %d: %d", i, st)
		}
	}
	if st, _, _ := x.ask(x.first, "two", false, "", orgReason); st != 200 {
		t.Fatalf("fifth: %d", st)
	}
	if st, _, code := x.ask(x.first, "three", false, "", orgReason); st != 429 || code != "rate_limited" {
		t.Fatalf("sixth (org request): %d %s", st, code)
	}
	if _, _, st := x.request(x.first, "db-1", "alice", 300); st != 429 {
		t.Fatalf("sixth (ssh request): %d", st)
	}
}

// The host reads its own request (long-poll), withdraws it, and sees it expire or end with
// its enrolment. Nobody else reads it.
func TestOrgRequestPollCancelExpireSupersede(t *testing.T) {
	x := newOrgReqEnv(t)
	ctx := t.Context()
	_, r, _ := x.ask(x.late, "client-a", false, "", orgReason)
	if st, got := x.poll(x.late, r.ID+"?wait=0"); st != 200 || got.Status != "pending" || got.ID != r.ID {
		t.Fatalf("poll: %d %+v", st, got)
	}
	if st, _ := x.poll(x.first, r.ID); st != 404 {
		t.Fatalf("another host read it: %d", st)
	}
	var c api.OrgRequest
	if st, _ := agentDo(t, x.late, "POST", x.agent.URL+"/v2/org-requests/"+r.ID+"/cancel", struct{}{}, &c); st != 200 || c.Status != "cancelled" {
		t.Fatalf("cancel: %d %+v", st, c)
	}
	if st, _ := agentDo(t, x.late, "POST", x.agent.URL+"/v2/org-requests/"+r.ID+"/cancel", struct{}{}, nil); st != 409 {
		t.Fatalf("cancel twice: %d", st)
	}
	if st, got := x.poll(x.late, r.ID); st != 200 || got.Status != "cancelled" {
		t.Fatalf("after cancel: %d %+v", st, got)
	}
	if len(x.audits("org_request_cancel")) != 1 {
		t.Fatal("cancel not audited")
	}

	// Expiry: the poll says so at once; the sweep persists and audits it.
	_, r2, _ := x.ask(x.late, "client-a", false, "", orgReason)
	x.clock.Advance(OrgRequestTTL + time.Second)
	if st, got := x.poll(x.late, r2.ID); st != 200 || got.Status != "expired" {
		t.Fatalf("expired poll: %d %+v", st, got)
	}
	if n, err := x.s.store.Q().SweepOrgRequests(ctx, x.s.now()); err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if got := x.audits("org_request_expire"); len(got) != 1 || !strings.Contains(got[0], "slug=client-a") {
		t.Fatalf("expire audit %q", got)
	}
	if len(x.pending()) != 0 {
		t.Fatal("an expired request is still listed for the owner")
	}

	// Revoking (or replacing) the host's enrolment supersedes what it asked.
	_, r3, _ := x.ask(x.late, "client-a", true, "", orgReason)
	requireNoError(t, x.s.store.Q().RevokeHost(ctx, x.lateRow, x.s.now()))
	got, err := x.s.store.Q().OrgRequest(ctx, r3.ID)
	if err != nil || got.R.Status != api.OrgRequestSuperseded {
		t.Fatalf("after revoke: %+v %v", got.R, err)
	}
}

// Create and admit: one tap creates the organisation exactly as organisation:create does
// (owner approver, policy with its switches) and admits the host exactly as org_host:admit
// does, and answers the request.
func TestOrgRequestCreateAndAdmit(t *testing.T) {
	x := newOrgReqEnv(t)
	ctx := t.Context()
	_, r, _ := x.ask(x.late, "acme", true, "Acme Corp", orgReason)
	list := x.pending()
	if len(list) != 1 || list[0].ID != r.ID || list[0].HostNode == nil || list[0].HostNode.Active || list[0].HostNode.Generation != 0 || list[0].HostNode.Name != "late" || list[0].Archived {
		t.Fatalf("owner list %+v", list)
	}
	pol := initialPolicy
	pol.Discovery = true
	orgID := strings.Repeat("d", 32)
	plan := x.createPlan(list[0], orgID, "Acme Corp", pol)
	cst, dst, text := x.decideOrg(canon.ObjectOrgRequest, r.ID, "create", plan, nil)
	if cst != 200 || dst != 200 {
		t.Fatalf("create and admit: %d %d", cst, dst)
	}
	if strings.Contains(text, orgReason) || !strings.Contains(text, `\"slug\":\"acme\"`) {
		t.Fatalf("signed text %s", text)
	}
	cat := x.catalogue()
	var org *api.CatalogueOrg
	for i := range cat.Orgs {
		if cat.Orgs[i].ID == orgID {
			org = &cat.Orgs[i]
		}
	}
	if org == nil || org.Slug != "acme" || org.Title != "Acme Corp" || org.Revision != 1 || org.Policy != pol || len(org.Services) != 0 {
		t.Fatalf("organisation %+v", org)
	}
	admitted := false
	for _, h := range org.Hosts {
		if h.Name == "late" {
			admitted = h.Active && h.Generation == 1
		} else if h.Active {
			t.Fatalf("another host was admitted: %+v", h)
		}
	}
	if !admitted {
		t.Fatalf("late not admitted: %+v", org.Hosts)
	}
	var approver int
	requireNoError(t, x.s.store.DB().QueryRow(`SELECT count(*) FROM org_approvers a JOIN people p ON p.id=a.person_id WHERE a.org_id=? AND p.owner=1`, orgID).Scan(&approver))
	if approver != 1 {
		t.Fatal("the owner is not the new organisation's approver")
	}
	if st, got := x.poll(x.late, r.ID); st != 200 || got.Status != "approved" || got.Org != orgID || !got.OrgCreated {
		t.Fatalf("host sees %d %+v", st, got)
	}
	var orgs api.HostOrgs
	if st, _ := agentDo(t, x.late, "GET", x.agent.URL+"/v2/orgs", nil, &orgs); st != 200 || !orgs.OthersHidden || len(orgs.Orgs) != 1 || orgs.Orgs[0].Slug != "acme" || orgs.Orgs[0].Title != "Acme Corp" || !orgs.Orgs[0].Admitted || !*orgs.Orgs[0].Discovery || *orgs.Orgs[0].DenyGet {
		t.Fatalf("org ls %+v", orgs)
	}
	if got := x.audits("org_request_create"); len(got) != 1 || !strings.Contains(got[0], "org_request:"+r.ID) {
		t.Fatalf("audit %q", got)
	}
	// The same signed decision cannot be applied twice: the request is no longer pending.
	if cst, _, _ := x.decideOrg(canon.ObjectOrgRequest, r.ID, "create", plan, nil); cst != 409 {
		t.Fatalf("again: %d", cst)
	}
	_ = ctx
}

// Every way a create-and-admit can be stale is refused with 409, at challenge or at apply,
// and a refused apply leaves nothing behind.
func TestOrgRequestCreateStale(t *testing.T) {
	x := newOrgReqEnv(t)
	ctx := t.Context()
	_, r, _ := x.ask(x.late, "beta", true, "", orgReason)
	list := x.pending()
	orgID := strings.Repeat("e", 32)
	good := x.createPlan(list[0], orgID, "Beta", initialPolicy)

	// A different host row, generation, title clash, slug or owner: refused at challenge.
	for name, change := range map[string]func(*api.OrgRequestCreatePlan){
		"fingerprint": func(p *api.OrgRequestCreatePlan) { p.Host.Fingerprint = strings.Repeat("0", 64) },
		"title clash": func(p *api.OrgRequestCreatePlan) { p.Org.Title = "CLIENT a" },
		"look-alike":  func(p *api.OrgRequestCreatePlan) { p.Org.Title = "C1ient-A" },
		"slug":        func(p *api.OrgRequestCreatePlan) { p.Org.Slug = "gamma" },
		"record":      func(p *api.OrgRequestCreatePlan) { p.Request.Address = "192.0.2.1" },
		"owner":       func(p *api.OrgRequestCreatePlan) { p.Owner = strings.Repeat("f", 32) },
		"id taken":    func(p *api.OrgRequestCreatePlan) { p.Org.ID = vOrg },
	} {
		p := good
		change(&p)
		if cst, _, _ := x.decideOrg(canon.ObjectOrgRequest, r.ID, "create", p, nil); cst != 409 && cst != 400 {
			t.Fatalf("%s: challenge %d", name, cst)
		}
	}
	leftovers := func() {
		t.Helper()
		var n int
		requireNoError(t, x.s.store.DB().QueryRow(`SELECT (SELECT count(*) FROM organisations WHERE id=?)+(SELECT count(*) FROM org_hosts WHERE org_id=?)+(SELECT count(*) FROM org_approvers WHERE org_id=?)`, orgID, orgID, orgID).Scan(&n))
		if n != 0 {
			t.Fatalf("a refused apply left %d rows", n)
		}
	}
	// The slug is taken between challenge and decide.
	cst, dst, _ := x.decideOrg(canon.ObjectOrgRequest, r.ID, "create", good, func() {
		other := strings.Repeat("9", 32)
		_, err := x.s.store.DB().Exec(`INSERT INTO organisations(id,slug,title,revision) VALUES(?,?,?,1)`, other, "beta", "Someone elses beta")
		requireNoError(t, err)
		_, err = x.s.store.DB().Exec(`INSERT INTO org_policies VALUES(?,1,3600,86400,1,3600,86400,1)`, other)
		requireNoError(t, err)
	})
	if cst != 200 || dst != 409 {
		t.Fatalf("slug taken meanwhile: %d %d", cst, dst)
	}
	leftovers()
	if got, _ := x.s.store.Q().OrgRequest(ctx, r.ID); got.R.Status != "pending" {
		t.Fatalf("request after a refused apply: %+v", got.R)
	}
	// The card now offers the admission to that organisation instead; the create stays refused.
	if cst, _, _ := x.decideOrg(canon.ObjectOrgRequest, r.ID, "create", good, nil); cst != 409 {
		t.Fatalf("create over an existing organisation: %d", cst)
	}

	// The request expires between challenge and decide.
	_, r2, _ := x.ask(x.late, "delta", true, "", orgReason)
	var p2 api.OrgRequestCreatePlan
	for _, o := range x.pending() {
		if o.ID == r2.ID {
			p2 = x.createPlan(o, orgID, "Delta", initialPolicy)
		}
	}
	cst, dst, _ = x.decideOrg(canon.ObjectOrgRequest, r2.ID, "create", p2, func() {
		_, err := x.s.store.DB().Exec(`UPDATE org_requests SET expires=? WHERE id=?`, x.s.now().UnixMilli(), r2.ID)
		requireNoError(t, err)
	})
	if cst != 200 || dst != 409 {
		t.Fatalf("expired meanwhile: %d %d", cst, dst)
	}
	leftovers()

	// The host's enrolment is revoked between challenge and decide.
	_, r3, _ := x.ask(x.late, "epsilon", true, "", orgReason)
	var p3 api.OrgRequestCreatePlan
	for _, o := range x.pending() {
		if o.ID == r3.ID {
			p3 = x.createPlan(o, orgID, "Epsilon", initialPolicy)
		}
	}
	cst, dst, _ = x.decideOrg(canon.ObjectOrgRequest, r3.ID, "create", p3, func() {
		requireNoError(t, x.s.store.Q().RevokeHost(ctx, x.lateRow, x.s.now()))
	})
	if cst != 200 || dst != 409 {
		t.Fatalf("host revoked meanwhile: %d %d", cst, dst)
	}
	leftovers()
}

// Admitting the host from its card (or from Hosts) is the ordinary org_host:admit, and it
// answers the host's request for that organisation.
func TestOrgRequestAdmitResolves(t *testing.T) {
	x := newOrgReqEnv(t)
	_, r, _ := x.ask(x.late, "client-a", false, "", orgReason)
	_, other, _ := x.ask(x.late, "personal", false, "", orgReason)
	cat := x.catalogue()
	var plan api.CatalogueChange
	for _, o := range cat.Orgs {
		if o.Slug != "client-a" {
			continue
		}
		for _, h := range o.Hosts {
			if h.Name == "late" {
				auto, res := o.Auto, o.Services
				plan = api.CatalogueChange{Owner: cat.OwnerID, Org: o.CatalogueNode, Host: &h, ResultRevision: h.Generation + 1, Auto: &auto, Resources: &res}
			}
		}
	}
	if plan.Host == nil {
		t.Fatal("late is not listed for client-a")
	}
	if cst, dst, _ := x.decideOrg("org_host", plan.Host.Enrollment, "admit", plan, nil); cst != 200 || dst != 200 {
		t.Fatalf("admit: %d %d", cst, dst)
	}
	if st, got := x.poll(x.late, r.ID); st != 200 || got.Status != "approved" || got.Org != vOrg || got.OrgCreated {
		t.Fatalf("request after the admission: %d %+v", st, got)
	}
	if st, got := x.poll(x.late, other.ID); st != 200 || got.Status != "pending" {
		t.Fatalf("the other request: %d %+v", st, got)
	}
	if got := x.audits("org_request_admit"); len(got) != 1 || !strings.Contains(got[0], "organisation=client-a host=late") {
		t.Fatalf("audit %q", got)
	}
	// Now admitted: asking again is a conflict, and org ls lists it.
	if st, _, _ := x.ask(x.late, "client-a", false, "", orgReason); st != 409 {
		t.Fatalf("ask again: %d", st)
	}
}

// Deny is its own signed action over the request record; the reason is not in it.
func TestOrgRequestDeny(t *testing.T) {
	x := newOrgReqEnv(t)
	_, r, _ := x.ask(x.late, "no-such-org", false, "", orgReason)
	plan := api.OrgRequestDenyPlan{Owner: x.catalogue().OwnerID, Request: r.Record()}
	bad := plan
	bad.Request.Slug = "other"
	if cst, _, _ := x.decideOrg(canon.ObjectOrgRequest, r.ID, "deny", bad, nil); cst != 409 {
		t.Fatalf("deny another record: %d", cst)
	}
	cst, dst, text := x.decideOrg(canon.ObjectOrgRequest, r.ID, "deny", plan, nil)
	if cst != 200 || dst != 200 || strings.Contains(text, orgReason) {
		t.Fatalf("deny: %d %d %s", cst, dst, text)
	}
	if st, got := x.poll(x.late, r.ID); st != 200 || got.Status != "denied" || got.Org != "" {
		t.Fatalf("after deny: %d %+v", st, got)
	}
	if got := x.audits("org_request_deny"); len(got) != 1 || !strings.Contains(got[0], "slug=no-such-org") || strings.Contains(got[0], orgReason) {
		t.Fatalf("audit %q", got)
	}
	var n int
	requireNoError(t, x.s.store.DB().QueryRow(`SELECT count(*) FROM organisations WHERE slug='no-such-org'`).Scan(&n))
	if n != 0 {
		t.Fatal("a denial created something")
	}
}

// A broker before the cutover has no organisations: the routes say not found.
func TestOrgRequestUnscoped(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	cert := e.enrollHost("solo")
	c := e.agentClient(&cert)
	if st, _ := agentErr(t, c, "POST", e.agent.URL+"/v2/org-requests", api.OrgRequestBody{Slug: "acme", Reason: orgReason}); st != 404 {
		t.Fatalf("unscoped: %d", st)
	}
	if st, _ := agentErr(t, c, "GET", e.agent.URL+"/v2/orgs", nil); st != 404 {
		t.Fatalf("unscoped orgs: %d", st)
	}
	var out api.OwnerOrgRequests
	if st := e.webDo("GET", "/api/ui/org-requests", nil, &out); st != 200 || len(out.Requests) != 0 {
		t.Fatalf("owner list: %d %+v", st, out)
	}
	_ = store.ErrNotFound
}

// settings replaces the organisation request settings through the signed flow, from what the
// owner's page reads; it returns the challenge and decide statuses.
func (x *orgReqEnv) settings(change func(*api.OrgRequestSettings)) (int, int, string) {
	x.t.Helper()
	var cur api.OwnerOrgRequests
	mustStatus(x.t, "org requests", x.webDo("GET", "/api/ui/org-requests", nil, &cur), 200)
	next := cur.Settings.OrgRequestSettings
	if next.DefaultPolicy != nil {
		p := *next.DefaultPolicy
		next.DefaultPolicy = &p
	}
	change(&next)
	plan := api.OrgRequestSettingsPlan{Owner: x.catalogue().OwnerID, Old: cur.Settings.OrgRequestSettings, New: next, ResultRevision: cur.Settings.Revision + 1}
	return x.decideOrg(canon.ObjectOrgRequestSettings, canon.OrgRequestSettingsID, "replace", plan, nil)
}

func (x *orgReqEnv) orgs(c *http.Client) (api.HostOrgs, string) {
	x.t.Helper()
	resp, err := c.Get(x.agent.URL + "/v2/orgs")
	requireNoError(x.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	mustStatus(x.t, "orgs", resp.StatusCode, 200)
	var out api.HostOrgs
	requireNoError(x.t, json.Unmarshal(b, &out))
	return out, string(b)
}

// "Hosts may see organisation names": off, a host lists only its admissions; on, every live
// host (admitted anywhere or not) also gets the slug and title of every other organisation
// that is not archived, and nothing else about it. No other answer changes.
func TestOrgNamesSwitch(t *testing.T) {
	x := newOrgReqEnv(t)
	_, err := x.s.store.DB().Exec(`INSERT INTO organisations(id,slug,title,revision,archived) VALUES(?,?,?,1,1)`, strings.Repeat("7", 32), "old-co", "Old Co")
	requireNoError(t, err)
	slugs := func(o api.HostOrgs) string {
		var out []string
		for _, x := range o.Orgs {
			out = append(out, fmt.Sprintf("%s:%t", x.Slug, x.Admitted))
		}
		return strings.Join(out, ",")
	}
	// Off (no settings yet).
	if o, _ := x.orgs(x.late); !o.OthersHidden || len(o.Orgs) != 0 {
		t.Fatalf("late, off: %+v", o)
	}
	if o, _ := x.orgs(x.first); !o.OthersHidden || slugs(o) != "personal:true" {
		t.Fatalf("first, off: %+v", o)
	}
	// On.
	if cst, dst, text := x.settings(func(s *api.OrgRequestSettings) { s.HostsSeeNames = true }); cst != 200 || dst != 200 || !strings.Contains(text, `\"hosts_see_org_names\":true`) {
		t.Fatalf("switch on: %d %d %s", cst, dst, text)
	}
	o, raw := x.orgs(x.late)
	if o.OthersHidden || slugs(o) != "client-a:false,personal:false" {
		t.Fatalf("late, on: %s", raw)
	}
	if strings.Contains(raw, "discovery") || strings.Contains(raw, "deny_get") || strings.Contains(raw, "old-co") {
		t.Fatalf("more than names: %s", raw)
	}
	if o, _ = x.orgs(x.first); o.OthersHidden || slugs(o) != "personal:true,client-a:false" || o.Orgs[0].Discovery == nil || o.Orgs[1].Discovery != nil {
		t.Fatalf("first, on: %+v", o)
	}
	// The other routes are unchanged: the unadmitted host still hears not_admitted, and a
	// request about any name gets the same pending answer.
	if st, e := agentErr(t, x.late, "GET", x.agent.URL+"/v1/grants", nil); st != 404 || e.Code != api.ErrNotAdmitted {
		t.Fatalf("grants: %d %s", st, e.Code)
	}
	for _, slug := range []string{"client-a", "old-co", "never"} {
		if st, r, _ := x.ask(x.late, slug, false, "", orgReason); st != 200 || r.Status != "pending" {
			t.Fatalf("%s: %d", slug, st)
		}
	}
	// A revoked host sees nothing.
	requireNoError(t, x.s.store.Q().RevokeHost(t.Context(), x.lateRow, x.s.now()))
	if st, _ := agentErr(t, x.late, "GET", x.agent.URL+"/v2/orgs", nil); st != 403 && st != 401 {
		t.Fatalf("revoked: %d", st)
	}
	// Off again.
	if _, dst, _ := x.settings(func(s *api.OrgRequestSettings) { s.HostsSeeNames = false }); dst != 200 {
		t.Fatalf("switch off: %d", dst)
	}
	if o, _ := x.orgs(x.first); !o.OthersHidden || slugs(o) != "personal:true" {
		t.Fatalf("first, off again: %+v", o)
	}
}

// The settings are one signed record with a revision: a stale page is refused, a no-op is
// refused, the default policy is what the owner's page reads (it prefills the card), and the
// audit says old -> new in words.
func TestOrgRequestSettingsReplace(t *testing.T) {
	x := newOrgReqEnv(t)
	pol := initialPolicy
	pol.Default, pol.Discovery = 1800, true
	cst, dst, text := x.settings(func(s *api.OrgRequestSettings) { s.DefaultPolicy = &pol })
	if cst != 200 || dst != 200 {
		t.Fatalf("replace: %d %d", cst, dst)
	}
	sg, err := canon.Parse(text)
	requireNoError(t, err)
	if sg.Object != canon.ObjectOrgRequestSettings || sg.ID != canon.OrgRequestSettingsID || sg.Action.Action != "replace" {
		t.Fatalf("signed %+v", sg.Action)
	}
	var cur api.OwnerOrgRequests
	mustStatus(t, "read", x.webDo("GET", "/api/ui/org-requests", nil, &cur), 200)
	if cur.Settings.Revision != 1 || cur.Settings.HostsSeeNames || cur.Settings.DefaultPolicy == nil || *cur.Settings.DefaultPolicy != pol {
		t.Fatalf("settings %+v", cur.Settings)
	}
	// A plan made against revision 0 is stale now.
	stale := api.OrgRequestSettingsPlan{Owner: x.catalogue().OwnerID, New: api.OrgRequestSettings{HostsSeeNames: true}, ResultRevision: 1}
	if cst, _, _ := x.decideOrg(canon.ObjectOrgRequestSettings, canon.OrgRequestSettingsID, "replace", stale, nil); cst != 409 {
		t.Fatalf("stale: %d", cst)
	}
	// Stale between challenge and decide.
	cst, dst, _ = x.settings(func(s *api.OrgRequestSettings) { s.HostsSeeNames = true })
	if cst != 200 || dst != 200 {
		t.Fatalf("second: %d %d", cst, dst)
	}
	raw, _ := json.Marshal(api.OrgRequestSettingsPlan{Owner: x.catalogue().OwnerID, Old: api.OrgRequestSettings{HostsSeeNames: true, DefaultPolicy: &pol}, New: api.OrgRequestSettings{HostsSeeNames: true}, ResultRevision: 3})
	var cr challengeResp
	mustStatus(t, "challenge", x.webDo("POST", "/api/ui/catalogue/org_request_settings/org-requests/challenge", api.ChallengeRequest{Action: "replace", Plan: string(raw)}, &cr), 200)
	if _, dst, _ := x.settings(func(s *api.OrgRequestSettings) { s.HostsSeeNames = false }); dst != 200 {
		t.Fatal("third")
	}
	if st := x.decide("/api/ui/catalogue/org_request_settings/org-requests", "decide", cr, nil); st != 409 {
		t.Fatalf("stale at decide: %d", st)
	}
	// Nothing changes; a default below the configured minimum; another id.
	if cst, _, _ := x.settings(func(*api.OrgRequestSettings) {}); cst != 400 {
		t.Fatalf("no-op: %d", cst)
	}
	low := initialPolicy
	low.Default, low.Soft = 1, 1
	if cst, _, _ := x.settings(func(s *api.OrgRequestSettings) { s.DefaultPolicy = &low }); cst != 400 {
		t.Fatalf("below the minimum: %d", cst)
	}
	if st := x.webDo("POST", "/api/ui/catalogue/org_request_settings/other/challenge", api.ChallengeRequest{Action: "replace", Plan: string(raw)}, nil); st != 400 {
		t.Fatalf("another id: %d", st)
	}
	got := x.audits("org_request_settings")
	if len(got) != 3 || !strings.Contains(got[0], "hosts see organisation names: off -> off; default policy for proposed organisations: none (the Create organisation defaults) -> grants 1800s..86400s") || !strings.Contains(got[1], "names: off -> on") {
		t.Fatalf("audit %q", got)
	}
}

// Every request notifies the owner and a withdrawal frees its pending slot, so a host may make
// OrgRequestsPerHour requests an hour, whatever became of them; the limit is its own history.
func TestOrgRequestRateLimit(t *testing.T) {
	x := newOrgReqEnv(t)
	for i := range OrgRequestsPerHour {
		st, r, _ := x.ask(x.late, fmt.Sprintf("org-%d", i), i%2 == 0, "", orgReason)
		if st != 200 {
			t.Fatalf("request %d: %d", i, st)
		}
		if st, _ := agentDo(t, x.late, "POST", x.agent.URL+"/v2/org-requests/"+r.ID+"/cancel", struct{}{}, nil); st != 200 {
			t.Fatalf("cancel %d: %d", i, st)
		}
	}
	st, body := x.post(x.late, "/v2/org-requests", api.OrgRequestBody{Slug: "client-a", Reason: orgReason})
	var e api.Error
	_ = json.Unmarshal(body, &e)
	if st != 429 || e.Code != "rate_limited" || !strings.Contains(e.Message, "in the last hour") {
		t.Fatalf("over the limit: %d %s", st, body)
	}
	// The same answer for a name that does not exist: it is about the host only.
	if st, _, code := x.ask(x.late, "never-heard-of", true, "", orgReason); st != 429 || code != "rate_limited" {
		t.Fatalf("over the limit, unknown name: %d %s", st, code)
	}
	// Another host is not limited by it; an hour later the host may ask again.
	if st, _, _ := x.ask(x.first, "client-a", false, "", orgReason); st != 200 {
		t.Fatalf("another host: %d", st)
	}
	x.clock.Advance(time.Hour + time.Second)
	if st, _, _ := x.ask(x.late, "client-a", false, "", orgReason); st != 200 {
		t.Fatalf("an hour later: %d", st)
	}
}

func TestTitleSkeleton(t *testing.T) {
	for _, c := range [][2]string{{"Client A", "client-a"}, {"Personal", "PERS0NAL"}, {"Acme", "ACME"}, {"Bill", "B1II"}, {"Morn", "rnorn"}, {"Swiss", "5wiss"}} {
		if titleSkeleton(c[0]) != titleSkeleton(c[1]) {
			t.Errorf("%q and %q read differently", c[0], c[1])
		}
	}
	if titleSkeleton("Acme") == titleSkeleton("Acne") {
		t.Error("different titles fold together")
	}
}

func TestConflictOr(t *testing.T) {
	for _, err := range []error{store.ErrConflict, store.ErrNotFound, fmt.Errorf("x: %w", errors.New("UNIQUE constraint failed: organisations.slug"))} {
		var ae *apiErr
		if !errors.As(conflictOr(err, "m"), &ae) || ae.status != 409 {
			t.Errorf("%v: not a conflict", err)
		}
	}
	other := errors.New("disk I/O error")
	if conflictOr(other, "m") != other {
		t.Error("another error became a conflict")
	}
}

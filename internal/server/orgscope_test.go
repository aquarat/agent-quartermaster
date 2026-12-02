//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// orgScope plays the owner's page for a "Create and admit" on a sealed store: the host
// proposes acme, the page stages the scope key for the signed-in passkey and builds the plan.
type orgScope struct {
	v      *vaultEnv
	req    api.OwnerOrgRequest
	orgID  string
	owner  string
	plan   api.OrgRequestCreatePlan
	path   string
	staged api.OrgScopeKey
}

func newOrgScope(t *testing.T, v *vaultEnv, slug string) *orgScope {
	t.Helper()
	body, _ := json.Marshal(api.OrgRequestBody{Slug: slug, Create: true, Reason: "the dev stack"})
	resp, err := v.agent.Post(v.env.agent.URL+"/v2/org-requests", "application/json", bytes.NewReader(body))
	requireNoError(t, err)
	var r api.OrgRequest
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	mustStatus(t, "org request", resp.StatusCode, 200)
	requireNoError(t, json.Unmarshal(b, &r))
	var list api.OwnerOrgRequests
	mustStatus(t, "list", v.web("GET", "/api/ui/org-requests", nil, &list), 200)
	o := &orgScope{v: v, orgID: hex32(t), path: "/api/ui/catalogue/org_request/" + r.ID}
	for _, x := range list.Requests {
		if x.ID == r.ID {
			o.req = x
		}
	}
	if o.req.HostNode == nil {
		t.Fatal("no host node")
	}
	var cat api.Catalogue
	mustStatus(t, "catalogue", v.web("GET", "/api/ui/catalogue", nil, &cat), 200)
	o.owner = cat.OwnerID
	o.plan = api.OrgRequestCreatePlan{Owner: o.owner, Request: o.req.Record(), Org: api.CatalogueNode{ID: o.orgID, Slug: slug, Title: slug}, Policy: initialPolicy, ResultRevision: 1, Host: *o.req.HostNode, Generation: 1, Auto: []api.AutoAccess{}}
	return o
}

// stage is POST /api/ui/org-requests/{id}/scope-key for the owner's passkey.
func (o *orgScope) stage() int {
	o.v.t.Helper()
	return o.v.web("POST", "/api/ui/org-requests/"+o.req.ID+"/scope-key", api.OrgScopeKeyRequest{Credential: encodeID(o.v.auth.CredID), Org: o.orgID}, &o.staged)
}

// challenge asks for the create challenge of plan p.
func (o *orgScope) challenge(p api.OrgRequestCreatePlan) (tapResp, int) {
	o.v.t.Helper()
	raw, _ := json.Marshal(p)
	var r tapResp
	st := o.v.web("POST", o.path+"/challenge", api.ChallengeRequest{Action: "create", Plan: string(raw)}, &r)
	return r, st
}

// decide signs r with the owner's software passkey (PRF and KEK packet included).
func (o *orgScope) decide(r tapResp, withPacket bool) (int, string) {
	o.v.t.Helper()
	return o.decideWith(r, func(d *api.DecideRequest) {
		if !withPacket {
			d.Open = nil
		}
	})
}

func (o *orgScope) decideWith(r tapResp, change func(*api.DecideRequest)) (int, string) {
	o.v.t.Helper()
	as, pkt := o.v.fix.tapWith(o.v.t, o.v.s, o.v.auth, r)
	d := api.DecideRequest{ChallengeID: r.ChallengeID, Assertion: as, Open: pkt}
	change(&d)
	raw, _ := json.Marshal(d)
	req, _ := http.NewRequest("POST", o.v.env.web.URL+o.path+"/decide", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aqmas", "1")
	req.Header.Set("Origin", testBase)
	req.Header.Set("Cookie", sessionCookie+"="+o.v.sess)
	resp, err := http.DefaultClient.Do(req)
	requireNoError(o.v.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// peek is the server's stage for this request and the signed-in session (keyed by the
// session's hash).
func (o *orgScope) peek() *orgScopeStage {
	return o.v.s.seal.orgScopes.peek(ids.Hash(o.v.sess), o.req.ID)
}

func (o *orgScope) keyed() api.OrgRequestCreatePlan {
	p := o.plan
	k := o.staged
	p.ScopeKey = &k
	return p
}

func orgScopeOf(t *testing.T, v *vaultEnv, org string) (store.ScopeRow, []store.ScopeWrapRow, bool) {
	t.Helper()
	q := v.s.store.Q()
	sc, err := q.Scope(t.Context(), org)
	if isStoreNotFound(err) {
		return sc, nil, false
	}
	requireNoError(t, err)
	var mine []store.ScopeWrapRow
	for _, w := range v.wraps(v.auth) {
		if w.Scope == org {
			mine = append(mine, w)
		}
	}
	tested, err := q.ScopeTested(t.Context(), org)
	requireNoError(t, err)
	return sc, mine, tested
}

func (v *vaultEnv) hostOrgs() api.HostOrgs {
	v.t.Helper()
	var o api.HostOrgs
	mustStatus(v.t, "orgs", v.host(v.agent, "GET", "/v2/orgs", nil, &o), 200)
	return o
}

func scopeIn(o api.HostOrgs, slug string) string {
	for _, x := range o.Orgs {
		if x.Slug == slug {
			return x.Scope
		}
	}
	return "absent"
}

// The "Create and admit" tap creates the organisation, admits the host and creates the scope
// key with its recovery wrap and the tapping passkey's wrap, untested; nothing is stored in
// the scope until the Test tap; then the host can store values.
func TestOrgScopeCreatedInTheSameTap(t *testing.T) {
	v := newVault(t)
	o := newOrgScope(t, v, "acme")
	mustStatus(t, "stage", o.stage(), 200)
	if o.staged.Credential != encodeID(v.auth.CredID) || len(o.staged.Salt) != 43 || len(o.staged.Public) != 87 {
		t.Fatalf("staged %+v", o.staged)
	}
	r, st := o.challenge(o.keyed())
	mustStatus(t, "challenge", st, 200)
	sg, err := canon.Parse(r.Canonical)
	requireNoError(t, err)
	if !strings.Contains(sg.Plan, `"scope_key":{"credential_id":"`+o.staged.Credential+`","salt":"`+o.staged.Salt+`","public":"`+o.staged.Public+`"}`) || r.Open == nil {
		t.Fatalf("the plan does not bind the scope key: %s", r.Canonical)
	}
	var d descriptor
	requireNoError(t, json.Unmarshal([]byte(r.Open.Descriptor), &d))
	if d.Object != "scope-enrol" || d.Purpose != "enrol" || len(d.Scopes) != 1 || d.Scopes[0] != o.orgID || d.Credential != o.staged.Credential || d.Salts[0] != o.staged.Salt {
		t.Fatalf("descriptor %s", r.Open.Descriptor)
	}
	if st, body := o.decide(r, true); st != 200 {
		t.Fatalf("decide: %d %s", st, body)
	}
	sc, wraps, tested := orgScopeOf(t, v, o.orgID)
	if encodeID(sc.Public) != o.staged.Public || len(sc.Recovery) == 0 || len(wraps) != 1 || wraps[0].Tested != nil || tested || encodeID(wraps[0].Salt) != o.staged.Salt {
		t.Fatalf("scope %+v wraps %+v tested %v", sc, wraps, tested)
	}
	if o.peek() != nil {
		t.Fatal("the stage outlived its tap")
	}
	if got := scopeIn(v.hostOrgs(), "acme"); got != "untested" {
		t.Fatalf("scope %q", got)
	}
	// Nothing is written into it before the Test: the host hears scope_untested.
	_, st, body := v.proposeRaw(v.agent, "acme/web/dev", "import", []envset.Entry{{Name: "APP_TOKEN", Value: "x"}}, true, nil)
	if st != 409 || !strings.Contains(body, api.ErrScopeUntested) {
		t.Fatalf("before the test: %d %s", st, body)
	}
	var buckets int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM buckets WHERE scope=?`, o.orgID).Scan(&buckets))
	if buckets != 0 {
		t.Fatal("a bucket before the test")
	}
	// The second tap: the existing Test round.
	mustStatus(t, "test", v.capability(v.auth, map[string]any{"action": "test", "nickname": "test", "capability": "unlock", "credential_id": encodeID(v.auth.CredID), "scopes": []string{o.orgID}}, nil), 200)
	if _, _, tested = orgScopeOf(t, v, o.orgID); !tested {
		t.Fatal("not tested")
	}
	if got := scopeIn(v.hostOrgs(), "acme"); got != "ready" {
		t.Fatalf("scope %q", got)
	}
	if _, st, body = v.proposeRaw(v.agent, "acme/web/dev", "import", []envset.Entry{{Name: "APP_TOKEN", Value: "x"}}, true, nil); st != 200 {
		t.Fatalf("after the test: %d %s", st, body)
	}
}

// What the plan binds must be the stage: a tampered salt, credential or public key, another
// request's stage or an expired one is refused, and nothing is written.
func TestOrgScopeBindingRefused(t *testing.T) {
	v := newVault(t)
	o := newOrgScope(t, v, "acme")
	mustStatus(t, "stage", o.stage(), 200)
	other := o.staged
	for name, change := range map[string]func(*api.OrgScopeKey){
		"salt":       func(k *api.OrgScopeKey) { k.Salt = encodeID(bytes.Repeat([]byte{1}, 32)) },
		"credential": func(k *api.OrgScopeKey) { k.Credential = encodeID([]byte("another passkey")) },
		"public": func(k *api.OrgScopeKey) {
			c := byte('A')
			if other.Public[10] == 'A' {
				c = 'B'
			}
			k.Public = other.Public[:10] + string(c) + other.Public[11:]
		},
	} {
		p := o.keyed()
		k := *p.ScopeKey
		change(&k)
		p.ScopeKey = &k
		if _, st := o.challenge(p); st != 409 && st != 400 {
			t.Fatalf("%s: challenge %d", name, st)
		}
	}
	// Another organisation ID than the one the key was staged for.
	p := o.keyed()
	p.Org.ID = hex32(t)
	if _, st := o.challenge(p); st != 409 {
		t.Fatalf("another organisation: %d", st)
	}
	// Without the KEK packet nothing is created (423), and the stage is gone.
	r, st := o.challenge(o.keyed())
	mustStatus(t, "challenge", st, 200)
	if st, _ := o.decide(r, false); st != 423 {
		t.Fatalf("no packet: %d", st)
	}
	if _, _, _ = orgScopeOf(t, v, o.orgID); o.peek() != nil {
		t.Fatal("the stage outlived a failed tap")
	}
	var n int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM organisations WHERE id=?`, o.orgID).Scan(&n))
	if _, _, ok := orgScopeOf(t, v, o.orgID); n != 0 || ok {
		t.Fatal("a refused tap created something")
	}
	if _, err := v.s.store.Q().Scope(t.Context(), o.orgID); !isStoreNotFound(err) {
		t.Fatal("a refused tap created the scope")
	}
	// A stage past its deadline.
	mustStatus(t, "stage again", o.stage(), 200)
	v.clock.Advance(RegisterTTL + time.Second)
	if _, st := o.challenge(o.keyed()); st != 409 {
		t.Fatalf("expired stage: %d", st)
	}
	// Stale between challenge and decide: the stage is replaced by a new one.
	v.clock.Advance(-RegisterTTL - time.Second)
	mustStatus(t, "stage", o.stage(), 200)
	r, st = o.challenge(o.keyed())
	mustStatus(t, "challenge", st, 200)
	mustStatus(t, "restage", o.stage(), 200)
	if st, _ := o.decide(r, true); st != 409 {
		t.Fatalf("restaged meanwhile: %d", st)
	}
	// The stale tab's decide leaves the fresh stage alone.
	if p := o.peek(); p == nil || !p.live || encodeID(p.salt[:]) != o.staged.Salt {
		t.Fatalf("a stale tap wiped the fresh stage: %+v %s", p, o.staged.Salt)
	}
	if _, err := v.s.store.Q().Scope(t.Context(), o.orgID); !isStoreNotFound(err) {
		t.Fatal("a stale tap created the scope")
	}
	// Close all wipes stages.
	mustStatus(t, "stage", o.stage(), 200)
	v.s.closeAll()
	if o.peek() != nil {
		t.Fatal("Close all kept a stage")
	}
}

// Without a scope key in the plan (a passkey that opens buckets only from a remembered
// browser) the organisation is created without one, as before: the host then hears
// scope_missing, and /v2/orgs says none.
func TestOrgScopeWithoutKey(t *testing.T) {
	v := newVault(t)
	o := newOrgScope(t, v, "acme")
	r, st := o.challenge(o.plan)
	mustStatus(t, "challenge", st, 200)
	if r.Open != nil {
		t.Fatal("a plan without a scope key offered a scope tap")
	}
	if st, body := o.decide(r, false); st != 200 {
		t.Fatalf("decide: %d %s", st, body)
	}
	if got := scopeIn(v.hostOrgs(), "acme"); got != "none" {
		t.Fatalf("scope %q", got)
	}
	_, st, body := v.proposeRaw(v.agent, "acme/web/dev", "import", []envset.Entry{{Name: "APP_TOKEN", Value: "x"}}, true, nil)
	if st != 409 || !strings.Contains(body, api.ErrScopeMissing) || !strings.Contains(body, "create the scope first") {
		t.Fatalf("keyless: %d %s", st, body)
	}
	// client-a's scope is ready.
	if got := scopeIn(v.hostOrgs(), "client-a"); got != "ready" {
		t.Fatalf("client-a scope %q", got)
	}
}

// The stage's timer never wipes a stage its decide has taken, and only the registered
// stage is wiped by it.
func TestOrgScopeStageTimer(t *testing.T) {
	var p orgScopeStages
	k, pub, err := seal.NewKeyPair()
	requireNoError(t, err)
	st := &orgScopeStage{session: "s", request: "r", org: "o", key: k, public: pub, expires: time.Now().Add(20 * time.Millisecond)}
	requireNoError(t, p.put(st))
	if c := p.peek("s", "r"); c == nil || !c.live || c.key != nil || c.timer != nil {
		t.Fatalf("peek %+v", c)
	}
	if p.takeIf("s", "r", func(*orgScopeStage) bool { return false }) != nil || p.peek("s", "r") == nil {
		t.Fatal("a mismatch took the stage")
	}
	got := p.takeIf("s", "r", func(*orgScopeStage) bool { return true })
	if got != st {
		t.Fatal("take")
	}
	time.Sleep(60 * time.Millisecond)
	p.drop(st) // as a timer that fired anyway
	if st.key == nil {
		t.Fatal("the timer wiped a taken stage")
	}
	st.wipe()
	// A registered stage is wiped by its timer.
	k2, pub2, err := seal.NewKeyPair()
	requireNoError(t, err)
	st2 := &orgScopeStage{session: "s", request: "r", org: "o", key: k2, public: pub2, expires: time.Now().Add(10 * time.Millisecond)}
	requireNoError(t, p.put(st2))
	deadline := time.Now().Add(2 * time.Second)
	for p.peek("s", "r") != nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p.peek("s", "r") != nil {
		t.Fatal("the timer left the stage")
	}
}

// The key is staged only for the passkey this session signed in with.
func TestOrgScopeStageSignedInPasskey(t *testing.T) {
	v := newVault(t)
	o := newOrgScope(t, v, "acme")
	spare := v.registerSpare("approve-only", []string{}, nil)
	var out api.OrgScopeKey
	st := v.web("POST", "/api/ui/org-requests/"+o.req.ID+"/scope-key", api.OrgScopeKeyRequest{Credential: encodeID(spare.CredID), Org: o.orgID}, &out)
	if st != 400 || o.peek() != nil {
		t.Fatalf("another owner passkey: %d", st)
	}
	mustStatus(t, "signed-in passkey", o.stage(), 200)
}

// Used once, whatever the outcome: a decide that fails for any reason (here a KEK packet that
// does not open) wipes the stage its tap was for.
func TestOrgScopeFailedDecideWipesStage(t *testing.T) {
	v := newVault(t)
	o := newOrgScope(t, v, "acme")
	mustStatus(t, "stage", o.stage(), 200)
	r, st := o.challenge(o.keyed())
	mustStatus(t, "challenge", st, 200)
	code, body := o.decideWith(r, func(d *api.DecideRequest) {
		c := []byte(d.Open.Ciphertext)
		c[5] ^= 1
		d.Open.Ciphertext = string(c)
	})
	if code == 200 || code == 423 {
		t.Fatalf("a bad packet: %d %s", code, body)
	}
	if o.peek() != nil {
		t.Fatal("a failed decide left its stage")
	}
	if _, err := v.s.store.Q().Scope(t.Context(), o.orgID); !isStoreNotFound(err) {
		t.Fatal("a failed decide created the scope")
	}
}

// Once the request is decided without the key (the keyless fallback) or denied, no stage for
// it survives, in any session.
func TestOrgScopeDecidedRequestDropsStages(t *testing.T) {
	v := newVault(t)
	o := newOrgScope(t, v, "acme")
	mustStatus(t, "stage", o.stage(), 200)
	// Another session's stage for the same request.
	k, pub, err := seal.NewKeyPair()
	requireNoError(t, err)
	other := &orgScopeStage{session: "another", request: o.req.ID, org: o.orgID, key: k, public: pub, expires: time.Now().Add(time.Minute)}
	requireNoError(t, v.s.seal.orgScopes.put(other))
	r, st := o.challenge(o.plan) // the keyless fallback
	mustStatus(t, "challenge", st, 200)
	if code, body := o.decide(r, false); code != 200 {
		t.Fatalf("keyless decide: %d %s", code, body)
	}
	if o.peek() != nil || v.s.seal.orgScopes.peek("another", o.req.ID) != nil || other.key != nil {
		t.Fatal("a stage outlived the decision")
	}
}

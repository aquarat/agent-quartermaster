//go:build linux

package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
	"github.com/aquarat/agent-quartermaster/internal/workload"
)

// Workload grants (docs/WORKLOADS.md, decision 261213-235700-01), tested against the
// acceptance list of Forgejo issue #16 with a fake model gateway running in process: it
// serves POST /v1/{operation} with a JSON body {"model": RESOURCE, "prompt": ...}, asks
// aqmasd about every request and keeps no cache.

const wlAudience = "model-gateway"

// promptSentinel is in every request body: it must never reach aqmasd's audit or logs.
const promptSentinel = "prompt-sentinel-7f3a91c0"

type fakeGateway struct {
	t      *testing.T
	mu     sync.Mutex
	client *workload.Client // the resource principal's client (Base changes on restart)
	served []string         // "grant:resource" of each operation performed
	srv    *httptest.Server
}

func newFakeGateway(t *testing.T, c *workload.Client) *fakeGateway {
	g := &fakeGateway{t: t, client: c}
	g.srv = httptest.NewServer(g)
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGateway) setBase(base string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := *g.client
	c.Base = base
	g.client = &c
}

func (g *fakeGateway) checker() *workload.Checker {
	g.mu.Lock()
	defer g.mu.Unlock()
	return &workload.Checker{Client: g.client}
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req)
	op := strings.TrimPrefix(r.URL.Path, "/v1/")
	// The gateway's own reading of the request: the model it would call, the operation, the
	// exact body. Every request is checked; a failure to check is a refusal.
	d, err := g.checker().Check(r.Context(), r.Header.Get(api.HeaderWorkloadProof), req.Model, op, body)
	if err != nil {
		http.Error(w, "check unavailable", http.StatusServiceUnavailable)
		return
	}
	if !d.Allow {
		http.Error(w, d.Reason, http.StatusForbidden)
		return
	}
	g.mu.Lock()
	g.served = append(g.served, d.Grant+":"+d.Resource)
	g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "uses": d.Uses, "max_uses": d.MaxUses})
}

func (g *fakeGateway) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.served)
}

// sidecar is the launcher's helper for one workload: it holds the proof key outside the job
// and attaches a proof to each request the job makes.
type sidecar struct {
	key   ed25519.PrivateKey
	grant string
	now   func() time.Time
}

type sent struct {
	op, proof string
	body      []byte
}

// send makes one request as the job: proof for (proofRes, op), body naming bodyRes.
func (sc *sidecar) send(t *testing.T, gw *fakeGateway, proofRes, bodyRes, op string) (int, string, sent) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"model": bodyRes, "prompt": promptSentinel})
	proof := ""
	if sc.key != nil {
		proof = workload.Prove(sc.key, sc.grant, wlAudience, proofRes, op, body, sc.now())
	}
	st, out := postGateway(t, gw, op, proof, body)
	return st, out, sent{op: op, proof: proof, body: body}
}

func postGateway(t *testing.T, gw *fakeGateway, op, proof string, body []byte) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", gw.srv.URL+"/v1/"+op, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if proof != "" {
		req.Header.Set(api.HeaderWorkloadProof, proof)
	}
	resp, err := http.DefaultClient.Do(req)
	requireNoError(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func wantGateway(t *testing.T, what string, st int, body string, wantSt int, wantBody string) {
	t.Helper()
	if st != wantSt || wantBody != "" && !strings.Contains(body, wantBody) {
		t.Fatalf("%s: gateway answered %d %q, want %d %q", what, st, body, wantSt, wantBody)
	}
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	return k
}

// wlClient is a principal's client on a host.
func (v *vaultEnv) wlClient(c *http.Client, id string, key ed25519.PrivateKey) *workload.Client {
	return &workload.Client{HTTP: c, Base: v.env.agent.URL, ID: id, Key: key, Now: v.clock.Now}
}

func (v *vaultEnv) wlView() api.WorkloadView {
	v.t.Helper()
	var out api.WorkloadView
	mustStatus(v.t, "workload view", v.web("GET", "/api/ui/workloads", nil, &out), 200)
	return out
}

// wlTap plays the page: it asks for the challenge, applies the UI's checks, rebuilds the
// signed record from what the card shows and requires it byte for byte, then taps.
func (v *vaultEnv) wlTap(action, id, note string, card any) (map[string]any, int) {
	v.t.Helper()
	var cr challengeResp
	if st := v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": action, "id": id}, &cr); st != 200 {
		return nil, st
	}
	c := uiCheck(v.t, cr)
	want, err := canon.WorkloadParams(card)
	requireNoError(v.t, err)
	if c["params"] != want || c["action"] != action || c["id"] != id || c["object"] != "workload" {
		v.t.Fatalf("signed text is not what the card shows:\n got %s\nwant params %s", cr.Canonical, want)
	}
	as, err := v.auth.AssertOptions(cr.PublicKey)
	requireNoError(v.t, err)
	var out map[string]any
	return out, v.web("POST", "/api/ui/workloads/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as, Note: note}, &out)
}

func principalCard(p api.WorkloadPrincipal) api.WorkloadPrincipalRecord {
	return api.WorkloadPrincipalRecord{Address: p.Address, Audience: p.Audience, Ceiling: p.Ceiling, Enrollment: p.Enrollment, Host: p.Host, Key: p.KeyFingerprint, Name: p.Name, Principal: p.ID, Role: p.Role}
}

func grantCard(g api.WorkloadGrant) api.WorkloadGrantRecord {
	return api.WorkloadGrantRecord{Audience: g.Audience, Enrollment: g.Enrollment, Grant: g.ID, Host: g.Host, Launcher: g.Launcher, LauncherID: g.LauncherID, LauncherKey: g.LauncherKey,
		MaxUses: g.MaxUses, Operation: g.Operation, OrgID: g.OrgID, Organisation: g.Organisation, Project: g.Project, ProofKey: g.ProofKeyFingerprint, Resource: g.Resource,
		TTLSeconds: g.TTLSeconds, Workload: g.Workload}
}

func (v *vaultEnv) wlPending(id string) (api.WorkloadPrincipal, api.WorkloadGrant) {
	v.t.Helper()
	view := v.wlView()
	for _, p := range view.Principals {
		if p.ID == id {
			return p, api.WorkloadGrant{}
		}
	}
	for _, g := range view.Grants {
		if g.ID == id {
			return api.WorkloadPrincipal{}, g
		}
	}
	v.t.Fatalf("%s is not on the Workloads panel", id)
	return api.WorkloadPrincipal{}, api.WorkloadGrant{}
}

// wlPrincipal proposes a principal and has the owner approve it; returns its client.
func (v *vaultEnv) wlPrincipal(c *http.Client, in api.WorkloadPrincipalIn) *workload.Client {
	v.t.Helper()
	key := newKey(v.t)
	cl := v.wlClient(c, workload.NewID, key)
	p, err := cl.Propose(v.t.Context(), in)
	requireNoError(v.t, err)
	card, _ := v.wlPending(p.ID)
	if card.Status != api.StatusPending || card.KeyFingerprint != workload.Fingerprint(key.Public().(ed25519.PublicKey)) || card.Reason != in.Reason {
		v.t.Fatalf("principal card: %+v", card)
	}
	// A launcher's projects are project tags on Vault items of its organisations (0.24.0):
	// tag the test organisation's item with each.
	if in.Ceiling != nil {
		for _, pr := range in.Ceiling.Projects {
			v.wlTag(vSet, pr)
		}
	}
	_, st := v.wlTap(canon.WorkloadPrincipalApprove, p.ID, "", principalCard(card))
	mustStatus(v.t, "approve principal", st, 200)
	got, err := cl.Principal(v.t.Context(), p.ID, 0)
	requireNoError(v.t, err)
	if got.Status != api.WorkloadActive {
		v.t.Fatalf("principal after approval: %+v", got)
	}
	cl.ID = p.ID
	return cl
}

// wlGrant asks for a grant for a workload and has the owner decide on its card.
func (v *vaultEnv) wlGrant(l *workload.Client, wl string, in api.WorkloadGrantIn, approve bool, note string) api.WorkloadGrant {
	v.t.Helper()
	g, err := l.RequestGrant(v.t.Context(), wl, in)
	requireNoError(v.t, err)
	if g.Status != api.StatusPending || g.ApproveURL != testBase+"/#r="+g.ID {
		v.t.Fatalf("grant request: %+v", g)
	}
	_, card := v.wlPending(g.ID)
	action := canon.WorkloadGrantApprove
	if !approve {
		action = canon.WorkloadGrantDeny
	}
	_, st := v.wlTap(action, g.ID, note, grantCard(card))
	mustStatus(v.t, "decide grant", st, 200)
	got, err := l.Grant(v.t.Context(), g.ID, time.Second)
	requireNoError(v.t, err)
	return got
}

func statusOf(err error) int {
	var se *workload.StatusError
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

func TestWorkloadGrants(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()

	// The model gateway is a resource principal on the "other" host; the launcher runs on the
	// "workload" host, where both jobs run.
	res := v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "the model gateway checks each call"})
	gw := newFakeGateway(t, res)
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"proj-b", "proj-a"}, Audiences: []string{wlAudience},
		Resources: []string{"model:small", "model:large"}, Operations: []string{"chat"}, MaxTTLSeconds: 1800, MaxUses: 5}
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "Simple Harness launches jobs here"})
	// The ceiling was stored in its canonical order.
	if lp, err := l.Principal(ctx, l.ID, 0); err != nil || strings.Join(lp.Ceiling.Projects, ",") != "proj-a,proj-b" || strings.Join(lp.Ceiling.Resources, ",") != "model:large,model:small" {
		t.Fatalf("launcher: %+v %v", lp, err)
	}

	keyA, keyB := newKey(t), newKey(t)
	wlA, err := l.CreateWorkload(ctx, "client-a", "proj-a", "session-1", keyA)
	requireNoError(t, err)
	wlB, err := l.CreateWorkload(ctx, "client-a", "proj-b", "session-2", keyB)
	requireNoError(t, err)
	jobA := &sidecar{key: keyA, now: v.clock.Now}
	jobB := &sidecar{key: keyB, now: v.clock.Now}
	small := api.WorkloadGrantIn{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 900, MaxUses: 5, Reason: "summarise the client's tickets"}
	var gA api.WorkloadGrant

	t.Run("approval card shows binding, reason, limits and expiry", func(t *testing.T) {
		g, err := l.RequestGrant(ctx, wlA.ID, small)
		requireNoError(t, err)
		_, card := v.wlPending(g.ID)
		if card.Workload != wlA.ID || card.Label != "session-1" || card.Launcher != "harness" || card.Host != "workload" || card.Organisation != "client-a" || card.Project != "proj-a" ||
			card.Audience != wlAudience || card.Resource != "model:small" || card.Operation != "chat" || card.MaxUses != 5 || card.TTLSeconds != 900 ||
			card.Reason != small.Reason || card.ProofKeyFingerprint != workload.Fingerprint(keyA.Public().(ed25519.PublicKey)) || card.Deadline != v.clock.Now().Add(wlGrantTTL).UnixMilli() || card.OrgID != vOrg {
			t.Fatalf("card: %+v", card)
		}
		// A passkey that is not the owner's decides nothing.
		var cr challengeResp
		mustStatus(t, "challenge", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadGrantApprove, "id": g.ID}, &cr), 200)
		stranger := vauth.New(testBase)
		as, err := stranger.AssertOptions(cr.PublicKey)
		requireNoError(t, err)
		if st := v.web("POST", "/api/ui/workloads/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as}, nil); st == 200 {
			t.Fatal("a stranger's passkey approved a grant")
		}
		_, st := v.wlTap(canon.WorkloadGrantApprove, g.ID, "", grantCard(card))
		mustStatus(t, "approve", st, 200)
		gA, err = l.Grant(ctx, g.ID, 0)
		requireNoError(t, err)
		if gA.Status != api.StatusApproved || gA.NotAfter != v.clock.Now().Add(900*time.Second).UnixMilli() || gA.Uses != 0 {
			t.Fatalf("grant: %+v", gA)
		}
		jobA.grant = gA.ID
		// The same challenge cannot be used twice, and a decided grant is not offered again.
		mustStatus(t, "decided again", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadGrantApprove, "id": g.ID}, nil), 409)
	})

	t.Run("A and B run concurrently; only A is authorised", func(t *testing.T) {
		var wg sync.WaitGroup
		var stA, stB int
		var outB string
		wg.Add(2)
		go func() { defer wg.Done(); stA, _, _ = jobA.send(t, gw, "model:small", "model:small", "chat") }()
		go func() { defer wg.Done(); stB, outB, _ = jobB.send(t, gw, "model:small", "model:small", "chat") }()
		wg.Wait()
		if stA != 200 || stB != 403 || !strings.Contains(outB, api.CheckInvalidProof) {
			t.Fatalf("A %d, B %d %q", stA, stB, outB)
		}
		// Without any proof B is refused too.
		st, out, _ := (&sidecar{now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "no proof", st, out, 403, api.CheckInvalidProof)
	})

	t.Run("B cannot use A's grant ID", func(t *testing.T) {
		jobB.grant = gA.ID
		st, out, _ := jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "B with A's grant", st, out, 403, api.CheckInvalidProof)
		jobB.grant = ""
	})

	t.Run("B cannot copy A's label", func(t *testing.T) {
		keyCopy := newKey(t)
		copyWl, err := l.CreateWorkload(ctx, "client-a", "proj-a", "session-1", keyCopy)
		requireNoError(t, err)
		if copyWl.ID == wlA.ID {
			t.Fatal("the same label gave the same workload")
		}
		st, out, _ := (&sidecar{key: keyCopy, grant: gA.ID, now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "a copied label", st, out, 403, api.CheckInvalidProof)
		_, err = l.EndWorkload(ctx, copyWl.ID)
		requireNoError(t, err)
	})

	t.Run("B cannot substitute another resource", func(t *testing.T) {
		// A's own helper signs whatever its job asks for: the grant still names one resource.
		st, out, _ := jobA.send(t, gw, "model:large", "model:large", "chat")
		wantGateway(t, "another resource in the proof", st, out, 403, api.CheckOutOfScope)
		// A proof for the granted resource on a request for another one.
		st, out, _ = jobA.send(t, gw, "model:small", "model:large", "chat")
		wantGateway(t, "another resource in the body", st, out, 403, api.CheckOutOfScope)
		// Another operation on the granted resource.
		st, out, _ = jobA.send(t, gw, "model:small", "model:small", "embed")
		wantGateway(t, "another operation", st, out, 403, api.CheckOutOfScope)
		// A proof whose body hash is another body's (the body swapped in flight).
		signed, _ := json.Marshal(map[string]string{"model": "model:small", "prompt": promptSentinel})
		other, _ := json.Marshal(map[string]string{"model": "model:small", "prompt": "something else"})
		s2 := workload.Prove(keyA, gA.ID, wlAudience, "model:small", "chat", signed, v.clock.Now())
		st, out = postGateway(t, gw, "chat", s2, other)
		wantGateway(t, "another body", st, out, 403, api.CheckOutOfScope)
		// A proof for another audience: refused without spending it.
		p := workload.Prove(keyA, gA.ID, "other-gateway", "model:small", "chat", signed, v.clock.Now())
		st, out = postGateway(t, gw, "chat", p, signed)
		wantGateway(t, "another audience", st, out, 403, api.CheckWrongAudience)
	})

	t.Run("B cannot inherit a host grant", func(t *testing.T) {
		// The host the jobs run on holds an ordinary SSH grant, approved by the owner.
		rc := ownerOnlySSH(t, v)
		mustStatus(t, "approve ssh", v.decideTap(v.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300}), 200)
		rs, _ := v.status(v.agent, rc.ID, "")
		if rs.Grant == nil {
			t.Fatal("no SSH grant")
		}
		for _, id := range []string{rs.Grant.ID, rc.ID} {
			st, out, _ := (&sidecar{key: keyB, grant: id, now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
			wantGateway(t, "a host grant's ID", st, out, 403, api.CheckInvalidProof)
		}
		// The host's certificate alone is not a principal: no workload, no grant, no check.
		hostOnly := v.wlClient(v.agent, l.ID, newKey(t))
		if _, err := hostOnly.CreateWorkload(ctx, "client-a", "proj-a", "x", newKey(t)); statusOf(err) != 401 {
			t.Fatalf("host certificate with another key: %v", err)
		}
		if _, err := (&workload.Checker{Client: v.wlClient(v.agent, res.ID, newKey(t))}).Check(ctx, "x.y", "model:small", "chat", nil); !errors.Is(err, workload.ErrUnavailable) || !strings.Contains(err.Error(), "401") {
			t.Fatalf("check with the host certificate only: %v", err)
		}
		// The launcher's key from another host (the other enrolment) is not the launcher.
		elsewhere := v.wlClient(v.other, l.ID, l.Key)
		if _, err := elsewhere.CreateWorkload(ctx, "client-a", "proj-a", "x", newKey(t)); statusOf(err) != 401 {
			t.Fatalf("launcher key from another host: %v", err)
		}
		// A launcher is not a resource and a resource not a launcher.
		if _, err := (&workload.Checker{Client: l}).Check(ctx, "x.y", "model:small", "chat", nil); !errors.Is(err, workload.ErrUnavailable) {
			t.Fatalf("launcher as resource: %v", err)
		}
		if _, err := res.CreateWorkload(ctx, "client-a", "proj-a", "x", newKey(t)); statusOf(err) != 401 {
			t.Fatalf("resource as launcher: %v", err)
		}
		// Nothing outside the ceiling, whatever the host is admitted to (it is admitted to
		// the personal organisation too), and a refusal before any card is audited.
		if _, err := l.CreateWorkload(ctx, "personal", "proj-a", "x", newKey(t)); statusOf(err) != 403 {
			t.Fatalf("an organisation outside the ceiling: %v", err)
		}
		if _, err := l.CreateWorkload(ctx, "client-a", "proj-c", "x", newKey(t)); statusOf(err) != 403 {
			t.Fatalf("a project outside the ceiling: %v", err)
		}
		for _, in := range []api.WorkloadGrantIn{
			{Audience: wlAudience, Resource: "model:huge", Operation: "chat", TTLSeconds: 600, MaxUses: 1, Reason: "r"},
			{Audience: wlAudience, Resource: "model:small", Operation: "embed", TTLSeconds: 600, MaxUses: 1, Reason: "r"},
			{Audience: "other-gateway", Resource: "model:small", Operation: "chat", TTLSeconds: 600, MaxUses: 1, Reason: "r"},
			{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 3600, MaxUses: 1, Reason: "r"},
			{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 600, MaxUses: 6, Reason: "r"},
		} {
			if _, err := l.RequestGrant(ctx, wlB.ID, in); statusOf(err) != 403 {
				t.Fatalf("outside the ceiling %+v: %v", in, err)
			}
		}
		if n := v.auditCount("workload_grant_refused"); n != 5 {
			t.Fatalf("%d refusals audited", n)
		}
		if g := v.wlView().Grants; len(g) != 1 {
			t.Fatalf("a refused request made a card: %+v", g)
		}
	})

	t.Run("B cannot replay a captured request", func(t *testing.T) {
		// B saw A's proof but not A's body: sending it first with a body of its own neither
		// passes nor burns it.
		signed, _ := json.Marshal(map[string]string{"model": "model:small", "prompt": promptSentinel})
		captured := sent{op: "chat", body: signed, proof: workload.Prove(keyA, gA.ID, wlAudience, "model:small", "chat", signed, v.clock.Now())}
		forged, _ := json.Marshal(map[string]string{"model": "model:small", "prompt": "B's own"})
		st, out := postGateway(t, gw, captured.op, captured.proof, forged)
		wantGateway(t, "A's proof with B's body", st, out, 403, api.CheckOutOfScope)
		st, out = postGateway(t, gw, captured.op, captured.proof, captured.body)
		wantGateway(t, "A", st, out, 200, "")
		st, out = postGateway(t, gw, captured.op, captured.proof, captured.body)
		wantGateway(t, "replayed", st, out, 403, api.CheckReplay)
		// A launcher's call cannot be replayed either.
		body, _ := json.Marshal(small)
		auth := workload.SignCall(l.Key, l.ID, "POST", "/v2/workloads/"+wlB.ID+"/grants", body, v.clock.Now(), workload.NewNonce())
		for i, want := range []int{200, 401} {
			req, _ := http.NewRequest("POST", v.env.agent.URL+"/v2/workloads/"+wlB.ID+"/grants", bytes.NewReader(body))
			req.Header.Set(api.HeaderWorkloadAuth, auth)
			resp, err := v.agent.Do(req)
			requireNoError(t, err)
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("launcher call %d: %d", i, resp.StatusCode)
			}
		}
		// (that request is left pending; the owner denies it below)
	})

	t.Run("A repeats an allowed operation within its limits", func(t *testing.T) {
		// Two uses so far; three are left of five. Six requests at once: exactly three pass.
		var mu sync.Mutex
		got := map[string]int{}
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, out, _ := jobA.send(t, gw, "model:small", "model:small", "chat")
				mu.Lock()
				got[strings.TrimSpace(strconv.Itoa(st)+" "+map[bool]string{true: "", false: out}[st == 200])]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		if got["200"] != 3 || got["403 "+api.CheckExhausted] != 3 {
			t.Fatalf("six at once: %v", got)
		}
		st, out, _ := jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "beyond the limit", st, out, 403, api.CheckExhausted)
		if g, _ := l.Grant(ctx, gA.ID, 0); g.Uses != 5 {
			t.Fatalf("uses %d", g.Uses)
		}
		if gw.count() != 5 {
			t.Fatalf("the gateway served %d operations", gw.count())
		}
	})

	t.Run("a fresh run of A's session gets no grant", func(t *testing.T) {
		// The same key cannot be bound again: a new run is a new key.
		if _, err := l.CreateWorkload(ctx, "client-a", "proj-a", "session-1", keyA); statusOf(err) != 409 {
			t.Fatalf("A's key bound again: %v", err)
		}
		keyA2 := newKey(t)
		wlA2, err := l.CreateWorkload(ctx, "client-a", "proj-a", "session-1", keyA2)
		requireNoError(t, err)
		st, out, _ := (&sidecar{key: keyA2, grant: gA.ID, now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "a fresh run", st, out, 403, api.CheckInvalidProof)
		for _, g := range v.wlView().Grants {
			if g.Workload == wlA2.ID {
				t.Fatalf("the fresh run holds a grant: %+v", g)
			}
		}
		_, err = l.EndWorkload(ctx, wlA2.ID)
		requireNoError(t, err)
	})

	var gB api.WorkloadGrant
	t.Run("revoking A stops A and leaves B's grant alone", func(t *testing.T) {
		// A gets a second grant; B gets its own.
		gA2 := v.wlGrant(l, wlA.ID, small, true, "")
		jobA.grant = gA2.ID
		gB = v.wlGrant(l, wlB.ID, small, true, "")
		jobB.grant = gB.ID
		st, _, _ := jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "A before", st, "", 200, "")
		// The owner ends A's workload (session only: it takes access away).
		var view api.WorkloadView
		mustStatus(t, "end A", v.web("POST", "/api/ui/workloads/revoke", api.WorkloadRevokeIn{What: "workload", ID: wlA.ID}, &view), 200)
		for _, g := range view.Grants {
			if g.Workload == wlA.ID {
				t.Fatalf("A's grant still live: %+v", g)
			}
		}
		st, out, _ := jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "A after", st, out, 403, api.CheckRevoked)
		st, out, _ = jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "B after", st, out, 200, "")
		if _, err := l.RequestGrant(ctx, wlA.ID, small); statusOf(err) != 409 {
			t.Fatalf("a grant for an ended workload: %v", err)
		}
		mustStatus(t, "end A again", v.web("POST", "/api/ui/workloads/revoke", api.WorkloadRevokeIn{What: "workload", ID: wlA.ID}, nil), 409)
	})

	t.Run("denial", func(t *testing.T) {
		// The replay test left one request pending: the owner denies it with a reason.
		var pending api.WorkloadGrant
		for _, g := range v.wlView().Grants {
			if g.Status == api.StatusPending {
				pending = g
			}
		}
		if pending.ID == "" {
			t.Fatal("no pending request")
		}
		_, st := v.wlTap(canon.WorkloadGrantDeny, pending.ID, "not for this client", grantCard(pending))
		mustStatus(t, "deny", st, 200)
		got, err := l.Grant(ctx, pending.ID, 0)
		requireNoError(t, err)
		if got.Status != api.StatusDenied || got.OwnerNote != "not for this client" {
			t.Fatalf("denied: %+v", got)
		}
		st, out, _ := (&sidecar{key: keyB, grant: pending.ID, now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "a denied grant", st, out, 403, api.CheckNotApproved)
		// A pending request is not a grant either.
		g, err := l.RequestGrant(ctx, wlB.ID, small)
		requireNoError(t, err)
		st, out, _ = (&sidecar{key: keyB, grant: g.ID, now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "a pending grant", st, out, 403, api.CheckNotApproved)
		// A denied principal proposal stays denied.
		cl := v.wlClient(v.agent, workload.NewID, newKey(t))
		p, err := cl.Propose(ctx, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "rogue-gw", Audience: wlAudience, Reason: "another gateway"})
		requireNoError(t, err)
		card, _ := v.wlPending(p.ID)
		_, st = v.wlTap(canon.WorkloadPrincipalDeny, p.ID, "", principalCard(card))
		mustStatus(t, "deny principal", st, 200)
		if got, _ := cl.Principal(ctx, p.ID, 0); got.Status != api.StatusDenied {
			t.Fatalf("denied principal: %+v", got)
		}
	})

	t.Run("expiry", func(t *testing.T) {
		short := small
		short.TTLSeconds = 60
		gS := v.wlGrant(l, wlB.ID, short, true, "")
		sc := &sidecar{key: keyB, grant: gS.ID, now: v.clock.Now}
		st, _, _ := sc.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "before expiry", st, "", 200, "")
		// A request nobody decided lapses too.
		lapse, err := l.RequestGrant(ctx, wlB.ID, small)
		requireNoError(t, err)
		v.clock.Advance(61 * time.Second)
		st, out, _ := sc.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "after expiry", st, out, 403, api.CheckExpired)
		// A proof made a minute and more ago is stale whatever it names.
		oldBody, _ := json.Marshal(map[string]string{"model": "model:small", "prompt": promptSentinel})
		old := workload.Prove(keyB, gB.ID, wlAudience, "model:small", "chat", oldBody, v.clock.Now().Add(-2*time.Minute))
		st, out = postGateway(t, gw, "chat", old, oldBody)
		wantGateway(t, "a stale proof", st, out, 403, api.CheckStaleProof)
		v.clock.Advance(wlGrantTTL)
		if got, _ := l.Grant(ctx, lapse.ID, 0); got.Status != api.StatusExpired {
			t.Fatalf("lapsed request: %+v", got)
		}
		mustStatus(t, "approve a lapsed request", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadGrantApprove, "id": lapse.ID}, nil), 409)
		// B's 15-minute grant is still good (11 minutes in).
		st, out, _ = jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "B still", st, out, 200, "")
	})

	t.Run("service outage fails closed, and a broker restart keeps everything", func(t *testing.T) {
		st, _, before := jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "B before the outage", st, "", 200, "")
		// aqmasd is unreachable: the gateway has no cached allow and refuses.
		v.env.agent.Close()
		st, out, _ := jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "during the outage", st, out, 503, "check unavailable")
		v.restart(v.logs)
		gw.setBase(v.env.agent.URL)
		l.Base = v.env.agent.URL
		// After the restart: B's grant and its uses are as they were, a proof used before the
		// restart is still spent, and the revoked workload is still revoked.
		st, out = postGateway(t, gw, before.op, before.proof, before.body)
		wantGateway(t, "replay across the restart", st, out, 403, api.CheckReplay)
		st, out, _ = jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "B after the restart", st, out, 200, "")
		st, out, _ = jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "A after the restart", st, out, 403, api.CheckRevoked)
		if g, err := l.Grant(ctx, gB.ID, 0); err != nil || g.Uses != 4 || g.Status != api.StatusApproved {
			t.Fatalf("B's grant after the restart: %+v %v", g, err)
		}
	})

	t.Run("the launcher ends a workload; revoking a principal ends what it holds", func(t *testing.T) {
		w, err := l.EndWorkload(ctx, wlB.ID)
		requireNoError(t, err)
		if w.Status != api.WorkloadEnded || w.EndReason != "ended by its launcher" {
			t.Fatalf("ended: %+v", w)
		}
		st, out, _ := jobB.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "B after its end", st, out, 403, api.CheckRevoked)
		// A new workload with a grant, then the owner revokes the launcher.
		keyC := newKey(t)
		wlC, err := l.CreateWorkload(ctx, "client-a", "proj-b", "session-3", keyC)
		requireNoError(t, err)
		gC := v.wlGrant(l, wlC.ID, small, true, "")
		jobC := &sidecar{key: keyC, grant: gC.ID, now: v.clock.Now}
		st, _, _ = jobC.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "C", st, "", 200, "")
		mustStatus(t, "revoke launcher", v.web("POST", "/api/ui/workloads/revoke", api.WorkloadRevokeIn{What: "principal", ID: l.ID}, nil), 200)
		st, out, _ = jobC.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "C after its launcher was revoked", st, out, 403, api.CheckRevoked)
		if _, err := l.CreateWorkload(ctx, "client-a", "proj-b", "x", newKey(t)); statusOf(err) != 401 {
			t.Fatalf("a revoked launcher: %v", err)
		}
		// Revoking the resource principal: its checks fail, so the gateway refuses.
		mustStatus(t, "revoke resource", v.web("POST", "/api/ui/workloads/revoke", api.WorkloadRevokeIn{What: "principal", ID: res.ID}, nil), 200)
		st, out, _ = jobC.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "a revoked resource", st, out, 503, "")
	})

	t.Run("audit is redacted", func(t *testing.T) {
		rows, err := v.s.store.DB().Query(`SELECT actor||' '||action||' '||object||' '||detail FROM audit WHERE action LIKE 'workload%'`)
		requireNoError(t, err)
		var all []string
		for rows.Next() {
			var s string
			requireNoError(t, rows.Scan(&s))
			all = append(all, s)
		}
		rows.Close()
		text := strings.Join(all, "\n")
		// The binding, the limits and the expiry are there.
		for _, want := range []string{"workload_grant_request workload_grant:" + gA.ID, "workload=" + wlA.ID, "launcher=harness", "host=workload", "org=client-a", "project=proj-a",
			"audience=" + wlAudience, "resource=model:small", "operation=chat", "ttl=900", "max_uses=5", "use=5/5", "not_after=", `label="session-1"`,
			`reason="summarise the client's tickets"`, "workload_check_denied", "reason=" + api.CheckReplay, "workload_grant_approve", "workload_revoke", "workload_end"} {
			if !strings.Contains(text, want) {
				t.Errorf("audit lacks %q", want)
			}
		}
		// Never a proof, a signature, a nonce, a key or anything of a body but its hash.
		for _, k := range []ed25519.PrivateKey{keyA, keyB, l.Key, res.Key} {
			if strings.Contains(text, workload.Encode(k.Public().(ed25519.PublicKey))) || strings.Contains(text, workload.Encode(k.Seed())) {
				t.Error("a key is in the audit log")
			}
		}
		for _, s := range []string{promptSentinel, "jti", "proof_pop", "sig="} {
			if strings.Contains(text, s) {
				t.Errorf("audit holds %q", s)
			}
		}
		if strings.Contains(v.logs.String(), promptSentinel) {
			t.Error("a request body reached the broker's log")
		}
		var n int
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE detail LIKE '%' || ? || '%'`, promptSentinel).Scan(&n))
		if n != 0 {
			t.Error("a request body is in the audit log")
		}
	})

	t.Run("existing clients keep working", func(t *testing.T) {
		rc := ownerOnlySSH(t, v)
		mustStatus(t, "approve ssh", v.decideTap(v.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300}), 200)
		if rs, _ := v.status(v.agent, rc.ID, ""); rs.Grant == nil || rs.Grant.SSH == nil || rs.Grant.SSH.Certificate == "" {
			t.Fatalf("SSH after workloads: %+v", rs)
		}
		var cat api.HostCatalogue
		mustStatus(t, "catalogue", v.host(v.agent, "GET", "/v2/catalogue", nil, &cat), 200)
	})
}

// A change to the launcher's host's admission ends its workloads for that organisation and
// their grants for good, as it ends every other admission-scoped grant: admitting the host
// again revives nothing.
func TestWorkloadAdmissionEnds(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()
	res := v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "the model gateway"})
	gw := newFakeGateway(t, res)
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Reason: "jobs", Ceiling: &api.WorkloadCeiling{Organisations: []string{"client-a"},
		Projects: []string{"p"}, Audiences: []string{wlAudience}, Resources: []string{"model:small"}, Operations: []string{"chat"}, MaxTTLSeconds: 3600, MaxUses: 10}})
	key := newKey(t)
	wl, err := l.CreateWorkload(ctx, "client-a", "p", "s", key)
	requireNoError(t, err)
	in := api.WorkloadGrantIn{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 3600, MaxUses: 10, Reason: "r"}
	g := v.wlGrant(l, wl.ID, in, true, "")
	pending, err := l.RequestGrant(ctx, wl.ID, in)
	requireNoError(t, err)
	job := &sidecar{key: key, grant: g.ID, now: v.clock.Now}
	st, out, _ := job.send(t, gw, "model:small", "model:small", "chat")
	wantGateway(t, "admitted", st, out, 200, "")
	admit := func(on int) {
		t.Helper()
		_, err := v.s.store.DB().Exec(`UPDATE org_hosts SET active=?,generation=generation+1 WHERE org_id=? AND host_id=(SELECT id FROM hosts WHERE name='workload')`, on, v.org)
		requireNoError(t, err)
	}
	admit(0)
	st, out, _ = job.send(t, gw, "model:small", "model:small", "chat")
	wantGateway(t, "admission removed", st, out, 403, api.CheckRevoked)
	admit(1)
	st, out, _ = job.send(t, gw, "model:small", "model:small", "chat")
	wantGateway(t, "admitted again", st, out, 403, api.CheckRevoked)
	for id, want := range map[string]string{g.ID: api.StatusRevoked, pending.ID: api.StatusCancelled} {
		if got, err := l.Grant(ctx, id, 0); err != nil || got.Status != want {
			t.Fatalf("grant %s after the admission changed: %+v %v", id, got, err)
		}
	}
	if _, err := l.RequestGrant(ctx, wl.ID, in); statusOf(err) != 409 {
		t.Fatalf("a grant for a workload whose admission ended: %v", err)
	}
	// A new workload under the new admission starts from nothing, as it should.
	if _, err := l.CreateWorkload(ctx, "client-a", "p", "s", newKey(t)); err != nil {
		t.Fatalf("a new workload after re-admission: %v", err)
	}
}

// A job can make the resource ask about garbage as fast as it likes: every request is still
// refused, but only so many refusals a minute are written to the audit log, and the next one
// written says how many were not.
func TestWorkloadDenialAuditThrottled(t *testing.T) {
	v := newVault(t)
	res := v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "the model gateway"})
	gw := newFakeGateway(t, res)
	for i := 0; i < wlDenyAuditPerMinute+15; i++ {
		st, out := postGateway(t, gw, "chat", "garbage.proof", []byte(`{"model":"model:small"}`))
		wantGateway(t, "garbage", st, out, 403, api.CheckInvalidProof)
	}
	if n := v.auditCount("workload_check_denied"); n != wlDenyAuditPerMinute {
		t.Fatalf("%d refusals audited in a minute", n)
	}
	v.clock.Advance(time.Minute)
	st, out := postGateway(t, gw, "chat", "garbage.proof", []byte(`{"model":"model:small"}`))
	wantGateway(t, "garbage a minute later", st, out, 403, api.CheckInvalidProof)
	var detail string
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT detail FROM audit WHERE action='workload_check_denied' ORDER BY id DESC LIMIT 1`).Scan(&detail))
	if !strings.Contains(detail, " suppressed=15") {
		t.Fatalf("the next refusal audited: %q", detail)
	}
}

// A proposal must be signed by the key it proposes; names, keys and ceilings are checked
// before the owner sees a card; nothing works before organisations exist.
func TestWorkloadProposals(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()
	key := newKey(t)
	good := api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Reason: "jobs", Ceiling: &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"p"},
		Audiences: []string{"gw"}, Resources: []string{"r"}, Operations: []string{"op"}, MaxTTLSeconds: 600, MaxUses: 1}}
	// Signed by another key than the one proposed.
	body, _ := json.Marshal(func() api.WorkloadPrincipalIn {
		x := good
		x.PublicKey = workload.Encode(key.Public().(ed25519.PublicKey))
		return x
	}())
	req, _ := http.NewRequest("POST", v.env.agent.URL+"/v2/workload/principals", bytes.NewReader(body))
	req.Header.Set(api.HeaderWorkloadAuth, workload.SignCall(newKey(t), workload.NewID, "POST", "/v2/workload/principals", body, v.clock.Now(), workload.NewNonce()))
	resp, err := v.agent.Do(req)
	requireNoError(t, err)
	resp.Body.Close()
	mustStatus(t, "proposal signed by another key", resp.StatusCode, 401)

	bad := func(what string, change func(*api.WorkloadPrincipalIn), want int) {
		t.Helper()
		in := good
		c := *good.Ceiling
		in.Ceiling = &c
		change(&in)
		if _, err := v.wlClient(v.agent, workload.NewID, newKey(t)).Propose(ctx, in); statusOf(err) != want {
			t.Fatalf("%s: %v", what, err)
		}
	}
	bad("no ceiling", func(in *api.WorkloadPrincipalIn) { in.Ceiling = nil }, 400)
	bad("a resource with a ceiling", func(in *api.WorkloadPrincipalIn) { in.Role = api.WorkloadResource; in.Audience = "gw" }, 400)
	bad("an empty list", func(in *api.WorkloadPrincipalIn) { in.Ceiling.Projects = nil }, 400)
	bad("a long TTL", func(in *api.WorkloadPrincipalIn) { in.Ceiling.MaxTTLSeconds = WorkloadMaxTTLSeconds + 1 }, 400)
	bad("many uses", func(in *api.WorkloadPrincipalIn) { in.Ceiling.MaxUses = WorkloadMaxUses + 1 }, 400)
	bad("a bad name", func(in *api.WorkloadPrincipalIn) { in.Name = "Harness!" }, 400)
	bad("a bad organisation", func(in *api.WorkloadPrincipalIn) { in.Ceiling.Organisations = []string{"Client A"} }, 400)
	bad("no reason", func(in *api.WorkloadPrincipalIn) { in.Reason = " " }, 400)
	bad("a control character", func(in *api.WorkloadPrincipalIn) { in.Reason = "a\x1bb" }, 400)
	bad("another role", func(in *api.WorkloadPrincipalIn) { in.Role = "admin" }, 400)
	bad("a ceiling too long for the card", func(in *api.WorkloadPrincipalIn) {
		long := func(p string) []string {
			var l []string
			for i := 0; i < wlMaxList; i++ {
				l = append(l, fmt.Sprintf("%s%03d-%s", p, i, strings.Repeat("x", 100)))
			}
			return l
		}
		in.Ceiling.Audiences, in.Ceiling.Resources, in.Ceiling.Operations = long("a"), long("r"), long("o")
	}, 400)

	cl := v.wlClient(v.agent, workload.NewID, key)
	if _, err := cl.Propose(ctx, good); err != nil {
		t.Fatal(err)
	}
	// The same name again, or the same key again.
	if _, err := v.wlClient(v.agent, workload.NewID, newKey(t)).Propose(ctx, good); statusOf(err) != 409 {
		t.Fatalf("same name: %v", err)
	}
	other := good
	other.Name = "harness-2"
	if _, err := cl.Propose(ctx, other); statusOf(err) != 409 {
		t.Fatalf("same key: %v", err)
	}
	// An undecided proposal lapses after an hour and can then not be approved.
	p, _ := v.wlPending(func() string {
		for _, x := range v.wlView().Principals {
			return x.ID
		}
		return ""
	}())
	v.clock.Advance(wlPrincipalTTL)
	mustStatus(t, "approve a lapsed proposal", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadPrincipalApprove, "id": p.ID}, nil), 409)
	if got, err := cl.Principal(ctx, p.ID, 0); err != nil || got.Status != api.StatusExpired {
		t.Fatalf("lapsed: %+v %v", got, err)
	}
	// Another host does not see it.
	if _, err := v.wlClient(v.other, workload.NewID, key).Principal(ctx, p.ID, 0); statusOf(err) != 404 {
		t.Fatalf("another host: %v", err)
	}
	// Revoking the host ends its principals at once.
	l := v.wlPrincipal(v.agent, other)
	mustStatus(t, "revoke host", revokeHostByName(v, "workload"), 200)
	got, err := v.s.store.Q().WLPrincipalByID(ctx, l.ID)
	if err != nil || got.P.Status != api.StatusRevoked {
		t.Fatalf("after the host's revocation: %+v %v", got.P, err)
	}
}

// Before organisations there is nothing to bind a workload to: every route is not found.
func TestWorkloadsNeedOrganisations(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	cert := e.enrollHost("h1")
	c := &workload.Client{HTTP: e.agentClient(&cert), Base: e.agent.URL, ID: workload.NewID, Key: newKey(t), Now: e.clock.Now}
	if _, err := c.Propose(t.Context(), api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "gw", Audience: "gw", Reason: "r"}); statusOf(err) != 404 {
		t.Fatalf("propose before organisations: %v", err)
	}
	var view api.WorkloadView
	mustStatus(t, "view", e.webDo("GET", "/api/ui/workloads", nil, &view), 200)
	if len(view.Principals)+len(view.Grants)+len(view.Workloads) != 0 {
		t.Fatalf("view: %+v", view)
	}
	mustStatus(t, "challenge", e.webDo("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadGrantApprove, "id": "01JAAAAAAAAAAAAAAAAAAAAAAA"}, nil), 404)
}

func (v *vaultEnv) auditCount(action string) int {
	v.t.Helper()
	var n int
	requireNoError(v.t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action=?`, action).Scan(&n))
	return n
}

// revokeHostByName revokes a host with the owner's passkey, as the Hosts tab does.
func revokeHostByName(v *vaultEnv, name string) int {
	v.t.Helper()
	var hosts []struct {
		ID        string  `json:"id"`
		Name      string  `json:"name"`
		RevokedAt *string `json:"revoked_at"`
	}
	mustStatus(v.t, "hosts", v.web("GET", "/api/ui/hosts", nil, &hosts), 200)
	for _, h := range hosts {
		if h.Name == name && h.RevokedAt == nil {
			var r tapResp
			mustStatus(v.t, "host revoke challenge", v.web("POST", "/api/ui/hosts/"+h.ID+"/challenge", api.ChallengeRequest{Action: "revoke"}, &r), 200)
			as, pkt := v.fix.tapWith(v.t, v.s, v.auth, r)
			return v.web("POST", "/api/ui/hosts/"+h.ID+"/revoke", api.DecideRequest{ChallengeID: r.ChallengeID, Assertion: as, Open: pkt}, nil)
		}
	}
	v.t.Fatalf("no host %s", name)
	return 0
}

// Workload proposals and grant requests are on the Approvals page like any other request
// (issue #17): each is announced on every channel, its ntfy notice opens its card (/#r=ID),
// the push counts it with its kind, and it is counted only while workloads are served (the
// page has nothing to show otherwise).
func TestWorkloadPushAndNotice(t *testing.T) {
	f := newFakePush(t)
	var nt fakeNtfy
	v := newVault(t)
	v.s.notify.TopicURL = nt.start(t)
	v.usePush(f)
	mustStatus(t, "subscribe", v.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/wl"), nil), 200)
	ctx := t.Context()

	in := api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Reason: "jobs", Ceiling: &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"p"},
		Audiences: []string{wlAudience}, Resources: []string{"r"}, Operations: []string{"op"}, MaxTTLSeconds: 600, MaxUses: 1}}
	cl := v.wlClient(v.agent, workload.NewID, newKey(t))
	p, err := cl.Propose(ctx, in)
	requireNoError(t, err)
	m := f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != p.ID || m.Items[0].Kind != pkWLPrincipal || m.Items[0].Host != "workload" || m.URL != "/#r="+p.ID {
		t.Fatalf("%+v", m)
	}
	if b := nt.waitFor(t, "proposes a workload launcher harness"); !strings.HasSuffix(strings.TrimSpace(b), "/#r="+p.ID) {
		t.Fatalf("ntfy notice does not open the card: %q", b)
	}

	// Approved: no longer counted. A grant request is. (Its project is a tag first, 0.24.0.)
	v.wlTag(vSet, "p")
	card, _ := v.wlPending(p.ID)
	_, st := v.wlTap(canon.WorkloadPrincipalApprove, p.ID, "", principalCard(card))
	mustStatus(t, "approve principal", st, 200)
	cl.ID = p.ID
	wl, err := cl.CreateWorkload(ctx, "client-a", "p", "job", newKey(t))
	requireNoError(t, err)
	g, err := cl.RequestGrant(ctx, wl.ID, api.WorkloadGrantIn{Audience: wlAudience, Resource: "r", Operation: "op", TTLSeconds: 60, MaxUses: 1, Reason: "one call"})
	requireNoError(t, err)
	m = f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != g.ID || m.Items[0].Kind != pkWLGrant || m.URL != "/#r="+g.ID {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, "one call") || strings.Contains(m.raw, "client-a") {
		t.Fatalf("payload says too much: %s", m.raw)
	}

	// While workloads are not served (maintenance), the page lists none: neither does the count.
	snap, err := v.s.store.Q().PendingSnapshot(ctx, v.clock.Now(), "", time.Hour, time.Hour)
	requireNoError(t, err)
	if got := v.s.asListed(append([]store.PendingNote(nil), snap...)); len(got) != 1 || got[0].ID != g.ID {
		t.Fatalf("listed: %+v", got)
	}
	v.s.maintenance = true
	got := v.s.asListed(append([]store.PendingNote(nil), snap...))
	v.s.maintenance = false
	if len(got) != 0 {
		t.Fatalf("listed in maintenance: %+v", got)
	}
}

//go:build linux

package server

import (
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
	"github.com/aquarat/agent-quartermaster/internal/workload"
)

// The second increment of workload grants (decision 261215-160000-01): automatic approval
// inside a signed subset of a launcher's ceiling, organisation approvers, projects as tags on
// Vault items, the 24-hour limit and the launcher's list.

// wlTag tags a Vault item with a project (already tagged is fine).
func (v *vaultEnv) wlTag(set, tag string) {
	v.t.Helper()
	if st := v.web("POST", "/api/ui/seal/vault/tags", api.ItemTagIn{SetID: set, Add: tag}, nil); st != 200 && st != 409 {
		v.t.Fatalf("tag %s with %s: %d", set, tag, st)
	}
}

func automaticCard(p api.WorkloadPrincipal, a api.WorkloadAutomatic) api.WorkloadAutomaticRecord {
	return api.WorkloadAutomaticRecord{Automatic: a, Enrollment: p.Enrollment, Host: p.Host, Key: p.KeyFingerprint, Name: p.Name, Principal: p.ID}
}

// wlAutomaticOn plays the page's "Make automatic": the owner's subset goes to the challenge;
// the signed record must be exactly the card (want: the subset in canonical order).
func (v *vaultEnv) wlAutomaticOn(id string, sub, want api.WorkloadAutomatic, auth *vauth.Authenticator) int {
	v.t.Helper()
	p, _ := v.wlPending(id)
	var cr challengeResp
	if st := v.web("POST", "/api/ui/workloads/challenge", api.WorkloadChallengeIn{Action: canon.WorkloadAutomaticOn, ID: id, Automatic: &sub}, &cr); st != 200 {
		return st
	}
	c := uiCheck(v.t, cr)
	params, err := canon.WorkloadParams(automaticCard(p, want))
	requireNoError(v.t, err)
	if c["params"] != params || c["action"] != canon.WorkloadAutomaticOn || c["id"] != id {
		v.t.Fatalf("signed text is not the card:\n got %s\nwant %s", cr.Canonical, params)
	}
	as, err := auth.AssertOptions(cr.PublicKey)
	requireNoError(v.t, err)
	return v.web("POST", "/api/ui/workloads/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as}, nil)
}

func (v *vaultEnv) wlRevoke(what, id string) int {
	v.t.Helper()
	return v.web("POST", "/api/ui/workloads/revoke", api.WorkloadRevokeIn{What: what, ID: id}, nil)
}

func (v *vaultEnv) auditDetail(action string) string {
	v.t.Helper()
	var d string
	requireNoError(v.t, v.s.store.DB().QueryRow(`SELECT detail FROM audit WHERE action=? ORDER BY id DESC LIMIT 1`, action).Scan(&d))
	return d
}

func TestWorkloadAutomatic(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()
	nt := &fakeNtfy{}
	topic := nt.start(t)
	requireNoError(t, v.s.store.Q().SetNoticeTopic(ctx, topic))
	v.s.notify.SetTopic(topic)

	res := v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "the model gateway"})
	gw := newFakeGateway(t, res)
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"proj-a", "proj-b"}, Audiences: []string{wlAudience},
		Resources: []string{"model:large", "model:small"}, Operations: []string{"chat", "embed"}, MaxTTLSeconds: WorkloadMaxTTLSeconds, MaxUses: 100}
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "Simple Harness"})
	// The owner's choice, as the page sends it (any order); the record signs it sorted.
	sub := api.WorkloadAutomatic{Organisations: []string{"client-a"}, Projects: []string{"proj-a"}, Audiences: []string{wlAudience}, Resources: []string{"model:small"},
		Operations: []string{"chat"}, MaxTTLSeconds: 1800, MaxUses: 10, MaxGrantsPerHour: 2, DurationSeconds: 8 * 3600}

	t.Run("the subset must sit inside the ceiling, and only the owner's passkey turns it on", func(t *testing.T) {
		for name, change := range map[string]func(*api.WorkloadAutomatic){
			"a resource outside":        func(a *api.WorkloadAutomatic) { a.Resources = []string{"model:huge"} },
			"an organisation outside":   func(a *api.WorkloadAutomatic) { a.Organisations = []string{"client-z"} },
			"a project outside":         func(a *api.WorkloadAutomatic) { a.Projects = []string{"proj-z"} },
			"no operation":              func(a *api.WorkloadAutomatic) { a.Operations = nil },
			"more uses than the cap":    func(a *api.WorkloadAutomatic) { a.MaxUses = 101 },
			"a longer grant":            func(a *api.WorkloadAutomatic) { a.MaxTTLSeconds = WorkloadMaxTTLSeconds + 1 },
			"no hourly cap":             func(a *api.WorkloadAutomatic) { a.MaxGrantsPerHour = 0 },
			"too high an hourly cap":    func(a *api.WorkloadAutomatic) { a.MaxGrantsPerHour = WorkloadMaxAutoPerHour + 1 },
			"on for more than 24 h":     func(a *api.WorkloadAutomatic) { a.DurationSeconds = WorkloadMaxAutoSeconds + 1 },
			"on for less than a minute": func(a *api.WorkloadAutomatic) { a.DurationSeconds = 30 },
		} {
			a := sub
			change(&a)
			if st := v.web("POST", "/api/ui/workloads/challenge", api.WorkloadChallengeIn{Action: canon.WorkloadAutomaticOn, ID: l.ID, Automatic: &a}, nil); st != 400 {
				t.Errorf("%s: %d", name, st)
			}
		}
		// Not a launcher; no subset; a subset with another action.
		mustStatus(t, "a resource", v.web("POST", "/api/ui/workloads/challenge", api.WorkloadChallengeIn{Action: canon.WorkloadAutomaticOn, ID: res.ID, Automatic: &sub}, nil), 409)
		mustStatus(t, "no subset", v.web("POST", "/api/ui/workloads/challenge", api.WorkloadChallengeIn{Action: canon.WorkloadAutomaticOn, ID: l.ID}, nil), 400)
		mustStatus(t, "a subset on a grant", v.web("POST", "/api/ui/workloads/challenge", api.WorkloadChallengeIn{Action: canon.WorkloadGrantApprove, ID: l.ID, Automatic: &sub}, nil), 400)
		// A passkey that is not the owner's turns nothing on.
		if st := v.wlAutomaticOn(l.ID, sub, sub, vauth.New(testBase)); st == 200 {
			t.Fatal("a stranger's passkey made a launcher automatic")
		}
		if v.auditCount("workload_automatic_on") != 0 {
			t.Fatal("audited")
		}
	})

	t.Run("the owner signs exactly the subset", func(t *testing.T) {
		mustStatus(t, "automatic on", v.wlAutomaticOn(l.ID, sub, sub, v.auth), 200)
		p, _ := v.wlPending(l.ID)
		if p.Automatic == nil || p.Automatic.Until != v.clock.Now().Add(8*time.Hour).UnixMilli() || p.Automatic.Subset.MaxGrantsPerHour != 2 || p.Automatic.GrantsLastHour != 0 {
			t.Fatalf("panel: %+v", p.Automatic)
		}
		if got, err := l.Principal(ctx, l.ID, 0); err != nil || got.Automatic == nil || got.Automatic.ID != p.Automatic.ID {
			t.Fatalf("the launcher's view: %+v %v", got.Automatic, err)
		}
		if d := v.auditDetail("workload_automatic_on"); !strings.Contains(d, `"max_grants_per_hour":2`) || !strings.Contains(d, "as=owner") || !strings.Contains(d, "until=") {
			t.Fatalf("audit: %s", d)
		}
	})

	keyA, keyB := newKey(t), newKey(t)
	wlA, err := l.CreateWorkload(ctx, "client-a", "proj-a", "job-a", keyA)
	requireNoError(t, err)
	wlB, err := l.CreateWorkload(ctx, "client-a", "proj-b", "job-b", keyB)
	requireNoError(t, err)
	inside := api.WorkloadGrantIn{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 900, MaxUses: 5, Reason: "summarise tickets"}
	jobA := &sidecar{key: keyA, now: v.clock.Now}

	t.Run("a grant inside the subset needs no tap and is audited, announced and listed", func(t *testing.T) {
		g, err := l.RequestGrant(ctx, wlA.ID, inside)
		requireNoError(t, err)
		if g.Status != api.StatusApproved || g.Automatic == "" || g.NotAfter != v.clock.Now().Add(900*time.Second).UnixMilli() || g.ApproveURL != "" {
			t.Fatalf("grant: %+v", g)
		}
		jobA.grant = g.ID
		st, out, _ := jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "automatic grant", st, out, 200, "")
		if d := v.auditDetail("workload_grant_auto"); !strings.Contains(d, "automatic="+g.Automatic) || !strings.Contains(d, "signed_by=owner") || !strings.Contains(d, "use_in_hour=1/2") || !strings.Contains(d, `reason="summarise tickets"`) {
			t.Fatalf("audit: %s", d)
		}
		nt.waitFor(t, "automatically allowed chat model:small")
		_, card := v.wlPending(g.ID)
		if card.Automatic != g.Automatic || card.Status != api.StatusApproved {
			t.Fatalf("panel: %+v", card)
		}
	})

	t.Run("a grant outside the subset still needs a tap", func(t *testing.T) {
		for name, x := range map[string]struct {
			wl string
			in api.WorkloadGrantIn
		}{
			"another resource":  {wlA.ID, func() api.WorkloadGrantIn { i := inside; i.Resource = "model:large"; return i }()},
			"another operation": {wlA.ID, func() api.WorkloadGrantIn { i := inside; i.Operation = "embed"; return i }()},
			"a longer grant":    {wlA.ID, func() api.WorkloadGrantIn { i := inside; i.TTLSeconds = 3600; return i }()},
			"more uses":         {wlA.ID, func() api.WorkloadGrantIn { i := inside; i.MaxUses = 11; return i }()},
			"another project":   {wlB.ID, inside},
		} {
			g, err := l.RequestGrant(ctx, x.wl, x.in)
			requireNoError(t, err)
			if g.Status != api.StatusPending || g.Automatic != "" {
				t.Fatalf("%s: %+v", name, g)
			}
			if d := v.auditDetail("workload_grant_request"); !strings.Contains(d, "automatic=outside_subset") {
				t.Fatalf("%s: audit %s", name, d)
			}
			if name == "another resource" {
				// It is an ordinary card: the owner's tap approves it.
				_, card := v.wlPending(g.ID)
				_, st := v.wlTap(canon.WorkloadGrantApprove, g.ID, "", grantCard(card))
				mustStatus(t, "approve with a tap", st, 200)
			} else {
				mustStatus(t, "withdraw", v.wlRevoke("grant", g.ID), 200)
			}
		}
		if n := v.auditCount("workload_grant_auto"); n != 1 {
			t.Fatalf("%d automatic grants", n)
		}
	})

	t.Run("an hourly cap on automatic grants", func(t *testing.T) {
		g2, err := l.RequestGrant(ctx, wlA.ID, inside)
		requireNoError(t, err)
		g3, err := l.RequestGrant(ctx, wlA.ID, inside)
		requireNoError(t, err)
		if g2.Status != api.StatusApproved || g3.Status != api.StatusPending || g3.Automatic != "" {
			t.Fatalf("second %s, third %s", g2.Status, g3.Status)
		}
		if d := v.auditDetail("workload_grant_request"); !strings.Contains(d, "automatic=over_hourly_cap") {
			t.Fatalf("audit: %s", d)
		}
		mustStatus(t, "withdraw", v.wlRevoke("grant", g3.ID), 200)
		v.clock.Advance(time.Hour + time.Second)
		g4, err := l.RequestGrant(ctx, wlA.ID, inside)
		requireNoError(t, err)
		if g4.Status != api.StatusApproved {
			t.Fatalf("after the hour: %+v", g4)
		}
		jobA.grant = g4.ID
	})

	t.Run("revocation, the end of the workload, expiry and the check still apply", func(t *testing.T) {
		st, out, _ := jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "before", st, out, 200, "")
		// Revoked by the owner.
		mustStatus(t, "revoke", v.wlRevoke("grant", jobA.grant), 200)
		st, out, _ = jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "revoked", st, out, 403, api.CheckRevoked)
		// Out of scope and expiry, as for any grant.
		g, err := l.RequestGrant(ctx, wlA.ID, inside)
		requireNoError(t, err)
		jobA.grant = g.ID
		st, out, _ = jobA.send(t, gw, "model:small", "model:large", "chat")
		wantGateway(t, "another model in the body", st, out, 403, api.CheckOutOfScope)
		v.clock.Advance(901 * time.Second)
		st, out, _ = jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "expired", st, out, 403, api.CheckExpired)
		v.clock.Advance(time.Hour) // a fresh hour under the cap
		// The workload's end ends its automatic grants too.
		g, err = l.RequestGrant(ctx, wlA.ID, inside)
		requireNoError(t, err)
		jobA.grant = g.ID
		_, err = l.EndWorkload(ctx, wlA.ID)
		requireNoError(t, err)
		st, out, _ = jobA.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "workload ended", st, out, 403, api.CheckRevoked)
	})

	keyC := newKey(t)
	wlC, err := l.CreateWorkload(ctx, "client-a", "proj-a", "job-c", keyC)
	requireNoError(t, err)
	jobC := &sidecar{key: keyC, now: v.clock.Now}

	t.Run("turning automatic off needs no tap and stops further automatic grants", func(t *testing.T) {
		before, err := l.RequestGrant(ctx, wlC.ID, inside)
		requireNoError(t, err)
		if before.Status != api.StatusApproved {
			t.Fatalf("before: %+v", before)
		}
		mustStatus(t, "off", v.wlRevoke("automatic", l.ID), 200)
		if v.auditCount("workload_automatic_off") != 1 {
			t.Fatal("not audited")
		}
		nt.waitFor(t, "automatic approval of workload launcher")
		mustStatus(t, "off again", v.wlRevoke("automatic", l.ID), 409)
		if p, _ := v.wlPending(l.ID); p.Automatic != nil {
			t.Fatalf("still on: %+v", p.Automatic)
		}
		after, err := l.RequestGrant(ctx, wlC.ID, inside)
		requireNoError(t, err)
		if after.Status != api.StatusPending || after.Automatic != "" {
			t.Fatalf("after: %+v", after)
		}
		mustStatus(t, "withdraw", v.wlRevoke("grant", after.ID), 200)
		// A grant it approved before stays until it ends or is revoked.
		jobC.grant = before.ID
		st, out, _ := jobC.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "earlier automatic grant", st, out, 200, "")
	})

	t.Run("an automatic approval lapses after its duration", func(t *testing.T) {
		short := sub
		short.DurationSeconds, short.MaxGrantsPerHour = 120, 10
		mustStatus(t, "on for two minutes", v.wlAutomaticOn(l.ID, short, short, v.auth), 200)
		g, err := l.RequestGrant(ctx, wlC.ID, inside)
		requireNoError(t, err)
		if g.Status != api.StatusApproved {
			t.Fatalf("while on: %+v", g)
		}
		v.clock.Advance(121 * time.Second)
		g, err = l.RequestGrant(ctx, wlC.ID, inside)
		requireNoError(t, err)
		if g.Status != api.StatusPending {
			t.Fatalf("after it lapsed: %+v", g)
		}
		mustStatus(t, "withdraw", v.wlRevoke("grant", g.ID), 200)
	})

	t.Run("revoking the launcher ends its automatic approval", func(t *testing.T) {
		mustStatus(t, "on", v.wlAutomaticOn(l.ID, sub, sub, v.auth), 200)
		mustStatus(t, "revoke the launcher", v.wlRevoke("principal", l.ID), 200)
		if _, err := v.s.store.Q().LiveWLAutomatic(ctx, l.ID, v.clock.Now()); err == nil {
			t.Fatal("still on")
		}
		if _, err := l.RequestGrant(ctx, wlC.ID, inside); statusOf(err) != 401 {
			t.Fatalf("a revoked launcher: %v", err)
		}
	})
	_ = gw
}

// newVaultApprover is newVault with a second person who approves for client-a only (and a
// second organisation, client-b, that admits both hosts and that only the owner approves for).
func newVaultApprover(t *testing.T) (*vaultEnv, *vauth.Authenticator) {
	t.Helper()
	logs := &syncBuffer{}
	e := newEnvWith(t, testConfig(t.TempDir()), func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	e.setupOwner()
	approver := vauth.New(testBase)
	e.addPasskey(approver, "approver")
	a, b := e.enrollHost("workload"), e.enrollHost("other")
	organise(t, e)
	const orgB, serviceB, setB = "dddddddddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "ffffffffffffffffffffffffffffffff"
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + vOrg + `','client-a','Client A',1)`,
		`INSERT INTO org_policies VALUES('` + vOrg + `',1,3600,86400,1,3600,86400,1)`,
		`INSERT INTO org_approvers SELECT '` + vOrg + `',id,'approver',1 FROM people WHERE owner=1`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('` + vService + `','` + vOrg + `','paas','PaaS','application',1)`,
		`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('` + vSet + `','` + vService + `','application','staging','Staging env','env-set',0)`,
		`INSERT INTO org_hosts SELECT '` + vOrg + `',id,1,1 FROM hosts`,
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + orgB + `','client-b','Client B',1)`,
		`INSERT INTO org_policies VALUES('` + orgB + `',1,3600,86400,1,3600,86400,1)`,
		`INSERT INTO org_approvers SELECT '` + orgB + `',id,'approver',1 FROM people WHERE owner=1`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('` + serviceB + `','` + orgB + `','paas','PaaS','application',1)`,
		`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('` + setB + `','` + serviceB + `','application','staging','Staging env','env-set',0)`,
		`INSERT INTO org_hosts SELECT '` + orgB + `',id,1,1 FROM hosts`,
		// The approver: a person of their own, approving for client-a only.
		`INSERT INTO people VALUES('p-approver',x'0102030405060708','Approver',0)`,
		`UPDATE passkey_people SET person_id='p-approver' WHERE passkey_id=(SELECT max(id) FROM passkeys)`,
		`INSERT INTO org_approvers VALUES('` + vOrg + `','p-approver','approver',1)`,
	} {
		_, err := e.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	fix := sealBuckets(t, e, logs)
	v := &vaultEnv{env: e, logs: logs, org: vOrg, service: vService, set: vSet, agent: e.agentClient(&a), other: e.agentClient(&b), fix: fix}
	return v, approver
}

func TestWorkloadOrgApprovers(t *testing.T) {
	v, approver := newVaultApprover(t)
	ctx := t.Context()
	owner := v.auth
	res := v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "the model gateway"})
	gw := newFakeGateway(t, res)
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a", "client-b"}, Projects: []string{"proj"}, Audiences: []string{wlAudience},
		Resources: []string{"model:small"}, Operations: []string{"chat"}, MaxTTLSeconds: 3600, MaxUses: 10}
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "Simple Harness"})
	keyA, keyB := newKey(t), newKey(t)
	wlA, err := l.CreateWorkload(ctx, "client-a", "proj", "a", keyA)
	requireNoError(t, err)
	wlB, err := l.CreateWorkload(ctx, "client-b", "proj", "b", keyB)
	requireNoError(t, err)
	in := api.WorkloadGrantIn{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 600, MaxUses: 3, Reason: "a job"}
	gA, err := l.RequestGrant(ctx, wlA.ID, in)
	requireNoError(t, err)
	gB, err := l.RequestGrant(ctx, wlB.ID, in)
	requireNoError(t, err)
	// A pending principal only the owner may decide.
	other, err := v.wlClient(v.agent, workload.NewID, newKey(t)).Propose(ctx, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "other", Ceiling: ceiling, Reason: "r"})
	requireNoError(t, err)
	_, cardA := v.wlPending(gA.ID)
	_, cardB := v.wlPending(gB.ID)
	ownerP, _ := v.wlPending(l.ID)

	// The approver's own session.
	v.auth = approver
	v.login()

	t.Run("an approver sees only the grants and workloads of its organisations", func(t *testing.T) {
		view := v.wlView()
		if view.Owner || len(view.Principals) != 0 || len(view.Grants) != 1 || view.Grants[0].ID != gA.ID || len(view.Workloads) != 1 || view.Workloads[0].ID != wlA.ID || len(view.Projects) != 0 {
			t.Fatalf("approver's view: %+v", view)
		}
	})

	t.Run("an organisation approver can approve only grants for that organisation", func(t *testing.T) {
		mustStatus(t, "another organisation's grant", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadGrantApprove, "id": gB.ID}, nil), 403)
		mustStatus(t, "a principal", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadPrincipalApprove, "id": other.ID}, nil), 403)
		auto := api.WorkloadAutomatic{Organisations: []string{"client-a"}, Projects: []string{"proj"}, Audiences: []string{wlAudience}, Resources: []string{"model:small"}, Operations: []string{"chat"},
			MaxTTLSeconds: 600, MaxUses: 3, MaxGrantsPerHour: 5, DurationSeconds: 3600}
		mustStatus(t, "automatic", v.web("POST", "/api/ui/workloads/challenge", api.WorkloadChallengeIn{Action: canon.WorkloadAutomaticOn, ID: l.ID, Automatic: &auto}, nil), 403)
		mustStatus(t, "revoke a principal", v.wlRevoke("principal", l.ID), 403)
		mustStatus(t, "turn automatic off", v.wlRevoke("automatic", l.ID), 403)
		mustStatus(t, "revoke another organisation's grant", v.wlRevoke("grant", gB.ID), 403)
		mustStatus(t, "end another organisation's workload", v.wlRevoke("workload", wlB.ID), 403)
		// Its own organisation's grant: approved with its own passkey.
		_, st := v.wlTap(canon.WorkloadGrantApprove, gA.ID, "", grantCard(cardA))
		mustStatus(t, "approve its organisation's grant", st, 200)
		if d := v.auditDetail("workload_grant_approve"); !strings.Contains(d, "as=org-approver") {
			t.Fatalf("audit: %s", d)
		}
		var actor string
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT actor FROM audit WHERE action='workload_grant_approve' ORDER BY id DESC LIMIT 1`).Scan(&actor))
		if actor != "org-approver" {
			t.Fatalf("actor %q", actor)
		}
		st2, out, _ := (&sidecar{key: keyA, grant: gA.ID, now: v.clock.Now}).send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "approved by the approver", st2, out, 200, "")
	})

	t.Run("the owner's challenge signed with an approver's passkey decides nothing", func(t *testing.T) {
		v.auth = owner
		v.login()
		var cr challengeResp
		mustStatus(t, "owner challenge", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadGrantApprove, "id": gB.ID}, &cr), 200)
		as, err := approver.AssertOptions(cr.PublicKey)
		requireNoError(t, err)
		if st := v.web("POST", "/api/ui/workloads/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as}, nil); st != 403 {
			t.Fatalf("decide: %d", st)
		}
		// The owner decides every organisation's grants and the principals.
		_, st := v.wlTap(canon.WorkloadGrantApprove, gB.ID, "", grantCard(cardB))
		mustStatus(t, "owner approves client-b", st, 200)
		if d := v.auditDetail("workload_grant_approve"); !strings.Contains(d, "as=owner") {
			t.Fatalf("audit: %s", d)
		}
		_ = ownerP
	})

	t.Run("an approver ends what its organisation holds", func(t *testing.T) {
		v.auth = approver
		v.login()
		mustStatus(t, "revoke its organisation's grant", v.wlRevoke("grant", gA.ID), 200)
		mustStatus(t, "end its organisation's workload", v.wlRevoke("workload", wlA.ID), 200)
		var actor string
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT actor FROM audit WHERE action='workload_revoke' ORDER BY id DESC LIMIT 1`).Scan(&actor))
		if actor != "org-approver" {
			t.Fatalf("actor %q", actor)
		}
		v.auth = owner
		v.login()
	})
}

func TestWorkloadProjectTags(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()
	db := v.s.store.DB()
	// Another organisation's item: its tags do not count for client-a.
	const orgZ, serviceZ, setZ = "dddddddddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "ffffffffffffffffffffffffffffffff"
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + orgZ + `','client-z','Client Z',1)`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('` + serviceZ + `','` + orgZ + `','paas','PaaS','application',1)`,
		`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('` + setZ + `','` + serviceZ + `','application','prod','Prod env','env-set',0)`,
	} {
		_, err := db.Exec(q)
		requireNoError(t, err)
	}
	tag := func(set, add, remove string) int {
		return v.web("POST", "/api/ui/seal/vault/tags", api.ItemTagIn{SetID: set, Add: add, Remove: remove}, nil)
	}

	t.Run("tags are added and removed with the session, checked and audited", func(t *testing.T) {
		mustStatus(t, "add", tag(vSet, "alpha", ""), 200)
		mustStatus(t, "again", tag(vSet, "alpha", ""), 409)
		mustStatus(t, "bad name", tag(vSet, "a b", ""), 400)
		mustStatus(t, "both", tag(vSet, "a", "b"), 400)
		mustStatus(t, "neither", tag(vSet, "", ""), 400)
		mustStatus(t, "unknown item", tag("0000000000000000000000000000000z", "alpha", ""), 404)
		mustStatus(t, "remove a tag it lacks", tag(vSet, "", "nope"), 409)
		for i := 0; i < 15; i++ {
			mustStatus(t, "fill", tag(vSet, "t"+string(rune('a'+i)), ""), 200)
		}
		mustStatus(t, "a 17th", tag(vSet, "too-many", ""), 409)
		for i := 0; i < 15; i++ {
			mustStatus(t, "empty", tag(vSet, "", "t"+string(rune('a'+i))), 200)
		}
		var state struct {
			Tags map[string][]string `json:"tags"`
		}
		mustStatus(t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &state), 200)
		if strings.Join(state.Tags[vSet], ",") != "alpha" {
			t.Fatalf("tags: %+v", state.Tags)
		}
		if v.auditCount("vault_tag") != 16 || v.auditCount("vault_untag") != 15 {
			t.Fatalf("audit: %d %d", v.auditCount("vault_tag"), v.auditCount("vault_untag"))
		}
	})

	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"alpha", "beta"}, Audiences: []string{wlAudience}, Resources: []string{"model:small"},
		Operations: []string{"chat"}, MaxTTLSeconds: WorkloadMaxTTLSeconds, MaxUses: 5}

	t.Run("a launcher's projects must be tags on its organisations' items", func(t *testing.T) {
		cl := v.wlClient(v.agent, workload.NewID, newKey(t))
		p, err := cl.Propose(ctx, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "jobs"})
		requireNoError(t, err)
		challenge := func() int {
			return v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadPrincipalApprove, "id": p.ID}, nil)
		}
		mustStatus(t, "beta untagged", challenge(), 409)
		mustStatus(t, "tag beta in another organisation", tag(setZ, "beta", ""), 200)
		mustStatus(t, "beta only elsewhere", challenge(), 409)
		// Refusing is always possible.
		mustStatus(t, "deny is offered", v.web("POST", "/api/ui/workloads/challenge", map[string]string{"action": canon.WorkloadPrincipalDeny, "id": p.ID}, nil), 200)
		view := v.wlView()
		if strings.Join(view.Projects["client-a"], ",") != "alpha" || strings.Join(view.Projects["client-z"], ",") != "beta" {
			t.Fatalf("projects on the panel: %+v", view.Projects)
		}
		mustStatus(t, "tag beta here", tag(vSet, "beta", ""), 200)
		card, _ := v.wlPending(p.ID)
		_, st := v.wlTap(canon.WorkloadPrincipalApprove, p.ID, "", principalCard(card))
		mustStatus(t, "approve", st, 200)
	})

	t.Run("an approved ceiling keeps working when its tags go, and grants last up to 24 hours", func(t *testing.T) {
		res := v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "gateway"})
		gw := newFakeGateway(t, res)
		// A launcher with a 24-hour ceiling (the helper tags its projects); then its tags go.
		l2 := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness-2", Ceiling: ceiling, Reason: "jobs"})
		mustStatus(t, "untag alpha", tag(vSet, "", "alpha"), 200)
		mustStatus(t, "untag beta", tag(vSet, "", "beta"), 200)
		key := newKey(t)
		wl, err := l2.CreateWorkload(ctx, "client-a", "alpha", "long job", key)
		requireNoError(t, err)
		day := api.WorkloadGrantIn{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 24 * 3600, MaxUses: 5, Reason: "a day-long job"}
		g := v.wlGrant(l2, wl.ID, day, true, "")
		if g.Status != api.StatusApproved || g.NotAfter != v.clock.Now().Add(24*time.Hour).UnixMilli() {
			t.Fatalf("a day: %+v", g)
		}
		job := &sidecar{key: key, grant: g.ID, now: v.clock.Now}
		v.clock.Advance(24*time.Hour - time.Second)
		st, out, _ := job.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "just before 24 hours", st, out, 200, "")
		v.clock.Advance(time.Second)
		st, out, _ = job.send(t, gw, "model:small", "model:small", "chat")
		wantGateway(t, "at 24 hours", st, out, 403, api.CheckExpired)
		// Longer than 24 hours: refused before a card, for a grant and for a ceiling.
		long := day
		long.TTLSeconds = 24*3600 + 1
		if _, err := l2.RequestGrant(ctx, wl.ID, long); statusOf(err) != 403 {
			t.Fatalf("a grant longer than a day: %v", err)
		}
		c := *ceiling
		c.MaxTTLSeconds = 24*3600 + 1
		if _, err := v.wlClient(v.agent, workload.NewID, newKey(t)).Propose(ctx, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness-3", Ceiling: &c, Reason: "jobs"}); statusOf(err) != 400 {
			t.Fatalf("a ceiling longer than a day: %v", err)
		}
	})
}

// GET /v2/workloads: the launcher's own state, signed like every principal call; a database a
// 0.23.0 broker made (no automatic-approval tables) keeps working.
func TestWorkloadListAndOlderTables(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"p"}, Audiences: []string{wlAudience}, Resources: []string{"r"},
		Operations: []string{"op"}, MaxTTLSeconds: 600, MaxUses: 2}
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "jobs"})
	other := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness-2", Ceiling: ceiling, Reason: "jobs"})
	wl, err := l.CreateWorkload(ctx, "client-a", "p", "x", newKey(t))
	requireNoError(t, err)
	_, err = other.CreateWorkload(ctx, "client-a", "p", "y", newKey(t))
	requireNoError(t, err)
	g, err := l.RequestGrant(ctx, wl.ID, api.WorkloadGrantIn{Audience: wlAudience, Resource: "r", Operation: "op", TTLSeconds: 60, MaxUses: 1, Reason: "x"})
	requireNoError(t, err)
	list, err := l.List(ctx)
	requireNoError(t, err)
	if list.Principal.ID != l.ID || len(list.Workloads) != 1 || list.Workloads[0].ID != wl.ID || len(list.Grants) != 1 || list.Grants[0].ID != g.ID {
		t.Fatalf("list: %+v", list)
	}
	// The host's certificate alone, or a resource's key, lists nothing.
	mustStatus(t, "unsigned", v.host(v.agent, "GET", "/v2/workloads", nil, nil), 401)

	// As a 0.23.0 broker left it: the new tables are absent until the next principal call.
	for _, q := range []string{`DROP TABLE wl_auto_grants`, `DROP TABLE wl_automatic`} {
		_, err := v.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	view := v.wlView()
	if len(view.Grants) != 1 || view.Grants[0].Automatic != "" {
		t.Fatalf("view on older tables: %+v", view.Grants)
	}
	_, card := v.wlPending(g.ID)
	_, st := v.wlTap(canon.WorkloadGrantApprove, g.ID, "", grantCard(card))
	mustStatus(t, "approve on older tables", st, 200)
	// The owner turns automatic approval on before any principal call made the tables.
	sub := api.WorkloadAutomatic{Organisations: []string{"client-a"}, Projects: []string{"p"}, Audiences: []string{wlAudience}, Resources: []string{"r"}, Operations: []string{"op"},
		MaxTTLSeconds: 60, MaxUses: 1, MaxGrantsPerHour: 5, DurationSeconds: 3600}
	mustStatus(t, "automatic on, on older tables", v.wlAutomaticOn(l.ID, sub, sub, v.auth), 200)
	if _, err := l.List(ctx); err != nil {
		t.Fatal(err)
	}
	if !v.s.store.Q().HasTable(ctx, "wl_auto_grants") {
		t.Fatal("not recreated by the next principal call")
	}
	if g, err := l.RequestGrant(ctx, wl.ID, api.WorkloadGrantIn{Audience: wlAudience, Resource: "r", Operation: "op", TTLSeconds: 60, MaxUses: 1, Reason: "x"}); err != nil || g.Status != api.StatusApproved {
		t.Fatalf("automatic grant: %+v %v", g, err)
	}

	// Revoking the host revokes its launchers (trigger wl_end_host), which ends their
	// automatic approval although the trigger leaves its row alone.
	mustStatus(t, "revoke host", revokeHostByName(v, "workload"), 200)
	if _, err := v.s.store.Q().LiveWLAutomatic(ctx, l.ID, v.clock.Now()); err == nil {
		t.Fatal("a revoked host's launcher is still automatic")
	}
}

// The hourly cap holds under concurrent requests: it is counted and spent in the immediate
// transaction that approves.
func TestWorkloadAutomaticCapConcurrent(t *testing.T) {
	v := newVault(t)
	ctx := t.Context()
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"p"}, Audiences: []string{wlAudience}, Resources: []string{"r"},
		Operations: []string{"op"}, MaxTTLSeconds: 600, MaxUses: 2}
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "jobs"})
	const limit, tries = 3, 8
	sub := api.WorkloadAutomatic{Organisations: []string{"client-a"}, Projects: []string{"p"}, Audiences: []string{wlAudience}, Resources: []string{"r"}, Operations: []string{"op"},
		MaxTTLSeconds: 600, MaxUses: 2, MaxGrantsPerHour: limit, DurationSeconds: 3600}
	mustStatus(t, "automatic on", v.wlAutomaticOn(l.ID, sub, sub, v.auth), 200)
	wl, err := l.CreateWorkload(ctx, "client-a", "p", "x", newKey(t))
	requireNoError(t, err)
	var wg sync.WaitGroup
	got := make([]api.WorkloadGrant, tries)
	errs := make([]error, tries)
	for i := range tries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = l.RequestGrant(ctx, wl.ID, api.WorkloadGrantIn{Audience: wlAudience, Resource: "r", Operation: "op", TTLSeconds: 60, MaxUses: 1, Reason: "x"})
		}()
	}
	wg.Wait()
	approved, pending := 0, 0
	for i := range tries {
		requireNoError(t, errs[i])
		switch got[i].Status {
		case api.StatusApproved:
			approved++
		case api.StatusPending:
			pending++
		}
	}
	if approved != limit || pending != tries-limit || v.auditCount("workload_grant_auto") != limit {
		t.Fatalf("%d approved, %d pending, %d audited automatic", approved, pending, v.auditCount("workload_grant_auto"))
	}
}

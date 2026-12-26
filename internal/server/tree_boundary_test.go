//go:build linux

package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// TestTreeBoundaryMidGrant: the boundary is worked out at every read. A host admitted to two
// organisations reads both under one grant; when one admission ends, that organisation is
// gone from the next read (and reads exactly like one that never existed), with no new grant
// needed; when the host is revoked, its grant and rule end.
func TestTreeBoundaryMidGrant(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	r, _, _ := v.treeAsk(v.other, "catalogue", 3600)
	_, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 3600, 3600, "")
	mustStatus(t, "approve "+body, st, 200)
	g, st, body := v.treeGet(v.other, "catalogue")
	if st != 200 || g.Node.Children["client-a"] == nil || g.Node.Children["client-b"] == nil {
		t.Fatalf("both organisations: %d %s", st, body)
	}
	_, err := v.s.store.DB().Exec(`UPDATE org_hosts SET active=0,generation=generation+1 WHERE org_id=? AND host_id=(SELECT id FROM hosts WHERE name='other' AND revoked_at IS NULL)`, treeOrgB)
	requireNoError(t, err)
	g, st, body = v.treeGet(v.other, "catalogue")
	if st != 200 || g.Node.Children["client-a"] == nil || g.Node.Children["client-b"] != nil {
		t.Fatalf("after the admission ended: %d %s", st, body)
	}
	_, stB, bodyB := v.treeGet(v.other, "catalogue/client-b")
	_, stN, bodyN := v.treeGet(v.other, "catalogue/nope")
	if stB != 404 || stN != 404 || bodyB != bodyN {
		t.Fatalf("ended admission %d %s / missing %d %s", stB, bodyB, stN, bodyN)
	}
	// The rule does not bring it back either.
	if _, st, _ := v.treeAsk(v.other, "catalogue/client-b", 600); st != 404 {
		t.Fatalf("rule request for the ended admission: %d", st)
	}
	// Revoking the host ends its grant and its rule.
	var id int64
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT id FROM hosts WHERE name='other' AND revoked_at IS NULL`).Scan(&id))
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error { return q.RevokeHost(ctx, id, v.clock.Now()) }))
	if _, st, _ := v.treeGet(v.other, "catalogue/client-a"); st == 200 {
		t.Fatal("a revoked host read the tree")
	}
	tr, err := v.s.store.Q().TreeRequestByID(ctx, r.ID)
	requireNoError(t, err)
	if tr.R.Status != api.StatusRevoked || tr.R.StandingUntil != 0 {
		t.Fatalf("after the host was revoked: %+v", tr.R)
	}
}

// TestTreeOwnerSessionOnly: the tree's page is the owner's. The session of a person who
// approves for one organisation lists nothing of it, prepares no decision and ends no grant.
func TestTreeOwnerSessionOnly(t *testing.T) {
	v, approver := newVaultApprover(t)
	w, st, body := v.treePropose(v.other, treeW("catalogue/client-b/policy/soft_cap_seconds", `7200`))
	mustStatus(t, "propose "+body, st, 201)
	r, _, _ := v.treeAsk(v.other, "catalogue/client-b", 600)
	_, st, body = v.treeTap(canon.TreeReadApprove, r.ID, 600, 0, "")
	mustStatus(t, "approve "+body, st, 200)
	var view api.TreeView
	mustStatus(t, "the owner's view", v.web("GET", "/api/ui/tree", nil, &view), 200)
	if len(view.Pending) != 1 || len(view.Live) != 1 {
		t.Fatalf("the owner's view: %+v", view)
	}

	v.auth = approver // approves for client-a only
	v.login()
	view = api.TreeView{}
	mustStatus(t, "the approver's view", v.web("GET", "/api/ui/tree", nil, &view), 200)
	if len(view.Pending) != 0 || len(view.Live) != 0 {
		t.Fatalf("a session that is not the owner's lists tree requests: %+v", view)
	}
	for _, action := range []string{canon.TreeWriteApprove, canon.TreeWriteDeny} {
		if st := v.web("POST", "/api/ui/tree/challenge", api.TreeChallengeIn{Action: action, ID: w.ID}, nil); st != 403 {
			t.Fatalf("%s challenge for a session that is not the owner's: %d", action, st)
		}
	}
	if st := v.web("POST", "/api/ui/tree/revoke", api.TreeRevokeIn{ID: r.ID}, nil); st != 403 {
		t.Fatalf("revoke by a session that is not the owner's: %d", st)
	}
	if _, st, body := v.treeGet(v.other, "catalogue/client-b"); st != 200 {
		t.Fatalf("the grant after the refused revoke: %d %s", st, body)
	}
	if s := v.treeStatus(v.other, w.ID); s.Status != api.StatusPending {
		t.Fatalf("the batch after the refused challenges: %+v", s)
	}
}

// TestTreeAuditStopsAtListing: entries about an organisation's items are in the audit branch
// only where the organisation lets hosts list its items, as the items themselves are.
func TestTreeAuditStopsAtListing(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.Audit(ctx, v.clock.Now(), "system", "env_reseal", "set:"+vSet, "client-a/paas/staging revision=1 names=NAME_IN_A"); err != nil {
			return err
		}
		return q.Audit(ctx, v.clock.Now(), "system", "env_reseal", "set:ffffffffffffffffffffffffffffffff", "client-b/billing/prod-secret-holder names=NAME_IN_B")
	}))
	auditOf := func(host string) string {
		t.Helper()
		var id int64
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT id FROM hosts WHERE name=? AND revoked_at IS NULL`, host).Scan(&id))
		h, err := v.s.store.Q().GetHost(ctx, id)
		requireNoError(t, err)
		sc, err := v.s.treeScopeOf(ctx, v.s.store.Q(), h)
		requireNoError(t, err)
		n, err := v.s.treeRoot(ctx, v.s.store.Q(), sc, "audit", treeAuditOpts{limit: api.TreeAuditMax})
		requireNoError(t, err)
		b, _ := json.Marshal(n)
		return string(b)
	}
	if a := auditOf("workload"); strings.Contains(a, "NAME_IN_A") || strings.Contains(a, "NAME_IN_B") {
		t.Fatalf("listing off: item entries in the audit branch: %s", a)
	}
	mustStatus(t, "discovery", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	if a := auditOf("workload"); !strings.Contains(a, "NAME_IN_A") || strings.Contains(a, "NAME_IN_B") {
		t.Fatalf("listing on for client-a: %s", a)
	}
	// other is admitted to client-b too, whose listing is off.
	if a := auditOf("other"); !strings.Contains(a, "NAME_IN_A") || strings.Contains(a, "NAME_IN_B") {
		t.Fatalf("other, listing off in client-b: %s", a)
	}
}

// TestTreeAuditOrganisationEntriesStopAtListing: the entries about an organisation and about
// the host's admission to it carry the change the owner signed, which names the organisation's
// services, items and per-item rules. Where the organisation does not let hosts list its
// items, the audit branch returns those entries without their detail. The entries are written
// by the owner's own admission and policy cards.
func TestTreeAuditOrganisationEntriesStopAtListing(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	// The owner admits "workload" to client-b (listing off), then changes client-b's policy.
	var cat api.Catalogue
	mustStatus(t, "catalogue", v.web("GET", "/api/ui/catalogue", nil, &cat), 200)
	var plan api.CatalogueChange
	for _, o := range cat.Orgs {
		if o.Slug != "client-b" {
			continue
		}
		if o.Policy.Discovery {
			t.Fatal("listing is on in client-b")
		}
		for _, h := range o.Hosts {
			if h.Name == "workload" {
				auto, res := o.Auto, o.Services
				plan = api.CatalogueChange{Owner: cat.OwnerID, Org: o.CatalogueNode, Host: &h, ResultRevision: h.Generation + 1, Auto: &auto, Resources: &res}
			}
		}
	}
	if plan.Host == nil {
		t.Fatal("the catalogue does not offer workload to client-b")
	}
	raw, _ := json.Marshal(plan)
	mustStatus(t, "admit", v.decideTap(v.auth, "/api/ui/catalogue/org_host/"+plan.Host.Enrollment, api.ChallengeRequest{Action: "admit", Plan: string(raw)}), 200)
	mustStatus(t, "policy", v.setPolicy("client-b", func(p *api.DurationPolicy) { p.Soft = 43200 }), 200)
	// An entry about the organisation that names an item by its path, as a window policy does.
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error {
		return q.Audit(ctx, v.clock.Now(), "owner", "window_policy", "organisation:"+treeOrgB, `{"eligible":[{"path":"client-b/billing/prod-secret-holder"}]}`)
	}))
	// What the owner's log holds: the item's slug, title and ID, in all three entries.
	var full string
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT group_concat(detail,' ') FROM audit WHERE action IN ('org_host_admit','org_policy_replace','window_policy')`).Scan(&full))
	names := []string{"prod-secret-holder", "B prod", "ffffffffffffffffffffffffffffffff", "billing", "Billing", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}
	for _, n := range names {
		if !strings.Contains(full, n) {
			t.Fatalf("the fixture's entries do not name %q: %s", n, full)
		}
	}

	audit := func() (string, map[string]string) {
		t.Helper()
		_, st, body := v.treeGet(v.agent, "audit&limit=1000")
		mustStatus(t, "read audit "+body, st, 200)
		var g api.TreeGet
		requireNoError(t, json.Unmarshal([]byte(body), &g))
		b, _ := json.Marshal(g.Node.Value)
		var es []api.TreeAuditEntry
		requireNoError(t, json.Unmarshal(b, &es))
		details := map[string]string{}
		for _, e := range es {
			if _, seen := details[e.Action]; !seen {
				details[e.Action] = e.Detail // the newest of each action
			}
		}
		return body, details
	}
	a, _, _ := v.treeAsk(v.agent, "audit", 600)
	_, st, body := v.treeTap(canon.TreeReadApprove, a.ID, 600, 0, "")
	mustStatus(t, "approve audit "+body, st, 200)
	body, details := audit()
	for _, n := range names {
		if strings.Contains(body, n) {
			t.Errorf("listing off: the audit branch names %q", n)
		}
	}
	for _, action := range []string{"org_host_admit", "org_policy_replace", "window_policy"} {
		if details[action] != treeAuditWithheld {
			t.Errorf("listing off: %s is in the branch with detail %q, want it there with the detail withheld", action, details[action])
		}
	}

	// With listing on, the same entries are returned as written.
	mustStatus(t, "listing on", v.setPolicy("client-b", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	body, details = audit()
	if !strings.Contains(details["org_host_admit"], "prod-secret-holder") || !strings.Contains(details["window_policy"], "client-b/billing/prod-secret-holder") ||
		!strings.Contains(details["org_policy_replace"], "change=") || strings.Contains(body, treeAuditWithheld) {
		t.Fatalf("listing on: %v", details)
	}
	// An admission to an organisation that no longer admits the host is withheld again, also
	// where that organisation lists its items.
	_, err := v.s.store.DB().Exec(`UPDATE org_hosts SET active=0,generation=generation+1 WHERE org_id=? AND host_id=(SELECT id FROM hosts WHERE name='workload' AND revoked_at IS NULL)`, treeOrgB)
	requireNoError(t, err)
	if body, details = audit(); details["org_host_admit"] != treeAuditWithheld || strings.Contains(body, "prod-secret-holder") {
		t.Fatalf("after the admission ended: %v", details)
	}
}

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

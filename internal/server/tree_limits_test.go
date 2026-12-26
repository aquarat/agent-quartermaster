//go:build linux

package server

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// TestTreeRulePausedAfterRestart: a "don't ask again" rule for reads approves nothing after
// a restart or Close all until the owner taps again, as every other kind of rule
// (docs/BUCKETS.md §5); the owner's and the host's views say it is paused.
func TestTreeRulePausedAfterRestart(t *testing.T) {
	v := treeVault(t)
	r, _, _ := v.treeAsk(v.agent, "catalogue/client-a", 1800)
	_, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 1800, 7200, "")
	mustStatus(t, "approve "+body, st, 200)
	if a, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 600); st != 201 || a.Status != api.StatusApproved || a.Rule != r.ID {
		t.Fatalf("armed rule: %d %s", st, body)
	}
	if s := v.treeStatus(v.agent, r.ID); s.RulePaused {
		t.Fatalf("an armed rule shows as paused: %+v", s)
	}
	cancel := func(id string) {
		t.Helper()
		st, body := v.treeCall(v.agent, "POST", "/v2/tree/requests/"+id+"/cancel", struct{}{}, nil)
		mustStatus(t, "cancel "+body, st, 200)
	}
	paused := func(when string) {
		t.Helper()
		var view api.TreeView
		mustStatus(t, "tree view", v.web("GET", "/api/ui/tree", nil, &view), 200)
		i := slices.IndexFunc(view.Live, func(x api.TreeRequest) bool { return x.ID == r.ID })
		if i < 0 || !view.Live[i].RulePaused || view.Live[i].StandingUntil == 0 {
			t.Fatalf("%s: the owner's view does not show the rule paused: %+v", when, view.Live)
		}
		if s := v.treeStatus(v.agent, r.ID); !s.RulePaused {
			t.Fatalf("%s: the host's view does not show the rule paused: %+v", when, s)
		}
		a, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 600)
		if st != 201 || a.Status != api.StatusPending {
			t.Fatalf("%s: a paused rule approved a read: %d %s", when, st, body)
		}
		cancel(a.ID)
	}

	// Close all pauses it; so does a restart.
	v.lock()
	paused("after Close all")
	v.restart(v.logs)
	paused("after a restart")
	// The grant itself still reads (a grant is not a rule).
	if _, st, body := v.treeGet(v.agent, "catalogue/client-a/title"); st != 200 {
		t.Fatalf("the grant after a restart: %d %s", st, body)
	}
	// The owner's next tap with "don't ask again" arms a rule again.
	n, _, _ := v.treeAsk(v.agent, "catalogue/client-a", 900)
	_, st, body = v.treeTap(canon.TreeReadApprove, n.ID, 900, 3600, "")
	mustStatus(t, "approve again "+body, st, 200)
	if a, st, body := v.treeAsk(v.agent, "catalogue/client-a/title", 300); st != 201 || a.Status != api.StatusApproved || a.Rule != n.ID {
		t.Fatalf("re-armed: %d %s", st, body)
	}
}

// TestTreeRuleGrants: a "don't ask again" rule holds one live grant per path (a repeat renews
// it) and at most api.TreeMaxRuleGrants at once, and ending the rule, by the owner or by the
// host, ends every grant it approved.
func TestTreeRuleGrants(t *testing.T) {
	v := treeVault(t)
	o, _, _ := v.treeAsk(v.other, "fleet", 1800)
	_, st, body := v.treeTap(canon.TreeReadApprove, o.ID, 1800, 0, "")
	mustStatus(t, "the other host's grant "+body, st, 200)
	r, _, _ := v.treeAsk(v.agent, "catalogue/client-a", 1800)
	_, st, body = v.treeTap(canon.TreeReadApprove, r.ID, 1800, 7200, "")
	mustStatus(t, "rule "+body, st, 200)
	issuedRows := func(rule string) (live, all int) {
		t.Helper()
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FILTER (WHERE status='approved' AND until_ms>?),count(*) FROM tree_requests WHERE rule=?`, v.clock.Now().UnixMilli(), rule).Scan(&live, &all))
		return live, all
	}

	// The same request again is the same grant: answered as it is while it lasts at least as
	// long, renewed when it does not.
	first, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 600)
	if st != 201 || first.Status != api.StatusApproved || first.Rule != r.ID {
		t.Fatalf("first grant of the rule: %d %s", st, body)
	}
	same, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 300)
	if st != 201 || same.ID != first.ID || same.Until != first.Until || same.Path != first.Path {
		t.Fatalf("a shorter repeat: %d %s", st, body)
	}
	v.clock.Advance(time.Minute)
	renewed, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 600)
	if st != 201 || renewed.ID != first.ID || renewed.Status != api.StatusApproved || renewed.Rule != r.ID || renewed.GrantSeconds != 600 ||
		renewed.Until != v.clock.Now().Add(600*time.Second).UnixMilli() {
		t.Fatalf("a repeat renews the grant: %d %s", st, body)
	}
	if d, ok := v.treeAudited("tree_auto_approve", "tree:"+first.ID); !ok || !strings.Contains(d, "renewed=1") {
		t.Fatalf("renewal not audited: %q", d)
	}
	if live, all := issuedRows(r.ID); live != 1 || all != 1 {
		t.Fatalf("after three requests for one path the rule has %d live grants in %d rows", live, all)
	}

	// At most api.TreeMaxRuleGrants live grants of one rule: the next path is refused, a path
	// the rule already holds a grant for is not.
	paths := []string{"catalogue/client-a", "catalogue/client-a/title", "catalogue/client-a/revision", "catalogue/client-a/policy/default_seconds",
		"catalogue/client-a/policy/soft_cap_seconds", "catalogue/client-a/policy/indefinite", "catalogue/client-a/policy/standing_default_seconds",
		"catalogue/client-a/policy/standing_soft_cap_seconds", "catalogue/client-a/policy/standing_indefinite", "catalogue/client-a/policy/discovery",
		"catalogue/client-a/policy/deny_get", "catalogue/client-a/vault", "catalogue/client-a/vault/allow_reveal", "catalogue/client-a/windows",
		"catalogue/client-a/windows/enabled", "catalogue/client-a/windows/max_seconds"}
	if len(paths) != api.TreeMaxRuleGrants {
		t.Fatalf("the test needs %d paths beside the first", api.TreeMaxRuleGrants)
	}
	for _, p := range paths[:len(paths)-1] {
		if a, st, body := v.treeAsk(v.agent, p, 600); st != 201 || a.Status != api.StatusApproved || a.Rule != r.ID {
			t.Fatalf("%s under the rule: %d %s", p, st, body)
		}
	}
	if _, st, body := v.treeAsk(v.agent, paths[len(paths)-1], 600); st != 429 || !strings.Contains(body, "rate_limited") || !strings.Contains(body, "aqmas tree end") {
		t.Fatalf("one grant more than a rule holds: %d %s", st, body)
	}
	if a, st, body := v.treeAsk(v.agent, "catalogue/client-a/title", 600); st != 201 || a.Status != api.StatusApproved {
		t.Fatalf("a path the rule holds a grant for, at the limit: %d %s", st, body)
	}
	if live, _ := issuedRows(r.ID); live != api.TreeMaxRuleGrants {
		t.Fatalf("live grants of the rule: %d", live)
	}
	var pending int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM tree_requests WHERE status='pending'`).Scan(&pending))
	if pending != 0 {
		t.Fatalf("the refusal left %d cards", pending)
	}

	// The owner ends the rule: the grants it approved end with it, the other host's does not.
	var view api.TreeView
	mustStatus(t, "end the rule", v.web("POST", "/api/ui/tree/revoke", api.TreeRevokeIn{ID: r.ID}, &view), 200)
	if len(view.Live) != 1 || view.Live[0].ID != o.ID {
		t.Fatalf("live after the rule ended: %+v", view.Live)
	}
	for _, p := range []string{"catalogue/client-a", "catalogue/client-a/policy", "catalogue/client-a/title"} {
		if _, st, body := v.treeGet(v.agent, p); st != 403 || !strings.Contains(body, "no_grant") {
			t.Fatalf("%s after the rule ended: %d %s", p, st, body)
		}
	}
	if live, all := issuedRows(r.ID); live != 0 || all != api.TreeMaxRuleGrants {
		t.Fatalf("after the rule ended: %d live of %d", live, all)
	}
	if s := v.treeStatus(v.agent, first.ID); s.Status != api.StatusRevoked || !strings.Contains(s.Note, "with the rule that approved it") {
		t.Fatalf("a grant of the ended rule: %+v", s)
	}
	if d, ok := v.treeAudited("tree_revoke", "tree:"+r.ID); !ok || !strings.Contains(d, "rule_grants_ended=16") {
		t.Fatalf("tree_revoke: %q", d)
	}
	if _, st, body := v.treeGet(v.other, "fleet"); st != 200 {
		t.Fatalf("the other host's grant: %d %s", st, body)
	}
	if a, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 600); st != 201 || a.Status != api.StatusPending {
		t.Fatalf("the ended rule approved a read: %d %s", st, body)
	} else {
		// The host ending its own rule ends the rule's grants too.
		_, st, body := v.treeTap(canon.TreeReadApprove, a.ID, 600, 3600, "")
		mustStatus(t, "second rule "+body, st, 200)
		b, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy/deny_get", 600)
		if st != 201 || b.Status != api.StatusApproved || b.Rule != a.ID {
			t.Fatalf("under the second rule: %d %s", st, body)
		}
		st, body = v.treeCall(v.agent, "POST", "/v2/tree/requests/"+a.ID+"/end", struct{}{}, nil)
		mustStatus(t, "the host ends its rule "+body, st, 200)
		if _, st, _ := v.treeGet(v.agent, "catalogue/client-a/policy/deny_get"); st != 403 {
			t.Fatalf("a grant outlived the rule its host ended: %d", st)
		}
		if d, ok := v.treeAudited("tree_end", "tree:"+a.ID); !ok || !strings.Contains(d, "rule_grants_ended=1") {
			t.Fatalf("tree_end: %q", d)
		}
	}
}

// TestTreeRevokedGrantEndsItsRule: the owner's End on a grant that a rule approved ends that
// rule and the other grants it approved, so the host's next request is a card again; the grant
// the rule came with stays. The host's own end of such a grant ends that grant only.
func TestTreeRevokedGrantEndsItsRule(t *testing.T) {
	v := treeVault(t)
	r, _, _ := v.treeAsk(v.agent, "catalogue/client-a", 1800)
	_, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 1800, 7200, "")
	mustStatus(t, "rule "+body, st, 200)
	ask := func(path string) api.TreeRequest {
		t.Helper()
		a, st, body := v.treeAsk(v.agent, path, 600)
		if st != 201 {
			t.Fatalf("ask %s: %d %s", path, st, body)
		}
		return a
	}
	a, b := ask("catalogue/client-a/policy"), ask("catalogue/client-a/title")
	if a.Rule != r.ID || b.Rule != r.ID {
		t.Fatalf("under the rule: %+v %+v", a, b)
	}
	// The host ends one of them: that grant only, and the rule approves the path again.
	st, body = v.treeCall(v.agent, "POST", "/v2/tree/requests/"+a.ID+"/end", struct{}{}, nil)
	mustStatus(t, "the host ends a grant "+body, st, 200)
	a2 := ask("catalogue/client-a/policy")
	if a2.Status != api.StatusApproved || a2.Rule != r.ID || a2.ID == a.ID {
		t.Fatalf("after the host's own end the rule approves again: %+v", a2)
	}

	// The owner ends it: the rule ends, and the other grant it approved.
	var view api.TreeView
	mustStatus(t, "the owner ends a grant of the rule", v.web("POST", "/api/ui/tree/revoke", api.TreeRevokeIn{ID: a2.ID}, &view), 200)
	if again := ask("catalogue/client-a/policy"); again.Status != api.StatusPending {
		t.Fatalf("the rule approved the path again after the owner's End: %+v", again)
	}
	if len(view.Live) != 1 || view.Live[0].ID != r.ID || view.Live[0].StandingUntil != 0 || view.Live[0].Status != api.StatusApproved {
		t.Fatalf("live after the owner's End: %+v", view.Live)
	}
	if s := v.treeStatus(v.agent, b.ID); s.Status != api.StatusRevoked {
		t.Fatalf("the rule's other grant: %+v", s)
	}
	if d, ok := v.treeAudited("tree_revoke", "tree:"+a2.ID); !ok || !strings.Contains(d, "rule_ended="+r.ID) || !strings.Contains(d, "rule_grants_ended=1") {
		t.Fatalf("tree_revoke: %q", d)
	}
	// The grant the rule came with is the owner's own approval: it still reads, until the
	// owner ends it too.
	if g, st, body := v.treeGet(v.agent, "catalogue/client-a/policy"); st != 200 || g.Grant != r.ID {
		t.Fatalf("under the grant the rule came with: %d %s", st, body)
	}
	mustStatus(t, "the owner ends the first grant", v.web("POST", "/api/ui/tree/revoke", api.TreeRevokeIn{ID: r.ID}, nil), 200)
	if _, st, _ := v.treeGet(v.agent, "catalogue/client-a/policy"); st != 403 {
		t.Fatalf("after every grant was ended: %d", st)
	}
}

// TestTreeLiveListKeepsRules: no number of live grants pushes a rule, or what the owner approved
// for another host, off the owner's list; ending the rule ends every grant that names it, listed
// or not; and a grant whose rule has been ended reads nothing even while its own row says
// approved. The rows are written as a release before the limit per rule could leave them.
func TestTreeLiveListKeepsRules(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	o, _, _ := v.treeAsk(v.other, "fleet", 1800)
	_, st, body := v.treeTap(canon.TreeReadApprove, o.ID, 1800, 0, "")
	mustStatus(t, "the other host's grant "+body, st, 200)
	r, _, _ := v.treeAsk(v.agent, "audit", 1800)
	_, st, body = v.treeTap(canon.TreeReadApprove, r.ID, 1800, 7200, "")
	mustStatus(t, "rule "+body, st, 200)
	child, st, body := v.treeAsk(v.agent, "audit", 1800)
	if st != 201 || child.Status != api.StatusApproved || child.Rule != r.ID {
		t.Fatalf("grant of the rule: %d %s", st, body)
	}
	const extra = 600
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error {
		row, err := q.TreeRequestByID(ctx, child.ID)
		if err != nil {
			return err
		}
		for i := range extra {
			row.R.ID, row.R.Created = ids.New(), child.Created+int64(i)+1
			if err := q.NewTreeRequest(ctx, row); err != nil {
				return err
			}
		}
		return nil
	}))
	var view api.TreeView
	mustStatus(t, "tree view", v.web("GET", "/api/ui/tree", nil, &view), 200)
	first := func(id string) bool {
		return len(view.Live) >= 2 && (view.Live[0].ID == id || view.Live[1].ID == id)
	}
	if !first(r.ID) || !first(o.ID) {
		t.Fatalf("the owner's list does not start with the rule and the other host's grant (%d rows)", len(view.Live))
	}
	if n := len(view.Live); n != 502 {
		t.Fatalf("the owner's list has %d rows, want what the owner approved and the newest 500 a rule approved", n)
	}
	mustStatus(t, "end the rule", v.web("POST", "/api/ui/tree/revoke", api.TreeRevokeIn{ID: r.ID}, &view), 200)
	if len(view.Live) != 1 || view.Live[0].ID != o.ID {
		t.Fatalf("live after the rule ended: %d rows", len(view.Live))
	}
	var live int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM tree_requests WHERE rule=? AND status='approved'`, r.ID).Scan(&live))
	if live != 0 {
		t.Fatalf("%d grants outlived their rule", live)
	}
	if _, st, body := v.treeGet(v.agent, "audit"); st != 403 {
		t.Fatalf("read after the rule ended: %d %s", st, body)
	}
	if d, ok := v.treeAudited("tree_revoke", "tree:"+r.ID); !ok || !strings.Contains(d, "rule_grants_ended=601") {
		t.Fatalf("tree_revoke: %q", d)
	}

	// A grant left "approved" under a rule that is revoked (as a rule ended by an earlier
	// release left them) reads nothing.
	_, err := v.s.store.DB().Exec(`UPDATE tree_requests SET status='approved',until_ms=? WHERE id=?`, v.clock.Now().Add(time.Hour).UnixMilli(), child.ID)
	requireNoError(t, err)
	if _, st, body := v.treeGet(v.agent, "audit"); st != 403 {
		t.Fatalf("a grant read under a revoked rule: %d %s", st, body)
	}
	mustStatus(t, "tree view", v.web("GET", "/api/ui/tree", nil, &view), 200)
	var own api.TreeRequests
	st, body = v.treeCall(v.agent, "GET", "/v2/tree/requests", nil, &own)
	mustStatus(t, "the host's list "+body, st, 200)
	if len(view.Live) != 1 || len(own.Requests) != 0 {
		t.Fatalf("a grant under a revoked rule is listed as live: the owner's list %d rows, the host's %d", len(view.Live), len(own.Requests))
	}
}

// TestTreeRefusedProposals: a write proposal that is refused before a card names a setting's
// current value only to a host with a live read grant that covers it, is audited, and counts
// in the host's tree rate.
func TestTreeRefusedProposals(t *testing.T) {
	v := treeVault(t)
	refusals := func() (n int, last string) {
		t.Helper()
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='tree_write_refused'`).Scan(&n))
		last, _ = v.treeAudited("tree_write_refused", "host:workload")
		return n, last
	}
	propose := func(path, value, old string) (int, string) {
		t.Helper()
		w := treeW(path, value)
		if old != "" {
			w.Old = json.RawMessage(old)
		}
		_, st, body := v.treePropose(v.agent, w)
		return st, body
	}
	// What each setting holds, and the refusals that used to say so.
	probes := []struct {
		path, value, old, holds string
		want                    int
	}{
		{"catalogue/client-a/policy/soft_cap_seconds", `1`, `"zz"`, "86400", 409},
		{"catalogue/client-a/policy/soft_cap_seconds", `60`, `7`, "86400", 409},
		{"catalogue/client-a/policy/default_seconds", `99999`, "", "3600", 403},
		{"catalogue/client-a/windows/max_seconds", `9999`, "", "600", 403},
		{"catalogue/client-a/policy/standing_indefinite", `true`, "", "true", 403},
	}
	for _, p := range probes {
		st, body := propose(p.path, p.value, p.old)
		if st != p.want {
			t.Fatalf("%s=%s: %d %s, want %d", p.path, p.value, st, body, p.want)
		}
		var e api.Error
		requireNoError(t, json.Unmarshal([]byte(body), &e))
		if strings.Contains(e.Message, "is "+p.holds+" now") || strings.Contains(e.Message, "it is ") {
			t.Errorf("without a read grant the refusal names the value of %s: %s", p.path, e.Message)
		}
	}
	n, last := refusals()
	if n != len(probes) || !strings.Contains(last, "status=403") || !strings.Contains(last, "paths=catalogue/client-a/policy/standing_indefinite") || !strings.Contains(last, "from=") {
		t.Fatalf("%d refusals audited, the last %q", n, last)
	}
	// A path that is none, and text of the host's, stay out of the entry.
	st, _ := v.treeCall(v.agent, "POST", "/v2/tree/writes", api.TreeWriteIn{Reason: "x", Writes: []api.TreeWriteItem{{Path: "catalogue/../x y", Value: json.RawMessage(`1`)}}}, nil)
	mustStatus(t, "a path that is none", st, 400)
	if n, last := refusals(); n != len(probes)+1 || !strings.Contains(last, "status=400") || !strings.Contains(last, "paths= ") {
		t.Fatalf("after a path that is none: %d, %q", n, last)
	}

	// A read grant on another branch changes nothing; one that covers the path does.
	f, _, _ := v.treeAsk(v.agent, "fleet", 600)
	_, st, body := v.treeTap(canon.TreeReadApprove, f.ID, 600, 0, "")
	mustStatus(t, "approve fleet "+body, st, 200)
	if st, body := propose("catalogue/client-a/policy/soft_cap_seconds", `1`, `"zz"`); st != 409 || strings.Contains(body, "86400") {
		t.Fatalf("with a grant on another branch: %d %s", st, body)
	}
	g, _, _ := v.treeAsk(v.agent, "catalogue/client-a/policy", 600)
	_, st, body = v.treeTap(canon.TreeReadApprove, g.ID, 600, 0, "")
	mustStatus(t, "approve policy "+body, st, 200)
	if st, body := propose("catalogue/client-a/policy/soft_cap_seconds", `1`, `"zz"`); st != 409 || !strings.Contains(body, "is 86400 now") {
		t.Fatalf("with a grant that covers it: %d %s", st, body)
	}
	if st, body := propose("catalogue/client-a/policy/default_seconds", `99999`, ""); st != 403 || !strings.Contains(body, "it is 3600 now") {
		t.Fatalf("with a grant that covers it: %d %s", st, body)
	}
	if st, body := propose("catalogue/client-a/windows/max_seconds", `9999`, ""); st != 403 || strings.Contains(body, "600") {
		t.Fatalf("a path beside the grant: %d %s", st, body)
	}

	// Proposals count in the host's tree rate, with reads and read requests.
	v.clock.Advance(time.Minute)
	for i := range treeCallsPerMinute {
		if st, body := propose("catalogue/client-a/policy/soft_cap_seconds", `1`, `"zz"`); st != 409 {
			t.Fatalf("proposal %d: %d %s", i, st, body)
		}
	}
	if st, body := propose("catalogue/client-a/policy/soft_cap_seconds", `1`, `"zz"`); st != 429 || !strings.Contains(body, "rate_limited") {
		t.Fatalf("a proposal over the rate: %d %s", st, body)
	}
	if _, st, _ := v.treeGet(v.agent, "fleet"); st != 429 {
		t.Fatalf("a read after the proposals used the rate: %d", st)
	}
	before, _ := refusals()
	if st, _ := propose("catalogue/client-a/policy/soft_cap_seconds", `1`, `"zz"`); st != 429 {
		t.Fatalf("over the rate: %d", st)
	}
	if after, _ := refusals(); after != before {
		t.Fatalf("a call over the rate was audited as a refusal: %d -> %d", before, after)
	}
}

// TestTreeLimits: reads and read requests are rate limited per host; an audit read carries
// at most about TreeAuditMaxBytes and pages back without skipping.
func TestTreeLimits(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	r, _, _ := v.treeAsk(v.agent, "audit", 3600)
	_, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 3600, 0, "")
	mustStatus(t, "approve "+body, st, 200)

	// Large entries about this host: one read returns about a megabyte, the rest by paging.
	big := strings.Repeat("x", 100<<10)
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error {
		for range 30 {
			if err := q.Audit(ctx, v.clock.Now(), "host:workload", "test_big", "host:workload", big); err != nil {
				return err
			}
		}
		return nil
	}))
	seen := 0
	before := int64(0)
	for range 10 {
		path := "audit&limit=1000"
		if before > 0 {
			path += "&before=" + strconv.FormatInt(before, 10)
		}
		g, st, body := v.treeGet(v.agent, path)
		mustStatus(t, "audit page "+body[:min(len(body), 200)], st, 200)
		raw, _ := json.Marshal(g.Node.Value)
		var es []api.TreeAuditEntry
		requireNoError(t, json.Unmarshal(raw, &es))
		if len(raw) > api.TreeAuditMaxBytes+200<<10 {
			t.Fatalf("one audit read carried %d bytes", len(raw))
		}
		if len(es) == 0 {
			break
		}
		for _, e := range es {
			if e.Action == "test_big" {
				seen++
			}
		}
		before = es[len(es)-1].ID
	}
	if seen != 30 {
		t.Fatalf("paging back found %d of 30 large entries", seen)
	}

	// The rate: at most treeCallsPerMinute reads and read requests a minute.
	v.clock.Advance(time.Minute)
	for i := range treeCallsPerMinute {
		if _, st, body := v.treeGet(v.agent, "audit&limit=1"); st != 200 {
			t.Fatalf("read %d: %d %s", i, st, body)
		}
	}
	if _, st, body := v.treeGet(v.agent, "audit&limit=1"); st != 429 || !strings.Contains(body, "rate_limited") {
		t.Fatalf("read over the rate: %d %s", st, body)
	}
	if _, st, _ := v.treeAsk(v.agent, "fleet", 0); st != 429 {
		t.Fatalf("read request over the rate: %d", st)
	}
	// Per host: the other host is not limited by this one.
	if _, st, _ := v.treeAsk(v.other, "fleet", 0); st != 201 {
		t.Fatalf("other host: %d", st)
	}
	v.clock.Advance(time.Minute)
	if _, st, _ := v.treeGet(v.agent, "audit&limit=1"); st != 200 {
		t.Fatalf("after a minute: %d", st)
	}
}

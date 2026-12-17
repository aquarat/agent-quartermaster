//go:build linux

package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// The rest of Stage 1 of aqmas's data tree (docs/TREE.md, Forgejo issue #22): item limits and
// switches, GitHub and Forgejo bounds, approval windows, revocations, Close all and empty
// services and sets. For each: narrowing only, compare and swap, the card is the record, the
// action's own code applies it, and it is audited.

const (
	treeGH  = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
	treeFJ  = "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"
	treeSSH = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"
)

// treeItems is treeVault with discovery on for client-a and a GitHub item, a Forgejo item and
// an SSH key that may be handed out, all in client-a/paas.
func treeItems(t *testing.T) *vaultEnv {
	v := treeVault(t)
	srv := httptest.NewServer(&ghUpstream{})
	t.Cleanup(srv.Close)
	v.s.gh.base = srv.URL
	v.ghCreate(treeGH, "gh", ghMainToken, "")
	_, base := newForgejo(t, v)
	v.fjCreate(treeFJ, "fj", base, fjaccess.DefaultBounds())
	v.createSSHKey(treeSSH, "deploy-key", signer.SSHEd25519, true, "")
	mustStatus(t, "discovery", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	return v
}

// treeRead has the owner grant the agent's host a read of path and returns what it reads,
// every value by path.
func (v *vaultEnv) treeRead(path string) map[string]any {
	v.t.Helper()
	r, st, body := v.treeAsk(v.agent, path, 3600)
	if st != 201 {
		v.t.Fatalf("read request %s: %d %s", path, st, body)
	}
	if r.Status == api.StatusPending {
		_, st, body = v.treeTap(canon.TreeReadApprove, r.ID, 3600, 0, "")
		mustStatus(v.t, "approve read "+body, st, 200)
	}
	g, st, body := v.treeGet(v.agent, path)
	mustStatus(v.t, "read "+body, st, 200)
	all := map[string]any{}
	treeWalk(path, g.Node, all)
	return all
}

// treeApplyAll proposes the batch, checks the card shows each change as proposed, applies it
// with the owner's tap and returns the batch.
func (v *vaultEnv) treeApplyAll(writes ...api.TreeWriteItem) api.TreeRequest {
	v.t.Helper()
	b, st, body := v.treePropose(v.agent, writes...)
	if st != 201 || len(b.Writes) != len(writes) {
		v.t.Fatalf("propose: %d %s", st, body)
	}
	card := v.treePending(b.ID)
	if fmt.Sprint(card.Writes) != fmt.Sprint(b.Writes) {
		v.t.Fatalf("the card is not the batch:\n%+v\n%+v", card.Writes, b.Writes)
	}
	got, st, body := v.treeTap(canon.TreeWriteApprove, b.ID, 0, 0, "")
	if st != 200 || got.Status != api.StatusApplied {
		v.t.Fatalf("apply: %d %s", st, body)
	}
	return b
}

// treeRefused checks that each write is refused before a card, with the status and words.
func (v *vaultEnv) treeRefused(cases ...any) {
	v.t.Helper()
	for i := 0; i < len(cases); i += 3 {
		w, want, says := cases[i].(api.TreeWriteItem), cases[i+1].(int), cases[i+2].(string)
		if _, st, body := v.treePropose(v.agent, w); st != want || !strings.Contains(body, says) {
			v.t.Errorf("%s=%s: %d %s, want %d %q", w.Path, w.Value, st, body, want, says)
		}
	}
}

func (v *vaultEnv) treeVia(action, object, id string) {
	v.t.Helper()
	if d, ok := v.treeAudited(action, object); !ok || !strings.Contains(d, "via=tree:"+id) {
		v.t.Errorf("%s %s: audit %q, want via=tree:%s", action, object, d, id)
	}
}

func TestTreeWritesItems(t *testing.T) {
	v := treeItems(t)
	ctx := t.Context()
	q := v.s.store.Q()
	const item = "catalogue/client-a/services/paas/"

	// Readable, and nothing secret: the GitHub token, the SSH private key.
	all := v.treeRead("catalogue/client-a")
	for p, want := range map[string]string{
		"catalogue/client-a/vault/allow_reveal": "true", item + "staging/standing_cap_seconds": "3600", item + "deploy-key/handout": "true",
		item + "deploy-key/standing_cap_seconds": "0", item + "gh/bounds/levels/write": "true", item + "gh/bounds/caps/admin": "true",
		item + "gh/bounds/repositories": "[*/*]", item + "gh/bounds/max_ttl_seconds": "3600", item + "fj/bounds/issues": "true",
		item + "fj/bounds/caps/registry": "true", "catalogue/client-a/windows/enabled": "false",
	} {
		if got := fmt.Sprint(all[p]); got != want {
			t.Errorf("%s = %s, want %s", p, got, want)
		}
	}
	if _, ok := all[item+"gh/bounds/issues"]; ok {
		t.Error("a GitHub item has no issues switch")
	}
	text, _ := json.Marshal(all)
	for _, bad := range []string{ghMainToken, fjBotToken, "PRIVATE"} {
		if strings.Contains(string(text), bad) {
			t.Fatalf("the tree contains %q", bad)
		}
	}

	// Refused before a card: wider, not a whole minute, below a floor, never writable, another
	// organisation's item, a stale "old", an invalid result.
	stale := treeW(item+"staging/standing_cap_seconds", `1800`)
	stale.Old = json.RawMessage(`7200`)
	v.treeRefused(
		treeW(item+"staging/standing_cap_seconds", `7200`), 403, "lower",
		treeW(item+"staging/standing_cap_seconds", `90`), 400, "multiple of 60",
		treeW("catalogue/client-a/vault/allow_reveal", `true`), 403, "off",
		treeW(item+"deploy-key/handout", `true`), 403, "off",
		treeW(item+"gh/bounds/max_ttl_seconds", `7200`), 403, "lower",
		treeW(item+"gh/bounds/max_ttl_seconds", `30`), 400, "at least 60",
		treeW(item+"gh/bounds/caps/admin", `true`), 403, "off",
		treeW(item+"gh/bounds/caps/nonsense", `false`), 404, "",
		treeW(item+"gh/bounds/levels/read", `false`), 403, "at least read",
		treeW(item+"gh/bounds/repositories", `"x"`), 403, "pattern",
		treeW(item+"gh/bounds/max_ttl_seconds", `600`), 400, "default_ttl_seconds",
		treeW(item+"gh/bounds/issues", `false`), 404, "",
		treeW(item+"gh/bounds/wildcards", `false`), 409, "off already",
		treeW(item+"staging/kind", `"secret"`), 403, "Vault",
		treeW("catalogue/client-b/services/billing/prod-secret-holder/standing_cap_seconds", `60`), 404, "",
		stale, 409, "read it again",
	)

	// One batch, one tap: every item setting narrowed through its own Vault action.
	b := v.treeApplyAll(
		treeW("catalogue/client-a/vault/allow_reveal", `false`),
		treeW(item+"staging/standing_cap_seconds", `1800`),
		treeW(item+"deploy-key/handout", `false`),
		treeW(item+"gh/bounds/levels/write", `false`), treeW(item+"gh/bounds/caps/admin", `false`),
		treeW(item+"gh/bounds/default_ttl_seconds", `600`), treeW(item+"gh/bounds/max_ttl_seconds", `1200`), treeW(item+"gh/bounds/max_repositories", `2`),
		treeW(item+"fj/bounds/issues", `false`), treeW(item+"fj/bounds/caps/registry", `false`),
	)
	byPath := map[string]api.TreeChange{}
	for _, c := range b.Writes {
		byPath[c.Path] = c
	}
	for p, want := range map[string]string{
		"catalogue/client-a/vault/allow_reveal": canon.TreeActionAllowReveal, item + "staging/standing_cap_seconds": canon.TreeActionStandingCap,
		item + "deploy-key/handout": canon.TreeActionHandout, item + "gh/bounds/caps/admin": canon.TreeActionGitHubBounds, item + "fj/bounds/issues": canon.TreeActionForgejoBounds,
	} {
		if byPath[p].Action != want {
			t.Errorf("%s maps to %q, want %q", p, byPath[p].Action, want)
		}
	}
	if c := byPath[item+"gh/bounds/caps/admin"]; string(c.Old) != "true" || string(c.New) != "false" || c.Revision != 0 {
		t.Errorf("bounds change: %+v", c)
	}
	o, err := q.VaultOrg(ctx, vOrg)
	requireNoError(t, err)
	staging, err := q.VaultSet(ctx, vSet)
	requireNoError(t, err)
	key, err := q.VaultSet(ctx, treeSSH)
	requireNoError(t, err)
	gh, err := q.GitHubItem(ctx, treeGH)
	requireNoError(t, err)
	fj, err := q.ForgejoItem(ctx, treeFJ)
	requireNoError(t, err)
	if o.AllowReveal || staging.StandingCap != 1800 || key.Handout {
		t.Fatalf("after: allow_reveal %v, standing cap %d, handout %v", o.AllowReveal, staging.StandingCap, key.Handout)
	}
	if slices.Contains(gh.Bounds.Levels, "write") || slices.Contains(gh.Bounds.Caps, ghaccess.CapAdmin) || !slices.Contains(gh.Bounds.Caps, ghaccess.CapActions) || gh.Bounds.DefaultTTL != 600 || gh.Bounds.MaxTTL != 1200 || gh.Bounds.MaxRepositories != 2 {
		t.Fatalf("GitHub bounds after: %+v", gh.Bounds)
	}
	if fj.Bounds.Issues || slices.Contains(fj.Bounds.Caps, fjaccess.CapRegistry) || !slices.Contains(fj.Bounds.Caps, fjaccess.CapForks) {
		t.Fatalf("Forgejo bounds after: %+v", fj.Bounds)
	}
	// Each through the Vault action's own path, audited as such and as the batch.
	v.treeVia("vault_policy", "org:"+vOrg, b.ID)
	v.treeVia("vault_standing_cap", "set:"+vSet, b.ID)
	v.treeVia("vault_ssh_key_handout", "set:"+treeSSH, b.ID)
	v.treeVia("vault_github_bounds", "set:"+treeGH, b.ID)
	v.treeVia("vault_forgejo_bounds", "set:"+treeFJ, b.ID)
	if _, ok := v.treeAudited("tree_write_approve", "tree:"+b.ID); !ok {
		t.Fatal("batch not audited")
	}

	// Compare and swap: the owner changes the GitHub bounds (a new revision) after the
	// proposal; nothing of the batch applies, and it is stale.
	c, st, body := v.treePropose(v.agent, treeW(item+"gh/bounds/caps/actions", `false`), treeW(item+"staging/standing_cap_seconds", `600`))
	mustStatus(t, "propose "+body, st, 201)
	gh.Bounds.StandingCap = 600
	set, err := q.VaultSet(ctx, treeGH)
	requireNoError(t, err)
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error { return q.SetGitHubBounds(ctx, treeGH, set.Revision, gh.Bounds) }))
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, c.ID, 0, 0, ""); st != 409 && st != 0 {
		t.Fatalf("stale batch: %d", st)
	}
	if s := v.treeStatus(v.agent, c.ID); s.Status != api.StatusStale || !strings.Contains(s.Note, "changed since it was proposed") {
		t.Fatalf("stale status: %+v", s)
	}
	if staging, _ = q.VaultSet(ctx, vSet); staging.StandingCap != 1800 {
		t.Fatalf("part of a stale batch applied: %d", staging.StandingCap)
	}
}

// A GitHub or Forgejo limit kept from before [ttl] rule_max_hours was lowered (decision
// 261217-163555-01): a tree write may keep it (an unrelated narrowing) or lower it to within the
// ceiling, and a lower value still above the ceiling is refused before a card, as the bounds
// action refuses it at the tap, rather than shown to the owner and then stale.
func TestTreeBoundsLimitAboveLoweredCeiling(t *testing.T) {
	v := treeItems(t)
	ctx := t.Context()
	q := v.s.store.Q()
	const item = "catalogue/client-a/services/paas/"
	for _, id := range []string{treeGH, treeFJ} {
		set, err := q.VaultSet(ctx, id)
		requireNoError(t, err)
		requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error {
			if id == treeGH {
				g, err := q.GitHubItem(ctx, id)
				requireNoError(t, err)
				g.Bounds.StandingCap = week
				return q.SetGitHubBounds(ctx, id, set.Revision, g.Bounds)
			}
			g, err := q.ForgejoItem(ctx, id)
			requireNoError(t, err)
			g.Bounds.StandingCap = week
			return q.SetForgejoBounds(ctx, id, set.Revision, g.Bounds)
		}))
	}
	// The ceiling is the default (24 hours) again.
	all := v.treeRead("catalogue/client-a")
	if fmt.Sprint(all[item+"gh/bounds/standing_cap_seconds"], all[item+"fj/bounds/standing_cap_seconds"]) != fmt.Sprint(week, week) {
		t.Fatalf("read: %v %v", all[item+"gh/bounds/standing_cap_seconds"], all[item+"fj/bounds/standing_cap_seconds"])
	}
	v.treeRefused(
		treeW(item+"gh/bounds/standing_cap_seconds", fmt.Sprint(threeDay)), 400, "rule_max_hours",
		treeW(item+"fj/bounds/standing_cap_seconds", fmt.Sprint(threeDay)), 400, "rule_max_hours",
	)
	// An unrelated narrowing keeps the week; lowering to the ceiling is accepted.
	v.treeApplyAll(treeW(item+"gh/bounds/caps/admin", `false`), treeW(item+"fj/bounds/issues", `false`))
	gh, err := q.GitHubItem(ctx, treeGH)
	requireNoError(t, err)
	if gh.Bounds.StandingCap != week || slices.Contains(gh.Bounds.Caps, ghaccess.CapAdmin) {
		t.Fatalf("GitHub bounds after an unrelated narrowing: %+v", gh.Bounds)
	}
	v.treeApplyAll(treeW(item+"gh/bounds/standing_cap_seconds", fmt.Sprint(day)), treeW(item+"fj/bounds/standing_cap_seconds", fmt.Sprint(day)))
	fj, err := q.ForgejoItem(ctx, treeFJ)
	requireNoError(t, err)
	if gh, _ = q.GitHubItem(ctx, treeGH); gh.Bounds.StandingCap != day || fj.Bounds.StandingCap != day {
		t.Fatalf("lowered to a day: %d %d", gh.Bounds.StandingCap, fj.Bounds.StandingCap)
	}
}

func TestTreeWritesWindows(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	// The owner turns windows on for client-a on the page (its own path, refactored for the
	// tree: windowPolicyQ).
	var cr tapResp
	mustStatus(t, "window policy", v.web("POST", "/api/ui/seal/windows/policy/challenge", map[string]any{"Org": vOrg, "Settings": windowSettings{Enabled: true, Absolute: 1200, Idle: 900, Sets: []string{}}}, &cr), 200)
	as, pkt := v.fix.tapWith(t, v.s, v.auth, cr)
	mustStatus(t, "window policy finish", v.web("POST", "/api/ui/seal/windows/policy/finish", map[string]any{"challenge_id": cr.ChallengeID, "assertion": as, "open": pkt}, nil), 200)
	all := v.treeRead("catalogue/client-a/windows")
	if fmt.Sprint(all["catalogue/client-a/windows/enabled"], all["catalogue/client-a/windows/max_seconds"], all["catalogue/client-a/windows/idle_seconds"], all["catalogue/client-a/windows/revision"]) != "true 1200 900 1" {
		t.Fatalf("windows read: %v", all)
	}
	v.treeRefused(
		treeW("catalogue/client-a/windows/max_seconds", `3600`), 403, "lower",
		treeW("catalogue/client-a/windows/max_seconds", `120`), 400, "at least 300",
		treeW("catalogue/client-a/windows/max_seconds", `600`), 400, "idle_seconds too",
		treeW("catalogue/client-a/windows/enabled", `true`), 403, "off",
		treeW("catalogue/client-a/windows/revision", `0`), 403, "revisions",
	)
	b := v.treeApplyAll(treeW("catalogue/client-a/windows/max_seconds", `600`), treeW("catalogue/client-a/windows/idle_seconds", `60`))
	got, rev, err := windowSettingsOf(ctx, v.s.store.Q(), vOrg)
	requireNoError(t, err)
	if !got.Enabled || got.Absolute != 600 || got.Idle != 60 || rev != 2 {
		t.Fatalf("windows after: %+v rev %d", got, rev)
	}
	v.treeVia("window_policy", "organisation:"+vOrg, b.ID)
	// Stale: the revision moved between the proposal and the tap.
	c, st, _ := v.treePropose(v.agent, treeW("catalogue/client-a/windows/enabled", `false`))
	mustStatus(t, "propose", st, 201)
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error {
		return q.SetWindowConfig(ctx, vOrg, 2, `{"enabled":true,"max_seconds":900,"idle_seconds":60,"sets":[]}`)
	}))
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, c.ID, 0, 0, ""); st != 409 && st != 0 {
		t.Fatalf("stale: %d", st)
	}
	if got, _, _ := windowSettingsOf(ctx, v.s.store.Q(), vOrg); !got.Enabled {
		t.Fatal("a stale batch turned windows off")
	}
	v.treeApplyAll(treeW("catalogue/client-a/windows/enabled", `false`))
	if got, _, _ := windowSettingsOf(ctx, v.s.store.Q(), vOrg); got.Enabled {
		t.Fatal("windows still on")
	}
}

func TestTreeWritesRevoke(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	q := v.s.store.Q()
	// A grant and a "don't ask again" rule of the agent's host, from one approval.
	rc := ownerOnlySSH(t, v)
	mustStatus(t, "approve ssh", v.decideTap(v.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300, StandingSeconds: 3600}), 200)
	rq, err := q.GetRequest(ctx, rc.ID)
	requireNoError(t, err)
	gs, err := q.HostGrants(ctx, rq.HostID, true, v.clock.Now())
	requireNoError(t, err)
	sts, err := q.ActiveStanding(ctx, rq.HostID, v.clock.Now())
	requireNoError(t, err)
	if len(gs) != 1 || len(sts) != 1 {
		t.Fatalf("grants %d, rules %d", len(gs), len(sts))
	}
	g, rule := gs[0].ID, sts[0].ID
	all := v.treeRead("approvals")
	if all["approvals/grants/"+g+"/revoked"] != false || all["approvals/standing/"+rule+"/revoked"] != false {
		t.Fatalf("approvals read: %v", all)
	}
	v.treeRefused(
		treeW("approvals/grants/"+g+"/revoked", `false`), 403, "true",
		treeW("approvals/grants/"+g+"/not_after", `0`), 403, "decisions",
		treeW("approvals/standing/"+rule+"/expires", `0`), 403, "don't ask again",
		treeW("approvals/grants/01JAAAAAAAAAAAAAAAAAAAAAAA/revoked", `true`), 404, "",
	)
	// The other host cannot revoke this host's grant: it does not see it.
	if st, _ := v.treeCall(v.other, "POST", "/v2/tree/writes", api.TreeWriteIn{Writes: []api.TreeWriteItem{treeW("approvals/grants/"+g+"/revoked", `true`)}, Reason: "x"}, nil); st != 404 {
		t.Fatalf("another host's grant: %d", st)
	}
	b := v.treeApplyAll(treeW("approvals/grants/"+g+"/revoked", `true`), treeW("approvals/standing/"+rule+"/revoked", `true`))
	gr, err := q.GetGrant(ctx, g)
	requireNoError(t, err)
	sr, err := q.GetStanding(ctx, rule)
	requireNoError(t, err)
	if gr.RevokedAt == nil || sr.RevokedAt == nil {
		t.Fatalf("not revoked: grant %v rule %v", gr.RevokedAt, sr.RevokedAt)
	}
	v.treeVia("grant_revoke", "grant:"+g, b.ID)
	v.treeVia("standing_revoke", "standing:"+rule, b.ID)

	// Stale: the owner revokes the grant on the page between the proposal and the tap.
	rc2 := ownerOnlySSH(t, v)
	mustStatus(t, "approve ssh 2", v.decideTap(v.auth, "/api/ui/requests/"+rc2.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300}), 200)
	gs, _ = q.HostGrants(ctx, rq.HostID, true, v.clock.Now())
	c, st, body := v.treePropose(v.agent, treeW("approvals/grants/"+gs[0].ID+"/revoked", `true`))
	mustStatus(t, "propose "+body, st, 201)
	var rr tapResp
	mustStatus(t, "revoke challenge", v.web("POST", "/api/ui/grants/"+gs[0].ID+"/challenge", api.ChallengeRequest{Action: "revoke"}, &rr), 200)
	ras, rpkt := v.fix.tapWith(t, v.s, v.auth, rr)
	mustStatus(t, "owner revokes", v.web("POST", "/api/ui/grants/"+gs[0].ID+"/revoke", api.DecideRequest{ChallengeID: rr.ChallengeID, Assertion: ras, Open: rpkt}, nil), 200)
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, c.ID, 0, 0, ""); st != 409 && st != 0 {
		t.Fatalf("stale: %d", st)
	}
	if s := v.treeStatus(v.agent, c.ID); s.Status != api.StatusStale {
		t.Fatalf("status: %+v", s)
	}
}

func TestTreeWritesWorkloads(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	v.wlPrincipal(v.other, api.WorkloadPrincipalIn{Role: api.WorkloadResource, Name: "model-gw", Audience: wlAudience, Reason: "the model gateway checks each call"})
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"proj-a"}, Audiences: []string{wlAudience},
		Resources: []string{"model:small"}, Operations: []string{"chat"}, MaxTTLSeconds: 1800, MaxUses: 5}
	l := v.wlPrincipal(v.agent, api.WorkloadPrincipalIn{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Reason: "jobs run here"})
	wl, err := l.CreateWorkload(ctx, "client-a", "proj-a", "session-1", newKey(t))
	requireNoError(t, err)
	g := v.wlGrant(l, wl.ID, api.WorkloadGrantIn{Audience: wlAudience, Resource: "model:small", Operation: "chat", TTLSeconds: 900, MaxUses: 5, Reason: "summarise"}, true, "")
	all := v.treeRead("approvals")
	for _, p := range []string{"approvals/workload_principals/" + l.ID + "/revoked", "approvals/workloads/" + wl.ID + "/revoked", "approvals/workload_grants/" + g.ID + "/revoked"} {
		if all[p] != false {
			t.Fatalf("%s: %v", p, all)
		}
	}
	// The resource principal is the other host's: not this host's to see.
	for p := range all {
		if strings.Contains(p, "workload_principals/") && !strings.Contains(p, l.ID) {
			t.Fatalf("another host's principal: %s", p)
		}
	}
	b := v.treeApplyAll(treeW("approvals/workload_grants/"+g.ID+"/revoked", `true`), treeW("approvals/workloads/"+wl.ID+"/revoked", `true`),
		treeW("approvals/workload_principals/"+l.ID+"/revoked", `true`))
	q := v.s.store.Q()
	gr, err := q.WLGrantByID(ctx, g.ID)
	requireNoError(t, err)
	w2, err := q.WLWorkloadByID(ctx, wl.ID)
	requireNoError(t, err)
	p2, err := q.WLPrincipalByID(ctx, l.ID)
	requireNoError(t, err)
	if gr.G.Status != api.StatusRevoked || w2.W.Ended == 0 || p2.P.Status != api.StatusRevoked {
		t.Fatalf("after: grant %s, workload ended %d, principal %s", gr.G.Status, w2.W.Ended, p2.P.Status)
	}
	for _, obj := range []string{"workload_grant:" + g.ID, "workload:" + wl.ID, "workload_principal:" + l.ID} {
		v.treeVia("workload_revoke", obj, b.ID)
	}
}

func TestTreeWritesCloseAllAndCreate(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	// A read rule the owner armed: Close all pauses it.
	r, _, _ := v.treeAsk(v.agent, "seal", 600)
	_, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 600, 3600, "")
	mustStatus(t, "approve "+body, st, 200)
	if g, st, _ := v.treeGet(v.agent, "seal"); st != 200 || fmt.Sprint(g.Node.Children["buckets"].Children["close-all"].Value) != "false" {
		t.Fatalf("seal read: %d %+v", st, g)
	}
	v.treeRefused(treeW("seal/buckets/close-all", `false`), 403, "true")
	b := v.treeApplyAll(treeW("seal/buckets/close-all", `true`))
	if s := v.treeStatus(v.agent, r.ID); !s.RulePaused {
		t.Fatalf("Close all left the read rule armed: %+v", s)
	}
	v.treeVia("seal_close_all", "seal", b.ID)

	// Empty services and sets: only where the organisation lets hosts list items.
	v.treeRefused(treeW("catalogue/client-a/services/billing/title", `"billing"`), 404, "")
	mustStatus(t, "discovery", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	v.treeRefused(
		treeW("catalogue/client-a/services/paas/title", `"renamed"`), 403, "exists",
		treeW("catalogue/client-a/services/paas/staging/title", `"renamed"`), 403, "exists",
		treeW("catalogue/client-a/services/paas/title2/title", `true`), 400, "title",
		// The title is the name (owner, 2026-12-17): name a1, title production is refused.
		treeW("catalogue/client-a/services/paas/a1/title", `"production"`), 400, `set it to \"a1\"`,
		treeW("catalogue/client-a/services/billing/title", `"invoicing"`), 400, `set it to \"billing\"`,
		treeW("catalogue/client-a/services/paas/title/title", `"x"`), 400, "and not",
		treeW("catalogue/client-a/services/nowhere/app/title", `"app"`), 404, "",
		treeW("catalogue/client-b/services/billing/new/title", `"new"`), 404, "",
	)
	b = v.treeApplyAll(treeW("catalogue/client-a/services/billing/title", `"billing"`), treeW("catalogue/client-a/services/billing/invoices/title", `"invoices"`),
		treeW("catalogue/client-a/services/paas/extra/title", `"extra"`))
	for _, c := range b.Writes {
		if string(c.Old) != "null" || !canon.TreeCreates(c.Action) {
			t.Fatalf("creation: %+v", c)
		}
	}
	cat, err := v.s.store.Q().Catalogue(ctx, "", v.clock.Now())
	requireNoError(t, err)
	found := map[string]string{}
	for _, o := range cat.Orgs {
		for _, svc := range o.Services {
			for _, x := range svc.Sets {
				found[o.Slug+"/"+svc.Slug+"/"+x.Slug] = x.Title + " " + x.Kind + " " + fmt.Sprint(x.Revision)
			}
			found[o.Slug+"/"+svc.Slug] = svc.Title + " " + svc.Provider
		}
	}
	if found["client-a/billing"] != "billing application" || found["client-a/billing/invoices"] != "invoices env-set 0" || found["client-a/paas/extra"] != "extra env-set 0" {
		t.Fatalf("created: %v", found)
	}
	v.treeVia("service_create", "service:"+treeNewID(b.ID, "catalogue/client-a/services/billing/title"), b.ID)
	v.treeVia("credential_set_create", "credential_set:"+treeNewID(b.ID, "catalogue/client-a/services/paas/extra/title"), b.ID)
	// Created means there now: the same creation again is refused.
	v.treeRefused(treeW("catalogue/client-a/services/billing/invoices/title", `"invoices"`), 403, "exists")
	// Stale: the slug was taken between the proposal and the tap.
	c, st, body := v.treePropose(v.agent, treeW("catalogue/client-a/services/paas/late/title", `"late"`))
	mustStatus(t, "propose "+body, st, 201)
	_, err = v.s.store.DB().Exec(`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1','` + vService + `','application','late','Late','env-set',0)`)
	requireNoError(t, err)
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, c.ID, 0, 0, ""); st != 409 && st != 0 {
		t.Fatalf("stale creation: %d", st)
	}
	if s := v.treeStatus(v.agent, c.ID); s.Status != api.StatusStale {
		t.Fatalf("stale creation status: %+v", s)
	}

	// A name the tree cannot write as a title (a digit first, longer than 32) cannot be
	// created through it, and the agent is told so rather than "set it to" what it cannot.
	v.treeRefused(
		treeW("catalogue/client-a/services/paas/1app/title", `"app"`), 400, "ask the owner to create",
		treeW("catalogue/client-a/services/paas/"+strings.Repeat("a", 33)+"/title", `"a"`), 400, "ask the owner to create",
	)
	// A batch proposed before the title had to be the name (its record is rewritten here, as
	// an earlier release stored it): the owner's Apply finds it stale, and the agent hears why;
	// another such card can still be refused.
	old := func(name string) string {
		c, st, body := v.treePropose(v.agent, treeW("catalogue/client-a/services/paas/"+name+"/title", `"`+name+`"`))
		mustStatus(t, "propose "+body, st, 201)
		_, err := v.s.store.DB().Exec(`UPDATE tree_requests SET writes=replace(writes,'"new":"`+name+`"','"new":"production"') WHERE id=?`, c.ID)
		requireNoError(t, err)
		if w := v.treePending(c.ID).Writes; len(w) != 1 || string(w[0].New) != `"production"` {
			t.Fatalf("the pre-upgrade card: %+v", w)
		}
		return c.ID
	}
	early := old("early")
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, early, 0, 0, ""); st != 409 && st != 0 {
		t.Fatalf("a pre-upgrade creation titled other than its name: %d", st)
	}
	if s := v.treeStatus(v.agent, early); s.Status != api.StatusStale || !strings.Contains(s.Note, `set it to \"early\"`) && !strings.Contains(s.Note, `set it to "early"`) {
		t.Fatalf("pre-upgrade card status: %+v", s)
	}
	refused := old("refused")
	if got, st, body := v.treeTap(canon.TreeWriteDeny, refused, 0, 0, ""); st != 200 || got.Status != api.StatusDenied {
		t.Fatalf("refusing a pre-upgrade card: %d %s", st, body)
	}
}

// A window write starts from the settings the owner's page shows (the profile), not the bare
// stored row: before the owner saves any, the personal catalogue's window covers every
// eligible set, and lowering its length through the tree must keep them.
func TestTreeWritesWindowsKeepSets(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	q := v.s.store.Q()
	pk, err := q.SessionPasskeyID(ctx, ids.Hash(v.sess))
	requireNoError(t, err)
	personal := func() windowProfile {
		ps, err := v.s.windowProfiles(ctx, q, ids.Hash(v.sess), pk)
		requireNoError(t, err)
		for _, p := range ps {
			if p.Personal {
				return p
			}
		}
		t.Fatal("no personal profile")
		return windowProfile{}
	}
	before := personal()
	if !before.Settings.Enabled || len(before.Settings.Sets) == 0 || before.Revision != 0 {
		t.Fatalf("personal defaults: %+v", before)
	}
	all := v.treeRead("catalogue/personal/windows")
	if fmt.Sprint(all["catalogue/personal/windows/max_seconds"], all["catalogue/personal/windows/revision"]) != "600 0" {
		t.Fatalf("windows read: %v", all)
	}
	v.treeApplyAll(treeW("catalogue/personal/windows/max_seconds", `300`))
	after := personal()
	if after.Settings.Absolute != 300 || !after.Settings.Enabled || !slices.Equal(after.Settings.Sets, before.Settings.Sets) {
		t.Fatalf("windows after: %+v, before %+v", after.Settings, before.Settings)
	}
}

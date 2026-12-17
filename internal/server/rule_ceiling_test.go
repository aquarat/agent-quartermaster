package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// "Don't ask again" beyond 24 hours for every kind (decision 261217-163555-01): env sets,
// secrets, GitHub, Forgejo, Linear and tree reads follow [ttl] rule_max_hours as SSH keys and
// signing keys already did. The default (24) changes nothing; a limit above 24 hours is
// accepted only while the setting allows it, and what an earlier release reads stays valid
// for it.

const (
	day      = 24 * 3600
	week     = 7 * day
	threeDay = 3 * day
)

// The formats hold the most the setting can say; the setting's default is still 24 hours.
func TestRuleFormatsHoldTheSettingsMost(t *testing.T) {
	most := config.MaxRuleMaxHours * 3600
	for name, v := range map[string]int{
		"env sets": envset.StandingCapMax, "GitHub": ghaccess.MaxStandingSeconds, "Forgejo": fjaccess.MaxStandingSeconds,
		"Linear": linaccess.MaxStandingSeconds, "tree reads": api.TreeMaxRuleSeconds,
	} {
		if v != most {
			t.Errorf("%s: %d, want %d", name, v, most)
		}
	}
	if envset.StandingCapStored != api.MaxStandingSeconds || config.Defaults().TTL.RuleMaxSeconds() != day {
		t.Error("the default ceiling or the stored env limit moved")
	}
	// The pinned configuration fingerprint: an unset rule_max_hours is left out of the JSON
	// form (config's TestStandingCeilingSettings tests the parsed file too).
	if b, err := json.Marshal(config.Defaults().TTL); err != nil || strings.Contains(string(b), "RuleMaxHours") {
		t.Fatalf("an unset rule_max_hours is in the pinned form: %s %v", b, err)
	}
}

// Env sets and secrets: a limit above 24 hours lives in set_standing_long, with set_standing at
// 24 hours, which is what 0.23.0 and 0.24.0 read (and their CHECK allows).
func TestEnvSetLimitAboveDay(t *testing.T) {
	v := newVault(t)
	const path = "client-a/paas/tailnet"
	v.createSecret(secretID, "tailnet", "Tailnet API key", "TAILNET_API_KEY", "tskey-long-rule-sentinel", "", "")
	db := v.s.store.DB()
	capChange := func(seconds int) int {
		var r vaultReviewResp
		if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "standing-cap", "id": secretID, "standing_cap_seconds": seconds}, &r); st != 200 {
			return st
		}
		return v.tap(r, nil)
	}
	stored := func() (short int, long int) {
		t.Helper()
		requireNoError(t, db.QueryRow(`SELECT coalesce((SELECT cap_seconds FROM set_standing WHERE set_id=?1),-1),coalesce((SELECT cap_seconds FROM set_standing_long WHERE set_id=?1),0)`, secretID).Scan(&short, &long))
		return
	}
	caps := func() int {
		t.Helper()
		var s struct {
			Caps map[string]int `json:"standing_caps"`
		}
		mustStatus(t, "env state", v.web("GET", "/api/ui/seal/env/state", nil, &s), 200)
		return s.Caps[secretID]
	}

	// The default: 24 hours at most, as before.
	if st := capChange(week); st != 400 {
		t.Fatalf("a week at the default ceiling: %d", st)
	}
	mustStatus(t, "a day", capChange(day), 200)
	if s, l := stored(); s != day || l != 0 {
		t.Fatalf("a day is stored as before: %d %d", s, l)
	}

	// rule_max_hours = 168: a week is accepted; set_standing keeps 24 hours.
	v.s.cfg.TTL.RuleMaxHours = 168
	if st := capChange(week + 3600); st != 400 {
		t.Fatalf("beyond the ceiling: %d", st)
	}
	mustStatus(t, "a week", capChange(week), 200)
	if s, l := stored(); s != envset.StandingCapStored || l != week {
		t.Fatalf("stored %d / %d", s, l)
	}
	var ok bool
	requireNoError(t, db.QueryRow(`SELECT cap_seconds BETWEEN 0 AND 86400 FROM set_standing WHERE set_id=?`, secretID).Scan(&ok))
	if !ok {
		t.Fatal("set_standing holds a value 0.23.0's CHECK refuses")
	}
	if got, err := v.s.store.Q().StandingCap(t.Context(), secretID); err != nil || got != week {
		t.Fatalf("StandingCap: %d %v", got, err)
	}
	if got, err := v.s.store.Q().VaultSet(t.Context(), secretID); err != nil || got.StandingCap != week {
		t.Fatalf("the Vault shows %d %v", got.StandingCap, err)
	}
	// A three-day rule is made and approves the next request.
	rel, st := v.ask(v.agent, path, "get")
	mustStatus(t, "request", st, 200)
	if caps() != week {
		t.Fatalf("the card is offered %d", caps())
	}
	v.deliverWith(v.agent, rel, threeDay)
	next, st := v.ask(v.agent, path, "get")
	mustStatus(t, "request under the rule", st, 200)
	if v.relStatus(v.agent, next).Status != "approved" {
		t.Fatal("the three-day rule did not approve")
	}

	// The ceiling lowered again: the cards offer a day; a longer rule is refused; the stored
	// limit is kept as the owner set it.
	v.s.cfg.TTL.RuleMaxHours = 0
	_, st = v.envDecide(map[string]any{"id": rel.ID, "action": "standing-revoke", "ttl_seconds": 0})
	mustStatus(t, "revoke the rule", st, 200)
	rel, st = v.ask(v.agent, path, "get")
	mustStatus(t, "request", st, 200)
	if caps() != day {
		t.Fatalf("the card is offered %d after the ceiling was lowered", caps())
	}
	if _, st = v.envDecide(map[string]any{"id": rel.ID, "action": "approve", "ttl_seconds": 600, "standing_seconds": threeDay}); st != 400 {
		t.Fatalf("a three-day rule above the ceiling: %d", st)
	}
	if s, l := stored(); s != envset.StandingCapStored || l != week {
		t.Fatalf("lowering the ceiling rewrote the limit: %d / %d", s, l)
	}

	// An earlier release changes the limit in set_standing only: its choice wins.
	_, err := db.Exec(`UPDATE set_standing SET cap_seconds=3600 WHERE set_id=?`, secretID)
	requireNoError(t, err)
	if s, l := stored(); s != 3600 || l != 0 {
		t.Fatalf("after an earlier release's change: %d / %d", s, l)
	}
	if got, _ := v.s.store.Q().StandingCap(t.Context(), secretID); got != 3600 {
		t.Fatalf("StandingCap after an earlier release's change: %d", got)
	}
	// Lowering it here removes the long one too, and so does deleting set_standing's row.
	v.s.cfg.TTL.RuleMaxHours = 168
	mustStatus(t, "a week again", capChange(week), 200)
	mustStatus(t, "six hours", capChange(6*3600), 200)
	if s, l := stored(); s != 6*3600 || l != 0 {
		t.Fatalf("after lowering: %d / %d", s, l)
	}
	mustStatus(t, "a week again", capChange(week), 200)
	_, err = db.Exec(`DELETE FROM set_standing WHERE set_id=?`, secretID)
	requireNoError(t, err)
	if s, l := stored(); s != -1 || l != 0 {
		t.Fatalf("after deleting set_standing's row: %d / %d", s, l)
	}

	// The bin: a delete and a restore write nothing to set_standing, so the long limit is
	// kept; a purge removes it with the set.
	mustStatus(t, "a week again", capChange(week), 200)
	binIt := func() {
		t.Helper()
		cur, err := v.s.store.Q().VaultSet(t.Context(), secretID)
		requireNoError(t, err)
		v.delete(secretID, "tailnet", "Tailnet API key", "secret", cur.Revision, "")
	}
	binIt()
	r, st := v.binChallenge("restore", secretID)
	mustStatus(t, "restore", st, 200)
	mustStatus(t, "restore", v.tap(r, nil), 200)
	if s, l := stored(); s != envset.StandingCapStored || l != week {
		t.Fatalf("after a restore: %d / %d", s, l)
	}
	if got, err := v.s.store.Q().StandingCap(t.Context(), secretID); err != nil || got != week {
		t.Fatalf("StandingCap after a restore: %d %v", got, err)
	}
	binIt()
	r, st = v.binChallenge("purge", secretID)
	mustStatus(t, "purge", st, 200)
	mustStatus(t, "purge", v.tap(r, nil), 200)
	if n := v.count(`SELECT (SELECT count(*) FROM set_standing_long WHERE set_id=?1)+(SELECT count(*) FROM set_standing WHERE set_id=?1)+(SELECT count(*) FROM credential_sets WHERE id=?1)`, secretID); n != 0 {
		t.Fatalf("%d rows of the purged set are left", n)
	}
}

type itemOwnerState struct {
	GitHub  []api.GHOwnerRequest  `json:"github"`
	Forgejo []api.FJOwnerRequest  `json:"forgejo"`
	Linear  []api.LinOwnerRequest `json:"linear"`
}

func (v *vaultEnv) itemOwnerState() itemOwnerState {
	v.t.Helper()
	var s itemOwnerState
	mustStatus(v.t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &s), 200)
	return s
}

// GitHub: a limit in the bounds above 24 hours while the setting allows it; one the bounds
// have is kept when the setting is lowered (the rules and the cards stop at the setting).
func TestGitHubLimitAboveDay(t *testing.T) {
	v := newVault(t)
	up := &ghUpstream{}
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)
	v.s.gh.base = srv.URL
	const id = "dddddddddddddddddddddddddddddddd"
	path := "client-a/paas/gh"
	v.ghCreate(id, "gh", ghMainToken, "")
	bounds := func(change func(*ghaccess.Bounds)) int {
		g, err := v.s.store.Q().GitHubItem(t.Context(), id)
		requireNoError(t, err)
		nb := g.Bounds
		change(&nb)
		return v.ghDecide("github-bounds", id, map[string]any{"bounds": nb})
	}
	offered := func(req string) int {
		for _, r := range v.itemOwnerState().GitHub {
			if r.ID == req {
				return r.StandingCapSeconds
			}
		}
		t.Fatalf("request %s not listed", req)
		return 0
	}
	if st := bounds(func(b *ghaccess.Bounds) { b.StandingCap = week }); st != 400 {
		t.Fatalf("a week at the default ceiling: %d", st)
	}
	v.s.cfg.TTL.RuleMaxHours = 168
	mustStatus(t, "a week", bounds(func(b *ghaccess.Bounds) { b.StandingCap = week }), 200)
	req, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 600)
	mustStatus(t, "request", st, 200)
	if got := offered(req.ID); got != week {
		t.Fatalf("offered %d", got)
	}
	mustStatus(t, "approve for three days", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 600, "standing_seconds": threeDay}), 200)
	var got api.GHRequest
	again, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 300)
	mustStatus(t, "request under the rule", st, 200)
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/github/requests/"+again.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil || !got.Grant.Standing {
		t.Fatalf("not approved by the three-day rule: %+v", got)
	}

	// The ceiling lowered: cards offer a day, a longer rule is refused, the bounds keep their
	// week through an unrelated change, and cannot be raised.
	v.s.cfg.TTL.RuleMaxHours = 0
	wr, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "write", nil, 600)
	mustStatus(t, "write request", st, 200)
	if got := offered(wr.ID); got != day {
		t.Fatalf("offered %d after the ceiling was lowered", got)
	}
	if st := v.ghDecide("github-approve", wr.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "write", "ttl_seconds": 600, "standing_seconds": threeDay}); st != 400 {
		t.Fatalf("a three-day rule above the ceiling: %d", st)
	}
	mustStatus(t, "keep the week", bounds(func(b *ghaccess.Bounds) { b.Wildcards = true }), 200)
	if st := bounds(func(b *ghaccess.Bounds) { b.StandingCap = 30 * day }); st != 400 {
		t.Fatalf("raised above the ceiling: %d", st)
	}
	mustStatus(t, "lower to a day", bounds(func(b *ghaccess.Bounds) { b.StandingCap = day }), 200)
}

// Forgejo and Linear: the same rules as GitHub.
func TestForgejoAndLinearLimitAboveDay(t *testing.T) {
	v := newVault(t)
	_, base := newForgejo(t, v)
	newLinear(t, v)
	const fjID, linID = "ffffffffffffffffffffffffffffffff", "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	fb, lb := fjaccess.DefaultBounds(), linaccess.DefaultBounds()
	fb.StandingCap, lb.StandingCap = week, week
	// At the default ceiling a new item cannot have a week.
	_, attempt, st := v.linCheck(linID, linKeySentinel)
	mustStatus(t, "linear check", st, 200)
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "linear-create", "id": linID, "service_id": v.service, "set_slug": "linear", "set_title": "linear", "attempt_id": attempt, "linear_bounds": lb}, nil); st != 400 {
		t.Fatalf("a Linear item with a week at the default ceiling: %d", st)
	}
	v.s.cfg.TTL.RuleMaxHours = 168
	v.fjCreate(fjID, "fj", base, fb)
	v.linCreate(linID, "linear", lb)

	fjb := v.fjBinding(v.agent, "client-a/paas/fj")
	var fr api.FJRequest
	mustStatus(t, "forgejo request", v.host(v.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: fjb, Reason: "test forgejo", Repositories: []string{"aquarat/web"}, Level: "read", TTLSeconds: 1800}, &fr), 200)
	lnb := v.linBinding(v.agent, "client-a/paas/linear")
	var lr api.LinRequest
	mustStatus(t, "linear request", v.host(v.agent, "POST", "/v2/linear/requests", api.LinRequestIn{Binding: lnb, Reason: "read the backlog", Level: "read"}, &lr), 200)
	s := v.itemOwnerState()
	if len(s.Forgejo) != 1 || s.Forgejo[0].StandingCapSeconds != week || len(s.Linear) != 1 || s.Linear[0].StandingCapSeconds != week {
		t.Fatalf("offered: %+v %+v", s.Forgejo, s.Linear)
	}

	// The ceiling lowered: the cards offer a day and a three-day rule is refused.
	v.s.cfg.TTL.RuleMaxHours = 0
	s = v.itemOwnerState()
	if s.Forgejo[0].StandingCapSeconds != day || s.Linear[0].StandingCapSeconds != day {
		t.Fatalf("offered after lowering: %d %d", s.Forgejo[0].StandingCapSeconds, s.Linear[0].StandingCapSeconds)
	}
	if st := v.fjDecide("forgejo-approve", fr.ID, map[string]any{"repositories": []string{"aquarat/web"}, "level": "read", "ttl_seconds": 900, "standing_seconds": threeDay}, ""); st != 400 {
		t.Fatalf("Forgejo: a three-day rule above the ceiling: %d", st)
	}
	if st := v.linDecide("linear-approve", lr.ID, map[string]any{"level": "read", "caps": []string{}, "ttl_seconds": 600, "standing_seconds": threeDay}, ""); st != 400 {
		t.Fatalf("Linear: a three-day rule above the ceiling: %d", st)
	}
	// Raised again: a three-day rule is made.
	v.s.cfg.TTL.RuleMaxHours = 168
	mustStatus(t, "Forgejo: three days", v.fjDecide("forgejo-approve", fr.ID, map[string]any{"repositories": []string{"aquarat/web"}, "level": "read", "ttl_seconds": 900, "standing_seconds": threeDay}, ""), 200)
	mustStatus(t, "Linear: three days", v.linDecide("linear-approve", lr.ID, map[string]any{"level": "read", "caps": []string{}, "ttl_seconds": 600, "standing_seconds": threeDay}, ""), 200)
}

// Tree reads: the rule follows rule_max_hours (and, as before, the host class's
// max_standing_hours); the view tells the page.
func TestTreeRuleAboveDay(t *testing.T) {
	v := treeVault(t)
	view := func() int {
		var tv api.TreeView
		mustStatus(t, "tree view", v.web("GET", "/api/ui/tree", nil, &tv), 200)
		return tv.MaxRuleSeconds
	}
	if view() != day {
		t.Fatalf("the default: %d", view())
	}
	r, st, body := v.treeAsk(v.agent, "catalogue/client-a", 1800)
	if st != 201 {
		t.Fatalf("request: %d %s", st, body)
	}
	if _, st, _ := v.treeTap(canon.TreeReadApprove, r.ID, 900, day+60, ""); st != 400 {
		t.Fatalf("beyond a day at the default: %d", st)
	}
	// rule_max_hours alone does not lengthen an agent's rule: its class allows 24 hours.
	v.s.cfg.TTL.RuleMaxHours = 168
	if view() != day {
		t.Fatalf("rule_max_hours alone: %d", view())
	}
	v.s.cfg.TTL.MaxStandingHours = 168
	if view() != week {
		t.Fatalf("both raised: %d", view())
	}
	if _, st, _ := v.treeTap(canon.TreeReadApprove, r.ID, 900, week+60, ""); st != 400 {
		t.Fatalf("beyond the ceiling: %d", st)
	}
	got, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 900, threeDay, "")
	mustStatus(t, "approve for three days "+body, st, 200)
	if got.StandingUntil != v.clock.Now().Add(threeDay*time.Second).UnixMilli() {
		t.Fatalf("rule until %d", got.StandingUntil)
	}
}

package server

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// notRequests are agent routes that file no request for the owner: they act on one that
// exists (cancel, end, collect, sign under a grant, collect a hand-out), carry part of one
// (an upload), report, or create within a ceiling the owner already signed.
var notRequests = map[string]bool{
	"POST /v1/fleet/checkin":           true,
	"POST /v2/personal/requests":       true, // the same handler as POST /v1/requests
	"POST /v2/env/upload":              true,
	"POST /v2/env/grants/{id}/checkin": true,
	"POST /v2/grants/{id}/collect":     true,
	"POST /v2/sign/grants/{id}/end":    true,
	"POST /v2/sign/grants/{id}/sign":   true,
	"POST /v2/ssh/grants/{id}/key":     true,
	"POST /v2/github/grants/{id}/end":  true,
	"POST /v2/forgejo/grants/{id}/end": true,
	"POST /v2/linear/grants/{id}/end":  true,
	"POST /v2/tree/requests/{id}/end":  true,
	"POST /v1/cf/grants/{id}/end":      true, // aqmas cf end: a host ends its own grant
	"POST /v2/workloads":               true,
	"POST /v2/workloads/{id}/end":      true,
	"POST /v2/workload/check":          true,
}

// Every kind of request an agent can make has decided whether it may carry a "don't ask
// again" rule (issue #23): each POST route of the agent API that files a request is listed
// in standingKinds, and nothing is listed that is not a route. A new kind of request cannot
// ship without an entry. Break-glass kinds are refused by the broker itself; the tests that
// prove it per kind are named in the table below.
func TestEveryRequestKindDecidesStanding(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	route := regexp.MustCompile(`"(POST /v[12]/[^" ]+)"`)
	routes := map[string]bool{}
	for _, f := range files {
		// The table's own file names every route it lists: scanning it would make each
		// entry its own proof of being a route.
		if strings.HasSuffix(f, "_test.go") || f == "standing_ceiling.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasSuffix(m[1], "/cancel") && !notRequests[m[1]] {
				routes[m[1]] = true
			}
		}
	}
	if len(routes) < 15 {
		t.Fatalf("found only %d request routes: the scan is broken", len(routes))
	}
	for r := range routes {
		if !slices.ContainsFunc(keys(standingKinds), func(k string) bool { return k == r || strings.HasPrefix(k, r+" ") }) {
			t.Errorf("%s files a request but has not decided about \"don't ask again\": add it to standingKinds (standing_ceiling.go)", r)
		}
	}
	for k, v := range standingKinds {
		base := strings.Join(strings.Fields(k)[:2], " ")
		if !routes[base] {
			t.Errorf("standingKinds lists %q, which is not a request route", k)
		}
		if !slices.Contains([]string{standingRule, standingBreakGlass, standingOneOff}, v) {
			t.Errorf("%s: unknown decision %q", k, v)
		}
	}
	for k := range notRequests {
		if k != "POST /v2/personal/requests" && !strings.Contains(k, "/") {
			t.Errorf("odd entry %q", k)
		}
	}
	// Where each break-glass refusal is proved on the broker (not only in the page):
	//   ssh high-risk ................ TestNoStandingForHighRisk (review_fixes_test.go)
	//   exec high .................... TestExecHighTier (exec_test.go)
	//   cloudflare restricted ........ TestCFStandingRefusedAndAdminCap (cloudflare_test.go)
	//                                  and the catalogue check just below
	//   bastion ...................... TestBastionInspect, TestBastionRootAllowlistAndCap
	//   ssh-handout .................. TestSSHKeyDontAskAgain (sshstanding_test.go)
	//   github high-risk ............. TestGitHubProxy (github_test.go); Forgejo shares the
	//                                  check (forgejo_vault.go, a.HighRisk())
	//   linear high-risk ............. TestLinearItemGrantsAndProxy (linear_test.go)
	// The Cloudflare scopes that may never have a rule, from the catalogue itself:
	cat, err := cfscope.NewCatalogue(&config.Defaults().Cloudflare)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{api.CFScopeAdmin, api.CFScopeReadPrivate, api.CFScopeAccessIdPOrg, api.CFScopeEmail} {
		if sc, ok := cat.Lookup(s); ok && sc.StandingAllowed {
			t.Errorf("%s allows a don't-ask-again rule", s)
		}
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The ceilings are the configuration's (the owner's answer on issue #23, 2026-12-17): owner
// devices keep their 30 days, Cloudflare rules "until revoked" where the policy offers them,
// and every other kind has [ttl] rule_max_hours, 24 hours unless set. The per-item limits whose
// format holds them stop at 24 hours whatever the setting.
func TestConfiguredStandingCeilings(t *testing.T) {
	for name, v := range map[string]int{
		"env sets":   envset.StandingCapMax,
		"GitHub":     ghaccess.MaxStandingSeconds,
		"Forgejo":    fjaccess.MaxStandingSeconds,
		"Linear":     linaccess.MaxStandingSeconds,
		"tree reads": api.TreeMaxRuleSeconds,
		"default":    config.Defaults().TTL.RuleMaxSeconds(),
		"agent":      config.Defaults().TTL.ForHost(api.ClassAgent).MaxStandingHours * 3600,
	} {
		if v != api.MaxStandingSeconds {
			t.Errorf("%s: %d", name, v)
		}
	}
	if h := config.Defaults().TTL.ForHost(api.ClassOwner).MaxStandingHours; h != 720 {
		t.Errorf("owner devices: %d hours", h)
	}
	if initialPolicy.StandingIndefinite {
		t.Error("a new organisation offers rules until revoked before the owner says so")
	}
	cfg := config.Defaults()
	cat, err := cfscope.NewCatalogue(&cfg.Cloudflare)
	if err != nil {
		t.Fatal(err)
	}
	s := Server{cfg: cfg}
	s.cf.rt.Store(&cfRuntime{conf: &cfg.Cloudflare, cat: cat})
	old := initialPolicy
	old.StandingIndefinite = true // as organisations made before 0.24.0 have it
	for class, hours := range map[string]int{api.ClassAgent: 24, api.ClassOwner: 720} {
		b := organisations.Resource{Class: class, Kind: "cloudflare-proxy", PolicyRevision: 2}
		l, err := s.resourceLimits(b, api.CatalogueRule{Scope: api.CFScopeDNSEdit, Standing: true}, old)
		if err != nil || !l.Standing || !l.StandingForever || l.StandingMax != hours {
			t.Errorf("%s: %+v %v", class, l, err)
		}
		l, err = s.resourceLimits(b, api.CatalogueRule{Scope: api.CFScopeDNSEdit, Standing: true}, initialPolicy)
		if err != nil || l.StandingForever {
			t.Errorf("%s: a policy without it offers until revoked: %+v %v", class, l, err)
		}
	}
	for name, ok := range map[string]bool{"0": s.standingWithinCeiling(0), "24 h": s.standingWithinCeiling(86400), "24 h 1 s": !s.standingWithinCeiling(86401), "negative": !s.standingWithinCeiling(-1)} {
		if !ok {
			t.Errorf("standingWithinCeiling %s", name)
		}
	}
	cfg.TTL.RuleMaxHours = 48
	if !s.standingWithinCeiling(48*3600) || s.standingWithinCeiling(48*3600+1) {
		t.Error("rule_max_hours = 48 is not the ceiling")
	}
	cfg.TTL.RuleMaxHours = 6
	if s.standingWithinCeiling(6*3600+60) || s.treeRuleMax(api.ClassOwner) != 6*3600 {
		t.Error("rule_max_hours = 6 does not lower the ceiling")
	}
	// An SSH, exec or Cloudflare rule against the host class's hours; until revoked only where
	// the policy offers it.
	for name, c := range map[string]struct {
		a       canon.Action
		max     int
		forever bool
		ok      bool
	}{
		"720 h on an owner device": {canon.Action{StandingHours: 720}, 720, false, true},
		"721 h":                    {canon.Action{StandingHours: 721}, 720, false, false},
		"25 h in seconds":          {canon.Action{StandingSeconds: 25 * 3600}, 24, false, false},
		"until revoked, offered":   {canon.Action{StandingIndefinite: true}, 24, true, true},
		"until revoked, not":       {canon.Action{StandingIndefinite: true}, 24, false, false},
	} {
		if err := actionWithinCeiling(c.a, c.max, c.forever); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Rules made before 0.24.0 are kept as they are at start-up (nothing ends or shortens them),
// and the store accepts what the configuration allows and no more: 720 hours for an SSH rule
// (owner devices), "until revoked" for Cloudflare only.
func TestLongStandingKeptAtStart(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	e.enrollHost("builder")
	db := e.s.store.DB()
	var host int64
	requireNoError(t, db.QueryRow(`SELECT id FROM hosts WHERE name='builder'`).Scan(&host))
	now := e.clock.Now()
	ms := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	want := map[string]int64{"forever": untilRevoked.UnixMilli(), "month": ms(720 * time.Hour), "hour": ms(time.Hour)}
	for id, until := range want {
		_, err := db.Exec(`INSERT INTO standing(id,host_id,host_name,kind,target_host,login_user,max_ttl,created_at,expires_at,source_request_id) VALUES(?,?,?,?,?,?,?,?,?,?)`, id, host, "builder", "ssh", "db-1", "alice", 600, now.UnixMilli(), until, "req-"+id)
		requireNoError(t, err)
	}
	e.restart(&syncBuffer{})
	db = e.s.store.DB()
	for id, until := range want {
		var exp int64
		var r *int64
		requireNoError(t, db.QueryRow(`SELECT expires_at,revoked_at FROM standing WHERE id=?`, id).Scan(&exp, &r))
		if exp != until || r != nil {
			t.Fatalf("%s: expires %d (want %d), revoked %v", id, exp, until, r)
		}
	}
	q := e.s.store.Q()
	for name, c := range map[string]struct {
		kind  string
		until time.Time
		ok    bool
	}{
		"ssh 720 h":                {"ssh", now.Add(720 * time.Hour), true},
		"ssh 720 h 1 s":            {"ssh", now.Add(720*time.Hour + time.Second), false},
		"ssh until revoked":        {"ssh", untilRevoked, false},
		"cloudflare until revoked": {"cloudflare", untilRevoked, true},
	} {
		st := &store.Standing{ID: "new-" + strings.ReplaceAll(name, " ", "-"), HostID: host, HostName: "builder", Kind: c.kind, MaxTTL: 600, CreatedAt: now, ExpiresAt: c.until, SourceRequestID: "x"}
		if err := q.InsertStanding(t.Context(), st); (err == nil) != c.ok || err != nil && !errors.Is(err, store.ErrStandingCeiling) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Linear and tree rules: the store refuses one beyond the configured ceiling, and follows the
// configuration when it changes.
func TestLinearAndTreeRulesWithinCeiling(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	e.enrollHost("builder")
	ctx := t.Context()
	q := e.s.store.Q()
	now := e.clock.Now()
	over := now.Add(24*time.Hour + time.Second).UnixMilli()
	if err := q.DecideLin(ctx, "x", "approved", "g", linaccess.Access{}, 60, now.Add(time.Minute).UnixMilli(), over); !errors.Is(err, store.ErrStandingCeiling) {
		t.Fatalf("a Linear rule of 24 h 1 s: %v", err)
	}
	requireNoError(t, q.EnsureTree(ctx))
	if err := q.DecideTreeRead(ctx, "x", true, 60, over, 1, now); !errors.Is(err, store.ErrStandingCeiling) {
		t.Fatalf("a tree rule of 24 h 1 s: %v", err)
	}
	e.s.cfg.TTL.RuleMaxHours = 48 // as a reviewed configuration would set it
	if err := e.s.store.Q().DecideLin(ctx, "x", "approved", "g", linaccess.Access{}, 60, now.Add(time.Minute).UnixMilli(), over); errors.Is(err, store.ErrStandingCeiling) {
		t.Fatalf("rule_max_hours = 48: %v", err)
	}
}

// A policy replacement may offer auto-approval "until revoked" again (issue #23, the owner's
// answer of 2026-12-17), and turn it off.
func TestPolicyOffersStandingUntilRevokedAgain(t *testing.T) {
	v := newVault(t)
	mustStatus(t, "standing_indefinite on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.StandingIndefinite = true; p.Discovery = true }), 200)
	mustStatus(t, "standing_indefinite off", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.StandingIndefinite = false }), 200)
}

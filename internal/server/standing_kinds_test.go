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
		if !slices.Contains([]string{standingRule, standingBreakGlass, standingOneOff, standingElsewhere}, v) {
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
	//   sign, ssh-handout ............ TestSSHKeyDontAskAgain (sshstanding_test.go)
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

// One ceiling: every limit and every check of a "don't ask again" is 24 hours, and nothing is
// "until revoked" any more, whatever a stored policy says.
func TestOneStandingCeiling(t *testing.T) {
	for name, v := range map[string]int{
		"config hours":        config.MaxStandingHoursCeiling * 3600,
		"env sets":            envset.StandingCapMax,
		"GitHub":              ghaccess.MaxStandingSeconds,
		"Forgejo":             fjaccess.MaxStandingSeconds,
		"Linear":              linaccess.MaxStandingSeconds,
		"tree reads":          api.TreeMaxRuleSeconds,
		"agent class default": config.Defaults().TTL.ForHost(api.ClassAgent).MaxStandingHours * 3600,
		"owner class default": config.Defaults().TTL.ForHost(api.ClassOwner).MaxStandingHours * 3600,
	} {
		if v != api.MaxStandingSeconds {
			t.Errorf("%s: %d", name, v)
		}
	}
	if initialPolicy.StandingIndefinite {
		t.Error("a new organisation offers rules until revoked")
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
	for _, class := range []string{api.ClassAgent, api.ClassOwner} {
		b := organisations.Resource{Class: class, Kind: "cloudflare-proxy", PolicyRevision: 2}
		l, err := s.resourceLimits(b, api.CatalogueRule{Scope: api.CFScopeDNSEdit, Standing: true}, old)
		if err != nil || !l.Standing || l.StandingForever || l.StandingMax != 24 {
			t.Errorf("%s: %+v %v", class, l, err)
		}
	}
	for name, ok := range map[string]bool{"0": standingWithinCeiling(0), "24 h": standingWithinCeiling(86400), "24 h 1 s": !standingWithinCeiling(86401), "negative": !standingWithinCeiling(-1)} {
		if !ok {
			t.Errorf("standingWithinCeiling %s", name)
		}
	}
}

// Rules made before the ceiling: at start-up a rule "until revoked" ends and a longer finite
// one ends 24 hours from then, each audited; a rule within the ceiling is untouched, and a
// second pass changes nothing. The store refuses a new rule beyond it.
func TestLongStandingEndsAtStart(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	e.enrollHost("builder")
	db := e.s.store.DB()
	var host int64
	requireNoError(t, db.QueryRow(`SELECT id FROM hosts WHERE name='builder'`).Scan(&host))
	now := e.clock.Now()
	ms := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	for id, until := range map[string]int64{"forever": untilRevoked.UnixMilli(), "month": ms(720 * time.Hour), "hour": ms(time.Hour)} {
		_, err := db.Exec(`INSERT INTO standing(id,host_id,host_name,kind,target_host,login_user,max_ttl,created_at,expires_at,source_request_id) VALUES(?,?,?,?,?,?,?,?,?,?)`, id, host, "builder", "ssh", "db-1", "alice", 600, now.UnixMilli(), until, "req-"+id)
		requireNoError(t, err)
	}
	e.s.endLongStanding(t.Context())
	row := func(id string) (expires int64, revoked bool) {
		var r *int64
		requireNoError(t, db.QueryRow(`SELECT expires_at,revoked_at FROM standing WHERE id=?`, id).Scan(&expires, &r))
		return expires, r != nil
	}
	if _, revoked := row("forever"); !revoked {
		t.Fatal("a rule until revoked survived the upgrade")
	}
	if exp, revoked := row("month"); revoked || exp != ms(24*time.Hour) {
		t.Fatalf("a 720 h rule: expires %d (want %d), revoked %t", exp, ms(24*time.Hour), revoked)
	}
	if exp, revoked := row("hour"); revoked || exp != ms(time.Hour) {
		t.Fatal("a rule within the ceiling was changed")
	}
	var n int
	requireNoError(t, db.QueryRow(`SELECT count(*) FROM audit WHERE action IN ('standing_ended','standing_shortened')`).Scan(&n))
	if n != 2 {
		t.Fatalf("%d audit rows", n)
	}
	e.s.endLongStanding(t.Context())
	requireNoError(t, db.QueryRow(`SELECT count(*) FROM audit WHERE action IN ('standing_ended','standing_shortened')`).Scan(&n))
	if n != 2 {
		t.Fatal("a second pass changed something")
	}
	st := &store.Standing{ID: "new", HostID: host, HostName: "builder", Kind: "ssh", MaxTTL: 600, CreatedAt: now, ExpiresAt: now.Add(24*time.Hour + time.Second), SourceRequestID: "x"}
	if err := e.s.store.Q().InsertStanding(t.Context(), st); !errors.Is(err, store.ErrStandingCeiling) {
		t.Fatalf("a rule of 24 h 1 s: %v", err)
	}
}

// Linear and tree rules: the store refuses one beyond the ceiling, and at start-up a tree read
// rule made longer (before the ceiling) ends 24 hours from then. (A Linear rule's start-up
// check is in TestLinearItemGrantsAndProxy, which has a real one.)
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
	db := e.s.store.DB()
	var host int64
	requireNoError(t, db.QueryRow(`SELECT id FROM hosts WHERE name='builder'`).Scan(&host))
	_, err := db.Exec(`INSERT INTO tree_requests(id,kind,host,host_name,enrollment,peer,path,writes,ttl,reason,status,created,deadline,until_ms,standing_until) VALUES('long','read',?,'builder','e','127.0.0.1','/hosts','[]',60,'r','approved',?,?,?,?)`,
		host, now.UnixMilli(), now.UnixMilli(), now.Add(time.Minute).UnixMilli(), now.Add(720*time.Hour).UnixMilli())
	requireNoError(t, err)
	e.s.endLongStanding(ctx)
	var until int64
	requireNoError(t, db.QueryRow(`SELECT standing_until FROM tree_requests WHERE id='long'`).Scan(&until))
	if want := now.Add(24 * time.Hour).UnixMilli(); until != want {
		t.Fatalf("a 720 h tree rule ends %d, want %d", until, want)
	}
}

// A policy replacement that offers auto-approval "until revoked" is refused; the same
// replacement with it off is fine (the page always signs it off).
func TestPolicyNeverOffersStandingUntilRevoked(t *testing.T) {
	v := newVault(t)
	if st := v.setPolicy("client-a", func(p *api.DurationPolicy) { p.StandingIndefinite = true; p.Discovery = true }); st != 400 {
		t.Fatalf("standing_indefinite on: %d", st)
	}
	mustStatus(t, "standing_indefinite off", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
}

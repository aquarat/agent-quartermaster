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

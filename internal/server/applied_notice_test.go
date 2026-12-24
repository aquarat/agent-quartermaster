package server

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
)

// The applied notice names the rule an approval makes in whichever field it was signed:
// standing_hours, standing_seconds (what the page sends for "Policy default") or indefinite.
func TestAppliedNoticeSaysTheRule(t *testing.T) {
	ssh := canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: "01HZZZZZZZZZZZZZZZZZABC123", Kind: api.KindSSH,
		RequestingHost: "hosta", Target: "db-1", LoginUser: "alice", TTLSeconds: 600}
	cf := canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: "01HZZZZZZZZZZZZZZZZZABC123", Kind: api.KindCloudflare,
		RequestingHost: "hosta", Scope: "cf.dns.edit", ScopeParams: "zone=example.com", Mode: api.CFModeProxy, TTLSeconds: 600}
	exec := canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: "01HZZZZZZZZZZZZZZZZZABC123", Kind: api.KindExec,
		RequestingHost: "hosta", Target: "db-1", LoginUser: "alice", Argv: `["uname","-a"]`, TTLSeconds: 60}
	for _, c := range []struct {
		name string
		a    canon.Action
		set  func(*canon.Action)
		want []string
	}{
		{"ssh, no rule", ssh, func(*canon.Action) {}, []string{"ttl 600s", "standing 0h"}},
		{"ssh, hours", ssh, func(a *canon.Action) { a.StandingHours = 4 }, []string{"ttl 600s", "standing 4h"}},
		{"ssh, seconds", ssh, func(a *canon.Action) { a.StandingSeconds = 3600 }, []string{"ttl 600s", "standing 3600s"}},
		{"cloudflare, hours", cf, func(a *canon.Action) { a.StandingHours = 2 }, []string{"ttl 600s", "standing 2h"}},
		{"cloudflare, seconds", cf, func(a *canon.Action) { a.StandingSeconds = 5400 }, []string{"ttl 600s", "standing 5400s"}},
		{"cloudflare, rule until revoked", cf, func(a *canon.Action) { a.StandingIndefinite, a.StandingBeyondSoft = true, true },
			[]string{"ttl 600s", "standing INDEFINITE", "INDEFINITE until revoked", "(beyond soft cap)"}},
		{"cloudflare, grant until revoked", cf, func(a *canon.Action) { a.TTLSeconds, a.Indefinite, a.BeyondSoft = 0, true, true },
			[]string{"ttl INDEFINITE", "standing 0h", "INDEFINITE until revoked", "(beyond soft cap)"}},
		{"exec, no rule", exec, func(*canon.Action) {}, []string{"standing 0h"}},
		{"exec, seconds", exec, func(a *canon.Action) { a.StandingSeconds = 900 }, []string{"standing 900s"}},
	} {
		a := c.a
		c.set(&a)
		got := appliedText(a)
		for _, w := range append(c.want, "approve", "for hosta", "[ref ABC123]") {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", c.name, got, w)
			}
		}
		if a.StandingHours == 0 && !a.StandingIndefinite && a.StandingSeconds > 0 && strings.Contains(got, "standing 0h") {
			t.Errorf("%s: %q says there is no rule", c.name, got)
		}
	}
}

// An approval signed with standing_seconds makes a rule, and the notice of that decision says
// how long the rule lasts.
func TestDecisionNoticeNamesARuleSignedInSeconds(t *testing.T) {
	r := newReviewEnv(t)
	var nt fakeNtfy
	r.s.notify.SetTopic(nt.start(t))
	// End the rules newReviewEnv made, so that the next request is a card again.
	var st0 api.UIState
	mustStatus(t, "state", r.webDo("GET", "/api/ui/state", nil, &st0), 200)
	for _, s := range st0.Standing {
		mustStatus(t, "revoke "+s.ID, r.decideScoped("/api/ui/standing/"+s.ID, "revoke", api.ChallengeRequest{Action: "revoke"}), 200)
	}
	rc, _, st := r.request(r.client(), "db-1", "alice", 600)
	mustStatus(t, "request", st, 201)
	mustStatus(t, "approve with standing_seconds", r.decideScoped("/api/ui/requests/"+rc.ID, "decide",
		api.ChallengeRequest{Action: "approve", TTLSeconds: 600, StandingSeconds: 3600}), 200)
	// The rule exists: it approves the next request with no tap.
	rc2, _, st := r.request(r.client(), "db-1", "alice", 600)
	mustStatus(t, "second request", st, 201)
	if rc2.Status != api.StatusApproved {
		t.Fatalf("the rule did not approve the second request: %s", rc2.Status)
	}
	body := nt.waitFor(t, "approve ssh alice@db-1")
	if want := "personal/fleet/db-1: aqmas: approve ssh alice@db-1 for hosta, ttl 600s, standing 3600s [ref " + ref(rc.ID) + "]"; !strings.HasPrefix(body, want) {
		t.Fatalf("notice %q, want it to start %q", body, want)
	}
}

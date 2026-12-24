package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/notify"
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
		got := appliedNotice(a)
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

// The fixed part of an applied notice is published whole with every name at its greatest
// length; what the requester chose comes after it and is what is shortened.
func TestAppliedNoticeKeepsItsFixedPart(t *testing.T) {
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
	}))
	defer srv.Close()
	n := &notify.Notifier{TopicURL: srv.URL + "/topic", Client: srv.Client()}
	const click = "https://aqmas.example.com/"
	name := strings.Repeat("n", 63) // the longest host, target and slug
	user := strings.Repeat("u", 32) // the longest login user
	bind := api.ScopeBinding{OrgID: strings.Repeat("a", 32), OrgSlug: name, ServiceSlug: name, SetSlug: name}
	id := "01HZZZZZZZZZZZZZZZZZABC123"
	// A cf.call path at its limit (253) and far past it: the notice may not depend on the limit.
	path := "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/" + strings.Repeat("a", 253-59)
	for _, c := range []struct {
		name   string
		a      canon.Action
		must   []string
		chosen string // how the requester's text starts
		whole  bool   // the requester's text fits
	}{
		{"cloudflare, a path at its limit", canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: id, Kind: api.KindCloudflare, ScopeBinding: bind,
			RequestingHost: name, Scope: "cf.call", ScopeParams: "method=PUT;path=" + path, Mode: api.CFModeToken, TTLSeconds: 28800, StandingHours: 24, BeyondSoft: true},
			[]string{"approve cloudflare cf.call (token) for " + name, "ttl 28800s", "standing 24h", "[ref ABC123]", "(beyond soft cap)"}, "method=PUT;path=/accounts/", true},
		{"cloudflare, longer than any limit", canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: id, Kind: api.KindCloudflare, ScopeBinding: bind,
			RequestingHost: name, Scope: "cf.dns.edit", ScopeParams: "name=" + strings.Repeat("a.", 2000) + "example.com;zone=example.com", Mode: api.CFModeProxy,
			Indefinite: true, StandingIndefinite: true, BeyondSoft: true, StandingBeyondSoft: true},
			[]string{"approve cloudflare cf.dns.edit (proxy) for " + name, "ttl INDEFINITE", "standing INDEFINITE", "[ref ABC123]", "INDEFINITE until revoked", "(beyond soft cap)"}, "name=a.a.", false},
		{"cloudflare, a grant revoked", canon.Action{Action: "revoke", Object: canon.ObjectGrant, ID: id, Kind: api.KindCloudflare, ScopeBinding: bind,
			RequestingHost: name, Scope: "cf.call", ScopeParams: "method=PUT;path=" + strings.Repeat("/a", 2000), Mode: api.CFModeToken, Indefinite: true},
			[]string{"revoke grant cloudflare cf.call (token) for " + name, "[ref ABC123]", "INDEFINITE until revoked"}, "method=PUT;path=/a/a", false},
		{"exec", canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: id, Kind: api.KindExec, ScopeBinding: bind,
			RequestingHost: name, Target: name, LoginUser: user, Argv: `["printf","` + strings.Repeat("é", 4000) + `"]`, TTLSeconds: 60, StandingSeconds: 86400},
			[]string{"approve exec on " + name + " as " + user + " for " + name, "standing 86400s", "[ref ABC123]"}, "printf éé", true},
		{"ssh", canon.Action{Action: "approve", Object: canon.ObjectRequest, ID: id, Kind: api.KindSSH, ScopeBinding: bind,
			RequestingHost: name, Target: name, LoginUser: user, TTLSeconds: 2592000, StandingSeconds: 2592000, StandingBeyondSoft: true},
			[]string{"approve ssh " + user + "@" + name + " for " + name, "ttl 2592000s", "standing 2592000s", "[ref ABC123]", "(beyond soft cap)"}, "", true},
	} {
		fixed, chosen := appliedText(c.a)
		text := appliedNotice(c.a)
		if err := n.Deliver(t.Context(), "aqmas: decision", text, click); err != nil {
			t.Fatal(err)
		}
		got := <-bodies
		body, ok := strings.CutSuffix(got, "\n"+click)
		if !ok || !utf8.ValidString(body) || len(body) > notify.MaxText {
			t.Errorf("%s: published %d bytes, valid UTF-8 %t: %q", c.name, len(body), utf8.ValidString(body), got)
		}
		if want := name + "/" + name + "/" + name + ": aqmas: "; !strings.HasPrefix(fixed, want) || !strings.HasPrefix(body, fixed) {
			t.Errorf("%s: the fixed part %q is not whole at the start of %q", c.name, fixed, body)
		}
		for _, m := range c.must {
			if !strings.Contains(fixed, m) {
				t.Errorf("%s: the fixed part %q lacks %q", c.name, fixed, m)
			}
		}
		rest := strings.TrimPrefix(body, fixed)
		switch {
		case c.chosen == "":
			if rest != "" || chosen != "" {
				t.Errorf("%s: unexpected text after the fixed part: %q", c.name, rest)
			}
		case !strings.HasPrefix(rest, ": "+c.chosen):
			t.Errorf("%s: after the fixed part comes %q, want the requester's text", c.name, rest)
		case c.whole && rest != ": "+chosen:
			t.Errorf("%s: the requester's text was cut though it fits: %q", c.name, rest)
		case !c.whole && (!strings.HasSuffix(rest, "…") || len(body) < notify.MaxText-4):
			t.Errorf("%s: the requester's text is not cut to the room left (%d bytes): %q", c.name, len(body), rest)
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

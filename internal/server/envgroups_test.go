//go:build linux

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// stack makes three more sets of client-a with values (an app stack) and returns their paths.
func (v *vaultEnv) stack(t *testing.T) []string {
	t.Helper()
	paths := []string{"client-a/stack/web-credentials", "client-a/stack/worker-credentials", "client-a/stack/admin-credentials"}
	for i, p := range paths {
		pr := v.propose(v.agent, p, "import", []envset.Entry{{Name: []string{"WEB_TOKEN", "WORKER_TOKEN", "ADMIN_TOKEN"}[i], Value: "value-" + p}}, true)
		mustStatus(t, "commit "+p, v.decideProposal(pr.ID, "commit"), 200)
	}
	return paths
}

func (v *vaultEnv) askGroup(c *http.Client, in envset.GroupRequest) (int, envset.Group, string) {
	v.t.Helper()
	if in.Mode == "" {
		in.Mode = "process"
	}
	if in.Reason == "" {
		in.Reason = "start the stack"
	}
	in.NameRules = 2
	var g envset.Group
	raw, _ := json.Marshal(in)
	resp, err := c.Post(v.env.agent.URL+"/v2/env/groups", "application/json", strings.NewReader(string(raw)))
	requireNoError(v.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 200 {
		requireNoError(v.t, json.Unmarshal(b, &g))
	}
	return resp.StatusCode, g, string(b)
}

func (v *vaultEnv) ownerGroups() []envset.Group {
	v.t.Helper()
	var s struct {
		Groups []envset.Group `json:"groups"`
		Caps   map[string]int `json:"standing_caps"`
	}
	mustStatus(v.t, "env state", v.web("GET", "/api/ui/seal/env/state", nil, &s), 200)
	return s.Groups
}

// decideGroup signs a group decision with the owner's passkey; it returns the canonical,
// the challenge status and the finish status.
func (v *vaultEnv) decideGroup(choice map[string]any, before func()) (string, int, int) {
	v.t.Helper()
	var r tapResp
	if st := v.web("POST", "/api/ui/seal/env/group/challenge", choice, &r); st != 200 {
		return "", st, 0
	}
	if before != nil {
		before()
	}
	as, pkt := v.fix.tapWith(v.t, v.s, v.auth, r)
	return r.Canonical, 200, v.web("POST", "/api/ui/seal/env/group/finish", map[string]any{"challenge_id": r.ChallengeID, "assertion": as, "open": pkt}, nil)
}

func (v *vaultEnv) pollGroup(c *http.Client, id string) envset.Group {
	v.t.Helper()
	var g envset.Group
	mustStatus(v.t, "group", v.host(c, "GET", "/v2/env/groups/"+id, nil, &g), 200)
	return g
}

func setIDs(members []envset.Binding) []string {
	var out []string
	for _, b := range members {
		out = append(out, b.Set)
	}
	return out
}

// Selectors in Go: one organisation, literal organisation segment, globs within a segment,
// an anchored regex.
func TestGroupSelectors(t *testing.T) {
	for _, c := range []struct {
		s   envset.Selectors
		org string
		bad bool
	}{
		{envset.Selectors{Paths: []string{"acme/web/dev"}}, "acme", false},
		{envset.Selectors{Globs: []string{"acme/*/*-credentials"}}, "acme", false},
		{envset.Selectors{Regex: "^acme/web/(api|worker)$"}, "acme", false},
		{envset.Selectors{Regex: `acme/web/.*`}, "acme", false},
		{envset.Selectors{Globs: []string{"*/web/dev"}}, "", true},
		{envset.Selectors{Regex: ".*/web/dev"}, "", true},
		{envset.Selectors{Paths: []string{"acme/web/dev"}, Globs: []string{"other/*/*"}}, "", true},
		{envset.Selectors{Globs: []string{"acme/web/[a-z]"}}, "", true},
		{envset.Selectors{Regex: "acme/(unclosed"}, "", true},
		{envset.Selectors{Regex: "acme/" + strings.Repeat("a", envset.MaxRegex)}, "", true},
		{envset.Selectors{}, "", true},
	} {
		org, err := c.s.Valid()
		if (err != nil) != c.bad || org != c.org {
			t.Errorf("%+v: %q %v", c.s, org, err)
		}
	}
	s := envset.Selectors{Globs: []string{"acme/*/?eb-*"}, Regex: "acme/api/(a|b)"}
	for path, want := range map[string]bool{"acme/x/web-dev": true, "acme/x/web": false, "acme/api/a": true, "acme/api/ab": false, "acme/x/y/web-dev": false} {
		if s.Match(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
}

// One request, one card, one tap: the owner unticks one set, the tap opens the union of
// the others' buckets, each approved set is its own release collected once.
func TestGroupOneTap(t *testing.T) {
	v := newVault(t)
	paths := v.stack(t)
	st, g, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/*-credentials"}}})
	if st != 200 || g.Status != "pending" || len(g.Ref) != 6 {
		t.Fatalf("request: %d %s", st, body)
	}
	// Listing is off for client-a: the host learns nothing about what matched.
	if g.Listed || len(g.Members) != 0 || strings.Contains(body, "web-credentials") {
		t.Fatalf("the host was told the matches: %s", body)
	}
	owner := v.ownerGroups()
	if len(owner) != 1 || len(owner[0].Members) != 3 || owner[0].Reason != "start the stack" {
		t.Fatalf("owner sees %+v", owner)
	}
	m := owner[0].Members
	keep := []string{m[0].Set, m[2].Set} // admin, worker (sorted by path); web unticked
	canonical, cst, fst := v.decideGroup(map[string]any{"id": g.ID, "action": "approve", "sets": keep, "ttl_seconds": 600}, nil)
	if cst != 200 || fst != 200 {
		t.Fatalf("decide: %d %d", cst, fst)
	}
	if strings.Contains(canonical, "start the stack") || !strings.Contains(canonical, `"object":"env-group"`) || !strings.Contains(canonical, `"sets":["`+keep[0]+`","`+keep[1]+`"]`) {
		t.Fatalf("canonical %s", canonical)
	}
	got := v.pollGroup(v.agent, g.ID)
	if got.Status != "approved" || len(got.Releases) != 2 {
		t.Fatalf("after approval: %+v", got)
	}
	for _, r := range got.Releases {
		if !slices.Contains(keep, r.Set) || r.Status != "approved" || r.Grant == "" || r.Reason != "start the stack" {
			t.Fatalf("release %+v", r)
		}
		var out envset.Collection
		mustStatus(t, "collect", v.host(v.agent, "POST", "/v2/grants/"+r.Grant+"/collect", map[string]any{}, &out), 200)
		if len(out.Entries) != 1 || out.Entries[0].Value != "value-"+r.Path {
			t.Fatalf("collected %+v", out)
		}
		mustStatus(t, "collect twice", v.host(v.agent, "POST", "/v2/grants/"+r.Grant+"/collect", map[string]any{}, nil), 409)
	}
	_ = paths
	if n := v.count(`SELECT count(*) FROM audit WHERE action='env_collect_process'`); n != 2 {
		t.Fatalf("%d collections audited", n)
	}
}

// With listing on the host may be told at once what would waste the tap: nothing matched,
// too many, or names that clash for run; the matches are listed.
func TestGroupListingOn(t *testing.T) {
	v := newVault(t)
	v.stack(t)
	mustStatus(t, "listing on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/nothing/*"}}}); st != 400 || !strings.Contains(body, "match no env set") {
		t.Fatalf("nothing matched: %d %s", st, body)
	}
	st, g, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Regex: "^client-a/stack/(web|worker)-credentials$"}})
	if st != 200 || !g.Listed || len(g.Members) != 2 {
		t.Fatalf("listed: %d %s", st, body)
	}
	// Two sets with the same key name: run refuses them together.
	p := v.propose(v.agent, "client-a/stack/web2-credentials", "import", []envset.Entry{{Name: "WEB_TOKEN", Value: "x"}}, true)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/web*-credentials"}}}); st != 409 || !strings.Contains(body, "WEB_TOKEN (client-a/stack/web-credentials, client-a/stack/web2-credentials)") {
		t.Fatalf("clash: %d %s", st, body)
	}
	// checkout writes one file per set: no clash there.
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Mode: "file", Selectors: envset.Selectors{Globs: []string{"client-a/stack/web*-credentials"}}}); st != 200 {
		t.Fatalf("file mode: %d %s", st, body)
	}
}

// With listing off, every selector gets the same pending answer: nothing matched, too many
// and a clash reach only the owner's card. Another organisation is refused syntactically,
// and one this host may not see answers like a single path.
func TestGroupNoOracle(t *testing.T) {
	v := newVault(t)
	v.stack(t)
	keys := ""
	for _, sel := range []envset.Selectors{{Globs: []string{"client-a/nothing/*"}}, {Globs: []string{"client-a/stack/*"}}, {Paths: []string{"client-a/no/such"}}} {
		st, g, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: sel})
		if st != 200 || g.Status != "pending" || len(g.Members) != 0 {
			t.Fatalf("%+v: %d %s", sel, st, body)
		}
		var raw map[string]any
		_ = json.Unmarshal([]byte(body), &raw)
		k := strings.Join(sortedKeys(raw), ",")
		if keys != "" && k != keys {
			t.Fatalf("answers differ: %s vs %s", k, keys)
		}
		keys = k
	}
	var none *envset.Group
	for _, g := range v.ownerGroups() {
		if len(g.Members) == 0 {
			gg := g
			none = &gg
		}
	}
	if none == nil {
		t.Fatal("the owner does not see the request that matched nothing")
	}
	if _, cst, _ := v.decideGroup(map[string]any{"id": none.ID, "action": "approve", "sets": []string{}, "ttl_seconds": 600}, nil); cst != 400 {
		t.Fatalf("approving nothing: %d", cst)
	}
	if _, cst, fst := v.decideGroup(map[string]any{"id": none.ID, "action": "deny", "ttl_seconds": 0}, nil); cst != 200 || fst != 200 {
		t.Fatalf("deny: %d %d", cst, fst)
	}
	if got := v.pollGroup(v.agent, none.ID); got.Status != "denied" || len(got.Releases) != 0 {
		t.Fatalf("after deny: %+v", got)
	}
	if st, _, _ := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Paths: []string{"client-a/a/b"}, Globs: []string{"personal/*/*"}}}); st != 400 {
		t.Fatalf("two organisations: %d", st)
	}
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"no-such-org/*/*"}}}); st != 404 || !strings.Contains(body, "not_found") {
		t.Fatalf("an organisation this host may not see: %d %s", st, body)
	}
}

// The signed decision binds the members' revisions: a set changed after the request is
// refused (409), at challenge or between challenge and finish; a stale group cannot be
// decided twice.
func TestGroupStaleRevision(t *testing.T) {
	v := newVault(t)
	v.stack(t)
	_, g, _ := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}})
	m := v.ownerGroups()[0].Members
	_, cst, fst := v.decideGroup(map[string]any{"id": g.ID, "action": "approve", "sets": setIDs(m), "ttl_seconds": 600}, func() {
		p := v.propose(v.agent, m[1].Path, "put", []envset.Entry{{Name: "EXTRA_TOKEN", Value: "y"}}, false)
		mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	})
	if cst != 200 || fst != 409 {
		t.Fatalf("changed meanwhile: %d %d", cst, fst)
	}
	if _, cst, _ := v.decideGroup(map[string]any{"id": g.ID, "action": "approve", "sets": setIDs(m), "ttl_seconds": 600}, nil); cst != 409 {
		t.Fatalf("challenge after the change: %d", cst)
	}
	// Approving only the unchanged ones still works.
	if _, cst, fst := v.decideGroup(map[string]any{"id": g.ID, "action": "approve", "sets": []string{m[0].Set, m[2].Set}, "ttl_seconds": 600}, nil); cst != 200 || fst != 200 {
		t.Fatalf("the unchanged ones: %d %d", cst, fst)
	}
	// Sets out of order, or not members: refused.
	_, g2, _ := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}})
	var mm []envset.Binding
	for _, x := range v.ownerGroups() {
		if x.ID == g2.ID {
			mm = x.Members
		}
	}
	if _, cst, _ := v.decideGroup(map[string]any{"id": g2.ID, "action": "approve", "sets": []string{mm[1].Set, mm[0].Set}, "ttl_seconds": 600}, nil); cst != 400 {
		t.Fatalf("out of order: %d", cst)
	}
	if _, cst, _ := v.decideGroup(map[string]any{"id": g2.ID, "action": "approve", "sets": []string{vSet}, "ttl_seconds": 600}, nil); cst != 400 {
		t.Fatalf("not a member: %d", cst)
	}
}

// "Don't ask again" is chosen once and recorded per set; an identical request is approved
// without a tap only when every member has its rule.
func TestGroupStanding(t *testing.T) {
	v := newVault(t)
	v.stack(t)
	ask := func(globs ...string) envset.Group {
		_, g, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: globs}, TTL: 600})
		if g.ID == "" {
			t.Fatalf("request: %s", body)
		}
		return g
	}
	g := ask("client-a/stack/w*-credentials")
	var m []envset.Binding
	for _, x := range v.ownerGroups() {
		if x.ID == g.ID {
			m = x.Members
		}
	}
	if _, cst, fst := v.decideGroup(map[string]any{"id": g.ID, "action": "approve", "sets": setIDs(m), "ttl_seconds": 600, "standing_seconds": 3600}, nil); cst != 200 || fst != 200 {
		t.Fatalf("approve with standing: %d %d", cst, fst)
	}
	if n := v.count(`SELECT count(*) FROM env_standing WHERE revoked_at IS NULL`); n != 2 {
		t.Fatalf("%d rules", n)
	}
	for _, r := range v.pollGroup(v.agent, g.ID).Releases {
		mustStatus(t, "collect", v.host(v.agent, "POST", "/v2/grants/"+r.Grant+"/collect", map[string]any{}, nil), 200)
	}
	// The same request: approved at once, both members.
	again := ask("client-a/stack/w*-credentials")
	if got := v.pollGroup(v.agent, again.ID); got.Status != "approved" || len(got.Releases) != 2 {
		t.Fatalf("repeat: %+v", got)
	}
	// One more member without a rule: one card for all.
	more := ask("client-a/stack/*-credentials")
	if got := v.pollGroup(v.agent, more.ID); got.Status != "pending" {
		t.Fatalf("with a member without a rule: %+v", got)
	}
}

func (v *vaultEnv) batch(body map[string]any) (string, int, int) {
	v.t.Helper()
	var r tapResp
	if st := v.web("POST", "/api/ui/seal/batch/challenge", body, &r); st != 200 {
		return "", st, 0
	}
	as, pkt := v.fix.tapWith(v.t, v.s, v.auth, r)
	return r.Canonical, 200, v.web("POST", "/api/ui/seal/batch/finish", map[string]any{"challenge_id": r.ChallengeID, "assertion": as, "open": pkt}, nil)
}

// Separately raised env release cards of one host and organisation, at ordinary risk, are
// decided with one Batch tap; each item is the text its own card would sign.
func TestBatchEnvReleases(t *testing.T) {
	v := newVault(t)
	paths := v.stack(t)
	a, st := v.ask(v.agent, paths[0], "process")
	mustStatus(t, "a", st, 200)
	b, st := v.ask(v.agent, paths[1], "file")
	mustStatus(t, "b", st, 200)
	c, st := v.ask(v.agent, paths[2], "process")
	mustStatus(t, "c", st, 200)
	canonical, cst, fst := v.batch(map[string]any{"env": []ordinaryChoice{{a.ID, "approve", 600}, {b.ID, "approve", 300}, {c.ID, "deny", 0}}})
	if cst != 200 || fst != 200 {
		t.Fatalf("batch: %d %d", cst, fst)
	}
	var outer struct{ Object, Items string }
	var items []string
	requireNoError(t, json.Unmarshal([]byte(canonical), &outer))
	requireNoError(t, json.Unmarshal([]byte(outer.Items), &items))
	if outer.Object != "batch" || len(items) != 3 || strings.Contains(canonical, "use the API key") {
		t.Fatalf("batch text %s", canonical)
	}
	for _, it := range items {
		if !isEnvItem(it) {
			t.Fatalf("item %s", it)
		}
	}
	for _, x := range []envset.Release{a, b} {
		got := v.relStatus(v.agent, x)
		if got.Status != "approved" {
			t.Fatalf("%s: %+v", x.Path, got)
		}
		mustStatus(t, "collect", v.host(v.agent, "POST", "/v2/grants/"+got.Grant+"/collect", map[string]any{}, nil), 200)
	}
	if got := v.relStatus(v.agent, c); got.Status != "denied" {
		t.Fatalf("denied in the batch: %+v", got)
	}
	if n := v.count(`SELECT count(*) FROM audit WHERE action='env_approve' AND detail LIKE 'batch=%'`); n != 2 {
		t.Fatalf("%d batch approvals audited", n)
	}
	// Not ordinary: an indefinite request (and aqmas get, by the same rule); a missing duration.
	g, st := v.askTTL(v.agent, paths[2], "process", -1)
	mustStatus(t, "indefinite", st, 200)
	if _, cst, _ := v.batch(map[string]any{"env": []ordinaryChoice{{g.ID, "approve", 300}}}); cst != 409 {
		t.Fatalf("an indefinite request in a batch: %d", cst)
	}
	if _, cst, _ := v.batch(map[string]any{"env": []ordinaryChoice{{g.ID, "approve", 0}}}); cst != 400 {
		t.Fatalf("no duration: %d", cst)
	}
	// A release that changed between challenge and finish fails the whole batch.
	d, st := v.ask(v.agent, paths[0], "process")
	mustStatus(t, "d", st, 200)
	var r tapResp
	e, st := v.ask(v.agent, paths[1], "process")
	mustStatus(t, "e", st, 200)
	mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/batch/challenge", map[string]any{"env": []ordinaryChoice{{d.ID, "approve", 300}, {e.ID, "deny", 0}}}, &r), 200)
	p := v.propose(v.agent, paths[0], "put", []envset.Entry{{Name: "EXTRA_TOKEN", Value: "y"}}, false)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	as, pkt := v.fix.tapWith(t, v.s, v.auth, r)
	if st := v.web("POST", "/api/ui/seal/batch/finish", map[string]any{"challenge_id": r.ChallengeID, "assertion": as, "open": pkt}, nil); st != 409 {
		t.Fatalf("changed meanwhile: %d", st)
	}
	if got := v.relStatus(v.agent, e); got.Status != "pending" {
		t.Fatal("a failed batch decided a member")
	}
}

// Every member is checked before the card with #6's FileDelivery: for a file checkout a set
// whose values a file cannot carry (or that need --quote the host did not ask for) is not a
// member; with listing on the host hears why at once, as for one set.
func TestGroupFileDelivery(t *testing.T) {
	v := newVault(t)
	v.stack(t)
	p := v.propose(v.agent, "client-a/stack/cert-credentials", "import", []envset.Entry{{Name: "TLS_PEM", Value: "line one\nline two"}}, true)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	p = v.propose(v.agent, "client-a/stack/motd-credentials", "import", []envset.Entry{{Name: "MOTD", Value: "hello there"}}, true)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	members := func(g envset.Group) []string {
		for _, x := range v.ownerGroups() {
			if x.ID == g.ID {
				var out []string
				for _, b := range x.Members {
					out = append(out, b.Path)
				}
				g.Undeliverable = x.Undeliverable
				return append(out, "|"+strings.Join(x.Undeliverable, ","))
			}
		}
		return nil
	}
	_, g, _ := v.askGroup(v.agent, envset.GroupRequest{Mode: "file", Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}})
	if got := strings.Join(members(g), " "); got != "client-a/stack/admin-credentials client-a/stack/web-credentials client-a/stack/worker-credentials |client-a/stack/cert-credentials,client-a/stack/motd-credentials" {
		t.Fatalf("file members: %s", got)
	}
	if len(g.Undeliverable) != 0 {
		t.Fatal("the host was told what was left out with listing off")
	}
	// --quote: the value with a space may be written quoted; the line break still may not.
	_, g, _ = v.askGroup(v.agent, envset.GroupRequest{Mode: "file", FileQuote: true, Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}})
	if got := strings.Join(members(g), " "); !strings.Contains(got, "client-a/stack/motd-credentials ") || !strings.HasSuffix(got, " |client-a/stack/cert-credentials") {
		t.Fatalf("quoted file members: %s", got)
	}
	// run takes every one of them.
	_, g, _ = v.askGroup(v.agent, envset.GroupRequest{Mode: "process", Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}})
	if got := members(g); len(got) != 6 || got[5] != "|" {
		t.Fatalf("process members: %v", got)
	}
	mustStatus(t, "listing on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Mode: "file", Selectors: envset.Selectors{Globs: []string{"client-a/stack/c*"}}}); st != 409 || !strings.Contains(body, "needs_process_delivery") || !strings.Contains(body, "cert-credentials") {
		t.Fatalf("listing on, process only: %d %s", st, body)
	}
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Mode: "file", Selectors: envset.Selectors{Globs: []string{"client-a/stack/m*"}}}); st != 409 || !strings.Contains(body, "needs_quote") {
		t.Fatalf("listing on, needs quote: %d %s", st, body)
	}
}

// A pathological glob or regex is refused before the write transaction, at once; a host at
// its pending limit is refused before any scan.
func TestGroupPathologicalSelectors(t *testing.T) {
	v := newVault(t)
	v.stack(t)
	start := time.Now()
	for _, sel := range []envset.Selectors{
		{Globs: []string{"client-a/" + strings.Repeat("*a", 12) + "z/*"}},
		{Regex: "^client-a/[a-z]{1000}[a-z]{1000}[a-z]{1000}$"},
		{Regex: "client-a/x\u202e"},
	} {
		if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: sel}); st != 400 {
			t.Fatalf("%+v: %d %s", sel, st, body)
		}
	}
	// Within the limits, the worst glob still answers at once.
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/" + strings.Repeat("*", 50) + "a*a*a*z/*a*a*a*z"}}}); st != 200 {
		t.Fatalf("collapsed glob: %d %s", st, body)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	for i := 0; i < MaxPendingPerHost; i++ {
		v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}})
	}
	if st, _, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/*"}}}); st != 429 {
		t.Fatalf("at the pending limit: %d %s", st, body)
	}
}

// A multi-set request is a card on the Approvals page, counted on its tab: the push and the
// phone count it too (kind env-release, as its notice names it), and its ntfy notice opens
// its card. Once decided it is no longer counted.
func TestGroupPushAndNotice(t *testing.T) {
	v := newVault(t)
	f := newFakePush(t)
	v.usePush(f) // before the sets' own notices schedule a push at the default pace
	v.stack(t)
	var nt fakeNtfy
	v.s.notify.TopicURL = nt.start(t)
	mustStatus(t, "subscribe", v.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/group"), nil), 200)
	st, g, body := v.askGroup(v.agent, envset.GroupRequest{Selectors: envset.Selectors{Globs: []string{"client-a/stack/*-credentials"}}})
	if st != 200 || g.Status != "pending" {
		t.Fatalf("request: %d %s", st, body)
	}
	m := f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != g.ID || m.Items[0].Kind != pkEnvRelease || m.Items[0].Host != "workload" || m.URL != "/#r="+g.ID {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, "stack") || strings.Contains(m.raw, "client-a") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
	if b := nt.waitFor(t, "wants the values of several sets"); !strings.HasSuffix(strings.TrimSpace(b), "/#r="+g.ID) {
		t.Fatalf("ntfy notice does not open the card: %q", b)
	}
	_, cst, fst := v.decideGroup(map[string]any{"id": g.ID, "action": "deny", "ttl_seconds": 0}, nil)
	if cst != 200 || fst != 200 {
		t.Fatalf("deny: %d %d", cst, fst)
	}
	snap, err := v.s.store.Q().PendingSnapshot(t.Context(), v.clock.Now(), "", time.Hour, time.Hour)
	requireNoError(t, err)
	if got := v.s.asListed(snap); len(got) != 0 {
		t.Fatalf("a decided request is still counted: %+v", got)
	}
}

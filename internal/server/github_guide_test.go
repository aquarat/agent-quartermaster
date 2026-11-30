//go:build linux

package server

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// "Check again" (docs/GITHUB.md §1.3): read-only, no tap, only while the bucket is open, the
// signed records unchanged, the token never in an answer.
func TestGitHubRecheck(t *testing.T) {
	v := newVault(t)
	up := &ghUpstream{}
	srv := httptest.NewServer(up)
	defer srv.Close()
	v.s.gh.base = srv.URL
	const id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	path := "client-a/paas/gh"
	v.ghCreate(id, "gh", ghMainToken, "")
	before, err := v.s.store.Q().GitHubItem(t.Context(), id)
	requireNoError(t, err)

	// Not a GitHub item, not an ID: refused.
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": vSet}, nil); st != 400 {
		t.Fatalf("recheck of an env set: %d", st)
	}
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": "nope"}, nil); st != 400 {
		t.Fatalf("recheck of a bad ID: %d", st)
	}
	// The bucket is closed: the broker cannot use the token, and says so.
	v.lock()
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": id}, nil); st != 423 {
		t.Fatalf("recheck with the bucket closed: %d", st)
	}
	// A grant opens it; then the check needs no tap.
	req, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 600)
	mustStatus(t, "request", st, 200)
	mustStatus(t, "approve", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 600}), 200)
	v.clock.Advance(11 * time.Second)
	var out api.GHRecheck
	mustStatus(t, "recheck", v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": id}, &out), 200)
	if !out.OK || out.MainStatus != "ok" || out.WorkflowStatus != "none" || out.Main.Digest != before.Main.Digest || strings.Join(out.Main.Scopes, ",") != "read:org,repo" || len(out.Problems) != 0 {
		t.Fatalf("recheck: %+v", out)
	}
	if !up.saw("GET /api.github.com/user token " + ghMainToken) {
		t.Fatal("GitHub was not asked")
	}
	after, err := v.s.store.Q().GitHubItem(t.Context(), id)
	requireNoError(t, err)
	if after.Checked != v.s.now().UnixMilli() || after.Checked == before.Checked {
		t.Fatalf("checked not recorded: %d → %d", before.Checked, after.Checked)
	}
	// Nothing signed moved: the revision, the records and the bounds.
	set, err := v.s.store.Q().VaultSet(t.Context(), id)
	requireNoError(t, err)
	if set.Revision != 0 || after.Main.Digest != before.Main.Digest || strings.Join(after.Main.Scopes, ",") != strings.Join(before.Main.Scopes, ",") {
		t.Fatalf("recheck changed the item: rev %d %+v", set.Revision, after)
	}
	var got api.GHRequest
	mustStatus(t, "grant still live", v.host(v.agent, "GET", "/v2/github/requests/"+req.ID, nil, &got), 200)
	if got.Status != "approved" {
		t.Fatalf("recheck ended the grant: %s", got.Status)
	}
	if !v.audited("vault_github_check", "ok=true") {
		t.Fatal("the check was not audited")
	}
	// Spaced: a second check at once is refused.
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": id}, nil); st != 429 {
		t.Fatalf("an immediate second check: %d", st)
	}
	if strings.Contains(v.seen.String(), ghMainToken) || strings.Contains(v.logs.String(), ghMainToken) {
		t.Fatal("the token appeared in an answer or a log")
	}
}

func TestGitHubRecheckResult(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	g := store.GHItem{UserID: 7, Main: api.GHTokenRecord{Digest: "aaaaaaaaaaaaaaaa", Scopes: []string{"read:org", "repo"}}, Workflow: api.GHTokenRecord{Digest: "bbbbbbbbbbbbbbbb", ExpiresAt: "2027-01-01T00:00:00Z", Scopes: []string{"read:org", "repo", "workflow"}}}
	answers := map[string]func() (int64, api.GHTokenRecord, int, error){
		"main-drift": func() (int64, api.GHTokenRecord, int, error) {
			return 7, api.GHTokenRecord{Scopes: []string{"read:org", "repo", "workflow"}}, 200, nil
		},
		"wf-refused": func() (int64, api.GHTokenRecord, int, error) {
			return 0, api.GHTokenRecord{}, 401, errors.New("refused")
		},
		"main-ok": func() (int64, api.GHTokenRecord, int, error) {
			return 7, api.GHTokenRecord{Scopes: []string{"read:org", "repo"}}, 200, nil
		},
		"wf-other": func() (int64, api.GHTokenRecord, int, error) {
			return 8, api.GHTokenRecord{Scopes: []string{"workflow"}}, 200, nil
		},
		"main-away": func() (int64, api.GHTokenRecord, int, error) {
			return 0, api.GHTokenRecord{}, 0, errors.New("unreachable")
		},
		"wf-moved-to": func() (int64, api.GHTokenRecord, int, error) {
			return 7, api.GHTokenRecord{Scopes: []string{"read:org", "repo", "workflow"}}, 200, nil
		},
	}
	who := func(tok string) (int64, api.GHTokenRecord, int, error) { return answers[tok]() }

	r := ghRecheckResult("s", now, g, who, ghTokens{Main: "main-drift", Workflow: "wf-refused"})
	if r.OK || r.MainStatus != "ok" || r.WorkflowStatus != "refused" || len(r.Workflow.Scopes) != 0 || r.Workflow.Digest != "bbbbbbbbbbbbbbbb" {
		t.Fatalf("drift and refusal: %+v", r)
	}
	all := strings.Join(r.Problems, "\n")
	for _, want := range []string{"scopes were changed on GitHub", "now has the workflow scope", "GitHub refuses the workflow token (HTTP 401)"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in %q", want, all)
		}
	}
	r = ghRecheckResult("s", now, g, who, ghTokens{Main: "main-ok", Workflow: "wf-other"})
	if r.OK || r.WorkflowStatus != "other_user" || !strings.Contains(strings.Join(r.Problems, "\n"), "another GitHub user") {
		t.Fatalf("another user: %+v", r)
	}
	r = ghRecheckResult("s", now, g, who, ghTokens{Main: "main-away"})
	if r.OK || r.MainStatus != "unreachable" || r.WorkflowStatus != "none" {
		t.Fatalf("unreachable: %+v", r)
	}
	// The expiry GitHub reports now differs from the sealed one.
	r = ghRecheckResult("s", now, g, who, ghTokens{Main: "main-ok", Workflow: "wf-moved-to"})
	if !r.OK || !strings.Contains(strings.Join(r.Problems, "\n"), "another expiry for the workflow token") {
		t.Fatalf("expiry drift: %+v", r)
	}
}

func TestGitHubExpiryNotices(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	rec := func(d string, at time.Time) api.GHTokenRecord {
		return api.GHTokenRecord{Digest: d, ExpiresAt: at.Format(time.RFC3339), Scopes: []string{"repo"}}
	}
	g := store.GHItem{Main: rec("1111111111111111", now.Add(4*24*time.Hour-time.Hour)), Workflow: rec("2222222222222222", now.Add(-time.Minute))}
	n := ghExpiryNotices("client-a/paas/gh", g, now)
	if !strings.Contains(n["1111111111111111"], "main token of client-a/paas/gh expires in 4 days (4 Dec 2026)") {
		t.Fatalf("soon: %q", n["1111111111111111"])
	}
	if !strings.Contains(n["2222222222222222"], "workflow token of client-a/paas/gh has expired") {
		t.Fatalf("expired: %q", n["2222222222222222"])
	}
	// Far off, without expiry, or no token: nothing.
	g = store.GHItem{Main: rec("1111111111111111", now.Add(11*24*time.Hour)), Workflow: api.GHTokenRecord{Scopes: []string{}}}
	if n := ghExpiryNotices("p", g, now); len(n) != 0 {
		t.Fatalf("not due: %v", n)
	}
	g.Main.ExpiresAt = ""
	if n := ghExpiryNotices("p", g, now); len(n) != 0 {
		t.Fatalf("no expiry: %v", n)
	}
	g.Main = rec("1111111111111111", now.Add(23*time.Hour))
	if !strings.Contains(ghExpiryNotices("p", g, now)["1111111111111111"], "expires in 1 day ") {
		t.Fatal("one day")
	}
}

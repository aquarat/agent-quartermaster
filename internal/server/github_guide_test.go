//go:build linux

package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// ghUserFake answers GitHub's GET /user as a test asks (mode), and passes everything else to
// ghUpstream.
type ghUserFake struct {
	up   *ghUpstream
	mu   sync.Mutex
	mode string
}

func (f *ghUserFake) set(mode string) { f.mu.Lock(); f.mode = mode; f.mu.Unlock() }

func (f *ghUserFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	if r.URL.Path != "/api.github.com/user" || mode == "" {
		f.up.ServeHTTP(w, r)
		return
	}
	f.up.mu.Lock()
	f.up.calls = append(f.up.calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
	f.up.mu.Unlock()
	switch mode {
	case "401":
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
	case "403-rate":
		w.Header().Set("X-RateLimit-Remaining", "0")
		http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
	case "403":
		http.Error(w, `{"message":"Forbidden"}`, http.StatusForbidden)
	case "502":
		http.Error(w, "bad gateway", http.StatusBadGateway)
	case "garbled":
		w.Header().Set("X-OAuth-Scopes", "repo, read:org")
		w.Write([]byte("<html>not json</html>"))
	case "other":
		w.Header().Set("X-OAuth-Scopes", "repo, read:org")
		w.Write([]byte(`{"login":"someone-else","id":99}`))
	case "drift":
		w.Header().Set("X-OAuth-Scopes", "read:org, repo, workflow")
		w.Write([]byte(`{"login":"Octo-Owner","id":583231}`))
	case "close":
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			c.Close()
		}
	}
}

// recheckAs asks for a check with or without the session and from an Origin.
func (v *vaultEnv) recheckAs(cookie bool, origin, set string) int {
	v.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, v.env.web.URL+"/api/ui/github/recheck", bytes.NewReader([]byte(`{"set_id":"`+set+`"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aqmas", "1")
	req.Header.Set("Origin", origin)
	if cookie {
		req.Header.Set("Cookie", sessionCookie+"="+v.sess)
	}
	resp, err := http.DefaultClient.Do(req)
	requireNoError(v.t, err)
	resp.Body.Close()
	return resp.StatusCode
}

// "Check again" (docs/GITHUB.md §1.3): read-only, no tap, only while the bucket is open, the
// signed records unchanged, only a 401 calls a token refused, the token never in an answer.
func TestGitHubRecheck(t *testing.T) {
	v := newVault(t)
	up := &ghUpstream{}
	fake := &ghUserFake{up: up}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	v.s.gh.base = srv.URL
	const id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	path := "client-a/paas/gh"
	v.ghCreate(id, "gh", ghMainToken, "")
	before, err := v.s.store.Q().GitHubItem(t.Context(), id)
	requireNoError(t, err)
	recheck := func() (api.GHRecheck, int) {
		t.Helper()
		v.clock.Advance(11 * time.Second)
		var out api.GHRecheck
		st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": id}, &out)
		return out, st
	}

	// Not a GitHub item, not an ID: refused. No session, another origin: refused before anything.
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": vSet}, nil); st != 400 {
		t.Fatalf("recheck of an env set: %d", st)
	}
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": "nope"}, nil); st != 400 {
		t.Fatalf("recheck of a bad ID: %d", st)
	}
	if st := v.recheckAs(false, testBase, id); st != 401 && st != 403 {
		t.Fatalf("recheck without a session: %d", st)
	}
	if st := v.recheckAs(true, "https://evil.example", id); st != 403 {
		t.Fatalf("recheck from another origin: %d", st)
	}
	// The bucket is closed: the broker cannot use the token, and says so; that does not use up
	// the spacing.
	v.lock()
	up.mu.Lock()
	calls := len(up.calls)
	up.mu.Unlock()
	if st := v.web("POST", "/api/ui/github/recheck", map[string]any{"set_id": id}, nil); st != 423 {
		t.Fatalf("recheck with the bucket closed: %d", st)
	}
	up.mu.Lock()
	asked := len(up.calls) != calls
	up.mu.Unlock()
	if asked {
		t.Fatal("GitHub was asked while the bucket was closed")
	}
	// A grant opens it; then the check needs no tap, and right after the 423 it is not refused as too early.
	req, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 600)
	mustStatus(t, "request", st, 200)
	mustStatus(t, "approve", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 600}), 200)
	v.clock.Advance(time.Second) // a second after the refused attempt: the 423 did not count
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
	// Nothing signed moved: the revision, the records and the bounds; the grant lives on.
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

	// What GitHub answers, over HTTP: only a 401 says the token is bad.
	checked := after.Checked
	for _, c := range []struct{ mode, status, words string }{
		{"401", "refused", "GitHub refuses the main token (HTTP 401)"},
		{"403-rate", "rate_limited", "GitHub is rate limiting the main token (HTTP 403)"},
		{"403", "github_error", "GitHub answered HTTP 403 about the main token, which says nothing about the token"},
		{"502", "github_error", "GitHub answered HTTP 502"},
		{"garbled", "github_error", "GitHub's answer about the main token could not be read"},
		{"close", "unreachable", "GitHub could not be reached to check the main token"},
		{"other", "other_user", "now answers as another GitHub user (ID 99, not 583231)"},
	} {
		fake.set(c.mode)
		out, st := recheck()
		mustStatus(t, "recheck "+c.mode, st, 200)
		if out.OK || out.MainStatus != c.status || len(out.Problems) != 1 || !strings.Contains(out.Problems[0], c.words) || len(out.Main.Scopes) != 0 {
			t.Fatalf("%s: %+v", c.mode, out)
		}
		g, _ := v.s.store.Q().GitHubItem(t.Context(), id)
		if g.Checked != checked {
			t.Fatalf("%s moved checked_at", c.mode)
		}
	}
	// Scopes changed on GitHub: reported, not applied.
	fake.set("drift")
	out, st = recheck()
	mustStatus(t, "recheck drift", st, 200)
	if !out.OK || strings.Join(out.Main.Scopes, ",") != "read:org,repo,workflow" || !strings.Contains(strings.Join(out.Problems, "\n"), "now has the workflow scope") {
		t.Fatalf("drift: %+v", out)
	}
	if g, _ := v.s.store.Q().GitHubItem(t.Context(), id); strings.Join(g.Main.Scopes, ",") != "read:org,repo" {
		t.Fatalf("drift was applied to the sealed record: %v", g.Main.Scopes)
	}
	fake.set("")

	// The records no longer describe the sealed tokens (a Replace between the read and the
	// open): 409, nothing recorded.
	_, err = v.s.store.DB().Exec(`UPDATE github_items SET main=json_set(main,'$.digest','ffffffffffffffff') WHERE set_id=?`, id)
	requireNoError(t, err)
	if _, st := recheck(); st != 409 {
		t.Fatalf("recheck with changed records: %d", st)
	}
	_, err = v.s.store.DB().Exec(`UPDATE github_items SET main=json_set(main,'$.digest',?) WHERE set_id=?`, before.Main.Digest, id)
	requireNoError(t, err)

	// In the bin: not found.
	_, err = v.s.store.DB().Exec(`UPDATE credential_sets SET archived=1 WHERE id=?`, id)
	requireNoError(t, err)
	if _, st := recheck(); st != 404 {
		t.Fatalf("recheck of a binned item: %d", st)
	}

	// The token never appears in an answer, a log or the audit table.
	var n int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE instr(detail,?)>0 OR instr(object,?)>0`, ghMainToken, ghMainToken).Scan(&n))
	if n != 0 || strings.Contains(v.seen.String(), ghMainToken) || strings.Contains(v.logs.String(), ghMainToken) {
		t.Fatal("the token appeared in an answer, a log or the audit table")
	}
}

func TestGitHubRecheckResult(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	g := store.GHItem{UserID: 7, Main: api.GHTokenRecord{Digest: "aaaaaaaaaaaaaaaa", Scopes: []string{"read:org", "repo"}}, Workflow: api.GHTokenRecord{Digest: "bbbbbbbbbbbbbbbb", ExpiresAt: "2027-01-01T00:00:00Z", Scopes: []string{"read:org", "repo", "workflow"}}}
	ok := func(id int64, scopes ...string) ghWho {
		return ghWho{Outcome: ghWhoOK, Status: 200, ID: id, Rec: api.GHTokenRecord{Scopes: scopes}}
	}
	answers := map[string]ghWho{
		"main-drift":  ok(7, "read:org", "repo", "workflow"),
		"wf-refused":  {Outcome: ghWhoRefused, Status: 401},
		"main-ok":     ok(7, "read:org", "repo"),
		"wf-other":    ok(8, "workflow"),
		"main-away":   {Outcome: ghWhoUnreachable},
		"wf-moved-to": ok(7, "read:org", "repo", "workflow"),
	}
	who := func(tok string) ghWho { return answers[tok] }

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
	// Far off, without expiry, no token, or expired for days: nothing.
	g = store.GHItem{Main: rec("1111111111111111", now.Add(11*24*time.Hour)), Workflow: api.GHTokenRecord{Scopes: []string{}}}
	if n := ghExpiryNotices("p", g, now); len(n) != 0 {
		t.Fatalf("not due: %v", n)
	}
	g.Main.ExpiresAt = ""
	if n := ghExpiryNotices("p", g, now); len(n) != 0 {
		t.Fatalf("no expiry: %v", n)
	}
	g.Main = rec("1111111111111111", now.Add(-(ghExpiryNagDays*24+1)*time.Hour))
	if n := ghExpiryNotices("p", g, now); len(n) != 0 {
		t.Fatalf("expired for days, still nagging: %v", n)
	}
	g.Main = rec("1111111111111111", now.Add(23*time.Hour))
	if !strings.Contains(ghExpiryNotices("p", g, now)["1111111111111111"], "expires in 1 day ") {
		t.Fatal("one day")
	}
}

// The sweeper's side: the hour, the hourly gate, once a local day per token also across a
// restart, binned items, a broker that does not serve, the text and the link.
func TestGitHubExpirySweep(t *testing.T) {
	v := newVault(t)
	up := &ghUpstream{}
	srv := httptest.NewServer(up)
	defer srv.Close()
	v.s.gh.base = srv.URL
	const id = "abababababababababababababababab"
	v.ghCreate(id, "gh", ghMainToken, "")
	setClock := func(at time.Time) {
		v.clock.mu.Lock()
		v.clock.t = at
		v.clock.mu.Unlock()
	}
	day1 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	_, err := v.s.store.DB().Exec(`UPDATE github_items SET main=json_set(main,'$.expires_at',?) WHERE set_id=?`, day1.Add(4*24*time.Hour).UTC().Format(time.RFC3339), id)
	requireNoError(t, err)
	var sent []string
	v.s.notify.Dispatch = func(title, text, link string) { sent = append(sent, title+"|"+text+"|"+link) }
	sweep := func(at time.Time) int {
		t.Helper()
		setClock(at)
		before := len(sent)
		v.s.ghExpirySweep(t.Context())
		return len(sent) - before
	}

	// Before the notice hour: nothing, and the hourly gate is not used up.
	if n := sweep(day1.Add(-5 * time.Hour)); n != 0 {
		t.Fatalf("a notice at 07:00: %d", n)
	}
	if n := sweep(day1); n != 1 {
		t.Fatalf("notices at noon: %d", n)
	}
	got := sent[len(sent)-1]
	if !strings.HasPrefix(got, "aqmas: GitHub token|aqmas: the GitHub main token of client-a/paas/gh expires in 4 days (") || !strings.HasSuffix(got, "/#/vault/"+id) {
		t.Fatalf("notice: %q", got)
	}
	// The hourly gate, then once a day.
	if n := sweep(day1.Add(10 * time.Minute)); n != 0 {
		t.Fatalf("within the hour: %d", n)
	}
	if n := sweep(day1.Add(2 * time.Hour)); n != 0 {
		t.Fatalf("twice the same day: %d", n)
	}
	// A restart forgets the gate, not the day.
	v.s.gh.mu.Lock()
	v.s.gh.expiryAt = time.Time{}
	v.s.gh.mu.Unlock()
	if n := sweep(day1.Add(3 * time.Hour)); n != 0 {
		t.Fatalf("again after a restart: %d", n)
	}
	if n := sweep(day1.Add(24 * time.Hour)); n != 1 {
		t.Fatalf("the next day: %d", n)
	}
	// A broker that does not serve sends nothing.
	v.s.seal.mode = modeSetup
	n := sweep(day1.Add(48 * time.Hour))
	v.s.seal.mode = modeBuckets
	if n != 0 {
		t.Fatalf("a broker that does not serve: %d", n)
	}
	// In the bin: nothing.
	_, err = v.s.store.DB().Exec(`UPDATE credential_sets SET archived=1 WHERE id=?`, id)
	requireNoError(t, err)
	if n := sweep(day1.Add(72 * time.Hour)); n != 0 {
		t.Fatalf("a binned item: %d", n)
	}
}

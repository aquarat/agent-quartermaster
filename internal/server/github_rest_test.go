//go:build linux

package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// ghWire is a stand-in for GitHub that keeps each call under /repos/acme/web/ as it arrived
// on the wire: the request target byte for byte. Calls it does not know go to a ghUpstream.
type ghWire struct {
	ghUpstream
	wmu     sync.Mutex
	targets []string    // "METHOD request-target"
	last    http.Header // the headers of the last call, whatever its path
}

func (u *ghWire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.wmu.Lock()
	u.last = r.Header.Clone()
	u.wmu.Unlock()
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api.github.com/repos/acme/web/")
	if !ok {
		u.ghUpstream.ServeHTTP(w, r)
		return
	}
	u.wmu.Lock()
	u.targets = append(u.targets, r.Method+" "+r.RequestURI)
	u.wmu.Unlock()
	if r.Header.Get("Authorization") != "token "+ghMainToken {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	io.Copy(io.Discard, r.Body)
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodDelete && strings.HasPrefix(rest, "git/refs/") {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Write([]byte(`{"ok":true}`))
}

func (u *ghWire) seen() []string {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	return slices.Clone(u.targets)
}

func (u *ghWire) lastHeader() http.Header {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	return u.last.Clone()
}

// ghWireGrant creates a GitHub item answered by up and returns a write grant on acme/web.
func ghWireGrant(t *testing.T, v *vaultEnv, up http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(up)
	t.Cleanup(srv.Close)
	v.s.gh.base = srv.URL
	v.ghCreate("dddddddddddddddddddddddddddddddd", "gh", ghMainToken, "")
	req, st := v.ghAsk(v.agent, "client-a/paas/gh", []string{"acme/web"}, "write", nil, 900)
	mustStatus(t, "request", st, 200)
	mustStatus(t, "approve", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "write", "ttl_seconds": 900}), 200)
	var got api.GHRequest
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/github/requests/"+req.ID, nil, &got), 200)
	return got.Grant.ID
}

// TestGitHubEncodedSlash: a path with %2F in a ref, branch or file path is decided as the path
// it names and reaches GitHub byte for byte as the caller wrote it (decision 261223-143507-01).
func TestGitHubEncodedSlash(t *testing.T) {
	v := newVault(t)
	up := &ghWire{}
	grant := ghWireGrant(t, v, up)

	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"DELETE", "/repos/acme/web/git/refs/heads%2Ffeature", 204},
		{"DELETE", "/repos/acme/web/git/refs/tags%2Fv1.0.0", 204},
		{"GET", "/repos/acme/web/git/ref/tags%2Fv1.0.0", 200},
		{"GET", "/repos/acme/web/contents/.github%2Fworkflows%2Fci.yml?ref=feat%2Fx", 200},
		{"GET", "/repos/acme/web/contents/.github%2fworkflows/ci.yml", 200},
		{"GET", "/repos/acme/web/branches/feat%2Fx", 200},
		{"GET", "/repos/acme/web/rules/branches/feat%2Fx", 200},
		{"GET", "/repos/acme/web/compare/main...acme%3Afeat%2Fx", 200},
		{"PUT", "/repos/acme/web/contents/docs%2Fa%20b.md", 200},
	} {
		before := len(up.seen())
		resp, body := v.ghCall(v.agent, grant, c.method, "api.github.com", c.path, "")
		if resp.StatusCode != c.status || resp.Header.Get(api.HeaderGHUsed) != grant {
			t.Fatalf("%s %s: %d %s (%s)", c.method, c.path, resp.StatusCode, body, resp.Header.Get(api.HeaderGHError))
		}
		got := up.seen()
		if want := c.method + " /api.github.com" + c.path; len(got) != before+1 || got[before] != want {
			t.Fatalf("GitHub got %q, want %q", got[before:], want)
		}
	}
	if !v.audited("github_write", "/repos/{o}/{r}/git/…") || !v.audited("github_write", "acme/web") {
		t.Fatal("deleting a branch was not audited")
	}

	// Decided as the path it names: the capability, the other repository, and nothing forwarded.
	before := len(up.seen())
	for _, c := range []struct {
		method, path, needs string
	}{
		{"PUT", "/repos/acme/web/contents/.github%2Fworkflows%2Fci.yml", "--cap workflows"},
		{"DELETE", "/repos/acme/web/contents/.github%2Fworkflows%2Fci.yml", "--cap workflows"},
		{"PUT", "/repos/acme/web/branches/release%2F1.0/protection", "--cap admin"},
		{"DELETE", "/repos/acme/web/branches/release/1.0/protection", "--cap admin"},
		{"GET", "/repos/acme/web/compare/main...evil%3Aother%3Afeat%2Fx", "--repo evil/other"},
		{"DELETE", "/repos/acme/docs/git/refs/heads%2Fmain", "--repo acme/docs"},
	} {
		resp, body := v.ghCall(v.agent, grant, c.method, "api.github.com", c.path, "")
		if resp.StatusCode != 403 || resp.Header.Get(api.HeaderGHError) != "no_grant" || !strings.Contains(resp.Header.Get(api.HeaderGHNeeds), c.needs) {
			t.Fatalf("%s %s: %d %s, needs %q", c.method, c.path, resp.StatusCode, body, resp.Header.Get(api.HeaderGHNeeds))
		}
	}
	for _, p := range []string{
		"/repos/acme/web/contents/a%2F..%2Fb",
		"/repos/acme/web/contents/..%2F..%2F..%2Facme%2Fdocs%2Fcontents%2Fx",
		"/repos/acme/web/git/refs/heads%252Ffeature",
		"/repos/acme/web/contents/a%2F%2Fb",
		"/repos/acme/web/contents/a%5Cb",
		"/repos/acme%2Fweb/git/refs/heads",
		"/repos/acme/web/environments/prod%2Feu/secrets/X",
		"/repos/acme/web/issues/1%2Fcomments",
	} {
		resp, body := v.ghCall(v.agent, grant, "GET", "api.github.com", p, "")
		if resp.StatusCode != 400 || resp.Header.Get(api.HeaderGHError) != "bad_path" {
			t.Fatalf("GET %s: %d %s", p, resp.StatusCode, body)
		}
	}
	if got := up.seen(); len(got) != before {
		t.Fatalf("refused calls reached GitHub: %q", got[before:])
	}
	// A target with a byte Go's URL type would escape: Go rebuilds the escaped path from the
	// decoded one, so the broker must not judge or forward it ("%2F" would have become "/").
	for _, p := range []string{
		`/repos/acme/web/labels/kind%2Fbug"`,
		`/repos/acme%2Fweb/contents/a|b`,
		`/repos/acme/web%2Fissues%2F1%2Fcomments/x<`,
		`/repos/acme/web/issues/%31"`,
		`/repos/acme/web/issues/1/labels/kind%2Fbug|`,
		"/repos/acme/web/contents/a%2Fb\xc3\xa9",
	} {
		req, _ := http.NewRequest("GET", v.env.agent.URL, nil)
		req.URL.Opaque = "/gh/api.github.com" + p // sent as written
		req.Header.Set(api.HeaderGHGrant, grant)
		resp, err := v.agent.Do(req)
		requireNoError(t, err)
		resp.Body.Close()
		if resp.StatusCode != 400 || resp.Header.Get(api.HeaderGHError) != "bad_path" {
			t.Fatalf("GET %s: %d", p, resp.StatusCode)
		}
	}
	if got := up.seen(); len(got) != before {
		t.Fatalf("a rewritten path reached GitHub: %q", got[before:])
	}
	// The other hosts take none.
	if resp, _ := v.ghCall(v.agent, grant, "GET", "github.com", "/acme/web.git/info%2Frefs?service=git-upload-pack", ""); resp.StatusCode != 400 {
		t.Fatalf("an encoded slash on github.com: %d", resp.StatusCode)
	}
	if resp, _ := v.ghCall(v.agent, grant, "POST", "uploads.github.com", "/repos/acme/web/releases/7%2Fassets", ""); resp.StatusCode != 400 {
		t.Fatalf("an encoded slash on uploads.github.com: %d", resp.StatusCode)
	}
}

// TestGitHubWritesNamingOthers: a write whose body names an issue or repositories that the
// path does not is refused before GitHub under a write grant on the path's repository; a result
// read by another repository's name needs that repository.
func TestGitHubWritesNamingOthers(t *testing.T) {
	v := newVault(t)
	up := &ghWire{}
	grant := ghWireGrant(t, v, up)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/repos/acme/web/issues/1/dependencies/blocked_by", `{"issue_id":9}`},
		{"DELETE", "/repos/acme/web/issues/1/dependencies/blocked_by/9", ""},
		{"POST", "/repos/acme/web/code-scanning/codeql/variant-analyses", `{"language":"go","repositories":["acme/docs"]}`},
	} {
		resp, body := v.ghCall(v.agent, grant, c.method, "api.github.com", c.path, c.body)
		if resp.StatusCode != 403 || resp.Header.Get(api.HeaderGHError) != "refused" {
			t.Fatalf("%s %s: %d %s (%s)", c.method, c.path, resp.StatusCode, body, resp.Header.Get(api.HeaderGHError))
		}
	}
	resp, body := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web/code-scanning/codeql/variant-analyses/1/repos/acme/docs", "")
	if resp.StatusCode != 403 || resp.Header.Get(api.HeaderGHError) != "no_grant" || !strings.Contains(resp.Header.Get(api.HeaderGHNeeds), "--repo acme/docs") {
		t.Fatalf("a result of another repository: %d %s, needs %q", resp.StatusCode, body, resp.Header.Get(api.HeaderGHNeeds))
	}
	if got := up.seen(); len(got) != 0 {
		t.Fatalf("refused calls reached GitHub: %q", got)
	}
	// Reading the issue's dependencies stays a read of the repository.
	if resp, body := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web/issues/1/dependencies/blocked_by", ""); resp.StatusCode != 200 {
		t.Fatalf("reading dependencies: %d %s", resp.StatusCode, body)
	}
}

// TestGitHubUnlistedWrite: under a repository a write on a route or method the catalogue does
// not list is refused before GitHub and recorded as a refusal; a listed one is forwarded and
// audited; an unknown read stays a read (decision 261224-202332-01).
func TestGitHubUnlistedWrite(t *testing.T) {
	v := newVault(t)
	up := &ghWire{}
	grant := ghWireGrant(t, v, up)
	for _, c := range []struct{ method, path string }{
		{"POST", "/repos/acme/web/frobnicate"},
		{"POST", "/repos/acme/web/security-advisories/GHSA-aaaa-bbbb-cccc/forks"},
		{"PATCH", "/repos/acme/web/contents/.github/workflows/ci.yml"},
		{"PUT", "/repos/acme/web/codespaces"},
		{"POST", "/repos/acme/web/issues/1/frobnicate"},
	} {
		resp, body := v.ghCall(v.agent, grant, c.method, "api.github.com", c.path, `{}`)
		if resp.StatusCode != 403 || resp.Header.Get(api.HeaderGHError) != "refused" {
			t.Fatalf("%s %s: %d %s (%s)", c.method, c.path, resp.StatusCode, body, resp.Header.Get(api.HeaderGHError))
		}
	}
	if got := up.seen(); len(got) != 0 {
		t.Fatalf("refused writes reached GitHub: %q", got)
	}
	if !v.audited("github_call_refused", "not one the catalogue lists") {
		t.Fatal("the refusal of an unlisted write was not audited")
	}
	if resp, body := v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/issues/1/comments", `{"body":"b"}`); resp.StatusCode != 200 {
		t.Fatalf("a listed write: %d %s", resp.StatusCode, body)
	}
	if resp, body := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web/frobnicate", ""); resp.StatusCode != 200 {
		t.Fatalf("an unknown read: %d %s", resp.StatusCode, body)
	}
	if got := up.seen(); len(got) != 2 || got[0] != "POST /api.github.com/repos/acme/web/issues/1/comments" {
		t.Fatalf("GitHub got %q", got)
	}
	if !v.audited("github_write", "POST api.github.com/repos/{o}/{r}/issues/…") {
		t.Fatal("the listed write was not audited")
	}
}

// TestGitHubForwardedHeaders: GitHub gets the listed request headers and no other, Time-Zone
// and GraphQL-Features only with values the list allows (decision 261223-144245-01).
func TestGitHubForwardedHeaders(t *testing.T) {
	v := newVault(t)
	up := &ghWire{}
	grant := ghWireGrant(t, v, up)
	const query = `{"query":"query { rateLimit { remaining } }"}`
	// call makes one call with the given headers and returns its status and what GitHub got.
	call := func(method, host, path, body string, kv ...string) (int, http.Header) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, v.env.agent.URL+"/gh/"+host+path, rd)
		req.Header.Set(api.HeaderGHGrant, grant)
		for i := 0; i+1 < len(kv); i += 2 {
			req.Header.Add(kv[i], kv[i+1])
		}
		resp, err := v.agent.Do(req)
		requireNoError(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		v.seen.Write(b)
		return resp.StatusCode, up.lastHeader()
	}

	// What gh sends with a GraphQL call, and what a caller might add.
	st, got := call("POST", "api.github.com", "/graphql", query,
		"Accept", "application/vnd.github.merge-info-preview+json, application/vnd.github.nebula-preview",
		"Content-Type", "application/json; charset=utf-8",
		"User-Agent", "GitHub CLI 2.103.3",
		"X-GitHub-Api-Version", "2022-11-28",
		"Time-Zone", "Europe/Amsterdam",
		"GraphQL-Features", "merge_queue",
		"X-GH-Cache-TTL", "30s",
		"Authorization", "token must-be-dropped",
		"Cookie", "user_session=x",
		"X-GitHub-OTP", "123456",
		"X-GitHub-Next-Global-ID", "1",
		"X-Forwarded-Host", "evil.example",
		"X-Forwarded-For", "192.0.2.1",
		"Forwarded", "host=evil.example",
		"X-Custom", "1",
		"If-None-Match", `"etag"`)
	if st != 200 {
		t.Fatalf("a GraphQL call with gh's headers: %d", st)
	}
	for name, want := range map[string]string{
		"Graphql-Features":     "merge_queue",
		"Time-Zone":            "Europe/Amsterdam",
		"X-Github-Api-Version": "2022-11-28",
		"User-Agent":           "GitHub CLI 2.103.3",
		"Accept":               "application/vnd.github.merge-info-preview+json, application/vnd.github.nebula-preview",
		"Content-Type":         "application/json",
		"If-None-Match":        `"etag"`,
		"Authorization":        "token " + ghMainToken,
	} {
		if v := got.Values(name); len(v) != 1 || v[0] != want {
			t.Errorf("GitHub got %s: %q, want %q", name, v, want)
		}
	}
	allowed := []string{"Accept", "Accept-Encoding", "Authorization", "Content-Length", "Content-Type", "Graphql-Features", "If-None-Match", "Time-Zone", "User-Agent", "X-Github-Api-Version"}
	for name := range got {
		if !slices.Contains(allowed, name) {
			t.Errorf("GitHub got the header %s: %q", name, got.Values(name))
		}
	}

	// GraphQL-Features: listed names only, on the GraphQL route only.
	for _, c := range []struct {
		values []string
		want   string
	}{
		{[]string{"merge_queue, issues_copilot_assignment_api_support"}, "merge_queue"},
		{[]string{"sub_issues", "merge_queue"}, "merge_queue"},
		{[]string{"issues_copilot_assignment_api_support"}, ""},
		{[]string{"Merge_Queue"}, ""},
		{[]string{"merge_queue;all"}, ""},
	} {
		kv := []string{"Content-Type", "application/json"}
		for _, v := range c.values {
			kv = append(kv, "GraphQL-Features", v)
		}
		st, got := call("POST", "api.github.com", "/graphql", query, kv...)
		if st != 200 || strings.Join(got.Values("Graphql-Features"), "|") != c.want {
			t.Errorf("GraphQL-Features %q: %d, GitHub got %q, want %q", c.values, st, got.Values("Graphql-Features"), c.want)
		}
	}
	st, got = call("GET", "api.github.com", "/repos/acme/web/issues", "", "GraphQL-Features", "merge_queue", "Time-Zone", "Etc/UTC")
	if st != 200 || len(got.Values("Graphql-Features")) != 0 || got.Get("Time-Zone") != "Etc/UTC" {
		t.Errorf("a REST call: %d, GitHub got GraphQL-Features %q and Time-Zone %q", st, got.Values("Graphql-Features"), got.Values("Time-Zone"))
	}

	// Time-Zone: one zone name, on the API host only.
	for _, values := range [][]string{{"Europe/Amsterdam, UTC"}, {"UTC", "Europe/Amsterdam"}, {"../../etc"}, {"+01:00"}, {"Europe/Amster dam"}} {
		var kv []string
		for _, v := range values {
			kv = append(kv, "Time-Zone", v)
		}
		if st, got := call("GET", "api.github.com", "/repos/acme/web/issues", "", kv...); st != 200 || len(got.Values("Time-Zone")) != 0 {
			t.Errorf("Time-Zone %q: %d, GitHub got %q", values, st, got.Values("Time-Zone"))
		}
	}
	// (The stand-in knows no release: its 404 passed on shows the call was forwarded.)
	if st, got := call("POST", "uploads.github.com", "/repos/acme/web/releases/1/assets?name=a.zip", "zip", "Content-Type", "application/zip", "Time-Zone", "Etc/UTC", "GraphQL-Features", "merge_queue"); st != 404 || len(got.Values("Time-Zone")) != 0 || len(got.Values("Graphql-Features")) != 0 || got.Get("Content-Type") != "application/zip" {
		t.Errorf("an upload: %d, GitHub got %v", st, got)
	}

	// A method override is refused, not dropped.
	before := len(up.seen())
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		if st, _ := call("POST", "api.github.com", "/repos/acme/web/issues", `{"title":"interop issue"}`, "Content-Type", "application/json", h, "DELETE"); st != 400 {
			t.Errorf("%s: %d", h, st)
		}
	}
	if got := up.seen(); len(got) != before {
		t.Errorf("a call with a method override reached GitHub: %q", got[before:])
	}
}

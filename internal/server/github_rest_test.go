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
	targets []string // "METHOD request-target"
}

func (u *ghWire) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

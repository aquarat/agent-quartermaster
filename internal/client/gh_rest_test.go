package client

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"testing"
)

// ghThrough runs calls as a command under `aqmas gh` would make them, against a broker that
// answers every forwarded call 200, and returns what the broker's /gh/ route saw.
func ghThrough(t *testing.T, e *testEnv, f *fakeServer, calls func(c *http.Client)) []ghSeen {
	t.Helper()
	e.Environ = func() []string { return []string{"PATH=" + os.Getenv("PATH"), "HOME=/home/alice"} }
	f.gh.upstream = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	o := GHOptions{Repos: []string{"acme/web"}, Access: "write", Why: "test the proxy", Command: []string{"true"},
		Run: func(exe string, argv, env []string) (int, error) {
			calls(ghClient(t, env))
			return 0, nil
		}}
	if code, err := e.GitHub(context.Background(), o); err != nil || code != 0 {
		t.Fatalf("gh: %d %v\n%s", code, err, e.stderr)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.gh.calls)
}

// TestGitHubProxyEncodedPath: the local proxy passes the escaped path and query on byte for
// byte, so the broker decides on what the tool wrote (docs/GITHUB.md §3.3 "Paths").
func TestGitHubProxyEncodedPath(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	targets := []string{
		"/repos/acme/web/git/refs/heads%2Ffeature",
		"/repos/acme/web/contents/.github%2fworkflows%2Fci.yml?ref=feat%2Fx",
		"/repos/acme/web/compare/main...acme%3Afeat%2Fx",
		"/repos/acme/web/contents/a%252Fb/c%20d",
	}
	seen := ghThrough(t, e, f, func(c *http.Client) {
		for _, target := range targets {
			req, err := http.NewRequest("DELETE", "https://api.github.com"+target, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s: %v\n%s", target, err, e.stderr)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Errorf("%s: %d", target, resp.StatusCode)
			}
		}
	})
	if len(seen) != len(targets) {
		t.Fatalf("forwarded calls: %+v", seen)
	}
	for i, target := range targets {
		if seen[i].method != "DELETE" || seen[i].uri != "/gh/api.github.com"+target {
			t.Errorf("forwarded %s %q, want %q", seen[i].method, seen[i].uri, "/gh/api.github.com"+target)
		}
	}
}

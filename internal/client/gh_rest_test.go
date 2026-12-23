package client

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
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

// TestGitHubProxyHeaders: the local proxy passes on the listed request headers, Time-Zone and
// GraphQL-Features with allowed values only, says on stderr (once) which header a caller set
// was dropped, and refuses a method override (docs/GITHUB.md §3.1).
func TestGitHubProxyHeaders(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	do := func(c *http.Client, method, url string, kv ...string) int {
		t.Helper()
		var body io.Reader
		if method == "POST" {
			body = strings.NewReader(`{"query":"query { viewer { login } }"}`)
		}
		req, err := http.NewRequest(method, url, body)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i+1 < len(kv); i += 2 {
			req.Header.Add(kv[i], kv[i+1])
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", method, url, err, e.stderr)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	seen := ghThrough(t, e, f, func(c *http.Client) {
		// 0: what gh sends with a GraphQL call.
		do(c, "POST", "https://api.github.com/graphql",
			"Accept", "application/vnd.github.merge-info-preview+json", "Content-Type", "application/json; charset=utf-8",
			"User-Agent", "GitHub CLI 2.103.3", "X-GitHub-Api-Version", "2022-11-28", "Time-Zone", "Europe/Amsterdam",
			"GraphQL-Features", "merge_queue", "X-GH-Cache-TTL", "30s", "Authorization", "token placeholder", "Cookie", "a=b")
		// 1 and 2: headers a caller added (gh api -H), twice.
		for range 2 {
			do(c, "POST", "https://api.github.com/graphql", "GraphQL-Features", "merge_queue, sub_issues", "X-Custom", "1",
				"X-GitHub-Next-Global-ID", "1", "Time-Zone", "Europe/Amsterdam, UTC", "Sec-Fetch-Mode", "cors", "Accept-Language", "en")
		}
		// 3: a REST call and 4: git, with gh's two headers.
		do(c, "GET", "https://api.github.com/repos/acme/web", "GraphQL-Features", "merge_queue", "Time-Zone", "Etc/UTC", "If-None-Match", `"e"`)
		do(c, "GET", "https://github.com/acme/web.git/info/refs?service=git-upload-pack", "Git-Protocol", "version=2", "Pragma", "no-cache", "Time-Zone", "Etc/UTC")
		// A method override never leaves the host.
		for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
			if st := do(c, "POST", "https://api.github.com/repos/acme/web/issues", h, "DELETE"); st != 400 {
				t.Errorf("%s: %d", h, st)
			}
		}
	})
	if len(seen) != 5 {
		t.Fatalf("forwarded calls: %+v", seen)
	}
	want := []map[string]string{
		{"Accept": "application/vnd.github.merge-info-preview+json", "Content-Type": "application/json; charset=utf-8", "User-Agent": "GitHub CLI 2.103.3",
			"X-Github-Api-Version": "2022-11-28", "Time-Zone": "Europe/Amsterdam", "Graphql-Features": "merge_queue"},
		{"Graphql-Features": "merge_queue"},
		{"Graphql-Features": "merge_queue"},
		{"Time-Zone": "Etc/UTC", "If-None-Match": `"e"`},
		{"Git-Protocol": "version=2"},
	}
	// What the Go client and the proxy add themselves.
	own := []string{"Accept-Encoding", "Content-Length", "User-Agent", api.HeaderGHGrant}
	for i, w := range want {
		got := seen[i].header
		for name, value := range w {
			if v := got.Values(name); len(v) != 1 || v[0] != value {
				t.Errorf("call %d: aqmasd got %s: %q, want %q", i, name, v, value)
			}
		}
		for name := range got {
			if _, ok := w[name]; !ok && !slices.Contains(own, name) {
				t.Errorf("call %d: aqmasd got the header %s: %q", i, name, got.Values(name))
			}
		}
	}
	stderr := e.stderr.String()
	for _, line := range []string{
		"gh: the request header X-Custom is not sent to GitHub; aqmas passes on only Accept, ",
		"gh: the request header X-Github-Next-Global-Id is not sent to GitHub",
		"gh: GraphQL-Features: sub_issues not sent to GitHub; aqmas passes on only merge_queue",
		"gh: the request header Time-Zone was not sent to GitHub: its value is not one zone name",
	} {
		if n := strings.Count(stderr, line); n != 1 {
			t.Errorf("stderr has %q %d times, want once:\n%s", line, n, stderr)
		}
	}
	for _, quiet := range []string{"Authorization", "Cookie", "Cache-Ttl", "Pragma", "Sec-Fetch", "Accept-Language", "Proxy-", "Method-Override", "Content-Length"} {
		if strings.Contains(stderr, quiet) {
			t.Errorf("stderr mentions %s:\n%s", quiet, stderr)
		}
	}
}

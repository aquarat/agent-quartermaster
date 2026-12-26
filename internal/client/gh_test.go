package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// fakeGH is the broker's side of the GitHub proxy: the item, requests, grants and the
// /gh/ route, which hands each forwarded call to upstream.
type fakeGH struct {
	binding  api.GHBinding
	reqs     map[string]*api.GHRequest
	order    []string
	posts    []api.GHRequestIn
	decision string // "" approves as asked; "narrow" keeps the first repository; "denied"
	ended    []string
	calls    []ghSeen
	upstream http.Handler
}

type ghSeen struct {
	method, uri, grant string
	header             http.Header
}

const testGHItem = "acme/github/owner"

func (f *fakeServer) setupGH(mux *http.ServeMux) {
	f.gh = fakeGH{reqs: map[string]*api.GHRequest{}, binding: api.GHBinding{Path: testGHItem, Title: "GitHub (owner)", Org: "o", Service: "s", Set: "set-gh",
		PolicyRevision: 1, ServiceRevision: 1, AdmissionGeneration: 1, Enrollment: "e1", Class: "agent", DefaultSeconds: 3600, SoftCapSeconds: 86400,
		Login: "octo-owner", UserID: 583231, Bounds: ghaccess.DefaultBounds(false)}}
	mux.HandleFunc("GET /v2/github/item", func(w http.ResponseWriter, r *http.Request) {
		host, ok := f.host(w, r)
		if !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if p := r.URL.Query().Get("path"); p != "" && p != f.gh.binding.Path {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		b := f.gh.binding
		b.Host = host
		writeJSON(w, 200, b)
	})
	mux.HandleFunc("POST /v2/github/requests", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		var in api.GHRequestIn
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiErr(w, 400, "bad_request", "body")
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.gh.posts = append(f.gh.posts, in)
		if in.Binding.Path != f.gh.binding.Path {
			apiErr(w, 409, "conflict", "revision changed")
			return
		}
		if slices.Contains(in.Repositories, "acme/secret") {
			apiErr(w, 403, api.ErrForbidden, "acme/secret is not among the repositories this item allows")
			return
		}
		id := fmt.Sprintf("GHREQ%04d", len(f.gh.reqs)+1)
		v := &api.GHRequest{ID: id, Ref: RefCode(id), Status: api.StatusPending, ApproveURL: "https://approvals.example.com/#r=" + id, CreatedAt: time.Now().UnixMilli(),
			ExpiresAt: time.Now().Add(10 * time.Minute).UnixMilli(), Path: in.Binding.Path, Login: f.gh.binding.Login,
			Repositories: in.Repositories, Level: in.Level, Caps: in.Caps, TTLSeconds: in.TTLSeconds}
		f.gh.reqs[id] = v
		f.gh.order = append(f.gh.order, id)
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /v2/github/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		v := f.gh.reqs[r.PathValue("id")]
		if v == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		if v.Status == api.StatusPending {
			switch f.gh.decision {
			case "denied":
				v.Status = api.StatusDenied
			default:
				repos := v.Repositories
				if f.gh.decision == "narrow" && len(repos) > 1 {
					repos = repos[:1]
				}
				v.Status = api.StatusApproved
				v.Grant = &api.GHGrant{ID: "G" + v.ID, Until: time.Now().Add(time.Hour).UnixMilli(), Repositories: repos, Level: v.Level, Caps: v.Caps}
			}
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /v2/github/requests/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if v := f.gh.reqs[r.PathValue("id")]; v != nil && v.Status == api.StatusPending {
			v.Status = api.StatusCancelled
		}
		writeJSON(w, 200, api.OK{OK: true})
	})
	mux.HandleFunc("GET /v2/github/grants", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		out := api.GHGrantList{Grants: []api.GHRequest{}}
		for _, id := range f.gh.order {
			if v := f.gh.reqs[id]; v.Status == api.StatusApproved && v.Path == r.URL.Query().Get("path") {
				out.Grants = append(out.Grants, *v)
			}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /v2/github/grants/{id}/end", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		v := f.gh.reqs[strings.TrimPrefix(r.PathValue("id"), "G")]
		if v == nil || v.Status != api.StatusApproved {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		v.Status = api.StatusRevoked
		f.gh.ended = append(f.gh.ended, r.PathValue("id"))
		writeJSON(w, 200, api.OK{OK: true})
	})
	mux.HandleFunc("/gh/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		f.gh.calls = append(f.gh.calls, ghSeen{method: r.Method, uri: r.RequestURI, grant: r.Header.Get(api.HeaderGHGrant), header: r.Header.Clone()})
		up := f.gh.upstream
		f.mu.Unlock()
		if up == nil {
			http.NotFound(w, r)
			return
		}
		up.ServeHTTP(w, r)
	})
}

func TestParseGitHubRemote(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Acme/Web.git":          "acme/web",
		"https://github.com/acme/web":              "acme/web",
		"https://github.com/acme/web/":             "acme/web",
		"https://user@github.com/acme/web.git":     "acme/web",
		"git@github.com:acme/web.git":              "acme/web",
		"ssh://git@github.com/acme/web.git":        "acme/web",
		"ssh://git@github.com:22/acme/web":         "acme/web",
		"https://gitlab.com/acme/web.git":          "",
		"git@forge.example.com:acme/web.git":       "",
		"https://github.com/acme":                  "",
		"https://github.com/acme/web/tree/main":    "",
		"https://github.com.evil.example/acme/w":   "",
		"https://github.com/acme/..":               "",
		"ssh://git@github.com:2222/acme/web.git":   "",
		"https://github.com:443/acme/web.git":      "acme/web",
		"file:///home/alice/github.com/acme/web":   "",
		"  https://github.com/acme/web.git (fetch": "",
	} {
		if got := ParseGitHubRemote(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	out := "origin\tgit@github.com:Acme/Web.git (fetch)\norigin\tgit@github.com:Acme/Web.git (push)\nupstream\thttps://github.com/acme/lib (fetch)\nmirror\thttps://gitlab.com/x/y (fetch)\n"
	if got := parseRemotes(out); !slices.Equal(got, []string{"acme/lib", "acme/web"}) {
		t.Fatalf("parseRemotes: %v", got)
	}
}

func TestGHChildEnv(t *testing.T) {
	base := []string{"PATH=/usr/bin", "HOME=/home/alice", "GH_TOKEN=ghp_longlived", "GITHUB_TOKEN=x", "GH_ENTERPRISE_TOKEN=y", "HTTPS_PROXY=http://corp:3128",
		"NO_PROXY=localhost,.github.com,10.0.0.0/8,api.github.com:443,*.example.com,*", "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=user.name", "GIT_CONFIG_VALUE_0=A", "GIT_CONFIG_KEY_1=user.email", "GIT_CONFIG_VALUE_1=a@example.com", "SSL_CERT_FILE=/etc/mine.pem"}
	env := GHChildEnv(base, "http://aqmas:B@127.0.0.1:9", "/run/b.pem", "/run/ca.pem", "B")
	got := map[string][]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = append(got[k], v)
	}
	one := func(k, want string) {
		t.Helper()
		if v := got[k]; len(v) != 1 || v[0] != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	one("PATH", "/usr/bin")
	one("GH_TOKEN", "B")
	one("GITHUB_TOKEN", "B")
	one("GH_HOST", "github.com")
	one("HTTPS_PROXY", "http://aqmas:B@127.0.0.1:9")
	one("https_proxy", "http://aqmas:B@127.0.0.1:9")
	one("SSL_CERT_FILE", "/run/b.pem")
	one("CURL_CA_BUNDLE", "/run/b.pem")
	one("REQUESTS_CA_BUNDLE", "/run/b.pem")
	one("NODE_EXTRA_CA_CERTS", "/run/ca.pem")
	one("GIT_TERMINAL_PROMPT", "0")
	one("NO_PROXY", "localhost,10.0.0.0/8,*.example.com")
	one("no_proxy", "localhost,10.0.0.0/8,*.example.com")
	one("GIT_CONFIG_COUNT", "8")
	one("GIT_CONFIG_KEY_0", "user.name") // inherited entries keep their numbers
	one("GIT_CONFIG_KEY_2", "http.https://github.com/.proxy")
	one("GIT_CONFIG_VALUE_2", "http://aqmas:B@127.0.0.1:9")
	one("GIT_CONFIG_KEY_3", "http.https://github.com/.sslCAInfo")
	one("GIT_CONFIG_KEY_4", "credential.https://github.com.helper")
	one("GIT_CONFIG_VALUE_4", "")
	one("GIT_CONFIG_KEY_5", "credential.http://127.0.0.1:9.helper")
	one("GIT_CONFIG_VALUE_5", "")
	one("GIT_CONFIG_VALUE_6", "git@github.com:")
	one("GIT_CONFIG_VALUE_7", "ssh://git@github.com/")
	if _, ok := got["GH_ENTERPRISE_TOKEN"]; ok {
		t.Error("GH_ENTERPRISE_TOKEN inherited")
	}
	for _, e := range []string{"github.com", ".github.com", "*.github.com", "api.github.com", "uploads.github.com:443", "*", "GitHub.com"} {
		if !ghNoProxyCovers(e) {
			t.Errorf("NO_PROXY %q should be dropped", e)
		}
	}
	for _, e := range []string{"example.com", "hub.com", "10.0.0.1", "githubusercontent.com", ""} {
		if ghNoProxyCovers(e) {
			t.Errorf("NO_PROXY %q should be kept", e)
		}
	}
}

func TestPickGHGrant(t *testing.T) {
	now := time.Now()
	g := func(id string, until time.Duration, level string, repos, caps []string) api.GHRequest {
		return api.GHRequest{ID: "R" + id, Status: api.StatusApproved, Grant: &api.GHGrant{ID: "G" + id, Until: now.Add(until).UnixMilli(), Repositories: repos, Level: level, Caps: caps}}
	}
	list := []api.GHRequest{
		g("1", time.Second, "write", []string{"acme/web"}, nil), // about to end
		g("2", time.Hour, "read", []string{"acme/web"}, nil),
		g("3", time.Hour, "write", []string{"acme/lib", "acme/web"}, []string{"gists"}),
		{ID: "R4", Status: api.StatusPending},
	}
	ask := func(level string, repos, caps []string) ghaccess.Access {
		return ghaccess.Access{Repositories: repos, Level: level, Caps: ghaccess.SortedSet(caps)}
	}
	for _, c := range []struct {
		ask  ghaccess.Access
		want string
	}{
		{ask("read", []string{"acme/web"}, nil), "R2"},
		{ask("write", []string{"acme/web"}, nil), "R3"},
		{ask("write", []string{"acme/lib", "acme/web"}, []string{"gists"}), "R3"},
		{ask("write", []string{"acme/web"}, []string{"approve"}), ""},
		{ask("read", []string{"other/x"}, nil), ""},
	} {
		got := ""
		if r := pickGHGrant(list, c.ask, now); r != nil {
			got = r.ID
		}
		if got != c.want {
			t.Errorf("%+v: %q, want %q", c.ask, got, c.want)
		}
	}
}

// ghClient is an HTTP client configured from the child's environment, as gh or curl would be.
func ghClient(t *testing.T, env []string, extraRoots ...*x509.Certificate) *http.Client {
	t.Helper()
	proxy, err := url.Parse(envValue(env, "HTTPS_PROXY"))
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := os.ReadFile(envValue(env, "SSL_CERT_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("bundle holds no certificate")
	}
	for _, c := range extraRoots {
		pool.AddCert(c)
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func TestGitHubThroughProxy(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.Environ = func() []string {
		return []string{"PATH=" + os.Getenv("PATH"), "HOME=/home/alice", "GH_TOKEN=ghp_longlived", "NO_PROXY=localhost,.github.com"}
	}
	f.gh.upstream = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/gh/api.github.com/user":
			w.Header().Set("Set-Cookie", "session=x")
			w.Header().Set("X-Oauth-Scopes", "repo")
			w.Header().Add(api.HeaderGHWarning, "the token lacks the scope gist")
			writeJSON(w, 200, map[string]string{"login": "octo-owner"})
		case strings.HasPrefix(r.URL.Path, "/gh/uploads.github.com/"):
			n, _ := io.Copy(io.Discard, r.Body)
			writeJSON(w, 201, map[string]any{"size": n, "query": r.URL.RawQuery})
		case strings.HasPrefix(r.URL.Path, "/gh/api.github.com/repos/other/"):
			w.Header().Set(api.HeaderGHError, "no_grant")
			w.Header().Set(api.HeaderGHNeeds, "--repo other/x")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			io.WriteString(w, `{"message":"aqmas no_grant: no grant allows GET /repos/other/x","documentation_url":""}`)
		default:
			http.NotFound(w, r)
		}
	})
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "elsewhere") }))
	defer other.Close()
	big := bytes.Repeat([]byte("0123456789abcdef"), 3<<16) // 3 MiB

	var inside []string
	o := GHOptions{Repos: []string{"Acme/Web"}, Access: "write", Why: "test the proxy", Command: []string{"true"},
		Run: func(exe string, argv, env []string) (int, error) {
			inside = env
			c := ghClient(t, env, other.Certificate())
			req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
			req.Header.Set("Authorization", "token "+envValue(env, "GH_TOKEN"))
			req.Header.Set("Cookie", "a=b")
			req.Header.Set("X-Custom", "1")
			req.Header.Set("User-Agent", "test-agent/1")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("through the proxy: %v\n%s", err, e.stderr)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.Contains(string(body), "octo-owner") || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("X-Oauth-Scopes") != "repo" {
				t.Errorf("GET /user: %d %s %v", resp.StatusCode, body, resp.Header)
			}
			// A streamed upload.
			resp, err = c.Post("https://uploads.github.com/repos/acme/web/releases/1/assets?name=a.bin", "application/octet-stream", bytes.NewReader(big))
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 201 || !strings.Contains(string(body), fmt.Sprintf(`"size":%d`, len(big))) || !strings.Contains(string(body), "name=a.bin") {
				t.Errorf("upload: %d %s", resp.StatusCode, body)
			}
			// aqmas's refusal is passed on and printed with the flags that would allow it.
			resp, err = c.Get("https://api.github.com/repos/other/x")
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 403 || !strings.Contains(string(body), "no_grant") {
				t.Errorf("refusal: %d %s", resp.StatusCode, body)
			}
			// A browser Origin is refused before anything is forwarded.
			req, _ = http.NewRequest("GET", "https://api.github.com/user", nil)
			req.Header.Set("Origin", "https://evil.example")
			if resp, err = c.Do(req); err != nil || resp.StatusCode != 403 {
				t.Errorf("Origin: %v %v", resp, err)
			} else {
				resp.Body.Close()
			}
			// Any other host: a blind tunnel.
			resp, err = c.Get(other.URL)
			if err != nil {
				t.Fatalf("tunnel: %v", err)
			}
			body, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "elsewhere" {
				t.Errorf("tunnel: %s", body)
			}
			// Plain http is not forwarded.
			resp, err = c.Get("http://example.invalid/")
			if err != nil || resp.StatusCode != 403 {
				t.Errorf("plain http: %v %v", resp, err)
			} else {
				resp.Body.Close()
			}
			// The bearer is required.
			pu, _ := url.Parse(envValue(env, "HTTPS_PROXY"))
			pu.User = url.UserPassword("aqmas", "wrong")
			bad := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: c.Transport.(*http.Transport).TLSClientConfig}}
			if _, err := bad.Get("https://api.github.com/user"); err == nil {
				t.Error("a wrong proxy password was accepted")
			}
			pu.User = nil
			noauth := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: c.Transport.(*http.Transport).TLSClientConfig}}
			if _, err := noauth.Get("https://api.github.com/user"); err == nil {
				t.Error("no proxy credentials were accepted")
			}
			// The token the command is given as GH_TOKEN is not the proxy's credential.
			given := envValue(env, "GH_TOKEN")
			if !strings.HasPrefix(given, "aqmas_placeholder_") || given != envValue(env, "GITHUB_TOKEN") || strings.Contains(envValue(env, "HTTPS_PROXY"), given) {
				t.Errorf("GH_TOKEN and the proxy URL: %q, %q", given, envValue(env, "GITHUB_TOKEN"))
			}
			pu.User = url.UserPassword("aqmas", given)
			astoken := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: c.Transport.(*http.Transport).TLSClientConfig}}
			if _, err := astoken.Get("https://api.github.com/user"); err == nil {
				t.Error("GH_TOKEN was accepted as the proxy's credential")
			}
			// A certificate for any other name than the three hosts is never made.
			return 0, nil
		}}
	code, err := e.GitHub(context.Background(), o)
	if err != nil || code != 0 {
		t.Fatalf("gh: %d %v\n%s", code, err, e.stderr)
	}
	f.mu.Lock()
	posts, calls := slices.Clone(f.gh.posts), slices.Clone(f.gh.calls)
	f.mu.Unlock()
	if len(posts) != 1 || !slices.Equal(posts[0].Repositories, []string{"acme/web"}) || posts[0].Level != "write" || posts[0].Reason != "test the proxy" || len(posts[0].Caps) != 0 {
		t.Fatalf("posts: %+v", posts)
	}
	if len(calls) != 3 {
		t.Fatalf("forwarded calls: %+v", calls)
	}
	first := calls[0]
	if first.uri != "/gh/api.github.com/user" || first.grant != "GGHREQ0001" || first.header.Get("Authorization") != "" || first.header.Get("Cookie") != "" || first.header.Get("X-Custom") != "" || first.header.Get("User-Agent") != "test-agent/1" {
		t.Errorf("forwarded: %+v", first)
	}
	if !strings.Contains(e.stderr.String(), "a grant with --repo other/x would allow it") || !strings.Contains(e.stderr.String(), "warning: the token lacks the scope gist") {
		t.Errorf("stderr: %s", e.stderr)
	}
	if !strings.Contains(e.stderr.String(), "Ref "+RefCode("GHREQ0001")) {
		t.Errorf("no Ref: %s", e.stderr)
	}
	// The files of the run are gone.
	if _, err := os.Stat(envValue(inside, "SSL_CERT_FILE")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("bundle left behind: %v", err)
	}
	// A narrower call reuses the grant without asking.
	o.Access, o.Why = "read", ""
	o.Run = func(string, []string, []string) (int, error) { return 7, nil }
	if code, err = e.GitHub(context.Background(), o); err != nil || code != 7 {
		t.Fatalf("reuse: %d %v", code, err)
	}
	f.mu.Lock()
	n := len(f.gh.posts)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("the open grant was not reused: %d requests", n)
	}
	// --end ends it.
	if err := e.GitHubEnd(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.gh.ended, []string{"GGHREQ0001"}) {
		t.Fatalf("ended: %v", f.gh.ended)
	}
}

func TestGitHubRefusalsAndDecisions(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	run := func(o GHOptions) (int, error) {
		o.Run = func(string, []string, []string) (int, error) { return 0, nil }
		if o.Command == nil {
			o.Command = []string{"true"}
		}
		if o.Why == "" {
			o.Why = "test"
		}
		return e.GitHub(context.Background(), o)
	}
	// The broker refuses outside the bounds: exit 3, no card.
	_, err := run(GHOptions{Repos: []string{"acme/secret"}})
	if ExitCode(err) != ExitDenied {
		t.Fatalf("broker refusal: %v (%d)", err, ExitCode(err))
	}
	// Refused here when the bounds already say no.
	f.mu.Lock()
	f.gh.binding.Bounds.Repositories = []string{"acme/*"}
	f.mu.Unlock()
	before := len(f.gh.posts)
	if _, err = run(GHOptions{Repos: []string{"other/x"}}); ExitCode(err) != ExitDenied || len(f.gh.posts) != before {
		t.Fatalf("local refusal: %v", err)
	}
	if _, err = run(GHOptions{Repos: []string{"acme/*"}}); ExitCode(err) != ExitUsage {
		t.Fatalf("a wildcard without the bound: %v", err)
	}
	if _, err = run(GHOptions{Repos: []string{"acme/web"}, Caps: []string{"nonsense"}}); ExitCode(err) != ExitUsage {
		t.Fatalf("unknown capability: %v", err)
	}
	if _, err = run(GHOptions{Repos: []string{"acme/web"}, Access: "admin"}); ExitCode(err) != ExitUsage {
		t.Fatalf("unknown level: %v", err)
	}
	// gh on macOS: refused before anything is asked.
	if _, err = run(GHOptions{Repos: []string{"acme/web"}, Command: []string{"/usr/local/bin/gh", "pr", "list"}, goos: "darwin"}); ExitCode(err) != ExitUsage || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("gh on macOS: %v", err)
	}
	// Denied.
	f.mu.Lock()
	f.gh.decision = "denied"
	f.mu.Unlock()
	if _, err = run(GHOptions{Repos: []string{"acme/web"}}); ExitCode(err) != ExitDenied {
		t.Fatalf("denied: %v", err)
	}
	// Narrowed: said so, and the command runs.
	f.mu.Lock()
	f.gh.decision = "narrow"
	f.mu.Unlock()
	if code, err := run(GHOptions{Repos: []string{"acme/lib", "acme/web"}, Access: "write"}); err != nil || code != 0 || !strings.Contains(e.stderr.String(), "the owner narrowed the grant to write on acme/lib") {
		t.Fatalf("narrowed: %d %v\n%s", code, err, e.stderr)
	}
	// No --repo: the remotes of the directory.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:Acme/Web.git"}, {"remote", "add", "upstream", "https://github.com/acme/lib"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	f.mu.Lock()
	f.gh.decision = ""
	f.mu.Unlock()
	if _, err := run(GHOptions{Dir: dir, Access: "write", Caps: []string{"gists"}}); err != nil {
		t.Fatal(err)
	}
	last := f.gh.posts[len(f.gh.posts)-1]
	if !slices.Equal(last.Repositories, []string{"acme/lib", "acme/web"}) || !slices.Equal(last.Caps, []string{"gists"}) {
		t.Fatalf("inferred: %+v", last)
	}
	if _, err := run(GHOptions{Dir: t.TempDir()}); ExitCode(err) != ExitUsage {
		t.Fatalf("no remotes and no --repo: %v", err)
	}
}

// TestGitHubRealGit runs git through the local proxy against git http-backend standing in
// for github.com behind aqmasd's /gh/ route.
func TestGitHubRealGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path: ", err)
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("no git-http-backend")
	}
	root, home := t.TempDir(), t.TempDir()
	gitc := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	bare := filepath.Join(root, "acme", "web.git")
	gitc("init", "-q", "--bare", bare)
	work := filepath.Join(root, "work")
	gitc("init", "-q", work)
	gitc("-C", work, "commit", "-q", "--allow-empty", "-m", "first")
	gitc("-C", work, "push", "-q", bare, "HEAD:refs/heads/main")

	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.gh.upstream = &cgi.Handler{Path: backend, Root: "/gh/github.com", Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	e.Environ = func() []string {
		// An inherited GIT_CONFIG_COUNT entry and a credential helper that must not be asked.
		return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=credential.helper", "GIT_CONFIG_VALUE_0=!f() { echo \"$1\"; cat; } >>" + filepath.Join(home, "helper-was-asked") + "; f"}
	}
	for _, remote := range []string{"https://github.com/acme/web.git", "git@github.com:acme/web.git"} {
		var out []byte
		code, err := e.GitHub(context.Background(), GHOptions{Repos: []string{"acme/web"}, Why: "ls-remote through aqmas", Command: []string{"git", "ls-remote", remote},
			Run: func(exe string, argv, env []string) (int, error) {
				cmd := exec.Command(exe)
				cmd.Args, cmd.Env = argv, env
				var err error
				out, err = cmd.CombinedOutput()
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					return ee.ExitCode(), nil
				}
				return 0, err
			}})
		if err != nil || code != 0 || !strings.Contains(string(out), "refs/heads/main") {
			t.Fatalf("%s: %d %v\n%s\n%s", remote, code, err, out, e.stderr)
		}
	}
	if b, err := os.ReadFile(filepath.Join(home, "helper-was-asked")); err == nil {
		t.Errorf("a stored credential helper was asked:\n%s", b)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.gh.calls) == 0 || !strings.HasPrefix(f.gh.calls[0].uri, "/gh/github.com/acme/web.git/info/refs?service=git-upload-pack") || f.gh.calls[0].header.Get("Authorization") != "" {
		t.Fatalf("calls: %+v", f.gh.calls)
	}
}

// TestGitHubRealGh runs the real gh (Linux) through the local proxy.
func TestGitHubRealGh(t *testing.T) {
	if _, err := exec.LookPath("gh"); err != nil {
		t.Skip("gh not installed")
	}
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.gh.upstream = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gh/api.github.com/user" {
			writeJSON(w, 200, map[string]string{"login": "octo-owner"})
			return
		}
		http.NotFound(w, r)
	})
	home := t.TempDir()
	e.Environ = func() []string {
		return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GH_CONFIG_DIR=" + filepath.Join(home, "gh"), "GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1"}
	}
	var out []byte
	code, err := e.GitHub(context.Background(), GHOptions{Repos: []string{"acme/web"}, Why: "gh api user", Command: []string{"gh", "api", "user", "--jq", ".login"},
		Run: func(exe string, argv, env []string) (int, error) {
			cmd := exec.Command(exe)
			cmd.Args, cmd.Env = argv, env
			var err error
			out, err = cmd.CombinedOutput()
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode(), nil
			}
			return 0, err
		}})
	if err != nil || code != 0 || strings.TrimSpace(string(out)) != "octo-owner" {
		t.Fatalf("gh api user: %d %v\n%s\n%s", code, err, out, e.stderr)
	}
}

func TestMCPWithGitHub(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.Environ = os.Environ
	s := startMCP(t, e.Env)
	text, isErr := s.tool("aqmas_with_github", map[string]any{"repositories": []string{"acme/web"}, "access": "write", "why": "show the environment", "command": []string{"sh", "-c", `echo "$GH_HOST"`}})
	var res struct {
		runResult
		Grant *GHGrantInfo `json:"grant"`
	}
	if isErr || json.Unmarshal([]byte(text), &res) != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "github.com" {
		t.Fatalf("aqmas_with_github: %s", text)
	}
	if res.Grant == nil || res.Grant.Level != "write" || !slices.Equal(res.Grant.Repositories, []string{"acme/web"}) || res.Grant.Ref == "" {
		t.Fatalf("grant: %+v", res.Grant)
	}
	if !strings.Contains(res.Note, "Ref ") {
		t.Fatalf("note: %q", res.Note)
	}
	for name, args := range map[string]map[string]any{
		"no why":     {"repositories": []string{"acme/web"}, "command": []string{"true"}},
		"no command": {"why": "x"},
		"a long ttl": {"why": "x", "command": []string{"true"}, "ttl_seconds": 90000},
	} {
		if text, isErr := s.tool("aqmas_with_github", args); !isErr || !strings.Contains(text, "exit code: 2") {
			t.Errorf("%s: %s", name, text)
		}
	}
}

package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// fakeFJ is the broker's side of the Forgejo registry: the item, grant requests and the
// /fj/v2/ route.
type fakeFJ struct {
	mu       sync.Mutex
	binding  api.FJBinding
	reqs     []*api.FJRequest
	posts    []api.FJRequestIn
	decision string        // "" approves as asked; "denied"
	ttl      time.Duration // the grants' length (default an hour)
	now      func() time.Time
	calls    []fjRegSeen
	received map[string][32]byte // PATCH bodies' hashes by path
}

type fjRegSeen struct {
	method, uri, grant, auth string
}

func setupFJRegistry(t *testing.T, f *fakeServer) *fakeFJ {
	fj := &fakeFJ{received: map[string][32]byte{}, now: time.Now, binding: api.FJBinding{Path: "acme/forgejo/bot", Title: "Forgejo", Org: "o", Service: "s", Set: "set-fj",
		PolicyRevision: 1, ServiceRevision: 1, AdmissionGeneration: 1, Enrollment: "e1", Class: "agent", DefaultSeconds: 3600, SoftCapSeconds: 86400,
		BaseURL: "https://forge.example.com", Login: "aqmas-agent", UserID: 7, CloneHosts: []string{"forge.example.com"}, Bounds: fjaccess.DefaultBounds()}}
	fj.binding.Bounds.RegistryURL = "https://forge.example.com:8443"
	mux := f.srv.Config.Handler.(*http.ServeMux)
	mux.HandleFunc("GET /v2/forgejo/item", func(w http.ResponseWriter, r *http.Request) {
		host, ok := f.host(w, r)
		if !ok {
			return
		}
		fj.mu.Lock()
		b := fj.binding
		fj.mu.Unlock()
		b.Host = host
		writeJSON(w, 200, b)
	})
	mux.HandleFunc("GET /v2/forgejo/grants", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		fj.mu.Lock()
		defer fj.mu.Unlock()
		out := api.FJGrantList{Grants: []api.FJRequest{}}
		for _, v := range fj.reqs {
			if v.Status == api.StatusApproved {
				out.Grants = append(out.Grants, *v)
			}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /v2/forgejo/requests", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		var in api.FJRequestIn
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiErr(w, 400, "bad_request", "body")
			return
		}
		fj.mu.Lock()
		defer fj.mu.Unlock()
		fj.posts = append(fj.posts, in)
		id := fmt.Sprintf("01FJREQ%019d", len(fj.reqs)+1)
		v := &api.FJRequest{ID: id, Ref: RefCode(id), Status: api.StatusPending, CreatedAt: time.Now().UnixMilli(), ExpiresAt: time.Now().Add(10 * time.Minute).UnixMilli(),
			Path: in.Binding.Path, Login: "aqmas-agent", Repositories: in.Repositories, Level: in.Level, Caps: in.Caps, Registry: in.Registry, TTLSeconds: in.TTLSeconds}
		fj.reqs = append(fj.reqs, v)
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /v2/forgejo/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		fj.mu.Lock()
		defer fj.mu.Unlock()
		for _, v := range fj.reqs {
			if v.ID != r.PathValue("id") {
				continue
			}
			if v.Status == api.StatusPending {
				if fj.decision == "denied" {
					v.Status = api.StatusDenied
				} else {
					ttl := fj.ttl
					if ttl == 0 {
						ttl = time.Hour
					}
					v.Status = api.StatusApproved
					v.Grant = &api.FJGrant{ID: "G" + v.ID[1:], Until: fj.now().Add(ttl).UnixMilli(), Repositories: v.Repositories, Level: v.Level, Caps: v.Caps, Registry: v.Registry}
				}
			}
			writeJSON(w, 200, v)
			return
		}
		apiErr(w, 404, api.ErrNotFound, "not found")
	})
	mux.HandleFunc("/fj/v2/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		fj.mu.Lock()
		fj.calls = append(fj.calls, fjRegSeen{method: r.Method, uri: r.RequestURI, grant: r.Header.Get(api.HeaderFJGrant), auth: r.Header.Get("Authorization")})
		fj.mu.Unlock()
		switch {
		case r.Method == http.MethodPatch:
			h := sha256.New()
			io.Copy(h, r.Body)
			fj.mu.Lock()
			fj.received[r.URL.Path] = [32]byte(h.Sum(nil))
			fj.mu.Unlock()
			w.Header().Set("Location", strings.TrimPrefix(r.URL.Path, "/fj"))
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodPost:
			w.Header().Set("Location", "/v2/acme/dev/blobs/uploads/u1")
			w.WriteHeader(http.StatusAccepted)
		case strings.Contains(r.URL.Path, "/other/"):
			w.Header().Set(api.HeaderFJError, "no_grant")
			w.Header().Set(api.HeaderFJNeeds, "--owner other")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			io.WriteString(w, `{"errors":[{"code":"DENIED","message":"aqmas no_grant: the grant does not cover this call"}]}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Www-Authenticate", "Bearer realm=x")
			io.WriteString(w, `{"tags":["a"]}`)
		}
	})
	return fj
}

func (fj *fakeFJ) seen() []fjRegSeen {
	fj.mu.Lock()
	defer fj.mu.Unlock()
	return slices.Clone(fj.calls)
}

// dockerLike talks to the local registry as docker does, with the configuration it was given.
type dockerLike struct {
	addr, user, pass string
}

func dockerFromEnv(t *testing.T, env []string) dockerLike {
	t.Helper()
	dir, addr := envValue(env, "DOCKER_CONFIG"), envValue(env, "AQMAS_REGISTRY")
	if dir == "" || addr == "" || envValue(env, "REGISTRY_AUTH_FILE") != filepath.Join(dir, "config.json") {
		t.Fatalf("env %v", env)
	}
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
		CurrentContext string `json:"currentContext"`
		CredsStore     string `json:"credsStore"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil || json.Unmarshal(b, &cfg) != nil || len(cfg.Auths) != 1 {
		t.Fatalf("config %s %v", b, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(cfg.Auths[addr].Auth)
	user, pass, _ := strings.Cut(string(raw), ":")
	return dockerLike{addr: addr, user: user, pass: pass}
}

func (d dockerLike) do(t *testing.T, method, path string, body io.Reader, auth bool) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+d.addr+path, body)
	if auth {
		req.SetBasicAuth(d.user, d.pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestFJRegistryProxy(t *testing.T) {
	f := newFakeServer(t)
	fj := setupFJRegistry(t, f)
	e := newTestEnv(t)
	enroll(t, f, e)
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".docker", "contexts"), 0o700)
	os.WriteFile(filepath.Join(home, ".docker", "config.json"), []byte(`{"auths":{"forge.example.com":{"auth":"bG9uZzpsaXZlZA=="}},"credsStore":"secretservice","currentContext":"rootless"}`), 0o600)
	e.Environ = func() []string {
		return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, ".docker")}
	}

	var dir string
	code, err := e.ForgejoRegistry(context.Background(), FJOptions{Why: "push the dev image", Access: "write"}, FJRegistryOptions{Owners: []string{"Acme"}, Command: []string{"docker", "push"},
		Run: func(argv, env []string) (int, error) {
			d := dockerFromEnv(t, env)
			dir = envValue(env, "DOCKER_CONFIG")
			// The user's context and plugins are kept; their credentials are not.
			cfg, _ := os.ReadFile(filepath.Join(dir, "config.json"))
			if !strings.Contains(string(cfg), `"rootless"`) || strings.Contains(string(cfg), "bG9uZzpsaXZlZA") || strings.Contains(string(cfg), "secretservice") {
				t.Errorf("config %s", cfg)
			}
			if fi, err := os.Lstat(filepath.Join(dir, "contexts")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("contexts not linked: %v", err)
			}
			// Without the password: a Basic challenge, as docker expects.
			resp := d.do(t, "GET", "/v2/", nil, false)
			resp.Body.Close()
			if resp.StatusCode != 401 || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") {
				t.Errorf("unauthenticated: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
			}
			if resp := d.do(t, "GET", "/v2/acme/dev/tags/list", nil, false); resp.StatusCode != 401 {
				t.Errorf("unauthenticated call: %d", resp.StatusCode)
			}
			wrong := d
			wrong.pass = "nope"
			if resp := wrong.do(t, "GET", "/v2/acme/dev/tags/list", nil, true); resp.StatusCode != 401 {
				t.Errorf("wrong password: %d", resp.StatusCode)
			}
			resp = d.do(t, "GET", "/v2/", nil, true)
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
				t.Errorf("/v2/: %d", resp.StatusCode)
			}
			resp = d.do(t, "POST", "/v2/acme/dev/blobs/uploads/", nil, true)
			resp.Body.Close()
			if resp.StatusCode != 202 || resp.Header.Get("Location") != "/v2/acme/dev/blobs/uploads/u1" {
				t.Errorf("start: %d %q", resp.StatusCode, resp.Header.Get("Location"))
			}
			// A large layer streams through without being held.
			const size = 128 << 20
			h := sha256.New()
			stop := make(chan struct{})
			runtime.GC()
			var base runtime.MemStats
			runtime.ReadMemStats(&base)
			peak := make(chan uint64, 1)
			go func() {
				var m runtime.MemStats
				var p uint64
				for {
					runtime.ReadMemStats(&m)
					p = max(p, m.HeapInuse)
					select {
					case <-stop:
						peak <- p
						return
					case <-time.After(20 * time.Millisecond):
					}
				}
			}()
			resp = d.do(t, "PATCH", "/v2/acme/dev/blobs/uploads/u1", io.TeeReader(io.LimitReader(zeroes{}, size), h), true)
			resp.Body.Close()
			close(stop)
			if resp.StatusCode != 202 {
				t.Errorf("patch: %d", resp.StatusCode)
			}
			if p := <-peak; p > base.HeapInuse+48<<20 {
				t.Errorf("the local registry held the layer: heap %d MiB above", (p-base.HeapInuse)>>20)
			}
			fj.mu.Lock()
			got := fj.received["/fj/v2/acme/dev/blobs/uploads/u1"]
			fj.mu.Unlock()
			if got != [32]byte(h.Sum(nil)) {
				t.Error("the layer arrived changed")
			}
			// The registry's own challenge never reaches docker; a refusal is printed once.
			resp = d.do(t, "GET", "/v2/acme/dev/tags/list", nil, true)
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.Header.Get("Www-Authenticate") != "" {
				t.Errorf("tags: %d", resp.StatusCode)
			}
			resp = d.do(t, "GET", "/v2/other/dev/manifests/latest", nil, true)
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Errorf("other: %d", resp.StatusCode)
			}
			// Browsers are refused.
			req, _ := http.NewRequest("GET", "http://"+d.addr+"/v2/acme/dev/tags/list", nil)
			req.SetBasicAuth(d.user, d.pass)
			req.Header.Set("Origin", "https://evil.example")
			if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
				t.Errorf("browser: %v", err)
			}
			// A page that rebound its own name to 127.0.0.1 is refused even with the
			// password; localhost:PORT is the same registry.
			req, _ = http.NewRequest("GET", "http://"+d.addr+"/v2/acme/dev/tags/list", nil)
			req.SetBasicAuth(d.user, d.pass)
			req.Host = "evil.example:" + strings.TrimPrefix(d.addr, "127.0.0.1:")
			if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
				t.Errorf("rebinding: %v", err)
			}
			req.Host = "localhost:" + strings.TrimPrefix(d.addr, "127.0.0.1:")
			if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
				t.Errorf("localhost: %v %v", resp, err)
			}
			return 0, nil
		}})
	if err != nil || code != 0 {
		t.Fatalf("%d %v\n%s", code, err, e.stderr)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("the per-run configuration was left behind")
	}
	fj.mu.Lock()
	post := fj.posts[0]
	fj.mu.Unlock()
	if strings.Join(post.Registry, ",") != "acme" || post.Level != "write" || strings.Join(post.Caps, ",") != "registry" || len(post.Repositories) != 0 {
		t.Fatalf("asked for %+v", post)
	}
	for _, c := range fj.seen() {
		if c.auth != "" || c.grant == "" || c.uri == "/fj/v2/" {
			t.Fatalf("forwarded %+v", c)
		}
	}
	if !strings.Contains(e.stderr.String(), "refused by aqmasd (no_grant)") || !strings.Contains(e.stderr.String(), "--owner other") {
		t.Fatalf("stderr %s", e.stderr)
	}
}

type zeroes struct{}

func (zeroes) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func TestFJRegistryRenewal(t *testing.T) {
	f := newFakeServer(t)
	fj := setupFJRegistry(t, f)
	e := newTestEnv(t)
	enroll(t, f, e)
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	e.Now, fj.now, fj.ttl = clock, clock, 20*time.Minute

	_, err := e.ForgejoRegistry(context.Background(), FJOptions{Why: "pull the base image"}, FJRegistryOptions{Owners: []string{"acme"}, Command: []string{"true"},
		Run: func(argv, env []string) (int, error) {
			d := dockerFromEnv(t, env)
			call := func() int {
				resp := d.do(t, "GET", "/v2/acme/dev/tags/list", nil, true)
				resp.Body.Close()
				return resp.StatusCode
			}
			grants := func() []string {
				var out []string
				for _, c := range fj.seen() {
					out = append(out, c.grant)
				}
				return out
			}
			if call() != 200 {
				t.Fatal("first call")
			}
			first := grants()[0]
			// Six minutes before the end: the next grant is asked for while this one serves.
			advance(15 * time.Minute)
			if call() != 200 {
				t.Fatal("call near the end")
			}
			for i := 0; i < 500 && func() bool {
				fj.mu.Lock()
				defer fj.mu.Unlock()
				return len(fj.reqs) < 2 || fj.reqs[1].Status == api.StatusPending
			}(); i++ {
				time.Sleep(10 * time.Millisecond)
				call()
			}
			advance(6 * time.Minute) // the first grant has ended
			if call() != 200 {
				t.Fatal("call after the first grant")
			}
			g := grants()
			if last := g[len(g)-1]; last == first || last == "" {
				t.Fatalf("grants used %v", g)
			}
			// The owner denies the next one: calls are refused once the grant ends, and the
			// owner is not asked again.
			fj.mu.Lock()
			fj.decision = "denied"
			fj.mu.Unlock()
			advance(19 * time.Minute)
			call()
			for i := 0; i < 500 && func() bool {
				fj.mu.Lock()
				defer fj.mu.Unlock()
				return fj.reqs[len(fj.reqs)-1].Status == api.StatusPending
			}(); i++ {
				time.Sleep(10 * time.Millisecond)
			}
			advance(2 * time.Minute)
			if st := call(); st != 403 {
				t.Fatalf("after a denial: %d", st)
			}
			call()
			fj.mu.Lock()
			n := len(fj.posts)
			fj.mu.Unlock()
			if n != 3 {
				t.Fatalf("%d requests to the owner", n)
			}
			return 0, nil
		}})
	if err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
}

func TestParseFJImage(t *testing.T) {
	hosts := []string{"forge.example.com", "forge.example.com:8443"}
	for ref, want := range map[string]FJImage{
		"forge.example.com/widgets/dev:ruby4.0": {Host: "forge.example.com", Name: "widgets/dev", Owner: "widgets", Tag: "ruby4.0"},
		"forge.example.com:8443/widgets/a/b":    {Host: "forge.example.com:8443", Name: "widgets/a/b", Owner: "widgets", Tag: "latest"},
		"widgets/dev":                           {Name: "widgets/dev", Owner: "widgets", Tag: "latest"},
		"widgets/dev:ruby4.0.10-node24.22.3":    {Name: "widgets/dev", Owner: "widgets", Tag: "ruby4.0.10-node24.22.3"},
	} {
		got, err := ParseFJImage(ref, hosts)
		if err != nil || got != want {
			t.Fatalf("%s: %+v %v", ref, got, err)
		}
	}
	for _, ref := range []string{"docker.io/library/x", "widgets", "Widgets/dev", "widgets/dev@sha256:00", "widgets/dev:-x", "forge.example.com/dev"} {
		if _, err := ParseFJImage(ref, hosts); err == nil {
			t.Fatalf("%s accepted", ref)
		}
	}
}

func TestFJRegistryPushPull(t *testing.T) {
	f := newFakeServer(t)
	fj := setupFJRegistry(t, f)
	e := newTestEnv(t)
	enroll(t, f, e)
	var runs [][]string
	r := FJRegistryOptions{Run: func(argv, env []string) (int, error) {
		runs = append(runs, argv)
		if envValue(env, "DOCKER_CONFIG") == "" {
			t.Error("docker ran without the per-run configuration")
		}
		return 0, nil
	}}
	code, err := e.ForgejoRegistryPush(context.Background(), FJOptions{Why: "share the dev image"}, r, "forge.example.com/widgets/dev:ruby4.0")
	if err != nil || code != 0 || len(runs) != 3 {
		t.Fatalf("push: %d %v %v", code, err, runs)
	}
	local := runs[1][2]
	if !strings.HasPrefix(local, "127.0.0.1:") || !strings.HasSuffix(local, "/widgets/dev:ruby4.0") ||
		strings.Join(runs[0], " ") != "docker tag forge.example.com/widgets/dev:ruby4.0 "+local || runs[1][1] != "push" || strings.Join(runs[2], " ") != "docker image rm "+local {
		t.Fatalf("runs %v", runs)
	}
	fj.mu.Lock()
	post := fj.posts[0]
	fj.mu.Unlock()
	if strings.Join(post.Registry, ",") != "widgets" || post.Level != "write" {
		t.Fatalf("asked for %+v", post)
	}
	runs = nil
	code, err = e.ForgejoRegistryPull(context.Background(), FJOptions{Why: "use the dev image"}, r, "widgets/dev:ruby4.0")
	if err != nil || code != 0 || len(runs) != 3 || runs[0][1] != "pull" || runs[1][1] != "tag" || runs[1][3] != "forge.example.com/widgets/dev:ruby4.0" || runs[2][1] != "image" {
		t.Fatalf("pull: %d %v %v", code, err, runs)
	}
	// The write grant covers the pull: no second request.
	fj.mu.Lock()
	n := len(fj.posts)
	fj.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d requests", n)
	}
	if _, err := e.ForgejoRegistryPush(context.Background(), FJOptions{Why: "x"}, r, "registry.example.org/widgets/dev"); err == nil {
		t.Fatal("pushed to another registry")
	}
}

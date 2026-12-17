package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
)

// fakeLinear is the broker's side of the Linear proxy: the item, requests, grants and the
// /linear/graphql route.
type fakeLinear struct {
	mu       sync.Mutex
	binding  api.LinBinding
	reqs     map[string]*api.LinRequest
	order    []string
	posts    []api.LinRequestIn
	decision string // "" approves as asked; "narrow" lowers to read; "denied"
	calls    []linSeen
}

type linSeen struct {
	grant, body string
	header      http.Header
}

const testLinItem = "acme/linear/owner"

func (f *fakeServer) setupLinear(mux *http.ServeMux) {
	l := &f.lin
	l.reqs = map[string]*api.LinRequest{}
	l.binding = api.LinBinding{Path: testLinItem, Title: "Linear (owner)", Org: "o", Service: "s", Set: "set-lin", PolicyRevision: 1, ServiceRevision: 1, AdmissionGeneration: 1,
		Enrollment: "e1", Class: "agent", DefaultSeconds: 3600, SoftCapSeconds: 86400, ViewerID: "u-1", ViewerName: "Owner Example", Workspace: "Example Co", WorkspaceKey: "example",
		Teams: []linaccess.Team{{ID: "t1", Key: "ENG", Name: "Engineering"}}, Bounds: linaccess.DefaultBounds()}
	mux.HandleFunc("GET /v2/linear/item", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if p := r.URL.Query().Get("path"); p != "" && p != l.binding.Path {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		writeJSON(w, 200, l.binding)
	})
	mux.HandleFunc("POST /v2/linear/requests", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		var in api.LinRequestIn
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiErr(w, 400, "bad_request", "body")
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.posts = append(l.posts, in)
		id := fmt.Sprintf("LINREQ%04d", len(l.reqs)+1)
		v := &api.LinRequest{ID: id, Ref: RefCode(id), Status: api.StatusPending, CreatedAt: time.Now().UnixMilli(), ExpiresAt: time.Now().Add(10 * time.Minute).UnixMilli(),
			Path: in.Binding.Path, ViewerName: l.binding.ViewerName, Level: in.Level, Caps: in.Caps, TTLSeconds: in.TTLSeconds}
		l.reqs[id] = v
		l.order = append(l.order, id)
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /v2/linear/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		v := l.reqs[r.PathValue("id")]
		if v == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		if v.Status == api.StatusPending {
			switch l.decision {
			case "denied":
				v.Status, v.OwnerNote = api.StatusDenied, "Not today."
			default:
				level := v.Level
				if l.decision == "narrow" {
					level = "read"
				}
				v.Status = api.StatusApproved
				v.Grant = &api.LinGrant{ID: "G" + v.ID, Until: time.Now().Add(time.Hour).UnixMilli(), Level: level, Caps: v.Caps}
			}
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /v2/linear/requests/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, api.OK{OK: true})
	})
	mux.HandleFunc("GET /v2/linear/grants", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		out := api.LinGrantList{Grants: []api.LinRequest{}, HostUsage: &api.LinHostUsage{Calls: 12, Points: 340, CallsCap: 1000, PointsCap: 1_500_000}}
		for _, id := range l.order {
			if v := l.reqs[id]; v.Status == api.StatusApproved && v.Path == r.URL.Query().Get("path") {
				out.Grants = append(out.Grants, *v)
			}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /v2/linear/grants/{id}/end", func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if v := l.reqs[strings.TrimPrefix(r.PathValue("id"), "G")]; v != nil {
			v.Status = api.StatusRevoked
		}
		writeJSON(w, 200, api.OK{OK: true})
	})
	mux.HandleFunc("/linear/graphql", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		b, _ := io.ReadAll(r.Body)
		l.mu.Lock()
		l.calls = append(l.calls, linSeen{grant: r.Header.Get(api.HeaderLinGrant), body: string(b), header: r.Header.Clone()})
		l.mu.Unlock()
		if strings.Contains(string(b), "issueDelete") {
			w.Header().Set(api.HeaderLinError, "no_grant")
			w.Header().Set(api.HeaderLinNeeds, "--cap delete")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			io.WriteString(w, `{"errors":[{"message":"aqmas no_grant: the grant does not cover this call (mutation (anonymous): issueDelete); ask for a grant with --cap delete"}]}`)
			return
		}
		if strings.Contains(string(b), "Capped") {
			w.Header().Set(api.HeaderLinError, "rate_limited")
			w.Header().Set("Retry-After", "420")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(429)
			io.WriteString(w, `{"errors":[{"message":"aqmas rate_limited: this host has made 1000 Linear calls in the last hour, its cap of 1000 across all its grants and items (host_calls_per_hour in the broker's [linear] configuration); a new grant does not reset it. Calls are accepted again from 14:05 UTC (in about 7 minutes)","extensions":{"code":"AQMAS_RATE_LIMITED","limit":"host_calls_per_hour","retry_after_seconds":420,"retry_at":"2026-12-17T14:05:00Z"}}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-RateLimit-Requests-Remaining", "2400")
		w.Header().Set("Set-Cookie", "x=1")
		io.WriteString(w, `{"data":{"viewer":{"id":"u-1"}}}`)
	})
}

func TestLinChildEnv(t *testing.T) {
	env := LinChildEnv([]string{"PATH=/bin", "LINEAR_API_KEY=lin_api_real", "LINEAR_GRAPHQL_ENDPOINT=https://elsewhere", "LINEAR_ACCESS_TOKEN=x", "NO_PROXY=localhost", "HTTPS_PROXY=http://proxy:3128", "CLOUDFLARE_API_KEY=y"},
		"http://127.0.0.1:5555/graphql", "aqmas_placeholder_ab")
	want := []string{"PATH=/bin", "HTTPS_PROXY=http://proxy:3128", "LINEAR_API_KEY=aqmas_placeholder_ab", "LINEAR_GRAPHQL_ENDPOINT=http://127.0.0.1:5555/graphql", "NO_PROXY=localhost,127.0.0.1", "no_proxy=127.0.0.1"}
	if !slices.Equal(env, want) {
		t.Fatalf("env:\n%q\nwant\n%q", env, want)
	}
}

func TestLinearThroughLocalEndpoint(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.Environ = func() []string { return []string{"PATH=" + os.Getenv("PATH"), "LINEAR_API_KEY=lin_api_must_not_reach"} }

	type answer struct {
		status int
		header http.Header
		body   string
	}
	var got map[string]answer
	var endpoint, placeholder string
	run := func(exe string, argv, env []string) (int, error) {
		endpoint, placeholder = lookupEnv(env, "LINEAR_GRAPHQL_ENDPOINT"), lookupEnv(env, "LINEAR_API_KEY")
		got = map[string]answer{}
		do := func(name, method, url, auth, origin, body string) {
			req, _ := http.NewRequest(method, url, strings.NewReader(body))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			got[name] = answer{resp.StatusCode, resp.Header, string(b)}
		}
		q := `{"query":"query Me { viewer { id } }","operationName":"Me"}`
		do("ok", "POST", endpoint, placeholder, "", q)
		do("bearer", "POST", endpoint, "Bearer "+placeholder, "", q)
		do("no key", "POST", endpoint, "", "", q)
		do("wrong key", "POST", endpoint, "lin_api_must_not_reach", "", q)
		do("browser", "POST", endpoint, placeholder, "https://evil.example", q)
		do("get", "GET", endpoint, placeholder, "", "")
		do("other path", "POST", strings.TrimSuffix(endpoint, "/graphql")+"/download", placeholder, "", q)
		do("refused", "POST", endpoint, placeholder, "", `{"query":"mutation { issueDelete(id:\"x\") { success } }"}`)
		do("capped", "POST", endpoint, placeholder, "", `{"query":"query Capped { viewer { id } }"}`)
		do("capped again", "POST", endpoint, placeholder, "", `{"query":"query Capped { viewer { id } }"}`)
		return 0, nil
	}
	code, err := e.Linear(context.Background(), LinOptions{Access: "write", Why: "triage bugs", Command: []string{"true"}, Run: run})
	if err != nil || code != 0 {
		t.Fatalf("Linear: %d %v (%s)", code, err, e.stderr.String())
	}
	if !strings.HasPrefix(endpoint, "http://127.0.0.1:") || !strings.HasSuffix(endpoint, "/graphql") || !strings.HasPrefix(placeholder, "aqmas_placeholder_") {
		t.Fatalf("child env: %q %q", endpoint, placeholder)
	}
	for name, want := range map[string]int{"ok": 200, "bearer": 200, "no key": 401, "wrong key": 401, "browser": 403, "get": 405, "other path": 404, "refused": 403, "capped": 429, "capped again": 429} {
		if got[name].status != want {
			t.Errorf("%s: %d, want %d (%s)", name, got[name].status, want, got[name].body)
		}
	}
	if a := got["ok"]; !strings.Contains(a.body, `"viewer"`) || a.header.Get("X-Ratelimit-Requests-Remaining") != "2400" || a.header.Get("Set-Cookie") != "" {
		t.Fatalf("ok: %+v", a)
	}
	f.lin.mu.Lock()
	calls := slices.Clone(f.lin.calls)
	posts := slices.Clone(f.lin.posts)
	f.lin.mu.Unlock()
	// A host past its hourly cap: the tool gets 429, Retry-After and the reason; the agent sees
	// the reason on stderr once.
	if a := got["capped"]; a.header.Get("Retry-After") != "420" || !strings.Contains(a.body, `"retry_after_seconds":420`) {
		t.Fatalf("capped: %+v", a)
	}
	if n := strings.Count(e.stderr.String(), "refused by aqmasd (rate_limited): aqmas rate_limited: this host has made 1000 Linear calls in the last hour"); n != 1 {
		t.Fatalf("the cap was printed %d times: %s", n, e.stderr.String())
	}
	if len(calls) != 5 || len(posts) != 1 || posts[0].Level != "write" || posts[0].Reason != "triage bugs" {
		t.Fatalf("broker saw %d calls, posts %+v", len(calls), posts)
	}
	for _, c := range calls {
		if c.grant != "GLINREQ0001" || c.header.Get("Authorization") != "" || strings.Contains(c.body, "aqmas_placeholder") {
			t.Fatalf("forwarded call: %+v", c)
		}
	}
	if !strings.Contains(e.stderr.String(), "--cap delete") || !strings.Contains(e.stderr.String(), "Ref ") {
		t.Fatalf("stderr: %s", e.stderr.String())
	}
	// The endpoint is gone once the command ends.
	if resp, err := http.Post(endpoint, "application/json", strings.NewReader("{}")); err == nil {
		resp.Body.Close()
		t.Fatal("the local endpoint outlived the command")
	}

	// A second run for no more reuses the grant without asking.
	e.stderr.Reset()
	if _, err := e.Linear(context.Background(), LinOptions{Access: "comment", Command: []string{"true"}, Run: func(string, []string, []string) (int, error) { return 0, nil }}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.stderr.String(), "using the open Linear grant") {
		t.Fatalf("no reuse: %s", e.stderr.String())
	}
	// show and end.
	if err := e.LinearShow(context.Background(), ""); err != nil || !strings.Contains(e.stdout.String(), "Owner Example") || !strings.Contains(e.stdout.String(), "ENG (Engineering)") ||
		!strings.Contains(e.stdout.String(), "this host       12 of 1000 calls and 340 of 1500000 estimated points in the last hour") {
		t.Fatalf("show: %v %s", err, e.stdout.String())
	}
	if err := e.LinearEnd(context.Background(), ""); err != nil || !strings.Contains(e.stderr.String(), "ended 1 Linear grant") {
		t.Fatalf("end: %v %s", err, e.stderr.String())
	}
}

func TestLinearRefusalsAndDecisions(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.Environ = func() []string { return []string{"PATH=" + os.Getenv("PATH")} }
	noop := func(string, []string, []string) (int, error) { return 0, nil }
	// Outside the bounds: refused before a card, exit 3.
	f.lin.mu.Lock()
	f.lin.binding.Bounds.Levels = []string{"read"}
	f.lin.mu.Unlock()
	_, err := e.Linear(context.Background(), LinOptions{Access: "write", Why: "x", Command: []string{"true"}, Run: noop})
	var lr *LinRefusedError
	if !errors.As(err, &lr) || ExitCode(err) != ExitDenied {
		t.Fatalf("outside the bounds: %v", err)
	}
	if _, err := e.Linear(context.Background(), LinOptions{Access: "admin", Why: "x", Command: []string{"true"}, Run: noop}); ExitCode(err) != ExitUsage {
		t.Fatalf("an unknown level: %v", err)
	}
	if _, err := e.Linear(context.Background(), LinOptions{Caps: []string{"nope"}, Why: "x", Command: []string{"true"}, Run: noop}); ExitCode(err) != ExitUsage {
		t.Fatalf("an unknown capability: %v", err)
	}
	// Denied, with the owner's note: exit 3.
	f.lin.mu.Lock()
	f.lin.decision = "denied"
	f.lin.mu.Unlock()
	_, err = e.Linear(context.Background(), LinOptions{Why: "x", Command: []string{"true"}, Run: noop})
	if ExitCode(err) != ExitDenied || !strings.Contains(err.Error(), "Not today.") {
		t.Fatalf("denied: %v", err)
	}
}

func TestMCPWithLinear(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.Environ = os.Environ
	s := startMCP(t, e.Env)
	text, isErr := s.tool("aqmas_with_linear", map[string]any{"access": "comment", "why": "show the endpoint", "command": []string{"sh", "-c", `echo "$LINEAR_GRAPHQL_ENDPOINT"`}})
	var res struct {
		runResult
		Grant *LinGrantInfo `json:"grant"`
	}
	if isErr || json.Unmarshal([]byte(text), &res) != nil || res.ExitCode != 0 || !strings.HasPrefix(strings.TrimSpace(res.Stdout), "http://127.0.0.1:") {
		t.Fatalf("aqmas_with_linear: %s", text)
	}
	if res.Grant == nil || res.Grant.Level != "comment" || res.Grant.Ref == "" {
		t.Fatalf("grant: %+v", res.Grant)
	}
	if text, isErr := s.tool("aqmas_with_linear", map[string]any{"command": []string{"true"}}); !isErr || !strings.Contains(text, "exit code: 2") {
		t.Errorf("no why: %s", text)
	}
}

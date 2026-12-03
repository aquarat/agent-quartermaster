//go:build linux

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// ghUpstream is a small stand-in for GitHub's three hosts, served under /{host}/...
type ghUpstream struct {
	mu sync.Mutex
	// slow, when set, holds the rest of a "slow" issue's answer until it is closed.
	slow   chan struct{}
	calls  []string // "METHOD /host/path auth"
	bodies []string // GraphQL bodies as they arrived
}

func (u *ghUpstream) sawBody(b string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, x := range u.bodies {
		if x == b {
			return true
		}
	}
	return false
}

const (
	ghMainToken = "ghp_maintoken_sentinel_0123456789abcdef"
	ghWFToken   = "ghp_workflowtoken_sentinel_0123456789ab"
)

func (u *ghUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.calls = append(u.calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
	u.mu.Unlock()
	auth := r.Header.Get("Authorization")
	scopes := map[string]string{"token " + ghMainToken: "repo, read:org", "token " + ghWFToken: "repo, read:org, workflow"}
	sc, ok := scopes[auth]
	if !ok {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-OAuth-Scopes", sc)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/api.github.com/user":
		w.Write([]byte(`{"login":"Octo-Owner","id":583231}`))
	case r.URL.Path == "/api.github.com/repos/acme/web" && r.Method == http.MethodGet:
		w.Write([]byte(`{"full_name":"acme/web","private":true}`))
	case r.URL.Path == "/api.github.com/repos/acme/web/issues" && r.Method == http.MethodPost:
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "interop issue") {
			http.Error(w, "body lost", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		u.mu.Lock()
		slow := u.slow
		u.mu.Unlock()
		if slow != nil && strings.Contains(string(b), "slow") {
			w.Write([]byte(`{"number":`))
			w.(http.Flusher).Flush()
			<-slow
			w.Write([]byte(`2}`))
			return
		}
		w.Write([]byte(`{"number":1}`))
	case r.URL.Path == "/api.github.com/graphql" && r.Method == http.MethodPost:
		// A peeked body (GraphQL) must reach GitHub whole.
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.bodies = append(u.bodies, string(b))
		u.mu.Unlock()
		if !strings.Contains(string(b), "rateLimit") || int64(len(b)) != r.ContentLength || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "body lost", http.StatusBadRequest)
			return
		}
		w.Write([]byte(`{"data":{"rateLimit":{"remaining":4999}}}`))
	case r.URL.Path == "/api.github.com/search/issues":
		u.mu.Lock()
		u.bodies = append(u.bodies, "search?"+r.URL.RawQuery)
		u.mu.Unlock()
		w.Write([]byte(`{"total_count":0,"items":[]}`))
	case r.URL.Path == "/api.github.com/repos/acme/web/hooks" && r.Method == http.MethodPost:
		w.Header().Set("X-Accepted-OAuth-Scopes", "admin:repo_hook, write:repo_hook")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	default:
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	}
}

func (u *ghUpstream) saw(fragment string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.calls {
		if strings.Contains(c, fragment) {
			return true
		}
	}
	return false
}

// ghCall is one call through the proxy as the host's local proxy makes it.
func (v *vaultEnv) ghCall(c *http.Client, grant, method, host, path, body string) (*http.Response, string) {
	v.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, v.env.agent.URL+"/gh/"+host+path, rd)
	req.Header.Set(api.HeaderGHGrant, grant)
	req.Header.Set("Authorization", "token must-be-dropped")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	requireNoError(v.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	v.seen.Write(b)
	return resp, string(b)
}

func (v *vaultEnv) ghCreate(id, slug, main, wf string) map[string]any {
	v.t.Helper()
	plain, _ := json.Marshal(map[string]string{"main": main, "workflow": wf})
	attempt, enc, ct := v.sealUpload("github-pat", id, plain)
	var chk api.GHCheck
	mustStatus(v.t, "github check", v.web("POST", "/api/ui/github/check", map[string]any{"set_id": id, "attempt_id": attempt, "enc": enc, "ciphertext": ct}, &chk), 200)
	if chk.Login != "octo-owner" || chk.UserID != 583231 || chk.Main.Digest != ghDigest(main) || strings.Join(chk.Main.Scopes, ",") != "read:org,repo" {
		v.t.Fatalf("check: %+v", chk)
	}
	bounds := ghaccess.DefaultBounds(wf != "")
	var r vaultReviewResp
	mustStatus(v.t, "github-create challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "github-create", "id": id, "service_id": v.service, "set_slug": slug, "set_title": slug, "attempt_id": attempt, "bounds": bounds}, &r), 200)
	target := map[string]any{"org_id": vOrg, "org_slug": "client-a", "org_title": "Client A", "service_id": vService, "service_slug": "paas", "service_title": "PaaS", "set_id": id, "set_slug": slug, "set_title": slug, "kind": "github", "revision": 0}
	v.expect(r, "github-create", id, with(target, "attempt_id", attempt, "recipient", v.recipient, "login", "octo-owner", "user_id", 583231,
		"main", asSorted(chk.Main), "workflow", asSorted(chk.Workflow), "bounds", asSorted(bounds), "result_revision", 0))
	mustStatus(v.t, "github-create finish", v.tap(r, nil), 200)
	return target
}

func (v *vaultEnv) ghAsk(c *http.Client, path string, repos []string, level string, caps []string, ttl int) (api.GHRequest, int) {
	v.t.Helper()
	var b api.GHBinding
	mustStatus(v.t, "github item", v.host(c, "GET", "/v2/github/item?path="+path, nil, &b), 200)
	var out api.GHRequest
	st := v.host(c, "POST", "/v2/github/requests", api.GHRequestIn{Binding: b, Reason: "test github", Repositories: repos, Level: level, Caps: caps, TTLSeconds: ttl}, &out)
	return out, st
}

func (v *vaultEnv) ghDecide(action, id string, choice map[string]any) int {
	v.t.Helper()
	body := with(choice, "action", action, "id", id)
	var r vaultReviewResp
	if st := v.web("POST", "/api/ui/seal/vault/challenge", body, &r); st != 200 {
		return st
	}
	return v.tap(r, nil)
}

func TestGitHubProxy(t *testing.T) {
	v := newVault(t)
	up := &ghUpstream{}
	srv := httptest.NewServer(up)
	defer srv.Close()
	v.s.gh.base = srv.URL
	const id = "dddddddddddddddddddddddddddddddd"
	path := "client-a/paas/gh"
	v.ghCreate(id, "gh", ghMainToken, "")

	// The item is no signer, env set or secret for a host.
	if st := v.host(v.agent, "GET", "/v2/sign/key?path="+path, nil, nil); st != 404 {
		t.Fatalf("a GitHub item resolved as a signer: %d", st)
	}
	if st := v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, nil); st != 404 {
		t.Fatalf("a GitHub item resolved as an env set: %d", st)
	}
	// Without a path: the host's only GitHub item.
	var b api.GHBinding
	mustStatus(t, "default item", v.host(v.agent, "GET", "/v2/github/item", nil, &b), 200)
	if b.Path != path || b.Login != "octo-owner" || b.WorkflowToken {
		t.Fatalf("binding %+v", b)
	}

	// Outside the bounds: refused before any card; workflows without a capable token too.
	if _, st := v.ghAsk(v.agent, path, []string{"acme/*"}, "read", nil, 0); st != 403 {
		t.Fatalf("a wildcard the bounds forbid: %d", st)
	}
	if _, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "write", []string{"workflows"}, 0); st != 403 {
		t.Fatalf("workflows without a workflow token: %d", st)
	}
	if !v.audited("github_refused", "wildcards") {
		t.Fatal("a refusal was not audited")
	}

	req, st := v.ghAsk(v.agent, path, []string{"acme/docs", "acme/web"}, "write", nil, 1800)
	mustStatus(t, "request", st, 200)
	if req.Status != "pending" || req.Ref == "" {
		t.Fatalf("request %+v", req)
	}
	// Nothing is reachable yet.
	if resp, _ := v.ghCall(v.agent, "nope", "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 403 || resp.Header.Get(api.HeaderGHError) != "no_grant" {
		t.Fatalf("no grant: %d", resp.StatusCode)
	}
	// Widening at approval is refused; narrowing works.
	if st := v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/docs", "acme/other", "acme/web"}, "level": "write", "ttl_seconds": 1800}); st == 200 {
		t.Fatal("approved a repository the host did not ask for")
	}
	if st := v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "write", "ttl_seconds": 900}); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	var got api.GHRequest
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/github/requests/"+req.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil || strings.Join(got.Grant.Repositories, ",") != "acme/web" || got.Grant.Level != "write" {
		t.Fatalf("grant %+v", got)
	}
	grant := got.Grant.ID
	// The other host cannot use it.
	if resp, _ := v.ghCall(v.other, grant, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 403 {
		t.Fatalf("another host used the grant: %d", resp.StatusCode)
	}
	resp, body := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web", "")
	if resp.StatusCode != 200 || !strings.Contains(body, "acme/web") || resp.Header.Get(api.HeaderGHUsed) != grant {
		t.Fatalf("read through the proxy: %d %s", resp.StatusCode, body)
	}
	if !up.saw("GET /api.github.com/repos/acme/web token "+ghMainToken) || up.saw("must-be-dropped") {
		t.Fatalf("upstream calls: %v", up.calls)
	}
	resp, body = v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/issues", `{"title":"interop issue"}`)
	if resp.StatusCode != 201 {
		t.Fatalf("write through the proxy: %d %s", resp.StatusCode, body)
	}
	if !v.audited("github_write", "acme/web") {
		t.Fatal("the write was not audited")
	}
	// The write is on record as soon as GitHub has answered, before its body has been passed
	// on: here the upstream holds the rest of its answer until the row is there.
	writes := func() int {
		var n int
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='github_write'`).Scan(&n))
		return n
	}
	before := writes()
	up.mu.Lock()
	up.slow = make(chan struct{})
	up.mu.Unlock()
	streamed := make(chan string, 1)
	go func() {
		_, body := v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/issues", `{"title":"interop issue slow"}`)
		streamed <- body
	}()
	for i := 0; i < 200 && writes() == before; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if writes() != before+1 {
		t.Fatal("the write is not audited while its answer is still streaming")
	}
	select {
	case <-streamed:
		t.Fatal("the answer finished before the upstream released it")
	default:
	}
	close(up.slow)
	if body := <-streamed; body != `{"number":2}` {
		t.Fatalf("slow answer %q", body)
	}
	up.mu.Lock()
	up.slow = nil
	up.mu.Unlock()
	// The body is forwarded as it was judged: re-serialised, never the caller's bytes.
	resp, body = v.ghCall(v.agent, grant, "POST", "api.github.com", "/graphql", "{ \"query\" : \"query { rateLimit { remaining } }\" }")
	if resp.StatusCode != 200 || !strings.Contains(body, "4999") {
		t.Fatalf("a GraphQL call (peeked body) through the proxy: %d %s", resp.StatusCode, body)
	}
	if !up.sawBody(`{"query":"query { rateLimit { remaining } }"}`) {
		t.Fatal("the proxy forwarded the caller's bytes instead of the checked JSON")
	}
	// Decoys GitHub would read differently: another case, a duplicate key, a query string.
	for _, decoy := range []struct{ path, body string }{
		{"/graphql", `{"query":"query { rateLimit { remaining } }","Query":"mutation { deleteRepository }"}`},
		{"/graphql", `{"query":"query { rateLimit { remaining } }","query":"query { viewer { repositories { nodes { name } } } }"}`},
		{"/graphql", `{"query":"query { rateLimit { remaining } }","variables":{"a":1,"a":2}}`},
		{"/graphql?query=mutation", `{"query":"query { rateLimit { remaining } }"}`},
	} {
		if resp, b := v.ghCall(v.agent, grant, "POST", "api.github.com", decoy.path, decoy.body); resp.StatusCode != 400 {
			t.Fatalf("decoy %s %s: %d %s", decoy.path, decoy.body, resp.StatusCode, b)
		}
	}
	// A search is forwarded as parsed: q rebuilt from its tokens, not the caller's bytes.
	resp, body = v.ghCall(v.agent, grant, "GET", "api.github.com", "/search/issues?q=repo:acme/web%20%20is:open&per_page=5", "")
	if resp.StatusCode != 200 {
		t.Fatalf("search: %d %s", resp.StatusCode, body)
	}
	up.mu.Lock()
	last := up.bodies[len(up.bodies)-1]
	up.mu.Unlock()
	if !strings.HasPrefix(last, "search?") || strings.Contains(last, "%20%20") || !strings.Contains(last, "per_page=5") {
		t.Fatalf("search forwarded as %q", last)
	}
	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/search/issues?q=Repo:acme/web", ""); resp.StatusCode/100 != 4 {
		t.Fatalf("an upper-case qualifier: %d", resp.StatusCode)
	}
	// A GET carries no body, also over HTTP/2 where its length is unknown (ContentLength -1).
	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web", `{"x":1}`); resp.StatusCode != 400 {
		t.Fatalf("a GET with a body: %d", resp.StatusCode)
	}
	{
		h2 := httptest.NewUnstartedServer(v.s.AgentHandler())
		h2.TLS = v.s.PKI().TLSConfig()
		h2.EnableHTTP2 = true
		h2.StartTLS()
		defer h2.Close()
		tr := v.agent.Transport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = true
		c := &http.Client{Transport: tr}
		pr, pw := io.Pipe()
		go func() { pw.Write([]byte(`{"x":1}`)); pw.Close() }()
		req, _ := http.NewRequest("GET", h2.URL+"/gh/api.github.com/repos/acme/web", pr)
		req.Header.Set(api.HeaderGHGrant, grant)
		resp, err := c.Do(req)
		requireNoError(t, err)
		resp.Body.Close()
		if resp.ProtoMajor != 2 || resp.StatusCode != 400 {
			t.Fatalf("a GET with a body over HTTP/%d: %d", resp.ProtoMajor, resp.StatusCode)
		}
	}
	// A repeated query parameter is refused where a decision reads the query.
	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/search/issues?q=repo:acme/web&q=repo:acme/docs", ""); resp.StatusCode != 400 {
		t.Fatalf("a repeated query parameter: %d", resp.StatusCode)
	}
	// Another repository, and a capability the grant lacks: no_grant with the flags that would do.
	resp, _ = v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/docs", "")
	if resp.StatusCode != 403 || !strings.Contains(resp.Header.Get(api.HeaderGHNeeds), "--repo acme/docs") {
		t.Fatalf("outside the grant: %d %q", resp.StatusCode, resp.Header.Get(api.HeaderGHNeeds))
	}
	resp, _ = v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/hooks", `{"name":"web"}`)
	if resp.StatusCode != 403 || !strings.Contains(resp.Header.Get(api.HeaderGHNeeds), "--cap admin") {
		t.Fatalf("a webhook without admin: %d %q", resp.StatusCode, resp.Header.Get(api.HeaderGHNeeds))
	}

	// Revoke: the next call is refused.
	mustStatus(t, "revoke", v.ghDecide("github-revoke", req.ID, nil), 200)
	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 403 {
		t.Fatalf("a revoked grant still works: %d", resp.StatusCode)
	}

	// A high-risk capability: at most an hour, no don't-ask-again; the missing scope is named.
	req, st = v.ghAsk(v.agent, path, []string{"acme/web"}, "write", []string{"admin"}, 7200)
	if st != 403 {
		t.Fatalf("a two-hour high-risk grant was accepted: %d", st)
	}
	req, st = v.ghAsk(v.agent, path, []string{"acme/web"}, "write", []string{"admin"}, 0)
	mustStatus(t, "high-risk request", st, 200)
	if st := v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "write", "caps": []string{"admin"}, "ttl_seconds": 600, "standing_seconds": 3600}); st == 200 {
		t.Fatal("don't ask again on a high-risk grant")
	}
	mustStatus(t, "approve admin", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "write", "caps": []string{"admin"}, "ttl_seconds": 600}), 200)
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/github/requests/"+req.ID, nil, &got), 200)
	resp, _ = v.ghCall(v.agent, got.Grant.ID, "POST", "api.github.com", "/repos/acme/web/hooks", `{"name":"web"}`)
	if resp.StatusCode != 404 || !strings.Contains(resp.Header.Get(api.HeaderGHWarning), "admin:repo_hook") {
		t.Fatalf("missing scope: %d %q", resp.StatusCode, resp.Header.Get(api.HeaderGHWarning))
	}
	// Close all: 423 until reopened.
	v.lock()
	if resp, _ := v.ghCall(v.agent, got.Grant.ID, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 423 {
		t.Fatalf("closed bucket: %d", resp.StatusCode)
	}
	v.reopenPaused()
	if resp, _ := v.ghCall(v.agent, got.Grant.ID, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 200 {
		t.Fatalf("after reopen: %d", resp.StatusCode)
	}

	// Bounds: a change bumps the revision and ends the grant.
	g, err := v.s.store.Q().GitHubItem(t.Context(), id)
	requireNoError(t, err)
	nb := g.Bounds
	nb.Wildcards = true
	mustStatus(t, "bounds", v.ghDecide("github-bounds", id, map[string]any{"bounds": nb}), 200)
	if resp, _ := v.ghCall(v.agent, got.Grant.ID, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 403 {
		t.Fatalf("a grant survived a bounds change: %d", resp.StatusCode)
	}

	// Don't ask again: allowed once the item's limit is raised, for a non-high-risk request.
	g, err = v.s.store.Q().GitHubItem(t.Context(), id)
	requireNoError(t, err)
	nb = g.Bounds
	nb.StandingCap = 3600
	mustStatus(t, "bounds with a limit", v.ghDecide("github-bounds", id, map[string]any{"bounds": nb}), 200)
	req, st = v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 600)
	mustStatus(t, "request for a rule", st, 200)
	mustStatus(t, "approve with a rule", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 600, "standing_seconds": 3600}), 200)
	again, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 300)
	mustStatus(t, "request under the rule", st, 200)
	mustStatus(t, "status under the rule", v.host(v.agent, "GET", "/v2/github/requests/"+again.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil || !got.Grant.Standing {
		t.Fatalf("not approved by the rule: %+v", got)
	}
	if !v.audited("github_auto_approve", path) {
		t.Fatal("auto-approval not audited")
	}
	// Writes are not covered by a read rule.
	wr, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "write", nil, 300)
	mustStatus(t, "write request", st, 200)
	mustStatus(t, "write status", v.host(v.agent, "GET", "/v2/github/requests/"+wr.ID, nil, &got), 200)
	if got.Status != "pending" {
		t.Fatalf("a read rule approved a write: %+v", got)
	}
	mustStatus(t, "deny", v.ghDecide("github-deny", wr.ID, nil), 200)
	mustStatus(t, "stop the rule", v.ghDecide("github-standing-revoke", req.ID, nil), 200)
	third, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 300)
	mustStatus(t, "after the rule", st, 200)
	mustStatus(t, "status after the rule", v.host(v.agent, "GET", "/v2/github/requests/"+third.ID, nil, &got), 200)
	if got.Status != "pending" {
		t.Fatalf("a stopped rule still approves: %+v", got)
	}
	// The item's service gets a new revision while it waits (no trigger ends GitHub requests
	// for that; set, organisation and admission changes do): approving needs the binding the
	// request was made under, denying does not.
	_, err = v.s.store.DB().Exec(`UPDATE services SET revision=revision+1 WHERE id=(SELECT service_id FROM credential_sets WHERE id=?)`, id)
	requireNoError(t, err)
	if st := v.ghDecide("github-approve", third.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 300}); st != 409 {
		t.Fatalf("approved under a changed binding: %d", st)
	}
	mustStatus(t, "deny under a changed binding", v.ghDecide("github-deny", third.ID, nil), 200)

	// Delete: the item answers not_found and its grants end.
	mustStatus(t, "delete", v.ghDecide("delete", id, map[string]any{"revision": 2}), 200)
	if st := v.host(v.agent, "GET", "/v2/github/item?path="+path, nil, nil); st != 404 {
		t.Fatalf("a deleted item: %d", st)
	}

	// The token never left the bastion in the clear.
	if where := v.leaked([]byte(ghMainToken)); where != "" {
		t.Fatalf("the token is in %s", where)
	}
}

// A refusal is audited even when the request's context is already cancelled (the agent hung
// up): the audit runs on a detached context.
func TestGitHubRefusalAuditDetached(t *testing.T) {
	v := newVault(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	v.s.ghAuditRefusal(ctx, &store.Host{Name: "workload"}, store.GHReq{Grant: "grant-cancelled", Binding: api.GHBinding{Path: "client-a/paas/gh"}}, "POST", "api.github.com", "/repos/acme/web/hooks", "no_grant")
	var n int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='github_call_refused' AND object='grant:grant-cancelled'`).Scan(&n))
	if n != 1 {
		t.Fatal("the refusal was not audited")
	}
}

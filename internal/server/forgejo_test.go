//go:build linux

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

const (
	fjBotToken   = "fj_bot_token_sentinel_0123456789abcdef"
	fjAdminToken = "fj_admin_token_sentinel_0123456789abcd"
)

// fjUpstream is a small stand-in for a Forgejo's API.
type fjUpstream struct {
	mu     sync.Mutex
	calls  []string // "METHOD /path?query auth"
	issues []string // bodies of created issues
	labels string   // GET labels answer
	posted []string // bodies of created branches
}

func (u *fjUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.calls = append(u.calls, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
	u.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	auth := r.Header.Get("Authorization")
	if auth != "token "+fjBotToken && auth != "token "+fjAdminToken {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"message":"token is required"}`))
		return
	}
	p := r.URL.Path
	switch {
	case p == "/api/v1/version":
		w.Write([]byte(`{"version":"17.0.2"}`))
	case p == "/api/v1/user":
		if auth == "token "+fjAdminToken {
			w.Write([]byte(`{"id":1,"login":"root","is_admin":true}`))
			return
		}
		w.Write([]byte(`{"id":77,"login":"AQMAS-Agent","is_admin":false}`))
	case p == "/api/v1/repos/search":
		w.Write([]byte(`{"ok":true,"data":[{"ssh_url":"ssh://git@Forge-SSH:2222/aquarat/web.git","clone_url":"https://fj.example/aquarat/web.git"}]}`))
	case p == "/api/v1/repos/aquarat/web", p == "/api/v1/repos/aquarat/old":
		w.Write([]byte(`{"full_name":"aquarat/web"}`))
	case p == "/api/v1/repos/aquarat/other":
		w.Write([]byte(`{"full_name":"aquarat/other"}`))
	case p == "/api/v1/repos/aquarat/web/labels":
		u.mu.Lock()
		l := u.labels
		u.mu.Unlock()
		if l == "" {
			l = `[{"id":3,"name":"bug"},{"id":4,"name":"bastion"}]`
		}
		w.Write([]byte(l))
	case p == "/api/v1/repos/aquarat/web/issues" && r.Method == http.MethodGet:
		w.Write([]byte(`[{"number":1,"title":"first","state":"open"}]`))
	case p == "/api/v1/repos/aquarat/web/issues" && r.Method == http.MethodPost:
		u.mu.Lock()
		u.issues = append(u.issues, string(b))
		u.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"number":7,"html_url":"https://fj.example/aquarat/web/issues/7"}`))
	case p == "/api/v1/repos/aquarat/web/issues/1/comments" && r.Method == http.MethodPost:
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":9}`))
	// aquarat/web has the branches main and release/1.x and the tag v1; "alias" is answered
	// with another branch.
	case p == "/api/v1/repos/aquarat/web/branches/main", p == "/api/v1/repos/aquarat/web/branches/alias":
		w.Write([]byte(`{"name":"main"}`))
	case p == "/api/v1/repos/aquarat/web/branches/release/1.x":
		w.Write([]byte(`{"name":"release/1.x"}`))
	case p == "/api/v1/repos/aquarat/web/tags/v1":
		w.Write([]byte(`{"name":"v1"}`))
	case p == "/api/v1/repos/aquarat/web/branches" && r.Method == http.MethodPost:
		u.mu.Lock()
		u.posted = append(u.posted, string(b))
		u.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"name":"t"}`))
	// By ID: repository 8 is aquarat/web and 9 aquarat/other; team 6 is aquarat's and 7
	// otherorg's.
	case p == "/api/v1/repositories/8":
		w.Write([]byte(`{"full_name":"aquarat/web"}`))
	case p == "/api/v1/repositories/9":
		w.Write([]byte(`{"full_name":"aquarat/other"}`))
	case p == "/api/v1/teams/6":
		w.Write([]byte(`{"organization":{"username":"aquarat"}}`))
	case p == "/api/v1/teams/7":
		w.Write([]byte(`{"organization":{"username":"otherorg"}}`))
	// Pull requests 5 and 6 on a Forgejo that answers with pages of two files whatever limit
	// is asked for: 5 changes a workflow file on its second page, 6 none.
	case p == "/api/v1/repos/aquarat/web/pulls/5/files", p == "/api/v1/repos/aquarat/web/pulls/6/files":
		switch page := r.URL.Query().Get("page"); {
		case page == "1":
			w.Write([]byte(`[{"filename":"README.md"},{"filename":"src/a.go"}]`))
		case page == "2" && strings.Contains(p, "/pulls/5/"):
			w.Write([]byte(`[{"filename":".forgejo/workflows/ci.yml"}]`))
		default:
			w.Write([]byte(`[]`))
		}
	case p == "/api/v1/repos/aquarat/web/pulls/6/merge" && r.Method == http.MethodPost:
		w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"not found"}`))
	}
}

func (u *fjUpstream) saw(fragment string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.calls {
		if strings.Contains(c, fragment) {
			return true
		}
	}
	return false
}

// newForgejo starts a fake Forgejo over TLS and points the broker's client at it.
func newForgejo(t *testing.T, v *vaultEnv) (*fjUpstream, string) {
	up := &fjUpstream{}
	srv := httptest.NewTLSServer(up)
	t.Cleanup(srv.Close)
	c := *srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	v.s.fj.client = &c
	return up, srv.URL
}

func (v *vaultEnv) fjCreate(id, slug, base string, bounds fjaccess.Bounds) {
	v.t.Helper()
	plain, _ := json.Marshal(map[string]string{"token": fjBotToken})
	attempt, enc, ct := v.sealUpload("forgejo-token", id, plain)
	var chk api.FJCheck
	mustStatus(v.t, "forgejo check", v.web("POST", "/api/ui/forgejo/check", map[string]any{"set_id": id, "attempt_id": attempt, "enc": enc, "ciphertext": ct, "base_url": base + "/"}, &chk), 200)
	if chk.Login != "aqmas-agent" || chk.UserID != 77 || chk.BaseURL != base || chk.Digest != fjDigest(fjBotToken) || strings.Join(chk.CloneHosts, ",") != "127.0.0.1,fj.example,forge-ssh" {
		v.t.Fatalf("check: %+v", chk)
	}
	var r vaultReviewResp
	mustStatus(v.t, "forgejo-create challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "forgejo-create", "id": id, "service_id": v.service, "set_slug": slug, "set_title": slug, "attempt_id": attempt, "forgejo_bounds": bounds}, &r), 200)
	target := map[string]any{"org_id": vOrg, "org_slug": "client-a", "org_title": "Client A", "service_id": vService, "service_slug": "paas", "service_title": "PaaS", "set_id": id, "set_slug": slug, "set_title": slug, "kind": "forgejo", "revision": 0}
	v.expect(r, "forgejo-create", id, with(target, "attempt_id", attempt, "recipient", v.recipient, "base_url", base, "login", "aqmas-agent", "user_id", 77,
		"digest", chk.Digest, "clone_hosts", chk.CloneHosts, "bounds", asSorted(bounds), "result_revision", 0))
	mustStatus(v.t, "forgejo-create finish", v.tap(r, nil), 200)
}

func (v *vaultEnv) fjCall(c *http.Client, grant, method, path, body string) (*http.Response, string) {
	v.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, v.env.agent.URL+"/fj/api/v1"+path, rd)
	req.Header.Set(api.HeaderFJGrant, grant)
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

func (v *vaultEnv) fjBinding(c *http.Client, path string) api.FJBinding {
	v.t.Helper()
	var b api.FJBinding
	mustStatus(v.t, "forgejo item", v.host(c, "GET", "/v2/forgejo/item?path="+path, nil, &b), 200)
	return b
}

func (v *vaultEnv) fjDecide(action, id string, choice map[string]any, note string) int {
	v.t.Helper()
	var r vaultReviewResp
	if st := v.web("POST", "/api/ui/seal/vault/challenge", with(choice, "action", action, "id", id), &r); st != 200 {
		return st
	}
	if note == "" {
		return v.tap(r, nil)
	}
	as, pkt := v.fix.tapWith(v.t, v.s, v.auth, r.tap())
	return v.web("POST", "/api/ui/seal/vault/finish", map[string]any{"challenge_id": r.ChallengeID, "assertion": as, "open": pkt, "note": note}, nil)
}

func TestForgejoGrantsAndProxy(t *testing.T) {
	v := newVault(t)
	up, base := newForgejo(t, v)
	const id = "ffffffffffffffffffffffffffffffff"
	path := "client-a/paas/fj"

	// A site administrator's token is refused at the check.
	plain, _ := json.Marshal(map[string]string{"token": fjAdminToken})
	attempt, enc, ct := v.sealUpload("forgejo-token", id, plain)
	if st := v.web("POST", "/api/ui/forgejo/check", map[string]any{"set_id": id, "attempt_id": attempt, "enc": enc, "ciphertext": ct, "base_url": base}, nil); st != 400 {
		t.Fatalf("an administrator's token: %d", st)
	}
	// Only https.
	if st := v.web("POST", "/api/ui/forgejo/check", map[string]any{"set_id": id, "attempt_id": attempt, "enc": enc, "ciphertext": ct, "base_url": "http://fj.example"}, nil); st != 400 {
		t.Fatalf("http: %d", st)
	}
	v.fjCreate(id, "fj", base, fjaccess.DefaultBounds())
	b := v.fjBinding(v.agent, path)
	if b.Login != "aqmas-agent" || b.BaseURL != base || !b.Bounds.Issues {
		t.Fatalf("binding %+v", b)
	}
	// The item is no signer or env set for a host.
	if st := v.host(v.agent, "GET", "/v2/sign/key?path="+path, nil, nil); st != 404 {
		t.Fatalf("a Forgejo item resolved as a signer: %d", st)
	}
	if st := v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, nil); st != 404 {
		t.Fatalf("a Forgejo item resolved as an env set: %d", st)
	}

	ask := func(repos []string, level string, caps []string) (api.FJRequest, int) {
		var out api.FJRequest
		st := v.host(v.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: b, Reason: "test forgejo", Repositories: repos, Level: level, Caps: caps, TTLSeconds: 1800}, &out)
		return out, st
	}
	if _, st := ask([]string{"aquarat/*"}, "read", nil); st != 403 {
		t.Fatalf("a wildcard the bounds forbid: %d", st)
	}
	if !v.audited("forgejo_refused", "wildcards") {
		t.Fatal("a refusal was not audited")
	}
	req, st := ask([]string{"aquarat/other", "aquarat/web"}, "write", nil)
	mustStatus(t, "request", st, 200)
	if req.Status != "pending" {
		t.Fatalf("request %+v", req)
	}
	if resp, _ := v.fjCall(v.agent, "nope", "GET", "/repos/aquarat/web/issues", ""); resp.StatusCode != 403 || resp.Header.Get(api.HeaderFJError) != "no_grant" {
		t.Fatalf("no grant: %d", resp.StatusCode)
	}
	// Widening is refused; narrowing works.
	if st := v.fjDecide("forgejo-approve", req.ID, map[string]any{"repositories": []string{"aquarat/new", "aquarat/web"}, "level": "write", "ttl_seconds": 1800}, ""); st == 200 {
		t.Fatal("approved a repository the host did not ask for")
	}
	if st := v.fjDecide("forgejo-approve", req.ID, map[string]any{"repositories": []string{"aquarat/web"}, "level": "write", "ttl_seconds": 900}, ""); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	var got api.FJRequest
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/forgejo/requests/"+req.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil || strings.Join(got.Grant.Repositories, ",") != "aquarat/web" {
		t.Fatalf("grant %+v", got)
	}
	grant := got.Grant.ID
	// The grant holds the bucket open: Check again asks Forgejo, no tap.
	var rc api.FJRecheck
	mustStatus(t, "recheck", v.web("POST", "/api/ui/forgejo/recheck", map[string]any{"set_id": id}, &rc), 200)
	if !rc.OK || rc.Status != "ok" {
		t.Fatalf("recheck %+v", rc)
	}
	if resp, _ := v.fjCall(v.other, grant, "GET", "/repos/aquarat/web/issues", ""); resp.StatusCode != 403 {
		t.Fatalf("another host used the grant: %d", resp.StatusCode)
	}
	resp, body := v.fjCall(v.agent, grant, "GET", "/repos/aquarat/web/issues?state=open", "")
	if resp.StatusCode != 200 || !strings.Contains(body, "first") {
		t.Fatalf("read: %d %s", resp.StatusCode, body)
	}
	if !up.saw("GET /api/v1/repos/aquarat/web/issues?state=open token "+fjBotToken) || up.saw("must-be-dropped") {
		t.Fatalf("upstream calls: %v", up.calls)
	}
	resp, body = v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/issues/1/comments", `{"body":"hello"}`)
	if resp.StatusCode != 201 || !v.audited("forgejo_write", "aquarat/web") {
		t.Fatalf("write: %d %s", resp.StatusCode, body)
	}
	// A repository the grant does not name: refused with the flags that would allow it.
	resp, _ = v.fjCall(v.agent, grant, "GET", "/repos/aquarat/other/issues", "")
	if resp.StatusCode != 403 || resp.Header.Get(api.HeaderFJNeeds) != "--repo aquarat/other" {
		t.Fatalf("another repository: %d %q", resp.StatusCode, resp.Header.Get(api.HeaderFJNeeds))
	}
	// A name the grant does not cover is refused before Forgejo is asked about it (an old name
	// of a granted repository too: the grant names the current one).
	if resp, _ := v.fjCall(v.agent, grant, "GET", "/repos/aquarat/old/issues", ""); resp.StatusCode != 403 || up.saw("/repos/aquarat/old ") {
		t.Fatalf("a name outside the grant: %d (looked up: %v)", resp.StatusCode, up.saw("/repos/aquarat/old "))
	}
	// Form bodies are never forwarded (Forgejo reads a token or sudo from them).
	{
		req, _ := http.NewRequest("POST", v.env.agent.URL+"/fj/api/v1/repos/aquarat/web/issues/1/comments", strings.NewReader("body=x&sudo=aquarat"))
		req.Header.Set(api.HeaderFJGrant, grant)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := v.agent.Do(req)
		requireNoError(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("a form body: %d", resp.StatusCode)
		}
		req, _ = http.NewRequest("POST", v.env.agent.URL+"/fj/api/v1/repos/aquarat/web/issues/1/comments", strings.NewReader("--b\r\nContent-Disposition: form-data; name=\"sudo\"\r\n\r\naquarat\r\n--b--\r\n"))
		req.Header.Set(api.HeaderFJGrant, grant)
		req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		resp, err = v.agent.Do(req)
		requireNoError(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("a multipart body outside an upload: %d", resp.StatusCode)
		}
	}
	// Site administration is never proxied; a high-risk capability needs its own grant.
	if resp, _ := v.fjCall(v.agent, grant, "GET", "/admin/users", ""); resp.StatusCode != 403 {
		t.Fatalf("admin: %d", resp.StatusCode)
	}
	if resp, _ := v.fjCall(v.agent, grant, "DELETE", "/repos/aquarat/web", ""); resp.StatusCode != 403 || !strings.Contains(resp.Header.Get(api.HeaderFJNeeds), "--cap delete") {
		t.Fatalf("delete without the capability: %d", resp.StatusCode)
	}
	if resp, _ := v.fjCall(v.agent, grant, "GET", "/repos/aquarat/../x/issues", ""); resp.StatusCode/100 != 4 {
		t.Fatalf("a dot-dot path: %d", resp.StatusCode)
	}
	// The token never reaches a host.
	if strings.Contains(v.seen.String(), fjBotToken) {
		t.Fatal("the bot's token was in a response")
	}

	// A denial with the owner's reason.
	req2, st := ask([]string{"aquarat/web"}, "read", []string{"admin"})
	mustStatus(t, "request 2", st, 200)
	mustStatus(t, "deny", v.fjDecide("forgejo-deny", req2.ID, nil, "Settings are not part of this task."), 200)
	mustStatus(t, "status 2", v.host(v.agent, "GET", "/v2/forgejo/requests/"+req2.ID, nil, &got), 200)
	if got.Status != "denied" || got.OwnerNote != "Settings are not part of this task." {
		t.Fatalf("denied: %+v", got)
	}
	// Revoking ends the grant at once.
	mustStatus(t, "revoke", v.fjDecide("forgejo-revoke", req.ID, nil, ""), 200)
	if resp, _ := v.fjCall(v.agent, grant, "GET", "/repos/aquarat/web/issues", ""); resp.StatusCode != 403 {
		t.Fatalf("after revoke: %d", resp.StatusCode)
	}
}

// fjGrant asks for a grant on repos at level and approves it as asked: the grant's ID.
func (v *vaultEnv) fjGrant(b api.FJBinding, repos []string, level string) string {
	v.t.Helper()
	var req, got api.FJRequest
	mustStatus(v.t, "request", v.host(v.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: b, Reason: "test forgejo", Repositories: repos, Level: level, TTLSeconds: 1800}, &req), 200)
	mustStatus(v.t, "approve", v.fjDecide("forgejo-approve", req.ID, map[string]any{"repositories": repos, "level": level, "ttl_seconds": 900}, ""), 200)
	mustStatus(v.t, "status", v.host(v.agent, "GET", "/v2/forgejo/requests/"+req.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil {
		v.t.Fatalf("grant %+v", got)
	}
	return got.Grant.ID
}

// TestForgejoBranchSource: what a new branch starts from is looked up as a branch or tag of
// the repository and goes to Forgejo under its full name; a name that is neither, or that git
// could read as a commit ID, is refused and the call is not made.
func TestForgejoBranchSource(t *testing.T) {
	v := newVault(t)
	up, base := newForgejo(t, v)
	v.fjCreate("ffffffffffffffffffffffffffffffff", "fj", base, fjaccess.DefaultBounds())
	grant := v.fjGrant(v.fjBinding(v.agent, "client-a/paas/fj"), []string{"aquarat/web"}, "write")
	posted := func() []string {
		up.mu.Lock()
		defer up.mu.Unlock()
		return slices.Clone(up.posted)
	}
	for _, c := range []struct{ from, lookup, sent string }{
		{"main", "GET /api/v1/repos/aquarat/web/branches/main ", "refs/heads/main"},
		{"refs/heads/release/1.x", "GET /api/v1/repos/aquarat/web/branches/release/1.x ", "refs/heads/release/1.x"},
		{"v1", "GET /api/v1/repos/aquarat/web/tags/v1 ", "refs/tags/v1"},
	} {
		resp, body := v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/branches", `{"new_branch_name":"t","old_ref_name":"`+c.from+`"}`)
		want := `{"new_branch_name":"t","old_ref_name":"` + c.sent + `"}`
		if p := posted(); resp.StatusCode != 201 || !up.saw(c.lookup) || len(p) == 0 || p[len(p)-1] != want {
			t.Fatalf("from %s: %d %s; Forgejo was sent %v", c.from, resp.StatusCode, body, p)
		}
	}
	made := len(posted())
	for _, from := range []string{"nosuch", "alias", "refs/tags/main", "abc123", "x-1-gdeadbeef12", "refs/heads/x-1-gdead", "refs/pull/5/head"} {
		resp, body := v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/branches", `{"new_branch_name":"t","old_ref_name":"`+from+`"}`)
		if resp.StatusCode != 403 || resp.Header.Get(api.HeaderFJError) != "refused" || len(posted()) != made {
			t.Fatalf("from %s: %d %s; Forgejo was sent %v", from, resp.StatusCode, body, posted())
		}
	}
	// A name git could read as a commit ID is refused without asking Forgejo for it.
	if up.saw("abc123") || up.saw("gdead") {
		t.Fatalf("a commit ID was looked up: %v", up.calls)
	}
}

// TestForgejoLookups: a repository or team named by ID that the grant does not cover is refused
// like an ID Forgejo does not know, with no name in the answer; and the workflow-file check of
// a merge reads every page of the pull request's files, however short Forgejo makes them.
func TestForgejoLookups(t *testing.T) {
	v := newVault(t)
	up, base := newForgejo(t, v)
	v.fjCreate("ffffffffffffffffffffffffffffffff", "fj", base, fjaccess.DefaultBounds())
	grant := v.fjGrant(v.fjBinding(v.agent, "client-a/paas/fj"), []string{"aquarat/web"}, "write")

	if resp, body := v.fjCall(v.agent, grant, "GET", "/repositories/8", ""); resp.StatusCode != 200 || !strings.Contains(body, "aquarat/web") {
		t.Fatalf("a granted repository by ID: %d %s", resp.StatusCode, body)
	}
	for _, c := range []struct{ method, path, other, unknown, secret string }{
		{"GET", "/repositories/", "9", "10", "other"},
		{"DELETE", "/teams/", "7", "5", "otherorg"},
	} {
		resp, body := v.fjCall(v.agent, grant, c.method, c.path+c.other, "")
		none, nobody := v.fjCall(v.agent, grant, c.method, c.path+c.unknown, "")
		if resp.StatusCode != 403 || resp.Header.Get(api.HeaderFJNeeds) != "" || strings.Contains(body, c.secret) {
			t.Fatalf("%s %s%s names what the grant does not cover: %d %q %s", c.method, c.path, c.other, resp.StatusCode, resp.Header.Get(api.HeaderFJNeeds), body)
		}
		if none.StatusCode != resp.StatusCode || none.Header.Get(api.HeaderFJError) != resp.Header.Get(api.HeaderFJError) || strings.Replace(nobody, c.unknown, c.other, 1) != body {
			t.Fatalf("%s %s: an ID outside the grant (%d %s) is told apart from an unknown one (%d %s)", c.method, c.path, resp.StatusCode, body, none.StatusCode, nobody)
		}
	}
	// A team of an owner the grant names: the refusal asks for the capability only.
	if resp, _ := v.fjCall(v.agent, grant, "DELETE", "/teams/6", ""); resp.StatusCode != 403 || resp.Header.Get(api.HeaderFJNeeds) != "--cap org" {
		t.Fatalf("a team of a granted owner: %d %q", resp.StatusCode, resp.Header.Get(api.HeaderFJNeeds))
	}

	resp, body := v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/pulls/5/merge", `{"Do":"merge"}`)
	if resp.StatusCode != 403 || !strings.Contains(resp.Header.Get(api.HeaderFJNeeds), "--cap workflows") || !up.saw("/pulls/5/files?limit=50&page=2 ") || up.saw("POST /api/v1/repos/aquarat/web/pulls/5/merge") {
		t.Fatalf("a workflow file on a later, short page: %d %q %s", resp.StatusCode, resp.Header.Get(api.HeaderFJNeeds), body)
	}
	if resp, body := v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/pulls/6/merge", `{"Do":"merge"}`); resp.StatusCode != 200 || !up.saw("POST /api/v1/repos/aquarat/web/pulls/6/merge") {
		t.Fatalf("a merge without workflow files: %d %s", resp.StatusCode, body)
	}
}

func TestForgejoIssues(t *testing.T) {
	v := newVault(t)
	up, base := newForgejo(t, v)
	const id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	bounds := fjaccess.DefaultBounds()
	bounds.Repositories = []string{"aquarat/web"}
	v.fjCreate(id, "fj", base, bounds)
	b := v.fjBinding(v.agent, "client-a/paas/fj")
	file := func(in api.FJIssueIn) (api.FJIssue, int) {
		in.Binding = b
		if in.Reason == "" {
			in.Reason = "report the flaky test"
		}
		var out api.FJIssue
		st := v.host(v.agent, "POST", "/v2/forgejo/issues", in, &out)
		return out, st
	}
	// Form and bounds before any card.
	if _, st := file(api.FJIssueIn{Repository: "aquarat/web", Title: "two\nlines", Body: "x"}); st != 400 {
		t.Fatalf("a two-line title: %d", st)
	}
	if _, st := file(api.FJIssueIn{Repository: "aquarat/web", Title: "t", Body: "bidi ‮"}); st != 400 {
		t.Fatalf("a bidirectional control in the body: %d", st)
	}
	if _, st := file(api.FJIssueIn{Repository: "aquarat/other", Title: "t", Body: "x"}); st != 403 {
		t.Fatalf("a repository outside the bounds: %d", st)
	}

	is, st := file(api.FJIssueIn{Repository: "aquarat/web", Title: "Flaky bastion test", Body: "It fails one run in ten.\n", Labels: []string{"bug"}})
	mustStatus(t, "issue request", st, 200)
	if is.Status != "pending" || is.Title != "Flaky bastion test" {
		t.Fatalf("issue %+v", is)
	}
	// The owner's list shows the exact body, footer included, and its hash.
	var state struct {
		Issues []api.FJOwnerIssue `json:"forgejo_issues"`
	}
	mustStatus(t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &state), 200)
	if len(state.Issues) != 1 {
		t.Fatalf("owner list %+v", state.Issues)
	}
	oi := state.Issues[0]
	wantBody := "It fails one run in ten.\n" + fjaccess.Footer("workload", ref(is.ID))
	if oi.Body != wantBody || oi.BodySHA256 != fjBodySHA(wantBody) {
		t.Fatalf("owner sees %q", oi.Body)
	}
	// The signed text names the body by its hash; approving files it.
	var r vaultReviewResp
	mustStatus(t, "issue challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "forgejo-issue-approve", "id": is.ID}, &r), 200)
	if !strings.Contains(r.Canonical, oi.BodySHA256) || !strings.Contains(r.Canonical, `\"title\":\"Flaky bastion test\"`) || strings.Contains(r.Canonical, "one run in ten") {
		t.Fatalf("canonical %s", r.Canonical)
	}
	var filed api.FJIssue
	mustStatus(t, "issue approve", v.tap(r, &filed), 200)
	if filed.Status != "filed" || filed.Number != 7 {
		t.Fatalf("filed %+v", filed)
	}
	var seen api.FJIssue
	mustStatus(t, "issue status", v.host(v.agent, "GET", "/v2/forgejo/issues/"+is.ID, nil, &seen), 200)
	if seen.Status != "filed" || seen.Number != 7 || seen.URL != "https://fj.example/aquarat/web/issues/7" {
		t.Fatalf("agent sees %+v", seen)
	}
	up.mu.Lock()
	sent := up.issues[0]
	up.mu.Unlock()
	var posted struct {
		Title  string  `json:"title"`
		Body   string  `json:"body"`
		Labels []int64 `json:"labels"`
	}
	requireNoError(t, json.Unmarshal([]byte(sent), &posted))
	if posted.Title != "Flaky bastion test" || posted.Body != wantBody || len(posted.Labels) != 1 || posted.Labels[0] != 3 {
		t.Fatalf("Forgejo got %s", sent)
	}
	if !v.audited("forgejo_issue_filed", "aquarat/web#7") {
		t.Fatal("the filed issue was not audited")
	}

	// A label the repository lacks: approved, then failed with the reason.
	is2, st := file(api.FJIssueIn{Repository: "aquarat/web", Title: "Another", Body: "b", Labels: []string{"nope"}})
	mustStatus(t, "issue 2", st, 200)
	var out api.FJIssue
	mustStatus(t, "issue 2 approve", v.fjDecideOut("forgejo-issue-approve", is2.ID, &out), 200)
	if out.Status != "failed" || !strings.Contains(out.Error, "no label") {
		t.Fatalf("missing label: %+v", out)
	}

	// Denied with a reason.
	is3, st := file(api.FJIssueIn{Repository: "aquarat/web", Title: "Third", Body: "b"})
	mustStatus(t, "issue 3", st, 200)
	mustStatus(t, "issue deny", v.fjDecide("forgejo-issue-deny", is3.ID, nil, "Already reported as #5."), 200)
	mustStatus(t, "issue 3 status", v.host(v.agent, "GET", "/v2/forgejo/issues/"+is3.ID, nil, &seen), 200)
	if seen.Status != "denied" || seen.OwnerNote != "Already reported as #5." {
		t.Fatalf("denied issue %+v", seen)
	}

	// Issues off in the bounds: refused before a card.
	off := bounds
	off.Issues = false
	mustStatus(t, "bounds", v.fjDecide("forgejo-bounds", id, map[string]any{"forgejo_bounds": off}, ""), 200)
	b = v.fjBinding(v.agent, "client-a/paas/fj")
	if _, st := file(api.FJIssueIn{Repository: "aquarat/web", Title: "t", Body: "x"}); st != 403 {
		t.Fatalf("issues off: %d", st)
	}

	// Check again needs the item's bucket open (nothing holds it now).
	if st := v.web("POST", "/api/ui/forgejo/recheck", map[string]any{"set_id": id}, nil); st != 423 {
		t.Fatalf("recheck with the bucket closed: %d", st)
	}

	// Delete: the item answers not_found; the token never left the bastion in the clear.
	mustStatus(t, "delete", v.fjDecide("delete", id, map[string]any{"revision": 1}, ""), 200)
	if st := v.host(v.agent, "GET", "/v2/forgejo/item?path=client-a/paas/fj", nil, nil); st != 404 {
		t.Fatalf("a deleted item: %d", st)
	}
	if where := v.leaked([]byte(fjBotToken)); where != "" {
		t.Fatalf("the token is in %s", where)
	}
}

func (v *vaultEnv) fjDecideOut(action, id string, out any) int {
	v.t.Helper()
	var r vaultReviewResp
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": action, "id": id}, &r); st != 200 {
		return st
	}
	return v.tap(r, out)
}

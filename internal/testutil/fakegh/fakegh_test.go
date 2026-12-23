package fakegh

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	mainTok     = "ghp_mainTOKENmainTOKENmainTOKENmain0001"
	workflowTok = "ghp_flowTOKENflowTOKENflowTOKENflow0002"
)

func newFake(t *testing.T) (*Fake, *httptest.Server) {
	t.Helper()
	f, err := New(Options{GitRoot: t.TempDir(), Tokens: map[string]Token{
		mainTok:     {Label: "main", Login: "octo", UserID: 7, Scopes: []string{"repo", "read:org"}, Expires: "2027-01-01 00:00:00 UTC"},
		workflowTok: {Label: "workflow", Login: "octo", UserID: 7, Scopes: []string{"repo", "read:org", "workflow"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CreateRepo("acme/web", 42); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func do(t *testing.T, method, url, tok string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, url, bytes.NewReader(b))
	if tok != "" {
		req.Header.Set("Authorization", "token "+tok)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func TestAPI(t *testing.T) {
	f, srv := newFake(t)
	api := srv.URL + "/api.github.com"
	res, body := do(t, "GET", api+"/user", mainTok, nil)
	if res.StatusCode != 200 || body["login"] != "octo" || res.Header.Get("X-OAuth-Scopes") != "repo, read:org" || res.Header.Get("github-authentication-token-expiration") == "" {
		t.Fatalf("user: %d %v %v", res.StatusCode, body, res.Header)
	}
	f.AddAccount("Acme", 3, true)
	if res, body := do(t, "GET", api+"/organizations/3", mainTok, nil); res.StatusCode != 200 || body["login"] != "Acme" {
		t.Fatalf("org by id: %d %v", res.StatusCode, body)
	}
	if res, body := do(t, "GET", api+"/user/7", mainTok, nil); res.StatusCode != 200 || body["login"] != "octo" {
		t.Fatalf("user by id: %d %v", res.StatusCode, body)
	}
	if res, _ := do(t, "GET", api+"/user/3", mainTok, nil); res.StatusCode != 404 {
		t.Fatalf("an organisation answered as a user: %d", res.StatusCode)
	}
	if res, _ := do(t, "GET", api+"/user", "nope", nil); res.StatusCode != 401 {
		t.Fatalf("bad token: %d", res.StatusCode)
	}
	if res, body := do(t, "GET", api+"/repos/Acme/Web", mainTok, nil); res.StatusCode != 200 || body["full_name"] != "acme/web" {
		t.Fatalf("repo: %d %v", res.StatusCode, body)
	}
	if res, body := do(t, "POST", api+"/repos/acme/web/issues", mainTok, map[string]any{"title": "bug"}); res.StatusCode != 201 || body["number"] != float64(1) {
		t.Fatalf("issue: %d %v", res.StatusCode, body)
	}
	content := map[string]any{"message": "x", "content": "eA=="}
	if res, _ := do(t, "PUT", api+"/repos/acme/web/contents/.github/workflows/ci.yml", mainTok, content); res.StatusCode != 404 {
		t.Fatalf("workflow without scope: %d", res.StatusCode)
	}
	if res, _ := do(t, "PUT", api+"/repos/acme/web/contents/.github/workflows/ci.yml", workflowTok, content); res.StatusCode != 201 {
		t.Fatalf("workflow with scope: %d", res.StatusCode)
	}
	if res, body := do(t, "POST", api+"/repos/acme/web/pulls/1/reviews", mainTok, map[string]any{"event": "APPROVE"}); res.StatusCode != 200 || body["state"] != "APPROVED" {
		t.Fatalf("review: %d %v", res.StatusCode, body)
	}
	if res, body := do(t, "POST", api+"/repos/acme/web/releases", mainTok, map[string]any{"tag_name": "v1"}); res.StatusCode != 201 || !strings.Contains(body["upload_url"].(string), "uploads.github.com") {
		t.Fatalf("release: %d %v", res.StatusCode, body)
	}
	if res, _ := do(t, "POST", srv.URL+"/uploads.github.com/repos/acme/web/releases/1/assets?name=a.zip", mainTok, map[string]any{}); res.StatusCode != 201 {
		t.Fatalf("asset: %d", res.StatusCode)
	}
	// An attachment: named by repository_id, answered with its URL.
	att := srv.URL + "/uploads.github.com/user-attachments/assets?name=shot.png&content_type=image%2Fpng&repository_id="
	if res, body := do(t, "POST", att+"42", mainTok, map[string]any{"png": true}); res.StatusCode != 201 || !strings.HasPrefix(body["url"].(string), "https://github.com/user-attachments/assets/") {
		t.Fatalf("attachment: %d %v", res.StatusCode, body)
	}
	if a := f.Attachments(); len(a) != 1 || a[0].Repository != "acme/web" || a[0].Name != "shot.png" || a[0].ContentType != "image/png" || a[0].Size != int64(len(`{"png":true}`)) {
		t.Fatalf("attachments: %+v", a)
	}
	if res, _ := do(t, "POST", att+"43", mainTok, map[string]any{"png": true}); res.StatusCode != 404 {
		t.Fatalf("an attachment to an unknown repository: %d", res.StatusCode)
	}
	if res, _ := do(t, "POST", att+"42", "nope", map[string]any{"png": true}); res.StatusCode != 401 {
		t.Fatalf("an attachment with a bad token: %d", res.StatusCode)
	}
	if err := f.Rename("acme/web", "acme/site"); err != nil {
		t.Fatal(err)
	}
	if res, _ := do(t, "GET", api+"/repos/acme/web/issues", mainTok, nil); res.StatusCode != 301 || res.Header.Get("Location") != "https://api.github.com/repositories/42/issues" {
		t.Fatalf("rename: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res, body := do(t, "GET", api+"/repositories/42", mainTok, nil); res.StatusCode != 200 || body["full_name"] != "acme/site" {
		t.Fatalf("by id: %d %v", res.StatusCode, body)
	}
	_, body = do(t, "POST", api+"/graphql", mainTok, map[string]any{"query": "query RepositoryInfo { repository(owner:\"acme\",name:\"site\") { name nameWithOwner } }"})
	if body["data"].(map[string]any)["repository"].(map[string]any)["nameWithOwner"] != "acme/site" {
		t.Fatalf("repository: %v", body)
	}
	calls := f.Calls()
	if len(calls) < 5 || calls[0].Token != "main" || calls[4].Token != "invalid" {
		t.Fatalf("calls: %+v", calls)
	}
	for _, c := range calls {
		if strings.Contains(c.Token, "TOKEN") {
			t.Fatal("token value recorded")
		}
	}
}

func git(t *testing.T, dir string, wantOK bool, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	out, err := c.CombinedOutput()
	if (err == nil) != wantOK {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	f, srv := newFake(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	work := t.TempDir()
	git(t, work, false, "clone", "-q", srv.URL+"/github.com/acme/web.git", "anon")
	git(t, work, true, "clone", "-q", "http://x:"+mainTok+"@"+host+"/github.com/Acme/Web.git", "w")
	repo := filepath.Join(work, "w")
	if _, err := os.Stat(filepath.Join(repo, "README.md")); err != nil {
		t.Fatal("clone has no README")
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, repo, true, "add", "a.txt")
	git(t, repo, true, "commit", "-q", "-m", "a")
	git(t, repo, true, "push", "-q", "origin", "main")
	if err := os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte("on: push\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, repo, true, "add", ".github")
	git(t, repo, true, "commit", "-q", "-m", "ci")
	out := git(t, repo, false, "push", "origin", "main")
	if !strings.Contains(out, "without `workflow` scope") {
		t.Fatalf("workflow refusal: %s", out)
	}
	git(t, repo, true, "push", "-q", "http://x:"+workflowTok+"@"+host+"/github.com/acme/web.git", "main")
	git(t, repo, true, "push", "-q", "origin", "main:refs/heads/side")
	var labels []string
	for _, c := range f.Calls() {
		labels = append(labels, c.Token)
	}
	if !strings.Contains(strings.Join(labels, ","), "workflow") {
		t.Fatalf("calls: %v", labels)
	}
}

func TestLFS(t *testing.T) {
	_, srv := newFake(t)
	req, _ := http.NewRequest("POST", srv.URL+"/github.com/acme/web.git/info/lfs/objects/batch", strings.NewReader(`{"operation":"upload","objects":[{"oid":"abc","size":3}]}`))
	req.SetBasicAuth("x", mainTok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Objects []struct {
			Actions map[string]struct {
				Href string `json:"href"`
			} `json:"actions"`
		} `json:"objects"`
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	res.Body.Close()
	href := out.Objects[0].Actions["upload"].Href
	if !strings.HasSuffix(href, "/storage/abc") {
		t.Fatalf("href %q", href)
	}
	put, _ := http.NewRequest("PUT", href, strings.NewReader("xyz"))
	if res, err := http.DefaultClient.Do(put); err != nil || res.StatusCode != 200 {
		t.Fatalf("put: %v", err)
	}
	if res, err := http.Get(href); err != nil || res.StatusCode != 200 {
		t.Fatalf("get: %v", err)
	}
}

package fjscope

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// fakeRes: aquarat/old was renamed to aquarat/new; aquarat/missing does not exist; repository
// 42 is aquarat/x; every team belongs to MyOrg; every repository has the branches and tags of
// fakeRefs, and a lookup of the branch "unreachable" fails.
type fakeRes struct{}

var fakeRefs = []string{
	"refs/heads/main", "refs/heads/dev", "refs/heads/feature/y", "refs/tags/v1", "refs/tags/dev",
	// Names git could read as commit IDs: refused although they exist.
	"refs/heads/abc123", "refs/heads/x-1-gdeadbeef12", "refs/tags/2024",
}

func (fakeRes) RefExists(_ context.Context, _, ref string) (bool, error) {
	if ref == "refs/heads/unreachable" {
		return false, errors.New("no answer")
	}
	return slices.Contains(fakeRefs, ref), nil
}

func (fakeRes) Canonical(_ context.Context, name string) (string, error) {
	switch name {
	case "aquarat/old":
		return "Aquarat/New", nil
	case "aquarat/missing":
		return "", errors.New("not found")
	}
	return name, nil
}

func (fakeRes) RepoByID(_ context.Context, id int64) (string, error) {
	if id == 42 {
		return "aquarat/x", nil
	}
	return "", errors.New("not found")
}

func (fakeRes) PullFiles(_ context.Context, name string, n int64) ([]string, error) {
	switch n {
	case 66:
		return []string{"README.md", ".forgejo/workflows/leak.yml"}, nil
	case 67:
		return nil, errors.New("not found")
	}
	return []string{"README.md", "src/main.go"}, nil
}

func (fakeRes) TeamOrg(_ context.Context, id int64) (string, error) {
	if id == 7 {
		return "MyOrg", nil
	}
	return "", errors.New("not found")
}

const bot = "aqmas-agent"

func classify(method, path, query, body string) (Need, error) {
	r := Request{Method: method, Path: path, RawQuery: query, Login: bot}
	if NeedsBody(method, path) {
		r.Body = []byte(body)
	}
	return Classify(context.Background(), r, fakeRes{})
}

// Deliberately refused operations of routes.txt. Everything below /admin and /activitypub is
// refused whole (site administration and federation are never proxied, docs/FORGEJO.md §2.1).
var refusedPrefixes = []string{"/admin/", "/activitypub/"}

var refusedTemplates = map[string]string{
	"GET /actions/run":                              "runner protocol: needs a running job's automatic token",
	"POST /orgs":                                    "creating an organisation: no capability covers it",
	"POST /user/activitypub/follow":                 "ActivityPub federation",
	"GET /users/{username}/tokens":                  "basic auth only",
	"POST /users/{username}/tokens":                 "basic auth only",
	"DELETE /users/{username}/tokens/{token}":       "basic auth only",
	"DELETE /repos/{owner}/{repo}/flags":            "repository flags are site administration",
	"GET /repos/{owner}/{repo}/flags":               "repository flags are site administration",
	"PUT /repos/{owner}/{repo}/flags":               "repository flags are site administration",
	"DELETE /repos/{owner}/{repo}/flags/{flag}":     "repository flags are site administration",
	"GET /repos/{owner}/{repo}/flags/{flag}":        "repository flags are site administration",
	"PUT /repos/{owner}/{repo}/flags/{flag}":        "repository flags are site administration",
	"POST /repos/{owner}/{repo}/sync_fork":          "reads the fork's parent, which aqmas cannot attribute",
	"POST /repos/{owner}/{repo}/sync_fork/{branch}": "reads the fork's parent, which aqmas cannot attribute",
	"DELETE /repos/{owner}/{repo}/hooks/git/{id}":   "server-side git hooks run code on the Forgejo host",
	"PATCH /repos/{owner}/{repo}/hooks/git/{id}":    "server-side git hooks run code on the Forgejo host",
}

// Bodies for the routes.txt operations whose decision reads one.
var routeBodies = map[string]string{
	"POST /repos/{owner}/{repo}/branches":                      `{"new_branch_name":"b","old_ref_name":"main"}`,
	"POST /repos/{owner}/{repo}/tags":                          `{"tag_name":"v1","target":"main"}`,
	"POST /repos/{owner}/{repo}/releases":                      `{"tag_name":"v1","target_commitish":"main"}`,
	"PATCH /repos/{owner}/{repo}/releases/{id}":                `{"name":"v1"}`,
	"POST /org/{org}/repos":                                    `{"name":"new"}`,
	"POST /orgs/{org}/repos":                                   `{"name":"new"}`,
	"POST /user/repos":                                         `{"name":"new"}`,
	"POST /repos/migrate":                                      `{"clone_addr":"https://example.com/a.git","repo_name":"new"}`,
	"PATCH /repos/{owner}/{repo}":                              `{"description":"d"}`,
	"POST /repos/{owner}/{repo}/contents":                      `{"files":[{"operation":"create","path":"a.txt","content":""}]}`,
	"PUT /repos/{owner}/{repo}/contents/{filepath}":            `{"sha":"abc","content":""}`,
	"POST /repos/{owner}/{repo}/forks":                         `{}`,
	"POST /repos/{owner}/{repo}/issues/{index}/blocks":         `{"owner":"aquarat","repo":"x","index":2}`,
	"DELETE /repos/{owner}/{repo}/issues/{index}/blocks":       `{"owner":"aquarat","repo":"x","index":2}`,
	"POST /repos/{owner}/{repo}/issues/{index}/dependencies":   `{"owner":"aquarat","repo":"x","index":2}`,
	"DELETE /repos/{owner}/{repo}/issues/{index}/dependencies": `{"owner":"aquarat","repo":"x","index":2}`,
	"POST /repos/{owner}/{repo}/pulls":                         `{"head":"dev","base":"main","title":"t"}`,
	"POST /repos/{owner}/{repo}/pulls/{index}/reviews":         `{"event":"COMMENT","body":"b"}`,
	"POST /repos/{owner}/{repo}/pulls/{index}/reviews/{id}":    `{"event":"COMMENT","body":"b"}`,
	"POST /repos/{template_owner}/{template_repo}/generate":    `{"owner":"aquarat","name":"new"}`,
}

var paramRE = regexp.MustCompile(`\{[^}]+\}`)

// fill replaces each {param} of a routes.txt path with a plausible value.
func fill(path string) string {
	return paramRE.ReplaceAllStringFunc(path, func(p string) string {
		switch p[1 : len(p)-1] {
		case "owner", "username", "user", "template_owner", "collaborator", "target":
			return "aquarat"
		case "org":
			return "myorg"
		case "repo", "reponame", "template_repo", "repo_name":
			return "x"
		case "id":
			if strings.HasPrefix(path, "/teams/") {
				return "7"
			}
			if strings.HasPrefix(path, "/repositories/") {
				return "42"
			}
			return "5"
		case "index":
			return "3"
		case "filepath":
			return "src/main.go"
		case "basehead":
			return "main...dev"
		case "diffType":
			return "diff"
		case "archive":
			return "main.zip"
		}
		return "v1"
	})
}

func readRoutes(t *testing.T) []string {
	t.Helper()
	f, err := os.Open("testdata/routes.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		l := strings.TrimSpace(s.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func shapeOf(line string) string { return paramRE.ReplaceAllString(line, "{}") }

func isRefusal(err error, code string) bool {
	var r *Refusal
	return errors.As(err, &r) && r.Code == code
}

// TestEveryRoute: every operation of routes.txt classifies, or is deliberately refused.
func TestEveryRoute(t *testing.T) {
	lines := readRoutes(t)
	seen := map[string]bool{}
	for _, line := range lines {
		method, path, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("bad line %q", line)
		}
		seen[line] = true
		body, hasBody := routeBodies[line]
		if NeedsBody(method, fill(path)) != hasBody {
			t.Errorf("%s: NeedsBody is %v, the test has a body: %v", line, !hasBody, hasBody)
		}
		n, err := classify(method, fill(path), "", body)
		deliberate := refusedTemplates[line] != ""
		for _, p := range refusedPrefixes {
			deliberate = deliberate || strings.HasPrefix(path, p)
		}
		if deliberate {
			var r *Refusal
			if !errors.As(err, &r) || r.Code != "refused" || r.Status != http.StatusForbidden || r.Message == unknownRoute {
				t.Errorf("%s: want a deliberate refusal, got %+v, %v", line, n, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: neither classified nor deliberately refused: %v", line, err)
			continue
		}
		if shapeOf(n.Route) != shapeOf(line) {
			t.Errorf("%s: matched %s", line, n.Route)
		}
		if fjaccess.LevelRank(n.Level) < 0 {
			t.Errorf("%s: level %q", line, n.Level)
		}
		// Reads, except a runner registration token: Forgejo makes it on first read and it lasts.
		reads := method == http.MethodGet && !strings.HasSuffix(path, "/registration-token") || method == "POST" && strings.HasPrefix(path, "/mark")
		if n.Write == reads {
			t.Errorf("%s: Write %v", line, n.Write)
		}
		if n.Level == fjaccess.LevelRead && !reads && !slices.Contains(n.Caps, fjaccess.CapForks) {
			t.Errorf("%s: a write at level read", line)
		}
		for _, c := range n.Caps {
			if _, ok := fjaccess.Lookup(c); !ok {
				t.Errorf("%s: unknown capability %q", line, c)
			}
		}
		if hasBody && n.Body == nil {
			t.Errorf("%s: read the body but Need.Body is nil", line)
		}
		// HEAD is the GET operation.
		if method == http.MethodGet {
			h, err := classify(http.MethodHead, fill(path), "", "")
			if err != nil || h.Route != "HEAD"+strings.TrimPrefix(n.Route, "GET") {
				t.Errorf("HEAD %s: %+v, %v", path, h, err)
			}
		}
	}
	for tmpl := range refusedTemplates {
		if !seen[tmpl] {
			t.Errorf("refused template %q is not in routes.txt", tmpl)
		}
	}
	for tmpl := range routeBodies {
		if !seen[tmpl] {
			t.Errorf("body template %q is not in routes.txt", tmpl)
		}
	}
	// The catalogue holds nothing routes.txt does not.
	shapes := map[string]bool{}
	for _, l := range lines {
		shapes[shapeOf(l)] = true
	}
	for _, e := range catalogue {
		segs, _ := parseTemplate(e.path)
		if !shapes[e.method+" "+shape(segs)] {
			t.Errorf("catalogue entry %s %s is not in routes.txt", e.method, e.path)
		}
	}
}

type want struct {
	level  string
	caps   []string
	repos  []string
	owners []string
	route  string
	write  bool
	body   string // when set, the re-serialised body
}

func TestClassify(t *testing.T) {
	R, W := fjaccess.LevelRead, fjaccess.LevelWrite
	x := []string{"aquarat/x"}
	cases := []struct {
		method, path, query, body string
		want                      want
	}{
		{"GET", "/version", "", "", want{R, nil, nil, nil, "GET /version", false, ""}},
		{"GET", "/user", "", "", want{R, nil, nil, nil, "GET /user", false, ""}},
		{"GET", "/settings/api", "", "", want{R, nil, nil, nil, "GET /settings/api", false, ""}},
		{"POST", "/markdown", "", "", want{R, []string{"account"}, nil, nil, "POST /markdown", false, ""}},
		{"POST", "/markup", "", "", want{R, []string{"account"}, nil, nil, "POST /markup", false, ""}},

		// Repository reads and writes.
		// Branches, tags and releases from a branch or tag; a merge that lands a workflow file.
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","old_ref_name":"refs/heads/main"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":"refs/heads/main"}`}},
		{"POST", "/repos/aquarat/x/tags", "", `{"tag_name":"v1"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/tags", true, `{"tag_name":"v1"}`}},
		// What they start from goes on as the full name of a branch or tag the repository has
		// (a plain name is the branch when both exist), under the field's exact name.
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","old_ref_name":"main"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":"refs/heads/main"}`}},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","OLD_REF_NAME":"v1"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":"refs/tags/v1"}`}},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","old_ref_name":"dev"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":"refs/heads/dev"}`}},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","old_ref_name":"refs/tags/dev"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":"refs/tags/dev"}`}},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","old_branch_name":"feature/y","old_ref_name":""}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":"refs/heads/feature/y"}`}},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"b","old_ref_name":null}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/branches", true, `{"new_branch_name":"b","old_ref_name":null}`}},
		{"POST", "/repos/aquarat/x/tags", "", `{"tag_name":"v2","target":"main"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/tags", true, `{"tag_name":"v2","target":"refs/heads/main"}`}},
		{"POST", "/repos/aquarat/x/releases", "", `{"tag_name":"v2","target_commitish":"v1"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/releases", true, `{"tag_name":"v2","target_commitish":"refs/tags/v1"}`}},
		{"PATCH", "/repos/aquarat/x/releases/3", "", `{"Target_Commitish":"main"}`, want{W, nil, x, nil, "PATCH /repos/{o}/{r}/releases/{release}", true, `{"target_commitish":"refs/heads/main"}`}},
		{"PATCH", "/repos/aquarat/x/releases/3", "", `{"name":"n"}`, want{W, nil, x, nil, "PATCH /repos/{o}/{r}/releases/{release}", true, `{"name":"n"}`}},
		{"POST", "/repos/aquarat/x/pulls/5/merge", "", "", want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls/{n}/merge", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/66/merge", "", "", want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/merge", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/66/update", "", "", want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/update", true, ""}},
		// A runner registration token is made on first read and lasts: a write.
		{"GET", "/repos/aquarat/x/actions/runners/registration-token", "", "", want{W, []string{"admin"}, x, nil, "GET /repos/{o}/{r}/actions/runners/registration-token", true, ""}},
		{"GET", "/repos/aquarat/x/issues", "state=open&labels=a&labels=b", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/issues", false, ""}},
		{"HEAD", "/repos/aquarat/x/issues", "", "", want{R, nil, x, nil, "HEAD /repos/{o}/{r}/issues", false, ""}},
		{"GET", "/repos/Aquarat/X/issues", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/issues", false, ""}},
		{"PATCH", "/repos/aquarat/x/issues/3", "", "", want{W, nil, x, nil, "PATCH /repos/{o}/{r}/issues/{n}", true, ""}},
		{"POST", "/repos/aquarat/x/issues/3/comments", "", "", want{W, nil, x, nil, "POST /repos/{o}/{r}/issues/{n}/comments", true, ""}},
		{"GET", "/repos/aquarat/x/issues/comments", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/issues/comments", false, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/merge", "", "", want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls/{n}/merge", true, ""}},
		{"GET", "/repos/aquarat/x/pulls/3.diff", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/pulls/{n}.{diffType}", false, ""}},
		{"GET", "/repos/aquarat/x/pulls/main/aquarat:dev", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/pulls/{base}/{head}", false, ""}},
		{"GET", "/repos/aquarat/x/contents/a/b/c.go", "ref=main", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/contents/{path}", false, ""}},
		{"GET", "/repos/aquarat/x/git/refs/heads/main", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/git/refs/{ref}", false, ""}},
		{"GET", "/repos/aquarat/x/branches/feature/y", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/branches/{branch}", false, ""}},
		{"GET", "/repos/aquarat/x/actions/runs/9/logs", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/actions/runs/{run}/logs", false, ""}},
		{"GET", "/repos/aquarat/x/branch_protections", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/branch_protections", false, ""}},
		{"POST", "/repos/aquarat/x/releases/1/assets", "name=a.tgz", "", want{W, nil, x, nil, "POST /repos/{o}/{r}/releases/{release}/assets", true, ""}},
		{"PUT", "/repos/aquarat/x/subscription", "", "", want{W, nil, x, nil, "PUT /repos/{o}/{r}/subscription", true, ""}},

		// Admin, secrets, actions, delete.
		{"GET", "/repos/aquarat/x/hooks", "", "", want{R, []string{"admin"}, x, nil, "GET /repos/{o}/{r}/hooks", false, ""}},
		{"GET", "/repos/aquarat/x/hooks/git", "", "", want{R, []string{"admin"}, x, nil, "GET /repos/{o}/{r}/hooks/git", false, ""}},
		{"GET", "/repos/aquarat/x/keys", "", "", want{R, []string{"admin"}, x, nil, "GET /repos/{o}/{r}/keys", false, ""}},
		{"GET", "/repos/aquarat/x/collaborators/bob/permission", "", "", want{R, []string{"admin"}, x, nil, "GET /repos/{o}/{r}/collaborators/{u}/permission", false, ""}},

		{"POST", "/repos/aquarat/x/branch_protections", "", "", want{W, []string{"admin"}, x, nil, "POST /repos/{o}/{r}/branch_protections", true, ""}},
		{"PUT", "/repos/aquarat/x/topics", "", "", want{W, []string{"admin"}, x, nil, "PUT /repos/{o}/{r}/topics", true, ""}},
		{"POST", "/repos/aquarat/x/convert", "", "", want{W, []string{"admin"}, x, nil, "POST /repos/{o}/{r}/convert", true, ""}},
		{"POST", "/repos/aquarat/x/push_mirrors-sync", "", "", want{W, []string{"admin"}, x, nil, "POST /repos/{o}/{r}/push_mirrors-sync", true, ""}},
		{"GET", "/repos/aquarat/x/actions/secrets", "", "", want{R, []string{"secrets"}, x, nil, "GET /repos/{o}/{r}/actions/secrets", false, ""}},
		{"PUT", "/repos/aquarat/x/actions/variables/V", "", "", want{W, []string{"secrets"}, x, nil, "PUT /repos/{o}/{r}/actions/variables/{variable}", true, ""}},
		{"POST", "/repos/aquarat/x/actions/workflows/ci.yml/dispatches", "", "", want{W, []string{"actions"}, x, nil, "POST /repos/{o}/{r}/actions/workflows/{workflow}/dispatches", true, ""}},
		{"POST", "/repos/aquarat/x/actions/runs/9/rerun", "", "", want{W, []string{"actions"}, x, nil, "POST /repos/{o}/{r}/actions/runs/{run}/rerun", true, ""}},
		{"POST", "/repos/aquarat/x/actions/jobs/9/rerun", "", "", want{W, []string{"actions"}, x, nil, "POST /repos/{o}/{r}/actions/jobs/{job}/rerun", true, ""}},
		{"DELETE", "/repos/aquarat/x/actions/artifacts/9", "", "", want{W, []string{"actions"}, x, nil, "DELETE /repos/{o}/{r}/actions/artifacts/{artifact}", true, ""}},
		{"DELETE", "/repos/aquarat/x", "", "", want{W, []string{"delete"}, x, nil, "DELETE /repos/{o}/{r}", true, ""}},
		{"POST", "/repos/aquarat/x/transfer", "", "", want{W, []string{"delete"}, x, nil, "POST /repos/{o}/{r}/transfer", true, ""}},
		{"POST", "/repos/aquarat/x/transfer/accept", "", "", want{W, []string{"delete"}, x, nil, "POST /repos/{o}/{r}/transfer/accept", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews/4/dismissals", "", "", want{W, []string{"admin"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews/{review}/dismissals", true, ""}},

		// Repository settings and renames (body).
		{"PATCH", "/repos/aquarat/x", "", `{ "description": "d",  "private": true }`, want{W, []string{"admin"}, x, nil, "PATCH /repos/{o}/{r}", true, `{"description":"d","private":true}`}},
		{"PATCH", "/repos/aquarat/x", "", ``, want{W, []string{"admin"}, x, nil, "PATCH /repos/{o}/{r}", true, `{}`}},
		{"PATCH", "/repos/aquarat/x", "", `{"name":"y"}`, want{W, []string{"admin", "delete"}, x, nil, "PATCH /repos/{o}/{r}", true, `{"name":"y"}`}},
		{"PATCH", "/repos/aquarat/x", "", `{"Name":"y"}`, want{W, []string{"admin", "delete"}, x, nil, "PATCH /repos/{o}/{r}", true, ""}},
		{"PATCH", "/repos/aquarat/x", "", `{"name":""}`, want{W, []string{"admin", "delete"}, x, nil, "PATCH /repos/{o}/{r}", true, ""}},
		{"PATCH", "/repos/aquarat/x", "", `{"name":"X"}`, want{W, []string{"admin"}, x, nil, "PATCH /repos/{o}/{r}", true, ""}},
		{"PATCH", "/repos/aquarat/x", "", `{"name":null}`, want{W, []string{"admin"}, x, nil, "PATCH /repos/{o}/{r}", true, ""}},

		// Reviews (body).
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"APPROVED"}`, want{W, []string{"approve"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews", true, `{"event":"APPROVED"}`}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"approved"}`, want{W, []string{"approve"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"Event":"Approved","body":"lgtm"}`, want{W, []string{"approve"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"COMMENT","body":"nit"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"REQUEST_CHANGES","body":"no"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", ``, want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews", true, `{}`}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews/4", "", `{"event":"APPROVED"}`, want{W, []string{"approve"}, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews/{review}", true, ""}},
		{"POST", "/repos/aquarat/x/pulls/3/reviews/4", "", `{"event":"comment"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls/{n}/reviews/{review}", true, ""}},

		// Contents: workflow paths.
		{"PUT", "/repos/aquarat/x/contents/.forgejo/workflows/ci.yml", "", `{"sha":"a","content":""}`, want{W, []string{"workflows"}, x, nil, "PUT /repos/{o}/{r}/contents/{path}", true, ""}},
		{"PUT", "/repos/aquarat/x/contents/src/a.go", "", `{"sha":"a","content":""}`, want{W, nil, x, nil, "PUT /repos/{o}/{r}/contents/{path}", true, `{"content":"","sha":"a"}`}},
		{"PUT", "/repos/aquarat/x/contents/src/a.go", "", `{"sha":"a","content":"","from_path":".gitea/workflows/x.yml"}`, want{W, []string{"workflows"}, x, nil, "PUT /repos/{o}/{r}/contents/{path}", true, ""}},
		{"PUT", "/repos/aquarat/x/contents/.forgejo/workflows", "", `{"sha":"a","content":""}`, want{W, []string{"workflows"}, x, nil, "PUT /repos/{o}/{r}/contents/{path}", true, ""}},
		{"POST", "/repos/aquarat/x/contents/.GitHub/Workflows/x.yml", "", "", want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/contents/{path}", true, ""}},
		{"DELETE", "/repos/aquarat/x/contents/.forgejo/workflows/ci.yml", "", "", want{W, []string{"workflows"}, x, nil, "DELETE /repos/{o}/{r}/contents/{path}", true, ""}},
		{"POST", "/repos/aquarat/x/contents/docs/a.md", "", "", want{W, nil, x, nil, "POST /repos/{o}/{r}/contents/{path}", true, ""}},
		{"POST", "/repos/aquarat/x/contents/.forgejo/workflow.yml", "", "", want{W, nil, x, nil, "POST /repos/{o}/{r}/contents/{path}", true, ""}},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"operation":"create","path":"src/a"},{"operation":"update","path":"./.forgejo//workflows/a.yml"}]}`, want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/contents", true, ""}},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"operation":"update","path":"src/a","from_path":"/.github/workflows/a.yml"}]}`, want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/contents", true, ""}},
		{"POST", "/repos/aquarat/x/contents", "", `{"Files":[{"Path":".GITEA/workflows/a.yml"}]}`, want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/contents", true, ""}},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"operation":"create","path":"src/a"},{"operation":"delete","path":"docs/b"}]}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/contents", true, ""}},
		{"POST", "/repos/aquarat/x/diffpatch", "", "", want{W, []string{"workflows"}, x, nil, "POST /repos/{o}/{r}/diffpatch", true, ""}},

		// Forks and creating calls (body).
		{"POST", "/repos/aquarat/x/forks", "", ``, want{R, []string{"forks"}, []string{"aqmas-agent/x", "aquarat/x"}, nil, "POST /repos/{o}/{r}/forks", true, `{}`}},
		{"POST", "/repos/aquarat/x/forks", "", `{"organization":"MyOrg","name":"y"}`, want{R, []string{"forks"}, []string{"aquarat/x", "myorg/y"}, nil, "POST /repos/{o}/{r}/forks", true, ""}},
		{"POST", "/repos/aquarat/x/generate", "", `{"owner":"MyOrg","name":"new","git_content":true}`, want{W, []string{"create"}, []string{"aquarat/x", "myorg/new"}, nil, "POST /repos/{o}/{r}/generate", true, ""}},
		{"POST", "/user/repos", "", `{"name":"New","private":true}`, want{W, []string{"create"}, []string{"aqmas-agent/new"}, nil, "POST /user/repos", true, `{"name":"New","private":true}`}},
		{"POST", "/orgs/MyOrg/repos", "", `{"name":"svc"}`, want{W, []string{"create"}, []string{"myorg/svc"}, nil, "POST /orgs/{org}/repos", true, ""}},
		{"POST", "/org/myorg/repos", "", `{"name":"svc"}`, want{W, []string{"create"}, []string{"myorg/svc"}, nil, "POST /org/{org}/repos", true, ""}},
		{"POST", "/repos/migrate", "", `{"clone_addr":"https://example.com/a.git","repo_name":"m"}`, want{W, []string{"create"}, []string{"aqmas-agent/m"}, nil, "POST /repos/migrate", true, ""}},
		{"POST", "/repos/migrate", "", `{"clone_addr":"https://example.com/a.git","repo_owner":"MyOrg","repo_name":"m","uid":0}`, want{W, []string{"create"}, []string{"myorg/m"}, nil, "POST /repos/migrate", true, ""}},

		// Pull requests, comparisons and issue links (body).
		{"POST", "/repos/aquarat/x/pulls", "", `{"head":"aquarat:dev","base":"main","title":"t"}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/pulls", true, ""}},
		{"GET", "/repos/aquarat/x/compare/main...dev", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/compare/{basehead}", false, ""}},
		{"GET", "/repos/aquarat/x/compare/main...Aquarat:feature/y", "", "", want{R, nil, x, nil, "GET /repos/{o}/{r}/compare/{basehead}", false, ""}},
		{"POST", "/repos/aquarat/x/issues/3/dependencies", "", `{"owner":"Other","repo":"Y","index":1}`, want{W, nil, []string{"aquarat/x", "other/y"}, nil, "POST /repos/{o}/{r}/issues/{n}/dependencies", true, ""}},
		{"DELETE", "/repos/aquarat/x/issues/3/blocks", "", `{"owner":"aquarat","repo":"x","index":1}`, want{W, nil, x, nil, "DELETE /repos/{o}/{r}/issues/{n}/blocks", true, ""}},
		{"POST", "/repos/aquarat/x/issues/3/blocks", "", `{"index":1}`, want{W, nil, x, nil, "POST /repos/{o}/{r}/issues/{n}/blocks", true, ""}},

		// Account, organisations, teams, the bot, packages.
		{"GET", "/user/repos", "", "", want{R, []string{"account"}, nil, nil, "GET /user/repos", false, ""}},
		{"GET", "/user/starred", "", "", want{R, []string{"account"}, nil, nil, "GET /user/starred", false, ""}},
		{"PUT", "/user/starred/other/y", "", "", want{W, []string{"account"}, nil, nil, "PUT /user/starred/{o}/{r}", true, ""}},
		{"PUT", "/user/following/alice", "", "", want{W, []string{"account"}, nil, nil, "PUT /user/following/{u}", true, ""}},
		{"GET", "/users/Alice/repos", "", "", want{R, []string{"account"}, nil, nil, "GET /users/{u}/repos", false, ""}},
		{"GET", "/users/search", "q=al", "", want{R, []string{"account"}, nil, nil, "GET /users/search", false, ""}},
		{"GET", "/repos/search", "q=x", "", want{R, []string{"account"}, nil, nil, "GET /repos/search", false, ""}},
		{"GET", "/repos/issues/search", "q=x", "", want{R, []string{"account"}, nil, nil, "GET /repos/issues/search", false, ""}},
		{"GET", "/notifications", "status-types=unread&status-types=pinned", "", want{R, []string{"account"}, nil, nil, "GET /notifications", false, ""}},
		{"PUT", "/notifications", "", "", want{W, []string{"account"}, nil, nil, "PUT /notifications", true, ""}},
		{"GET", "/repositories/42", "", "", want{R, nil, x, nil, "GET /repositories/{id}", false, ""}},
		{"GET", "/orgs/myorg", "", "", want{R, []string{"account"}, nil, nil, "GET /orgs/{org}", false, ""}},
		{"GET", "/orgs/myorg/members", "", "", want{R, []string{"account"}, nil, nil, "GET /orgs/{org}/members", false, ""}},
		{"GET", "/orgs/MyOrg/teams", "", "", want{R, []string{"org"}, nil, []string{"myorg"}, "GET /orgs/{org}/teams", false, ""}},
		{"GET", "/orgs/myorg/hooks", "", "", want{R, []string{"org"}, nil, []string{"myorg"}, "GET /orgs/{org}/hooks", false, ""}},
		{"PATCH", "/orgs/myorg", "", "", want{W, []string{"org"}, nil, []string{"myorg"}, "PATCH /orgs/{org}", true, ""}},
		{"POST", "/orgs/myorg/labels", "", "", want{W, []string{"org"}, nil, []string{"myorg"}, "POST /orgs/{org}/labels", true, ""}},
		{"GET", "/orgs/myorg/actions/secrets", "", "", want{R, []string{"org", "secrets"}, nil, []string{"myorg"}, "GET /orgs/{org}/actions/secrets", false, ""}},
		{"PUT", "/orgs/myorg/actions/secrets/S", "", "", want{W, []string{"org", "secrets"}, nil, []string{"myorg"}, "PUT /orgs/{org}/actions/secrets/{secret}", true, ""}},
		{"POST", "/orgs/myorg/rename", "", "", want{W, []string{"delete", "org"}, nil, []string{"myorg"}, "POST /orgs/{org}/rename", true, ""}},
		{"GET", "/teams/7", "", "", want{R, []string{"account"}, nil, nil, "GET /teams/{id}", false, ""}},
		{"GET", "/teams/7/members", "", "", want{R, []string{"account"}, nil, nil, "GET /teams/{id}/members", false, ""}},
		{"PATCH", "/teams/7", "", "", want{W, []string{"org"}, nil, []string{"myorg"}, "PATCH /teams/{id}", true, ""}},
		{"PUT", "/teams/7/members/bob", "", "", want{W, []string{"org"}, nil, []string{"myorg"}, "PUT /teams/{id}/members/{u}", true, ""}},
		{"PUT", "/teams/7/repos/myorg/svc", "", "", want{W, []string{"admin", "org"}, []string{"myorg/svc"}, []string{"myorg"}, "PUT /teams/{id}/repos/{o}/{r}", true, ""}},
		{"GET", "/user/settings", "", "", want{R, []string{"user"}, nil, nil, "GET /user/settings", false, ""}},
		{"POST", "/user/keys", "", "", want{W, []string{"user"}, nil, nil, "POST /user/keys", true, ""}},
		{"GET", "/user/actions/runners/registration-token", "", "", want{W, []string{"user"}, nil, nil, "GET /user/actions/runners/registration-token", true, ""}},
		{"PUT", "/user/actions/secrets/S", "", "", want{W, []string{"secrets", "user"}, nil, nil, "PUT /user/actions/secrets/{secret}", true, ""}},
		{"GET", "/user/actions/variables", "", "", want{R, []string{"secrets", "user"}, nil, nil, "GET /user/actions/variables", false, ""}},
		{"GET", "/packages/aquarat", "", "", want{R, []string{"account"}, nil, nil, "GET /packages/{owner}", false, ""}},
		{"DELETE", "/packages/aquarat/npm/pkg/1.0.0", "", "", want{W, []string{"packages"}, nil, []string{"aquarat"}, "DELETE /packages/{owner}/{type}/{name}/{version}", true, ""}},
		{"POST", "/packages/aquarat/generic/pkg/-/unlink", "", "", want{W, []string{"packages"}, nil, []string{"aquarat"}, "POST /packages/{owner}/{type}/{name}/-/unlink", true, ""}},
		{"POST", "/packages/aquarat/generic/pkg/-/link/x", "", "", want{W, []string{"packages"}, x, []string{"aquarat"}, "POST /packages/{owner}/{type}/{name}/-/link/{r}", true, ""}},
	}
	for _, tc := range cases {
		name := tc.method + " " + tc.path
		n, err := classify(tc.method, tc.path, tc.query, tc.body)
		if err != nil {
			t.Errorf("%s %s: %v", name, tc.body, err)
			continue
		}
		w := tc.want
		if n.Level != w.level || !slices.Equal(n.Caps, w.caps) || !slices.Equal(n.Repositories, w.repos) ||
			!slices.Equal(n.Owners, w.owners) || n.Route != w.route || n.Write != w.write {
			t.Errorf("%s %s:\n got  level=%s caps=%v repos=%v owners=%v route=%q write=%v\n want level=%s caps=%v repos=%v owners=%v route=%q write=%v",
				name, tc.body, n.Level, n.Caps, n.Repositories, n.Owners, n.Route, n.Write,
				w.level, w.caps, w.repos, w.owners, w.route, w.write)
		}
		if n.Repositories == nil {
			t.Errorf("%s: Repositories is nil", name)
		}
		if NeedsBody(tc.method, tc.path) != (n.Body != nil) {
			t.Errorf("%s: NeedsBody %v but Body %q", name, NeedsBody(tc.method, tc.path), n.Body)
		}
		if w.body != "" && string(n.Body) != w.body {
			t.Errorf("%s: body %s, want %s", name, n.Body, w.body)
		}
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		method, path, query, body string
		code                      string
		status                    int
	}{
		// Refs that could carry workflow files no check has seen.
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"refs/pull/5/head"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"pull/5/head"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_branch_name":"refs/for/main/x"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","OLD_REF_NAME":"deadbeef12"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"main~1"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/tags", "", `{"tag_name":"v1","target":"refs/pull/5/head"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/releases", "", `{"tag_name":"v1","target_commitish":"0123456789abcdef0123456789abcdef01234567"}`, "refused", 403},
		{"PATCH", "/repos/aquarat/x/releases/3", "", `{"target_commitish":"refs/pull/1/head"}`, "refused", 403},
		// A commit ID as git abbreviates it (4 or more hex digits) or as git describe prints it
		// (…-gHEX), plain or after refs/heads/, also where a branch or tag has that name.
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"abcd"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"abc123"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"refs/heads/abc123"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"x-gdeadbeef12"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"x-1-gdeadbeef12"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"refs/heads/x-1-gdeadbeef12"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"refs/heads/x-1-gdead"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"v1-1-g0123456789abcdef0123456789abcdef01234567"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_branch_name":"abc123"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/tags", "", `{"tag_name":"v9","target":"refs/tags/2024"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/tags", "", `{"tag_name":"v9","target":"x-gdeadbeef12"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/releases", "", `{"tag_name":"v9","target_commitish":"abc123"}`, "refused", 403},
		{"PATCH", "/repos/aquarat/x/releases/3", "", `{"target_commitish":"x-1-gdeadbeef12"}`, "refused", 403},
		// A name that is no branch or tag of the repository, whatever else git finds under it.
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"FETCH_HEAD"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"HEAD"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"notes/commits"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"remotes/origin/main"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"heads/main"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"Pull/5/head"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"refs/heads/nosuch"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"refs/tags/main"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"main/"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"feature//y"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"./main"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"main\n"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_branch_name":"v1"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_branch_name":"refs/tags/v1"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/tags", "", `{"tag_name":"v9","target":"nosuch"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/releases", "", `{"tag_name":"v9","target_commitish":"tags/v1"}`, "refused", 403},
		// A lookup that fails is no answer.
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"unreachable"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/branches", "", `{"new_branch_name":"t","old_ref_name":"main","old_branch_name":"dev"}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/67/merge", "", "", "refused", 403},
		// Path attacks.
		{"GET", "/repos/aquarat/x/../y/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/./x/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/%2e%2e/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/contents/%2e%2e/%2e%2e/etc", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/contents/a/%2E%2E/b", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x%2Fy/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/contents/.forgejo%2fworkflows/a.yml", "", "", "bad_path", 400},
		{"GET", "/repos//x/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues/", "", "", "bad_path", 400},
		{"GET", "//version", "", "", "bad_path", 400},
		{"GET", `/repos/aquarat/x\issues`, "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x%5Cy/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x%00/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/contents/a%0ab", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x%zz/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x%4/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues%", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/%69ssues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/contents/a%2525b", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/contents/a%ffb", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues?", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues#a", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x y/issues", "", "", "bad_path", 400},
		{"GET", "repos/aquarat/x", "", "", "bad_path", 400},
		{"GET", "", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x.git/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/X.GIT", "", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x.wiki/issues", "", "", "bad_path", 400},
		{"GET", "/repos/aqua--rat/x/issues", "", "", "bad_path", 400},
		{"GET", "/repos/-aquarat/x/issues", "", "", "bad_path", 400},
		{"GET", "/users/Al%C3%AFce/repos", "", "", "bad_path", 400},
		{"GET", "/orgs/my--org/hooks", "", "", "bad_path", 400},

		// Methods.
		{"TRACE", "/version", "", "", "bad_request", 405},
		{"OPTIONS", "/repos/aquarat/x", "", "", "bad_request", 405},
		{"get", "/version", "", "", "bad_request", 405},
		{"PROPFIND", "/repos/aquarat/x", "", "", "bad_request", 405},

		// Queries.
		{"GET", "/repos/aquarat/x/issues", "token=abc", "", "bad_request", 400},
		{"GET", "/repos/aquarat/x/issues", "Access_Token=abc", "", "bad_request", 400},
		{"GET", "/repos/aquarat/x/issues", "%73udo=admin", "", "bad_request", 400},
		{"GET", "/repos/aquarat/x/issues", "q=%00", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues", "q=a%5Cb", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues", "q=%zz", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues", "q=a;b", "", "bad_path", 400},
		{"GET", "/repos/aquarat/x/issues", "q=a b", "", "bad_path", 400},
		{"PATCH", "/repos/aquarat/x", "name=y", `{}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "event=APPROVED", `{}`, "bad_request", 400},

		// Bodies.
		{"PATCH", "/repos/aquarat/x", "", `{"name":"a","name":"b"}`, "bad_request", 400},
		{"PATCH", "/repos/aquarat/x", "", `{"name":"x","NAME":"y"}`, "bad_request", 400},
		{"PATCH", "/repos/aquarat/x", "", `{"name":"x","ſtuff":1,"STUFF":2}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"path":"a","path":"b"}]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"path":"a","Path":".forgejo/workflows/x"}]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"COMMENT"} {"event":"APPROVED"}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"COMMENT"}x`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":"COMMENT",}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", "{\"event\":\"COMMENT\",\"body\":\"\xff\"}", "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `["APPROVED"]`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", `{"event":["APPROVED"]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/pulls/3/reviews", "", strings.Repeat("[", 100) + strings.Repeat("]", 100), "bad_request", 400},
		{"PATCH", "/repos/aquarat/x", "", `{"name":5}`, "bad_request", 400},
		{"PUT", "/repos/aquarat/x/contents/a.txt", "", ``, "bad_request", 400},
		{"PUT", "/repos/aquarat/x/contents/a.txt", "", `{"from_path":"a/../.forgejo/workflows/x.yml"}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"path":"a/../.forgejo/workflows/x.yml"}]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"path":".forgejo\\workflows\\x.yml"}]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[{"path":""}]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":[]}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/contents", "", `{"files":{"path":"a"}}`, "bad_request", 400},
		{"POST", "/user/repos", "", `{}`, "bad_request", 400},
		{"POST", "/user/repos", "", `{"name":"x.git"}`, "bad_request", 400},
		{"POST", "/user/repos", "", `{"name":"a/b"}`, "bad_request", 400},
		{"POST", "/orgs/myorg/repos", "", ``, "bad_request", 400},
		{"POST", "/repos/migrate", "", `{"repo_name":"m","uid":5}`, "refused", 403},
		{"POST", "/repos/migrate", "", `{"repo_name":"m","uid":"5"}`, "bad_request", 400},
		{"POST", "/repos/migrate", "", `{"repo_owner":"bad owner","repo_name":"m"}`, "bad_request", 400},
		{"POST", "/repos/migrate", "", `{"repo_owner":"myorg"}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/generate", "", `{"name":"new"}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/forks", "", `{"organization":"bad org"}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/issues/3/dependencies", "", `{"owner":"other","index":1}`, "bad_request", 400},
		{"POST", "/repos/aquarat/x/issues/3/dependencies", "", `{"owner":"aquarat","repo":"missing","index":1}`, "refused", 403},

		// Forks aqmas cannot attribute.
		{"POST", "/repos/aquarat/x/pulls", "", `{"head":"evil:dev","base":"main"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/pulls", "", `{"head":"evil/y:dev","base":"main"}`, "refused", 403},
		{"POST", "/repos/aquarat/x/pulls", "", `{"head":"dev","base":"evil:main"}`, "bad_request", 400},
		{"GET", "/repos/aquarat/x/compare/main...evil:dev", "", "", "refused", 403},
		{"GET", "/repos/aquarat/x/compare/evil:main..dev", "", "", "refused", 403},

		// Never proxied, or unknown.
		{"GET", "/admin/users", "", "", "refused", 403},
		{"POST", "/admin/users/bob/repos", "", "", "refused", 403},
		{"GET", "/admin/not/a/route", "", "", "refused", 403},
		{"GET", "/activitypub/actor", "", "", "refused", 403},
		{"GET", "/actions/run", "", "", "refused", 403},
		{"GET", "/users/aqmas-agent/tokens", "", "", "refused", 403},
		{"POST", "/orgs", "", "", "refused", 403},
		{"POST", "/repos/aquarat/x/sync_fork", "", "", "refused", 403},
		{"PATCH", "/repos/aquarat/x/hooks/git/pre-receive", "", "", "refused", 403},
		{"PUT", "/repos/aquarat/x/flags/x", "", "", "refused", 403},
		{"GET", "/repos/aquarat/x/nonexistent", "", "", "refused", 403},
		{"POST", "/repos/aquarat/x/actions/runs", "", "", "refused", 403},
		{"GET", "/repos/aquarat/x/Hooks", "", "", "refused", 403},
		{"GET", "/api/v1/version", "", "", "refused", 403},
		{"GET", "/", "", "", "refused", 403},
		{"POST", "/version", "", "", "refused", 403},
		{"DELETE", "/user", "", "", "refused", 403},
		{"POST", "/repos/issues/search", "", "", "refused", 403},

		// Resolution.
		{"GET", "/repos/aquarat/missing/issues", "", "", "refused", 403},
		{"GET", "/repositories/43", "", "", "refused", 403},
		{"GET", "/repositories/042", "", "", "bad_path", 400},
		{"GET", "/repositories/-1", "", "", "bad_path", 400},
		{"PATCH", "/teams/8", "", "", "refused", 403},
		{"PATCH", "/teams/x", "", "", "bad_path", 400},
	}
	for _, tc := range cases {
		r := Request{Method: tc.method, Path: tc.path, RawQuery: tc.query, Body: []byte(tc.body), Login: bot}
		n, err := Classify(context.Background(), r, fakeRes{})
		var ref *Refusal
		if !errors.As(err, &ref) || ref.Code != tc.code || ref.Status != tc.status {
			t.Errorf("%s %s ?%s %s: want %s (%d), got %+v, %v", tc.method, tc.path, tc.query, tc.body, tc.code, tc.status, n, err)
		}
	}
}

// TestRenamed: a repository named by its old name is classified under its current one.
func TestRenamed(t *testing.T) {
	n, err := classify("GET", "/repos/aquarat/old/issues", "", "")
	if err != nil || !slices.Equal(n.Repositories, []string{"aquarat/new"}) {
		t.Fatalf("got %+v, %v", n, err)
	}
	n, err = classify("POST", "/repos/Aquarat/Old/pulls/3/reviews", "", `{"event":"APPROVED"}`)
	if err != nil || !slices.Equal(n.Repositories, []string{"aquarat/new"}) || !slices.Equal(n.Caps, []string{"approve"}) {
		t.Fatalf("got %+v, %v", n, err)
	}
	// The current name is "new": naming it again is no rename, naming the old one is.
	n, err = classify("PATCH", "/repos/aquarat/old", "", `{"name":"new"}`)
	if err != nil || !slices.Equal(n.Caps, []string{"admin"}) || !slices.Equal(n.Repositories, []string{"aquarat/new"}) {
		t.Fatalf("got %+v, %v", n, err)
	}
	n, err = classify("PATCH", "/repos/aquarat/old", "", `{"name":"old"}`)
	if err != nil || !slices.Equal(n.Caps, []string{"admin", "delete"}) {
		t.Fatalf("got %+v, %v", n, err)
	}
	// The other side of an issue link is resolved too.
	n, err = classify("POST", "/repos/aquarat/x/issues/1/blocks", "", `{"owner":"aquarat","repo":"old","index":2}`)
	if err != nil || !slices.Equal(n.Repositories, []string{"aquarat/new", "aquarat/x"}) {
		t.Fatalf("got %+v, %v", n, err)
	}
	// A grant on the old name does not cover it.
	g := fjaccess.Access{Repositories: []string{"aquarat/old"}, Level: fjaccess.LevelWrite}
	n, _ = classify("GET", "/repos/aquarat/old/issues", "", "")
	if g.Allows(n) {
		t.Fatal("a grant on the old name allows the renamed repository")
	}
}

// TestAccountCard: account opens calls that name no repository and that Forgejo answers from
// every repository the bot can read (issue search, notifications, activity feeds, tracked
// time). Its card has to say so, and cannot promise that only granted repositories are reached.
func TestAccountCard(t *testing.T) {
	for _, p := range []string{"/repos/issues/search", "/notifications", "/teams/7/activities/feeds", "/users/aqmas-agent/activities/feeds", "/user/times", "/user/stopwatches"} {
		n, err := classify("GET", p, "", "")
		if err != nil || !slices.Equal(n.Caps, []string{"account"}) || len(n.Repositories) != 0 || len(n.Owners) != 0 {
			t.Fatalf("%s: %+v, %v", p, n, err)
		}
	}
	c, _ := fjaccess.Lookup(fjaccess.CapAccount)
	if !strings.Contains(c.Title, "Not limited to the granted repositories") || strings.Contains(c.Title, "never the content") {
		t.Errorf("the account card does not say that it reaches beyond the granted repositories: %q", c.Title)
	}
}

func TestNeedsBody(t *testing.T) {
	yes := [][2]string{
		{"PATCH", "/repos/aquarat/x"},
		{"POST", "/repos/aquarat/x/pulls/1/reviews"},
		{"POST", "/repos/aquarat/x/pulls/1/reviews/2"},
		{"POST", "/repos/aquarat/x/contents"},
		{"PUT", "/repos/aquarat/x/contents/a/b"},
		{"POST", "/repos/aquarat/x/generate"},
		{"POST", "/repos/aquarat/x/forks"},
		{"POST", "/repos/aquarat/x/pulls"},
		{"POST", "/user/repos"},
		{"POST", "/orgs/o/repos"},
		{"POST", "/repos/migrate"},
	}
	no := [][2]string{
		{"GET", "/repos/aquarat/x"},
		{"DELETE", "/repos/aquarat/x"},
		{"POST", "/repos/aquarat/x/contents/a/b"},
		{"DELETE", "/repos/aquarat/x/contents/a/b"},
		{"POST", "/repos/aquarat/x/pulls/1/reviews/2/comments"},
		{"POST", "/repos/aquarat/x/issues"},
		{"PATCH", "/repos/aquarat/../x"},
		{"POST", "/admin/users"},
	}
	for _, c := range yes {
		if !NeedsBody(c[0], c[1]) {
			t.Errorf("NeedsBody(%s %s) = false", c[0], c[1])
		}
	}
	for _, c := range no {
		if NeedsBody(c[0], c[1]) {
			t.Errorf("NeedsBody(%s %s) = true", c[0], c[1])
		}
	}
}

func TestRefusalError(t *testing.T) {
	_, err := classify("GET", "/repos/aquarat/x/nonexistent", "", "")
	if err == nil || err.Error() != "refused: "+unknownRoute {
		t.Fatalf("got %v", err)
	}
}

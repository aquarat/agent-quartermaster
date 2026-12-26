package ghscope

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2"
)

var gqlparserLoad = gqlparser.LoadQuery

type fakeRes struct {
	nodes map[string]Node
	repos map[int64]string
	calls int
}

func (f *fakeRes) Nodes(_ context.Context, ids []string) (map[string]Node, error) {
	f.calls++
	out := map[string]Node{}
	for _, id := range ids {
		if n, ok := f.nodes[id]; ok {
			out[id] = n
		}
	}
	return out, nil
}

func (f *fakeRes) RepoByID(_ context.Context, id int64) (string, error) {
	if r, ok := f.repos[id]; ok {
		return r, nil
	}
	return "", errors.New("no such repository")
}

func (f *fakeRes) OwnerByID(_ context.Context, org bool, id int64) (string, error) {
	switch {
	case org && id == 7:
		return "Acme", nil
	case !org && id == 9:
		return "alice", nil
	}
	return "", errors.New("no such account")
}

// Canonical: acme/old was renamed to acme/web; missing/none does not exist.
func (f *fakeRes) Canonical(_ context.Context, name string) (string, error) {
	switch name {
	case "acme/old":
		return "acme/web", nil
	case "missing/none":
		return "", errors.New("not found")
	}
	return name, nil
}

func newRes() *fakeRes {
	return &fakeRes{
		nodes: map[string]Node{
			"R_web":    {Type: "Repository", Repository: "acme/web"},
			"R_other":  {Type: "Repository", Repository: "evil/other"},
			"PR_1":     {Type: "PullRequest", Repository: "acme/web"},
			"I_1":      {Type: "Issue", Repository: "acme/web"},
			"I_other":  {Type: "Issue", Repository: "evil/other"},
			"L_1":      {Type: "Label", Repository: "acme/web"},
			"U_alice":  {Type: "User", Login: "alice"},
			"O_acme":   {Type: "Organization", Login: "acme"},
			"PVT_1":    {Type: "ProjectV2", Login: "acme"},
			"RRS_org":  {Type: "RepositoryRuleset", Login: "acme"},
			"RRS_repo": {Type: "RepositoryRuleset", Repository: "acme/web"},
			"DC_1":     {Type: "DiscussionComment", Repository: "acme/web"},
			"G_gist":   {Type: "Gist"},
			"PRR_1":    {Type: "PullRequestReview", Repository: "acme/web"},
			"REF_main": {Type: "Ref", Repository: "acme/web"},
			"MI_v1":    {Type: "Milestone", Repository: "acme/web"},
		},
		repos: map[int64]string{42: "Acme/Web"},
	}
}

type want struct {
	repos  []string
	owners []string
	level  string
	caps   []string
	write  bool
	status int // a refusal's status (0: allowed)
}

func check(t *testing.T, name string, r Request, w want) {
	t.Helper()
	if r.Header == nil {
		r.Header = http.Header{}
	}
	if r.Login == "" {
		r.Login = "owner"
	}
	if r.Body != nil && Peek(r.Host, r.Method, r.Path, r.RawQuery) > 0 {
		r.Complete = true
	}
	n, err := Classify(context.Background(), r, newRes())
	if w.status != 0 {
		var rf *Refusal
		if !errors.As(err, &rf) || rf.Status != w.status {
			t.Errorf("%s: want refusal %d, got %+v %v", name, w.status, n, err)
		}
		return
	}
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if w.level == "" {
		w.level = ghaccess.LevelRead
	}
	if w.repos == nil {
		w.repos = []string{}
	}
	if w.caps == nil {
		w.caps = []string{}
	}
	if !slices.Equal(n.Repositories, w.repos) || n.Level != w.level || !slices.Equal(n.Caps, ghaccess.SortedSet(w.caps)) || n.Write != w.write || !slices.Equal(n.Owners, w.owners) {
		t.Errorf("%s: got repos=%v owners=%v level=%s caps=%v write=%t, want %+v", name, n.Repositories, n.Owners, n.Level, n.Caps, n.Write, w)
	}
	if n.Route == "" {
		t.Errorf("%s: no route", name)
	}
}

func api(m, path string) Request { return Request{Host: HostAPI, Method: m, Path: path} }

func apiQ(m, path, q string) Request {
	return Request{Host: HostAPI, Method: m, Path: path, RawQuery: q}
}

func apiBody(m, path string, body any) Request {
	b, _ := json.Marshal(body)
	return Request{Host: HostAPI, Method: m, Path: path, Body: b}
}

var web = []string{"acme/web"}

func TestREST(t *testing.T) {
	W := ghaccess.LevelWrite
	cases := []struct {
		name string
		r    Request
		w    want
	}{
		{"repo read", api("GET", "/repos/acme/web"), want{repos: web}},
		{"repo case", api("GET", "/repos/ACME/Web"), want{repos: web}},
		{"repo .git", api("GET", "/repos/acme/web.git/issues"), want{repos: web}},
		{"issues create", api("POST", "/repos/acme/web/issues"), want{repos: web, level: W, write: true}},
		{"pr merge", api("PUT", "/repos/acme/web/pulls/1/merge"), want{repos: web, level: W, write: true}},
		{"settings", apiBody("PATCH", "/repos/acme/web", map[string]any{"private": true}), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"rename", apiBody("PATCH", "/repos/acme/web", map[string]any{"name": "web2"}), want{repos: web, level: W, caps: []string{"admin", "delete"}, write: true}},
		{"same name", apiBody("PATCH", "/repos/acme/web", map[string]any{"name": "Web"}), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"delete repo", api("DELETE", "/repos/acme/web"), want{repos: web, level: W, caps: []string{"delete"}, write: true}},
		{"transfer", api("POST", "/repos/acme/web/transfer"), want{repos: web, level: W, caps: []string{"delete"}, write: true}},
		{"hooks read", api("GET", "/repos/acme/web/hooks"), want{repos: web, caps: []string{"admin"}}},
		{"hook deliveries", api("GET", "/repos/acme/web/hooks/1/deliveries"), want{repos: web, caps: []string{"admin"}}},
		{"deploy keys read", api("GET", "/repos/acme/web/keys"), want{repos: web, caps: []string{"admin"}}},
		{"collaborators read", api("GET", "/repos/acme/web/collaborators"), want{repos: web, caps: []string{"admin"}}},
		{"invitations read", api("GET", "/repos/acme/web/invitations"), want{repos: web, caps: []string{"admin"}}},
		{"runners read", api("GET", "/repos/acme/web/actions/runners"), want{repos: web, caps: []string{"admin"}}},
		{"by id hooks", api("GET", "/repositories/42/hooks"), want{repos: web, caps: []string{"admin"}}},
		{"by id secrets", api("GET", "/repositories/42/actions/secrets"), want{repos: web, caps: []string{"secrets"}}},
		// Settings only by PATCH (admin): GitHub has taken POST in its place.
		{"repo settings by POST", apiBody("POST", "/repos/acme/web", map[string]any{"private": false}), want{status: 403}},
		{"repo settings by PUT", apiBody("PUT", "/repos/acme/web", map[string]any{"private": false}), want{status: 403}},
		{"by id settings by POST", apiBody("POST", "/repositories/42", map[string]any{"name": "x"}), want{status: 403}},
		// Routes decided on a POST's body take no other write method.
		{"review by PUT", apiBody("PUT", "/repos/acme/web/pulls/3/reviews", map[string]any{"event": "APPROVE"}), want{status: 403}},
		{"review by PATCH", apiBody("PATCH", "/repos/acme/web/pulls/3/reviews", map[string]any{"event": "APPROVE"}), want{status: 403}},
		{"review event by PUT", apiBody("PUT", "/repos/acme/web/pulls/3/reviews/9/events", map[string]any{"event": "APPROVE"}), want{status: 403}},
		{"fork by PUT", apiBody("PUT", "/repos/acme/web/forks", map[string]any{"organization": "evil"}), want{status: 403}},
		{"generate by PATCH", apiBody("PATCH", "/repos/acme/web/generate", map[string]any{"owner": "evil", "name": "x"}), want{status: 403}},
		{"new pull by PUT", apiBody("PUT", "/repos/acme/web/pulls", map[string]any{"head": "evil:x", "base": "main"}), want{status: 403}},
		{"by id review by PUT", apiBody("PUT", "/repositories/42/pulls/3/reviews", map[string]any{"event": "APPROVE"}), want{status: 403}},
		{"a review still updated by PUT", apiBody("PUT", "/repos/acme/web/pulls/3/reviews/9", map[string]any{"body": "b"}), want{repos: web, level: W, write: true}},
		// The push's exemption from "no query string beside a body the decision reads" is the
		// git host's alone: a repository of that name gets none on the API.
		{"settings of a repository named git-receive-pack, with a query", Request{Host: HostAPI, Method: "PATCH", Path: "/repos/acme/git-receive-pack", RawQuery: "name=x", Body: []byte(`{"description":"d"}`)}, want{status: 400}},
		{"by id delete", api("DELETE", "/repositories/42"), want{repos: web, level: W, caps: []string{"delete"}, write: true}},
		{"by id approve", apiBody("POST", "/repositories/42/pulls/3/reviews", map[string]any{"event": "APPROVE"}), want{repos: web, level: W, caps: []string{"approve"}, write: true}},
		{"organizations list", api("GET", "/organizations"), want{caps: []string{"account"}}},
		{"organizations id", api("GET", "/organizations/7"), want{}},
		{"organizations id secrets", api("GET", "/organizations/7/actions/secrets"), want{caps: []string{"org"}, owners: []string{"acme"}}},
		{"organizations id write", api("PUT", "/organizations/7/memberships/bob"), want{level: W, caps: []string{"org"}, owners: []string{"acme"}, write: true}},
		{"organizations id repos", apiBody("POST", "/organizations/7/repos", map[string]any{"name": "fresh"}), want{repos: []string{"acme/fresh"}, level: W, caps: []string{"create"}, write: true}},
		{"organizations unknown", api("GET", "/organizations/8/members"), want{status: 403}},
		{"user by id", api("GET", "/user/9"), want{}},
		{"user by id repos", api("GET", "/user/9/repos"), want{caps: []string{"account"}}},
		{"user by id unknown", api("GET", "/user/10"), want{status: 403}},
		{"compare same", api("GET", "/repos/acme/web/compare/main...fix"), want{repos: web}},
		{"compare single ref fork", api("GET", "/repos/acme/web/compare/evil:fix"), want{status: 403}},
		{"compare single ref", api("GET", "/repos/acme/web/compare/fix"), want{repos: web}},
		{"pull create head owner mismatch", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "evil:fix", "base": "main", "head_repo": "acme/web"}), want{status: 403}},
		{"user codespace secrets", api("GET", "/user/codespaces/secrets"), want{caps: []string{"secrets", "user"}}},
		{"user codespace secret exports", api("PUT", "/user/codespaces/secrets/EXPORTS"), want{level: W, caps: []string{"secrets", "user"}, write: true}},
		{"user codespace secret publish", api("DELETE", "/user/codespaces/secrets/PUBLISH"), want{level: W, caps: []string{"secrets", "user"}, write: true}},
		{"search lower or", apiQ("GET", "/search/issues", "q=repo:acme/web+or+repo:evil/x"), want{status: 403}},
		{"search mixed Not", apiQ("GET", "/search/issues", "q=repo:acme/web+Not+bug"), want{status: 403}},
		{"search quoted or", apiQ("GET", "/search/issues", "q=repo:acme/web+%22or%22"), want{repos: web}},
		{"search params", apiQ("GET", "/search/issues", "q=repo:acme/web&sort=created&order=asc&per_page=5&page=2"), want{repos: web}},
		{"search advanced", apiQ("GET", "/search/issues", "q=repo:acme/web&advanced_search=true"), want{repos: web}},
		{"search type param", apiQ("GET", "/search/issues", "q=repo:acme/web&search_type=semantic"), want{status: 400}},
		{"search users repo", apiQ("GET", "/search/users", "q=repo:acme/web"), want{caps: []string{"account"}}},
		{"search topics repo", apiQ("GET", "/search/topics", "q=repo:acme/web"), want{caps: []string{"account"}}},
		{"compare own owner", api("GET", "/repos/acme/web/compare/main...acme:fix"), want{repos: web}},
		{"compare fork", api("GET", "/repos/acme/web/compare/main...evil:fix"), want{status: 403}},
		{"compare three part", api("GET", "/repos/acme/web/compare/main...evil:other:fix"), want{repos: []string{"acme/web", "evil/other"}}},
		{"compare slash branch", api("GET", "/repos/acme/web/compare/main...feature/x"), want{repos: web}},
		{"merge upstream", api("POST", "/repos/acme/web/merge-upstream"), want{status: 403}},
		{"pull create", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "fix", "base": "main", "title": "t"}), want{repos: web, level: W, write: true}},
		{"pull create own owner", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "acme:fix", "base": "main"}), want{repos: web, level: W, write: true}},
		{"pull create fork", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "evil:fix", "base": "main"}), want{status: 403}},
		{"pull create head repo", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "evil:fix", "base": "main", "head_repo": "other"}), want{repos: []string{"acme/web", "evil/other"}, level: W, write: true}},
		{"pull create head repo same org", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "fix", "base": "main", "head_repo": "api"}), want{repos: []string{"acme/api", "acme/web"}, level: W, write: true}},
		{"pull create base colon", apiBody("POST", "/repos/acme/web/pulls", map[string]any{"head": "fix", "base": "evil:main"}), want{status: 400}},
		{"body route query", Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/pulls/3/reviews", RawQuery: "event=APPROVE", Body: []byte(`{"event":"COMMENT"}`)}, want{status: 400}},
		{"fork query", Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/forks", RawQuery: "organization=evil", Body: []byte{}}, want{status: 400}},
		{"lfs query", Request{Host: HostGit, Method: "POST", Path: "/acme/web.git/info/lfs/objects/batch", RawQuery: "x=1", Body: []byte(`{"operation":"download"}`)}, want{status: 400}},
		{"user key add", api("POST", "/user/keys"), want{level: W, caps: []string{"user-keys"}, write: true}},
		{"user gpg key delete", api("DELETE", "/user/gpg_keys/1"), want{level: W, caps: []string{"user-keys"}, write: true}},
		{"user signing key add", api("POST", "/user/ssh_signing_keys"), want{level: W, caps: []string{"user-keys"}, write: true}},
		{"user migrations", api("POST", "/user/migrations"), want{level: W, caps: []string{"user-keys"}, write: true}},
		{"user migration archive", api("GET", "/user/migrations/1/archive"), want{caps: []string{"user-keys"}}},
		{"installation repo add", api("PUT", "/user/installations/5/repositories/42"), want{level: W, caps: []string{"user-keys"}, write: true}},
		{"installation repos list", api("GET", "/user/installations/5/repositories"), want{caps: []string{"account"}}},
		{"codespace export", api("POST", "/user/codespaces/x/exports"), want{level: W, caps: []string{"user", "user-keys"}, write: true}},
		{"codespace publish", api("POST", "/user/codespaces/x/publish"), want{level: W, caps: []string{"user", "user-keys"}, write: true}},
		{"user codespace both", apiBody("POST", "/user/codespaces", map[string]any{"repository_id": 42, "pull_request": map[string]any{"pull_request_number": 1, "repository_id": 43}}), want{status: 400}},
		{"user social", api("POST", "/user/social_accounts"), want{level: W, caps: []string{"user"}, write: true}},
		{"hooks write", api("POST", "/repos/acme/web/hooks"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"deploy key", api("POST", "/repos/acme/web/keys"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"collaborator", api("PUT", "/repos/acme/web/collaborators/bob"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"protection", api("PUT", "/repos/acme/web/branches/main/protection"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"protection read", api("GET", "/repos/acme/web/branches/main/protection"), want{repos: web}},
		{"rulesets", api("POST", "/repos/acme/web/rulesets"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"runner token", api("POST", "/repos/acme/web/actions/runners/registration-token"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"secrets read", api("GET", "/repos/acme/web/actions/secrets"), want{repos: web, caps: []string{"secrets"}}},
		{"secret put", api("PUT", "/repos/acme/web/actions/secrets/X"), want{repos: web, level: W, caps: []string{"secrets"}, write: true}},
		{"variables", api("POST", "/repos/acme/web/actions/variables"), want{repos: web, level: W, caps: []string{"secrets"}, write: true}},
		{"dependabot secret", api("GET", "/repos/acme/web/dependabot/secrets"), want{repos: web, caps: []string{"secrets"}}},
		{"env secret", api("PUT", "/repos/acme/web/environments/prod/secrets/X"), want{repos: web, level: W, caps: []string{"secrets"}, write: true}},
		{"env config", api("PUT", "/repos/acme/web/environments/prod"), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"dispatch", api("POST", "/repos/acme/web/actions/workflows/ci.yml/dispatches"), want{repos: web, level: W, caps: []string{"actions"}, write: true}},
		{"rerun", api("POST", "/repos/acme/web/actions/runs/5/rerun"), want{repos: web, level: W, caps: []string{"actions"}, write: true}},
		{"delete logs", api("DELETE", "/repos/acme/web/actions/runs/5/logs"), want{repos: web, level: W, caps: []string{"actions"}, write: true}},
		{"runs read", api("GET", "/repos/acme/web/actions/runs"), want{repos: web}},
		{"repo dispatch", api("POST", "/repos/acme/web/dispatches"), want{repos: web, level: W, caps: []string{"actions"}, write: true}},
		{"workflow file", api("PUT", "/repos/acme/web/contents/.github/workflows/ci.yml"), want{repos: web, level: W, caps: []string{"workflows"}, write: true}},
		{"workflow file case", api("DELETE", "/repos/acme/web/contents/.GitHub/Workflows/ci.yml"), want{repos: web, level: W, caps: []string{"workflows"}, write: true}},
		{"other file", api("PUT", "/repos/acme/web/contents/src/main.go"), want{repos: web, level: W, write: true}},
		{"approve", apiBody("POST", "/repos/acme/web/pulls/3/reviews", map[string]any{"event": "approve"}), want{repos: web, level: W, caps: []string{"approve"}, write: true}},
		{"approve event", apiBody("POST", "/repos/acme/web/pulls/3/reviews/9/events", map[string]any{"event": "APPROVE"}), want{repos: web, level: W, caps: []string{"approve"}, write: true}},
		{"comment review", apiBody("POST", "/repos/acme/web/pulls/3/reviews", map[string]any{"event": "COMMENT", "body": "x"}), want{repos: web, level: W, write: true}},
		{"review body incomplete", Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/pulls/3/reviews"}, want{status: 413}},
		{"fork", Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/forks", Body: []byte{}}, want{repos: []string{"acme/web", "owner/web"}, caps: []string{"forks"}, write: true}},
		{"fork to org", apiBody("POST", "/repos/acme/web/forks", map[string]any{"organization": "Other", "name": "web2"}), want{repos: []string{"acme/web", "other/web2"}, caps: []string{"forks"}, write: true}},
		{"codespace", api("POST", "/repos/acme/web/codespaces"), want{repos: web, level: W, caps: []string{"secrets"}, write: true}},
		{"pr codespace", api("POST", "/repos/acme/web/pulls/3/codespaces"), want{repos: web, level: W, caps: []string{"secrets"}, write: true}},
		{"user codespace", apiBody("POST", "/user/codespaces", map[string]any{"repository_id": 42}), want{repos: web, level: W, caps: []string{"secrets", "user"}, write: true}},
		{"user codespace pr", apiBody("POST", "/user/codespaces", map[string]any{"pull_request": map[string]any{"pull_request_number": 1, "repository_id": 42}}), want{repos: web, level: W, caps: []string{"secrets", "user"}, write: true}},
		{"user codespace none", apiBody("POST", "/user/codespaces", map[string]any{"name": "x"}), want{status: 403}},
		{"codespace start", api("POST", "/user/codespaces/x/start"), want{level: W, caps: []string{"secrets", "user"}, write: true}},
		{"codespaces list", api("GET", "/user/codespaces"), want{caps: []string{"user"}}},
		{"rerequest suite", api("POST", "/repos/acme/web/check-suites/5/rerequest"), want{repos: web, level: W, caps: []string{"actions"}, write: true}},
		{"rerequest run", api("POST", "/repos/acme/web/check-runs/5/rerequest"), want{repos: web, level: W, caps: []string{"actions"}, write: true}},
		{"sub issue add", apiBody("POST", "/repos/acme/web/issues/1/sub_issues", map[string]any{"sub_issue_id": 9}), want{status: 403}},
		{"sub issue remove", apiBody("DELETE", "/repos/acme/web/issues/1/sub_issue", map[string]any{"sub_issue_id": 9}), want{status: 403}},
		{"sub issue read", api("GET", "/repos/acme/web/issues/1/sub_issues"), want{repos: web}},
		// Issue dependencies name the other issue by its ID, as sub-issues do: no write.
		{"issue dependency add", apiBody("POST", "/repos/acme/web/issues/1/dependencies/blocked_by", map[string]any{"issue_id": 9}), want{status: 403}},
		{"issue dependency remove", api("DELETE", "/repos/acme/web/issues/1/dependencies/blocked_by/9"), want{status: 403}},
		{"issue dependency by PUT", apiBody("PUT", "/repos/acme/web/issues/1/dependencies", map[string]any{"issue_id": 9}), want{status: 403}},
		{"issue dependency route case", apiBody("POST", "/repos/acme/web/Issues/1/Dependencies/blocked_by", map[string]any{"issue_id": 9}), want{status: 403}},
		{"issue dependency by id", apiBody("POST", "/repositories/42/issues/1/dependencies/blocked_by", map[string]any{"issue_id": 9}), want{status: 403}},
		{"issue dependency read", api("GET", "/repos/acme/web/issues/1/dependencies/blocked_by"), want{repos: web}},
		// A CodeQL variant analysis names the repositories it runs over in its body: no write,
		// and one repository's result touches that repository too.
		{"variant analysis", apiBody("POST", "/repos/acme/web/code-scanning/codeql/variant-analyses", map[string]any{"language": "go", "repositories": []string{"evil/other"}}), want{status: 403}},
		{"variant analysis by PUT", api("PUT", "/repos/acme/web/code-scanning/codeql/variant-analyses/1"), want{status: 403}},
		{"variant analysis by id", api("POST", "/repositories/42/code-scanning/codeql/variant-analyses"), want{status: 403}},
		{"variant analysis read", api("GET", "/repos/acme/web/code-scanning/codeql/variant-analyses/1"), want{repos: web}},
		{"variant analysis result", api("GET", "/repos/acme/web/code-scanning/codeql/variant-analyses/1/repos/Evil/Other"), want{repos: []string{"acme/web", "evil/other"}}},
		{"variant analysis own result", api("GET", "/repos/acme/web/code-scanning/codeql/variant-analyses/1/repos/acme/web"), want{repos: web}},
		{"variant analysis result without a name", api("GET", "/repos/acme/web/code-scanning/codeql/variant-analyses/1/repos/evil"), want{status: 403}},
		{"variant analysis deeper", api("GET", "/repos/acme/web/code-scanning/codeql/variant-analyses/1/repos/evil/other/x"), want{status: 403}},
		{"code scanning alerts read", api("GET", "/repos/acme/web/code-scanning/alerts"), want{repos: web}},
		{"org migration", api("GET", "/orgs/acme/migrations/1/archive"), want{caps: []string{"org"}, owners: []string{"acme"}}},
		{"dup query", apiQ("GET", "/repos/acme/web/issues", "state=open&state=closed"), want{status: 400}},
		{"array query", apiQ("GET", "/repos/acme/web/issues", "labels%5B%5D=a"), want{status: 400}},
		{"search code wide", apiQ("GET", "/search/code", "q=secret"), want{status: 403}},
		{"search code account", apiQ("GET", "/search/code", "q=secret+org:acme"), want{status: 403}},
		{"search code repo", apiQ("GET", "/search/code", "q=secret+repo:acme/web"), want{repos: web}},
		{"search commits wide", apiQ("GET", "/search/commits", "q=fix"), want{status: 403}},
		{"search OR", apiQ("GET", "/search/issues", "q=repo:acme/web+OR+repo:evil/x"), want{status: 403}},
		{"search parens", apiQ("GET", "/search/issues", "q=(repo:acme/web)"), want{status: 403}},
		{"search unknown qualifier", apiQ("GET", "/search/issues", "q=repo:acme/web+evil:x"), want{status: 403}},
		{"search quoted", apiQ("GET", "/search/issues", "q=repo:acme/web+%22a+OR+b%22+label:%22good+first%22"), want{repos: web}},
		{"search labels", apiQ("GET", "/search/labels", "repository_id=42&q=bug"), want{repos: web}},
		{"generate", apiBody("POST", "/repos/acme/tmpl/generate", map[string]any{"owner": "acme", "name": "new"}), want{repos: []string{"acme/new", "acme/tmpl"}, level: W, caps: []string{"create"}, write: true}},
		{"by id", api("GET", "/repositories/42/issues"), want{repos: web}},
		{"by id unknown", api("GET", "/repositories/43"), want{status: 403}},
		{"user", api("GET", "/user"), want{}},
		{"user patch", api("PATCH", "/user"), want{level: W, caps: []string{"user"}, write: true}},
		{"user keys", api("GET", "/user/keys"), want{caps: []string{"user"}}},
		{"user emails add", api("POST", "/user/emails"), want{level: W, caps: []string{"user"}, write: true}},
		{"user repos", api("GET", "/user/repos"), want{caps: []string{"account"}}},
		{"create repo", apiBody("POST", "/user/repos", map[string]any{"name": "Fresh"}), want{repos: []string{"owner/fresh"}, level: W, caps: []string{"create"}, write: true}},
		{"create org repo", apiBody("POST", "/orgs/acme/repos", map[string]any{"name": "fresh"}), want{repos: []string{"acme/fresh"}, level: W, caps: []string{"create"}, write: true}},
		{"star", api("PUT", "/user/starred/acme/web"), want{level: W, caps: []string{"account"}, write: true}},
		{"users", api("GET", "/users/alice"), want{}},
		{"users repos", api("GET", "/users/alice/repos"), want{caps: []string{"account"}}},
		{"org", api("GET", "/orgs/acme"), want{}},
		{"org members", api("GET", "/orgs/acme/members"), want{caps: []string{"account"}}},
		{"org secrets", api("GET", "/orgs/acme/actions/secrets"), want{caps: []string{"org"}, owners: []string{"acme"}}},
		{"org write", api("PUT", "/orgs/acme/memberships/bob"), want{level: W, caps: []string{"org"}, owners: []string{"acme"}, write: true}},
		{"gists", api("GET", "/gists"), want{caps: []string{"gists"}}},
		{"gist create", api("POST", "/gists"), want{level: W, caps: []string{"gists"}, write: true}},
		{"notifications", api("GET", "/notifications"), want{caps: []string{"account"}}},
		{"rate limit", api("GET", "/rate_limit"), want{}},
		{"root", api("GET", "/"), want{}},
		{"search repo", apiQ("GET", "/search/issues", "q=repo%3Aacme%2Fweb+is%3Aopen"), want{repos: web}},
		{"search raw slash", apiQ("GET", "/search/issues", "q=repo:acme/web+bug"), want{repos: web}},
		{"search two", apiQ("GET", "/search/issues", "q=repo:acme/web+repo:acme/api"), want{repos: []string{"acme/api", "acme/web"}}},
		{"search wide", apiQ("GET", "/search/issues", "q=bug"), want{caps: []string{"account"}}},
		{"search org", apiQ("GET", "/search/issues", "q=repo:acme/web+org:evil"), want{caps: []string{"account"}}},
		{"search negated", apiQ("GET", "/search/issues", "q=-repo:acme/web"), want{caps: []string{"account"}}},
		{"teams", api("GET", "/teams/1"), want{status: 403}},
		{"authorizations", api("GET", "/authorizations"), want{status: 403}},
		{"app", api("GET", "/app"), want{status: 403}},
		{"dot", api("GET", "/repos/acme/../evil/x"), want{status: 400}},
		{"encoded dot", api("GET", "/repos/acme/%2e%2e/x"), want{status: 400}},
		{"encoded slash", api("GET", "/repos/acme%2Fweb/x/y"), want{status: 400}},
		{"double slash", api("GET", "/repos//acme/web"), want{status: 400}},
		{"trailing", api("GET", "/repos/acme/web/"), want{status: 400}},
		{"semicolon", api("GET", "/repos/acme/web;x"), want{status: 400}},
		{"backslash", api("GET", `/repos/acme/web\x`), want{status: 400}},
		{"bad percent", api("GET", "/repos/acme/w%zz"), want{status: 400}},
		{"bad query", apiQ("GET", "/repos/acme/web", "a=<b>"), want{status: 400}},
		{"method", api("OPTIONS", "/repos/acme/web"), want{status: 405}},
		{"override", Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/issues", Header: http.Header{"X-Http-Method-Override": {"DELETE"}}}, want{status: 400}},
		{"bad host", Request{Host: "evil.example", Method: "GET", Path: "/"}, want{status: 400}},
		{"uploads", Request{Host: HostUploads, Method: "POST", Path: "/repos/acme/web/releases/7/assets", RawQuery: "name=a.zip"}, want{repos: web, level: W, write: true}},
		{"uploads other", Request{Host: HostUploads, Method: "GET", Path: "/repos/acme/web"}, want{status: 403}},
		// Attachments (gh --attach): attributed by repository_id alone.
		{"attachment", attach("name=shot.png&content_type=image%2Fpng&repository_id=42"), want{repos: web, level: W, write: true}},
		{"attachment video", attach("content_type=video%2Fwebm&name=review+flow.webm&repository_id=42"), want{repos: web, level: W, write: true}},
		{"attachment svg", attach("name=a.svg&content_type=image%2Fsvg%2Bxml&repository_id=42"), want{repos: web, level: W, write: true}},
		{"attachment no id", attach("name=shot.png&content_type=image%2Fpng"), want{status: 403}},
		{"attachment empty id", attach("name=shot.png&content_type=image%2Fpng&repository_id="), want{status: 403}},
		{"attachment id not a number", attach("name=shot.png&content_type=image%2Fpng&repository_id=acme%2Fweb"), want{status: 403}},
		{"attachment id zero", attach("name=shot.png&content_type=image%2Fpng&repository_id=0"), want{status: 403}},
		{"attachment id leading zero", attach("name=shot.png&content_type=image%2Fpng&repository_id=042"), want{status: 403}},
		{"attachment id negative", attach("name=shot.png&content_type=image%2Fpng&repository_id=-42"), want{status: 403}},
		{"attachment id signed", attach("name=shot.png&content_type=image%2Fpng&repository_id=%2B42"), want{status: 403}},
		{"attachment id spaced", attach("name=shot.png&content_type=image%2Fpng&repository_id=42+"), want{status: 403}},
		{"attachment id beyond int64", attach("name=shot.png&content_type=image%2Fpng&repository_id=9223372036854775808"), want{status: 403}},
		// The body is the file: a body GitHub could read as parameters is refused.
		{"attachment as a form", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42", "Content-Type", "application/x-www-form-urlencoded"), want{status: 400}},
		{"attachment as multipart", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42", "Content-Type", "multipart/form-data; boundary=x"), want{status: 400}},
		{"attachment as JSON", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42", "Content-Type", "application/json"), want{status: 400}},
		{"attachment without a type header", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42"), want{status: 400}},
		{"attachment with two type headers", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42", "Content-Type", "application/octet-stream", "Content-Type", "application/json"), want{status: 400}},
		{"attachment compressed", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42", "Content-Type", "application/octet-stream", "Content-Encoding", "gzip"), want{status: 400}},
		{"attachment type header with a parameter", attachAs("name=shot.png&content_type=image%2Fpng&repository_id=42", "Content-Type", "Application/Octet-Stream; charset=binary"), want{repos: web, level: W, write: true}},
		{"attachment id unknown", attach("name=shot.png&content_type=image%2Fpng&repository_id=43"), want{status: 403}},
		{"attachment id twice", attach("name=shot.png&content_type=image%2Fpng&repository_id=42&repository_id=43"), want{status: 400}},
		{"attachment id array", attach("name=shot.png&content_type=image%2Fpng&repository_id%5B%5D=42"), want{status: 400}},
		{"attachment other parameter", attach("name=shot.png&content_type=image%2Fpng&repository_id=42&repository=evil%2Fother"), want{status: 400}},
		{"attachment parameter case", attach("name=shot.png&content_type=image%2Fpng&Repository_id=42"), want{status: 400}},
		{"attachment no name", attach("content_type=image%2Fpng&repository_id=42"), want{status: 400}},
		{"attachment name path", attach("name=..%2Fshot.png&content_type=image%2Fpng&repository_id=42"), want{status: 400}},
		{"attachment name control", attach("name=shot%0A.png&content_type=image%2Fpng&repository_id=42"), want{status: 400}},
		{"attachment no type", attach("name=shot.png&repository_id=42"), want{status: 400}},
		{"attachment type parameters", attach("name=shot.png&content_type=image%2Fpng%3Bx%3D1&repository_id=42"), want{status: 400}},
		{"attachment type bare", attach("name=shot.png&content_type=png&repository_id=42"), want{status: 400}},
		{"attachment read", Request{Host: HostUploads, Method: "GET", Path: "/user-attachments/assets", RawQuery: "name=shot.png&content_type=image%2Fpng&repository_id=42"}, want{status: 403}},
		{"attachment put", Request{Host: HostUploads, Method: "PUT", Path: "/user-attachments/assets", RawQuery: "name=shot.png&content_type=image%2Fpng&repository_id=42"}, want{status: 403}},
		{"attachment path case", Request{Host: HostUploads, Method: "POST", Path: "/User-Attachments/assets", RawQuery: "name=shot.png&content_type=image%2Fpng&repository_id=42"}, want{status: 403}},
		{"attachment path escaped", Request{Host: HostUploads, Method: "POST", Path: "/user-attachments/%61ssets", RawQuery: "name=shot.png&content_type=image%2Fpng&repository_id=42"}, want{status: 403}},
		{"attachment deeper", Request{Host: HostUploads, Method: "POST", Path: "/user-attachments/assets/1", RawQuery: "name=shot.png&content_type=image%2Fpng&repository_id=42"}, want{status: 403}},
		{"attachment files", Request{Host: HostUploads, Method: "POST", Path: "/user-attachments/files", RawQuery: "name=a.zip&content_type=application%2Fzip&repository_id=42"}, want{status: 403}},
		{"attachment on the API host", apiQ("POST", "/user-attachments/assets", "name=shot.png&content_type=image%2Fpng&repository_id=42"), want{status: 403}},
		{"network events", api("GET", "/networks/acme/web/events"), want{repos: web}},
	}
	for _, c := range cases {
		check(t, c.name, c.r, c.w)
	}
}

// TestRESTWrites: under a repository a write passes on a route and method the catalogue
// knows, and on no other (decision 261224-202332-01).
func TestRESTWrites(t *testing.T) {
	write := want{repos: web, level: ghaccess.LevelWrite, write: true}
	// Every listed plain write, one path each: `write` on the repository, no capability.
	listed := []struct{ m, tail string }{
		{"POST", "issues"}, {"PATCH", "issues/1"}, {"POST", "issues/1/comments"},
		{"PATCH", "issues/comments/5"}, {"DELETE", "issues/comments/5"},
		{"POST", "issues/1/assignees"}, {"DELETE", "issues/1/assignees"},
		{"POST", "issues/1/labels"}, {"PUT", "issues/1/labels"}, {"DELETE", "issues/1/labels"}, {"DELETE", "issues/1/labels/bug"},
		{"PUT", "issues/1/lock"}, {"DELETE", "issues/1/lock"},
		{"POST", "issues/1/reactions"}, {"DELETE", "issues/1/reactions/7"},
		{"POST", "issues/comments/5/reactions"}, {"DELETE", "issues/comments/5/reactions/7"},
		{"POST", "labels"}, {"PATCH", "labels/bug"}, {"DELETE", "labels/kind/bug"},
		{"POST", "milestones"}, {"PATCH", "milestones/2"}, {"DELETE", "milestones/2"},
		{"PATCH", "pulls/3"}, {"PUT", "pulls/3/merge"}, {"PUT", "pulls/3/update-branch"},
		{"POST", "pulls/3/requested_reviewers"}, {"DELETE", "pulls/3/requested_reviewers"},
		{"PUT", "pulls/3/reviews/9"}, {"DELETE", "pulls/3/reviews/9"}, {"PUT", "pulls/3/reviews/9/dismissals"},
		{"POST", "pulls/3/comments"}, {"POST", "pulls/3/comments/5/replies"},
		{"PATCH", "pulls/comments/5"}, {"DELETE", "pulls/comments/5"},
		{"POST", "pulls/comments/5/reactions"}, {"DELETE", "pulls/comments/5/reactions/7"},
		{"POST", "commits/0123abc/comments"}, {"POST", "commits/feat/x/comments"},
		{"PATCH", "comments/5"}, {"DELETE", "comments/5"}, {"POST", "comments/5/reactions"}, {"DELETE", "comments/5/reactions/7"},
		{"POST", "statuses/0123abc"}, {"POST", "merges"}, {"POST", "branches/main/rename"}, {"POST", "branches/feat/x/rename"},
		{"POST", "git/blobs"}, {"POST", "git/commits"}, {"POST", "git/tags"}, {"POST", "git/trees"}, {"POST", "git/refs"},
		{"PATCH", "git/refs/heads/main"}, {"DELETE", "git/refs/tags/v1"},
		{"PUT", "contents/README.md"}, {"DELETE", "contents/docs/a.md"},
		{"POST", "releases"}, {"PATCH", "releases/7"}, {"DELETE", "releases/7"}, {"POST", "releases/generate-notes"},
		{"PATCH", "releases/assets/8"}, {"DELETE", "releases/assets/8"}, {"POST", "releases/7/reactions"}, {"DELETE", "releases/7/reactions/9"},
		{"POST", "check-runs"}, {"PATCH", "check-runs/5"}, {"POST", "check-suites"},
		{"PATCH", "code-scanning/alerts/4"}, {"POST", "code-scanning/alerts/4/autofix"}, {"POST", "code-scanning/alerts/4/autofix/commits"},
		{"DELETE", "code-scanning/analyses/6"}, {"DELETE", "code-scanning/codeql/databases/go"}, {"POST", "code-scanning/sarifs"},
		{"PATCH", "secret-scanning/alerts/4"}, {"PATCH", "dependabot/alerts/4"}, {"POST", "dependency-graph/snapshots"},
		{"POST", "security-advisories"}, {"POST", "security-advisories/reports"},
		{"PATCH", "security-advisories/GHSA-aaaa-bbbb-cccc"}, {"POST", "security-advisories/GHSA-aaaa-bbbb-cccc/cve"},
		{"POST", "attestations"}, {"PUT", "notifications"}, {"PUT", "subscription"}, {"DELETE", "subscription"},
	}
	for _, c := range listed {
		check(t, c.m+" "+c.tail, api(c.m, "/repos/acme/web/"+c.tail), write)
		check(t, c.m+" "+c.tail+" by id", api(c.m, "/repositories/42/"+c.tail), write)
		if !plainWrite(c.m, strings.Split(c.tail, "/")) {
			t.Errorf("%s %s is not decided by the list", c.m, c.tail)
		}
	}
	// Each route and method of the list has a case above, so a route added to the list is
	// added there too; the list holds write methods only.
	for m, routes := range plainWrites {
		if !slices.Contains([]string{"POST", "PUT", "PATCH", "DELETE"}, m) {
			t.Errorf("method %q in the list", m)
		}
		for _, route := range routes {
			if !slices.ContainsFunc(listed, func(c struct{ m, tail string }) bool {
				return c.m == m && routeMatch(route, strings.Split(c.tail, "/"))
			}) {
				t.Errorf("%s %s is listed and has no case here", m, strings.Join(route, "/"))
			}
		}
	}

	// Anything else is refused: routes GitHub has that reach beyond the repository or that
	// no rule reads, other methods on known routes, and routes that do not exist.
	for _, c := range []struct{ name, m, tail string }{
		{"unknown first word", "POST", "frobnicate"},
		{"unknown first word, deeper", "PUT", "frobnicate/1/x"},
		{"a route word with a suffix", "POST", "issues.json"},
		{"a route word encoded twice", "POST", "%2569ssues"},
		{"an advisory's temporary private fork", "POST", "security-advisories/GHSA-aaaa-bbbb-cccc/forks"},
		{"a push protection bypass", "POST", "secret-scanning/push-protection-bypasses"},
		{"check suite preferences", "PATCH", "check-suites/preferences"},
		{"an unknown route under issues", "POST", "issues/1/frobnicate"},
		{"an unknown route under an issue, by PUT", "PUT", "issues/1/frobnicate/2"},
		{"an unknown route beside issue numbers", "POST", "issues/import"},
		{"an issue that is no number", "PATCH", "issues/bulk"},
		{"an unknown route under pulls", "POST", "pulls/3/frobnicate"},
		{"an unknown route under releases", "POST", "releases/7/frobnicate"},
		{"an unknown route under git", "POST", "git/frobnicate"},
		{"an unknown route under code scanning", "POST", "code-scanning/frobnicate"},
		{"issues by PUT", "PUT", "issues"},
		{"issues by DELETE", "DELETE", "issues/1"},
		{"merge by POST", "POST", "pulls/3/merge"},
		{"merge by PATCH", "PATCH", "pulls/3/merge"},
		{"a file by POST", "POST", "contents/src/main.go"},
		{"a file by PATCH", "PATCH", "contents/src/main.go"},
		{"a workflow file by POST", "POST", "contents/.github/workflows/ci.yml"},
		{"a workflow file by PATCH", "PATCH", "contents/.github/workflows/ci.yml"},
		{"codespaces by PUT", "PUT", "codespaces"},
		{"codespaces by PATCH", "PATCH", "codespaces"},
		{"a pull request's codespaces by PUT", "PUT", "pulls/3/codespaces"},
		{"compare by POST", "POST", "compare/main...fix"},
		{"compare with another repository by POST", "POST", "compare/main...evil:other:fix"},
		{"a release by POST", "POST", "releases/7"},
		{"a ref by PUT", "PUT", "git/refs/heads/main"},
		{"rename without a branch", "POST", "branches/rename"},
		{"a branch by POST", "POST", "branches/main"},
		{"labels by DELETE", "DELETE", "labels"},
		{"contents without a path", "PUT", "contents"},
		{"a longer path on a fixed route", "POST", "merges/x"},
		{"a fork with a longer path", "POST", "forks/x"},
	} {
		check(t, c.name, api(c.m, "/repos/acme/web/"+c.tail), want{status: 403})
		check(t, c.name+" by id", api(c.m, "/repositories/42/"+c.tail), want{status: 403})
	}
	// Reads are not listed: a route the catalogue does not know is a read of the repository.
	check(t, "unknown read", api("GET", "/repos/acme/web/frobnicate/1"), want{repos: web})
	check(t, "unknown read by HEAD", api("HEAD", "/repos/acme/web/issues/1/frobnicate"), want{repos: web})
	// The rules that decide a write before the list keep deciding it.
	check(t, "admin route, any shape", api("POST", "/repos/acme/web/hooks/1/frobnicate"), want{repos: web, level: ghaccess.LevelWrite, caps: []string{"admin"}, write: true})
	check(t, "actions route, any shape", api("POST", "/repos/acme/web/actions/frobnicate"), want{repos: web, level: ghaccess.LevelWrite, caps: []string{"actions"}, write: true})
	check(t, "sub-issue priority", api("PATCH", "/repos/acme/web/issues/1/sub_issues/priority"), want{status: 403})
}

// TestRESTSearchResolved: a REST search limited by repo: qualifiers touches the repository
// each name resolves to as well as the name written, as a GraphQL search and a git URL do
// (acme/old was renamed to acme/web); a name that does not resolve is refused.
func TestRESTSearchResolved(t *testing.T) {
	both := []string{"acme/old", "acme/web"}
	for _, kind := range []string{"issues", "code", "commits", "repositories"} {
		check(t, kind+" by an old name", searchQ(kind, "fix repo:acme/old"), want{repos: both})
		check(t, kind+" by a name that does not resolve", searchQ(kind, "fix repo:missing/none"), want{status: 403})
		check(t, kind+" by both names", searchQ(kind, "fix repo:acme/old repo:acme/web"), want{repos: both})
	}
	check(t, "advanced, old name in a group", searchQ("issues", "(repo:acme/old OR repo:acme/api) fix", "advanced_search", "true"), want{repos: []string{"acme/api", "acme/old", "acme/web"}})
	// A search that repo: does not limit resolves nothing: account, as before.
	account := want{caps: []string{"account"}}
	check(t, "users", searchQ("users", "repo:missing/none"), account)
	check(t, "widened by org:", searchQ("issues", "repo:missing/none org:acme"), account)
	check(t, "negated", searchQ("issues", "-repo:missing/none"), account)
	// A grant for the old name alone does not cover the search.
	n := needOf(t, "old name", searchQ("issues", "fix repo:acme/old"))
	if g := (ghaccess.Access{Repositories: []string{"acme/old"}, Level: ghaccess.LevelRead}); g.Allows(n) {
		t.Error("a grant for the old name alone allows a search that names it")
	}
	if g := (ghaccess.Access{Repositories: both, Level: ghaccess.LevelRead}); !g.Allows(n) {
		t.Error("a grant for both names does not allow the search")
	}
	// Each name is a lookup: at most maxSearchRepos of them.
	var names, quals []string
	for i := range maxSearchRepos {
		names = append(names, fmt.Sprintf("acme/r%02d", i))
		quals = append(quals, "repo:"+names[i])
	}
	check(t, "as many names as allowed", searchQ("issues", strings.Join(quals, " ")), want{repos: names})
	check(t, "one name more", searchQ("issues", strings.Join(quals, " ")+" repo:acme/web"), want{status: 403})
}

func attach(q string) Request { return attachAs(q, "Content-Type", "application/octet-stream") }

// attachAs is an attachment upload with the given headers (name, value, ...).
func attachAs(q string, kv ...string) Request {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return Request{Host: HostUploads, Method: "POST", Path: AttachmentPath, RawQuery: q, Header: h}
}

// An attachment upload reaches GitHub with the query the decision read: the three parameters,
// re-encoded, whatever spelling the caller used.
func TestAttachmentRebuilt(t *testing.T) {
	n, err := Classify(context.Background(), attach("repository_id=42&name=review%20flow.webm&content_type=video/webm"), newRes())
	if err != nil {
		t.Fatal(err)
	}
	if n.Query == nil || *n.Query != "content_type=video%2Fwebm&name=review+flow.webm&repository_id=42" {
		t.Fatalf("query forwarded: %v", n.Query)
	}
	if n.Route != "POST uploads.github.com/user-attachments/assets" || n.Body != nil {
		t.Fatalf("route %q, body %v", n.Route, n.Body)
	}
	// Under a grant: write on the resolved repository, nothing else.
	g := ghaccess.Access{Repositories: []string{"acme/web"}, Level: ghaccess.LevelWrite}
	if !g.Allows(n) {
		t.Fatal("a write grant on the repository does not allow its attachment upload")
	}
	for name, g := range map[string]ghaccess.Access{
		"read":             {Repositories: []string{"acme/web"}, Level: ghaccess.LevelRead},
		"another":          {Repositories: []string{"acme/api"}, Level: ghaccess.LevelWrite},
		"another's owner":  {Repositories: []string{"evil/*"}, Level: ghaccess.LevelWrite},
		"account, no repo": {Level: ghaccess.LevelWrite, Caps: []string{ghaccess.CapAccount}},
	} {
		if g.Allows(n) {
			t.Errorf("%s: the grant allows the attachment upload", name)
		}
	}
	if w := (ghaccess.Access{Repositories: []string{"acme/*"}, Level: ghaccess.LevelWrite}); !w.Allows(n) {
		t.Error("a wildcard write grant on the owner does not allow the attachment upload")
	}
}

func gitReq(m, path, q string, body []byte) Request {
	return Request{Host: HostGit, Method: m, Path: path, RawQuery: q, Body: body}
}

func pkt(s string) string { return strings.ToLower(hex4(len(s)+4)) + s }

func hex4(n int) string {
	const h = "0123456789abcdef"
	return string([]byte{h[n>>12&15], h[n>>8&15], h[n>>4&15], h[n&15]})
}

func TestGit(t *testing.T) {
	W := ghaccess.LevelWrite
	cases := []struct {
		name string
		r    Request
		w    want
	}{
		{"refs upload", gitReq("GET", "/acme/web.git/info/refs", "service=git-upload-pack", nil), want{repos: web}},
		{"git renamed", gitReq("GET", "/acme/old.git/info/refs", "service=git-upload-pack", nil), want{repos: []string{"acme/old", "acme/web"}}},
		{"git unresolved", gitReq("GET", "/missing/none.git/info/refs", "service=git-upload-pack", nil), want{status: 403}},
		{"lfs renamed", Request{Host: HostGit, Method: "POST", Path: "/acme/old.git/info/lfs/objects/batch", Body: []byte(`{"operation":"download","objects":[]}`)}, want{repos: []string{"acme/old", "acme/web"}}},
		{"refs dumb", gitReq("GET", "/Acme/Web/info/refs", "", nil), want{repos: web}},
		{"refs receive", gitReq("GET", "/acme/web.git/info/refs", "service=git-receive-pack", nil), want{repos: web, level: W}},
		{"upload pack", gitReq("POST", "/acme/web.git/git-upload-pack", "", nil), want{repos: web}},
		{"receive pack", gitReq("POST", "/acme/web.git/git-receive-pack", "", []byte(pkt("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/x\x00report-status\n")+"0000PACK")), want{repos: web, level: W, write: true}},
		{"lfs download", Request{Host: HostGit, Method: "POST", Path: "/acme/web.git/info/lfs/objects/batch", Body: []byte(`{"operation":"download","objects":[]}`)}, want{repos: web}},
		{"lfs upload", Request{Host: HostGit, Method: "POST", Path: "/acme/web.git/info/lfs/objects/batch", Body: []byte(`{"operation":"upload","objects":[]}`)}, want{repos: web, level: W, write: true}},
		{"lfs locks", gitReq("POST", "/acme/web.git/info/lfs/locks", "", nil), want{repos: web, level: W, write: true}},
		{"archive", gitReq("GET", "/acme/web/archive/refs/heads/main.tar.gz", "", nil), want{repos: web}},
		{"website", gitReq("GET", "/acme/web/settings", "", nil), want{status: 403}},
		{"login", gitReq("GET", "/login", "", nil), want{status: 403}},
		{"unknown service", gitReq("GET", "/acme/web.git/info/refs", "service=x", nil), want{status: 400}},
	}
	for _, c := range cases {
		check(t, c.name, c.r, c.w)
	}
}

func TestPushDetail(t *testing.T) {
	body := pkt("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/new\x00report-status\n") +
		pkt("2222222222222222222222222222222222222222 3333333333333333333333333333333333333333 refs/heads/main\n") +
		pkt("4444444444444444444444444444444444444444 0000000000000000000000000000000000000000 refs/tags/old\n") + "0000PACK..."
	got := PushDetail([]byte(body))
	want := "refs/heads/new new 1111111 refs/heads/main 2222222..3333333 refs/tags/old deleted"
	if got != want {
		t.Fatalf("got %q", got)
	}
	// A list that does not end in a flush packet was not read to its end, and says so: a body
	// that is no push, none at all, a command cut short, and commands past what was read.
	for _, b := range []string{"zzzz", "", body[:30]} {
		if got := PushDetail([]byte(b)); got != pushUnread {
			t.Fatalf("%q: got %q", b, got)
		}
	}
	first := pkt("2222222222222222222222222222222222222222 3333333333333333333333333333333333333333 refs/heads/main\n")
	if got := PushDetail([]byte(first + body[:30])); got != "refs/heads/main 2222222..3333333 "+pushUnread {
		t.Fatalf("a list cut short: got %q", got)
	}
	many := strings.Repeat(first, PeekBytes/len(first)+1)[:PeekBytes]
	if got := PushDetail([]byte(many)); !strings.HasPrefix(got, "refs/heads/main 2222222..3333333 ") || !strings.HasSuffix(got, " more) "+pushUnread) {
		t.Fatalf("more commands than were read: got %q", got)
	}
	// A push with nothing but the flush packet (git's probe before a large push) names no ref.
	if got := PushDetail([]byte("0000")); got != "" {
		t.Fatalf("a flush alone: got %q", got)
	}
}

// A push's body may be gzip-coded: its ref updates are read from the inflated start, the
// whole of it or what the bytes read hold. A coding the proxy cannot read is refused.
func TestPushDetailOfACodedBody(t *testing.T) {
	pack := make([]byte, 512) // bytes that do not compress, standing in for the pack
	for i, x := 0, uint32(1); i < len(pack); i++ {
		x = x*1664525 + 1013904223
		pack[i] = byte(x >> 24)
	}
	plain := pkt("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/x\x00report-status\n") + "0000PACK" + string(pack)
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write([]byte(plain))
	zw.Close()
	classify := func(body []byte, coding ...string) (Need, error) {
		r := gitReq("POST", "/acme/web.git/git-receive-pack", "", body)
		r.Header, r.Login, r.Complete = http.Header{}, "owner", true
		for _, c := range coding {
			r.Header.Add("Content-Encoding", c)
		}
		return Classify(context.Background(), r, newRes())
	}
	for _, c := range []struct {
		name   string
		body   []byte
		coding []string
		want   string
	}{
		{"as it is", []byte(plain), nil, "refs/heads/x new 1111111"},
		{"identity", []byte(plain), []string{"identity"}, "refs/heads/x new 1111111"},
		{"gzip", zipped.Bytes(), []string{"gzip"}, "refs/heads/x new 1111111"},
		{"x-gzip", zipped.Bytes(), []string{"X-GZIP"}, "refs/heads/x new 1111111"},
		{"gzip, the stream cut short", zipped.Bytes()[:zipped.Len()-12], []string{"gzip"}, "refs/heads/x new 1111111"},
		{"called gzip, sent as it is", []byte(plain), []string{"gzip"}, pushUnread},
		{"gzip, sent without the header", zipped.Bytes(), nil, pushUnread},
	} {
		n, err := classify(c.body, c.coding...)
		if err != nil || n.Detail != c.want || !n.Write {
			t.Errorf("%s: detail %q, %v; want %q", c.name, n.Detail, err, c.want)
		}
	}
	for _, coding := range [][]string{{"deflate"}, {"br"}, {"zstd"}, {"gzip, gzip"}, {"gzip", "gzip"}, {"gzip", "identity"}} {
		var rf *Refusal
		if _, err := classify(zipped.Bytes(), coding...); !errors.As(err, &rf) || rf.Status != 400 {
			t.Errorf("Content-Encoding %q: %v, want a 400", coding, err)
		}
	}
}

func TestPeek(t *testing.T) {
	for _, c := range []struct {
		host, m, p string
		want       int
	}{
		{HostAPI, "POST", "/graphql", PeekBytes},
		{HostAPI, "GET", "/graphql", 0},
		{HostAPI, "POST", "/user/repos", PeekBytes},
		{HostAPI, "POST", "/orgs/acme/repos", PeekBytes},
		{HostAPI, "POST", "/repos/acme/web/generate", PeekBytes},
		{HostAPI, "PATCH", "/repos/acme/web", PeekBytes},
		{HostAPI, "POST", "/repos/acme/web/pulls/1/reviews", PeekBytes},
		{HostAPI, "POST", "/repos/acme/web/pulls/1/reviews/2/events", PeekBytes},
		{HostAPI, "POST", "/repos/acme/web/issues", 0},
		{HostGit, "POST", "/acme/web.git/git-receive-pack", PeekBytes},
		{HostGit, "POST", "/acme/web.git/info/lfs/objects/batch", PeekBytes},
		{HostGit, "POST", "/acme/web.git/git-upload-pack", 0},
	} {
		if got := Peek(c.host, c.m, c.p, ""); got != c.want {
			t.Errorf("Peek(%s %s %s) = %d", c.host, c.m, c.p, got)
		}
	}
}

func gql(query string, vars map[string]any, op string) Request {
	b, _ := json.Marshal(map[string]any{"query": query, "variables": vars, "operationName": op})
	return Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: b}
}

// Queries in the shape gh sends them (gh pr view, pr list, repo view, issue list, pr create).
const (
	ghPRView = `query PullRequestByNumber($owner: String!, $repo: String!, $pr_number: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $pr_number) {
      id number title state body url isDraft
      author { login ... on User { id name } }
      headRefName baseRefName
      headRepositoryOwner { id login ... on User { name } }
      headRepository { id name }
      isCrossRepository
      assignees(first: 100) { nodes { id login name } totalCount }
      labels(first: 100) { nodes { id name color description } totalCount }
      reviewRequests(first: 100) { nodes { requestedReviewer { __typename ... on User { login } ... on Team { slug name } } } }
      commits(last: 1) { nodes { commit { oid statusCheckRollup { state } } } }
    }
  }
}`
	// gh pr view --json with (nearly) every field, as gh's query builder writes them.
	ghPRViewFull = `query PullRequestByNumber($owner: String!, $repo: String!, $pr_number: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $pr_number) {
      id number title state body url isDraft closed closedAt merged mergedAt createdAt updatedAt additions deletions changedFiles
      author { login ... on User { id name } } mergedBy { login } authorAssociation: author { __typename }
      baseRefName headRefName headRefOid maintainerCanModify mergeable mergeStateStatus reviewDecision isCrossRepository
      headRepository { id name } headRepositoryOwner { id login ... on User { name } }
      mergeCommit { oid } potentialMergeCommit { oid }
      reviewRequests(first: 100) { nodes { requestedReviewer { __typename ...on User{login} ...on Team{organization{login} name slug} } } totalCount }
      latestReviews(first: 100) { nodes { author{login} authorAssociation submittedAt body state } }
      reviews(first: 100) { nodes { id author{login} authorAssociation submittedAt body state commit{oid} reactionGroups{content users{totalCount}} } pageInfo{hasNextPage endCursor} totalCount }
      files(first: 100) { nodes { additions deletions path } }
      commits(first: 100) { nodes { commit { authors(first:100) { nodes { name email user{id login} } } messageHeadline messageBody oid committedDate authoredDate } } }
      statusCheckRollup: commits(last: 1) { nodes { commit { statusCheckRollup { contexts(first:100) { nodes { __typename ...on StatusContext { context state targetUrl createdAt description } ...on CheckRun { name checkSuite{workflowRun{workflow{name}}} status conclusion startedAt completedAt detailsUrl } } pageInfo{hasNextPage endCursor} } } } } }
      closingIssuesReferences(first:100) { nodes { id number url repository { id name owner { id login } } } pageInfo { hasNextPage endCursor } }
      projectCards(first:100) { nodes { project { name } column { name } } totalCount }
      projectItems(first:100) { nodes { id project { id title } status: fieldValueByName(name: "Status") { ... on ProjectV2ItemFieldSingleSelectValue { optionId name } } } totalCount }
      comments(first:100) { nodes { id author { login ... on User { id name } } authorAssociation body createdAt includesCreatedEdit isMinimized minimizedReason reactionGroups { content users { totalCount } } url viewerDidAuthor } pageInfo { hasNextPage endCursor } totalCount }
      milestone { number title description dueOn }
      assignees(first:100) { nodes { id login name databaseId } totalCount }
      labels(first:100) { nodes { id name description color } totalCount }
      autoMergeRequest { authorEmail commitBody commitHeadline mergeMethod enabledAt enabledBy { login ... on User { id name } } }
    }
  }
}`
	ghRepoViewFull = `query RepositoryInfo($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    id name nameWithOwner description url homepageUrl isPrivate isFork isArchived isTemplate visibility
    owner { id login } parent { id name owner { login } } templateRepository { id name owner { login } }
    defaultBranchRef { name } latestRelease { name tagName url publishedAt }
    repositoryTopics(first: 100) { nodes { topic { name } } } licenseInfo { key name nickname }
    issueTemplates { name title body about } pullRequestTemplates { filename body }
    primaryLanguage { name } languages(first: 100) { edges { size node { name } } }
    stargazerCount forkCount watchers { totalCount } viewerPermission hasIssuesEnabled hasWikiEnabled
    assignableUsers(first: 100) { nodes { id login name } }
    labels(first: 100) { nodes { id name } } milestones(first: 100, states: [OPEN]) { nodes { id title number dueOn } }
    projectsV2(first: 100) { nodes { id title number resourcePath closed url } }
  }
}`
	ghPRList = `query PullRequestList($owner: String!, $repo: String!, $limit: Int!, $endCursor: String, $baseBranch: String, $state: [PullRequestState!] = OPEN) {
  repository(owner: $owner, name: $repo) {
    pullRequests(states: $state, baseRefName: $baseBranch, first: $limit, after: $endCursor, orderBy: {field: CREATED_AT, direction: DESC}) {
      totalCount
      nodes { number title state url headRefName isCrossRepository isDraft createdAt author { login } headRepositoryOwner { login } }
      pageInfo { hasNextPage endCursor }
    }
  }
}`
	ghRepoView = `query RepositoryInfo($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    id name nameWithOwner description url isPrivate isFork
    owner { id login }
    parent { id name owner { login } }
    defaultBranchRef { name }
    stargazerCount forkCount
    repositoryTopics(first: 100) { nodes { topic { name } } }
    viewerPermission
  }
}`
	ghIssueList = `query IssueList($owner: String!, $repo: String!, $limit: Int, $states: [IssueState!] = OPEN) {
  repository(owner: $owner, name: $repo) {
    hasIssuesEnabled
    issues(first: $limit, states: $states, orderBy: {field: CREATED_AT, direction: DESC}) {
      totalCount
      nodes { number title url state updatedAt labels(first: 20) { nodes { name color } } author { login } }
    }
  }
}`
	ghPRCreate = `mutation PullRequestCreate($input: CreatePullRequestInput!) {
  createPullRequest(input: $input) { pullRequest { id url number } }
}`
	ghViewer = `query UserCurrent { viewer { login } }`
)

// GitHub accepts fields of one response name whose types differ under parent types that cannot
// both apply, and gh's `pr edit` sends such a document (User.name is String, Team.name
// String!). The catalogue does not refuse what GitHub accepts there, and it still judges every
// field: two fields sharing a response name are both attributed.
func TestOverlappingFields(t *testing.T) {
	// gh 2.103.3, `gh pr edit`, as sent.
	check(t, "gh pr edit", gql(`query PullRequestByNumber($owner: String!, $repo: String!, $pr_number: Int!) {
    repository(owner: $owner, name: $repo) {
      pullRequest(number: $pr_number) {id,author{login,...on User{id,name}},url,title,body,baseRefName,reviewRequests(first: 100) {nodes {requestedReviewer {__typename,...on User{login,name},...on Bot{login},...on Team{organization{login}name,slug}}}},labels(first:100){nodes{id,name,description,color},totalCount},milestone{number,title,description,dueOn},repository{id,name,nameWithOwner,databaseId,viewerPermission},assignedActors(first: 10) {nodes {...on User {id,login,name,__typename}...on Bot {id,login,__typename}},totalCount},number}
    }
  }`, map[string]any{"owner": "acme", "repo": "web", "pr_number": 3}, ""), want{repos: web})
	check(t, "one response name, two repositories", gql(`{ r: repository(owner:"acme", name:"web") { id } r: repository(owner:"acme", name:"api") { issues(first:1) { nodes { title } } } }`, nil, ""),
		want{repos: []string{"acme/api", "acme/web"}})
	check(t, "one response name, a mutation and its twin", gql(`mutation { a: deleteRef(input:{refId:"REF_main"}) { clientMutationId } a: deleteRef(input:{refId:"I_other"}) { clientMutationId } }`, nil, ""),
		want{repos: []string{"acme/web", "evil/other"}, level: ghaccess.LevelWrite, write: true})
	// The other rules still hold.
	check(t, "unknown field", gql(`{ repository(owner:"acme", name:"web") { nope } }`, nil, ""), want{status: 400})
	check(t, "unused variable", gql(`query($x:Int){ repository(owner:"acme", name:"web") { id } }`, nil, ""), want{status: 400})
	// Above all those that keep one meaning for an argument, an input field and a variable.
	check(t, "an argument twice", gql(`{ repository(owner:"acme", name:"web", name:"api") { id } }`, nil, ""), want{status: 400})
	check(t, "an input field twice", gql(`mutation { deleteRef(input:{refId:"REF_main", refId:"I_other"}) { clientMutationId } }`, nil, ""), want{status: 400})
	check(t, "a variable twice", gql(`query($n:String!, $n:String!){ repository(owner:"acme", name:$n) { id } }`, map[string]any{"n": "web"}, ""), want{status: 400})
}

// needOf classifies a call that must be accepted.
func needOf(t *testing.T, name string, r Request) Need {
	t.Helper()
	r.Header, r.Login, r.Complete = http.Header{}, "owner", true
	n, err := Classify(context.Background(), r, newRes())
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// gh 2.103.3 sets reviewers and assignees by login (`--reviewer`, `--assignee`,
// `--add-reviewer`, `--add-assignee` on pr and issue create and edit). Both mutations are a
// write on the repository of the pull request or assignable; logins and team slugs name
// accounts, and every ID in the input is resolved.
func TestReviewersAndAssigneesByLogin(t *testing.T) {
	W := ghaccess.LevelWrite
	ok := want{repos: web, level: W, write: true}
	// The documents as gh sends them; only the node IDs are this test's.
	const reviews = `mutation RequestReviewsByLogin($input:RequestReviewsByLoginInput!){requestReviewsByLogin(input: $input){clientMutationId}}`
	const actors = `mutation ReplaceActorsForAssignable($input:ReplaceActorsForAssignableInput!){replaceActorsForAssignable(input: $input){__typename}}`
	in := func(body string) map[string]any {
		var v map[string]any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"input": v}
	}
	for _, c := range []struct{ name, query, input string }{
		{"gh pr create --reviewer USER", reviews, `{"pullRequestId":"PR_1","userLogins":["owner"],"botLogins":[],"teamSlugs":[],"union":true}`},
		{"gh pr create --reviewer ORG/TEAM", reviews, `{"pullRequestId":"PR_1","userLogins":[],"botLogins":[],"teamSlugs":["acme/team1"],"union":true}`},
		{"gh pr create --reviewer @copilot", reviews, `{"pullRequestId":"PR_1","userLogins":[],"botLogins":["copilot-pull-request-reviewer[bot]"],"teamSlugs":[],"union":true}`},
		{"gh pr edit --add-reviewer", reviews, `{"pullRequestId":"PR_1","userLogins":["owner"],"botLogins":[],"teamSlugs":[],"union":false}`},
		{"gh pr create --assignee @me", actors, `{"assignableId":"PR_1","actorLogins":["owner"]}`},
		{"gh pr create --assignee @copilot", actors, `{"assignableId":"PR_1","actorLogins":["copilot-swe-agent[bot]"]}`},
		{"gh issue create --assignee @me", actors, `{"assignableId":"I_1","actorLogins":["owner"]}`},
		{"gh issue create --assignee @copilot", actors, `{"assignableId":"I_1","actorLogins":["copilot-swe-agent[bot]"]}`},
		// Not gh's: the ID forms of the same input.
		{"actor IDs", actors, `{"assignableId":"I_1","actorIds":["U_alice"]}`},
		{"assignees with rationale", actors, `{"assignableId":"I_1","assignees":[{"actorId":"U_alice","rationale":"knows the code","suggest":true}]}`},
		{"agentAssignment null", actors, `{"assignableId":"I_1","actorLogins":["owner"],"agentAssignment":null}`},
		// A team slug or login of another organisation names no repository: GitHub decides
		// whether that team or account may be asked.
		{"team of another organisation", reviews, `{"pullRequestId":"PR_1","teamSlugs":["evil/owners"]}`},
	} {
		check(t, c.name, gql(c.query, in(c.input), ""), ok)
	}
	// Attribution follows the ID, whatever the logins say: a grant for acme/web does not cover
	// a pull request or an issue of another repository.
	grant := ghaccess.Access{Repositories: web, Level: W, Caps: []string{}}
	for _, c := range []struct{ name, query, input string }{
		{"reviewers on a foreign pull request", reviews, `{"pullRequestId":"I_other","userLogins":["owner"]}`},
		{"assignees on a foreign issue", actors, `{"assignableId":"I_other","actorLogins":["owner"]}`},
	} {
		n := needOf(t, c.name, gql(c.query, in(c.input), ""))
		if !slices.Equal(n.Repositories, []string{"evil/other"}) || grant.Allows(n) {
			t.Errorf("%s: %+v allowed by a grant for acme/web", c.name, n)
		}
	}
	if n := needOf(t, "read grant", gql(reviews, in(`{"pullRequestId":"PR_1","userLogins":["owner"]}`), "")); (ghaccess.Access{Repositories: web, Level: ghaccess.LevelRead, Caps: []string{}}).Allows(n) {
		t.Errorf("a read grant requests reviews: %+v", n)
	}
	// An ID among the actors that is a node of another repository makes the call touch it.
	check(t, "actor ID of another repository", gql(actors, in(`{"assignableId":"I_1","actorIds":["I_other"]}`), ""),
		want{repos: []string{"acme/web", "evil/other"}, level: W, write: true})
	check(t, "assignee ID of another repository", gql(actors, in(`{"assignableId":"I_1","assignees":[{"actorId":"I_other"}]}`), ""),
		want{repos: []string{"acme/web", "evil/other"}, level: W, write: true})
	for _, c := range []struct{ name, query, input string }{
		{"unresolved pull request", reviews, `{"pullRequestId":"X_9","userLogins":["owner"]}`},
		{"unresolved assignable", actors, `{"assignableId":"X_9","actorLogins":["owner"]}`},
		{"unresolved actor", actors, `{"assignableId":"I_1","actorIds":["X_9"]}`},
		{"unresolved assignee", actors, `{"assignableId":"I_1","assignees":[{"actorId":"X_9"}]}`},
		{"actor that is a gist", actors, `{"assignableId":"I_1","actorIds":["G_gist"]}`},
		{"empty ID", reviews, `{"pullRequestId":"","userLogins":["owner"]}`},
		// The agent an assignment starts cannot be configured through the proxy: not its
		// target repository (granted or not), not its base ref, agent or instructions.
		{"agent target repository", actors, `{"assignableId":"I_1","actorLogins":["copilot-swe-agent[bot]"],"agentAssignment":{"targetRepositoryId":"R_other"}}`},
		{"agent target granted", actors, `{"assignableId":"I_1","actorLogins":["copilot-swe-agent[bot]"],"agentAssignment":{"targetRepositoryId":"R_web"}}`},
		{"agent instructions", actors, `{"assignableId":"I_1","actorLogins":["copilot-swe-agent[bot]"],"agentAssignment":{"customInstructions":"x","baseRef":"main"}}`},
		{"agent empty", actors, `{"assignableId":"I_1","agentAssignment":{}}`},
	} {
		check(t, c.name, gql(c.query, in(c.input), ""), want{status: 403})
	}
	check(t, "agent inline", gql(`mutation { replaceActorsForAssignable(input: {assignableId: "I_1", actorLogins: ["copilot-swe-agent[bot]"], agentAssignment: {customAgent: "x"}}) { clientMutationId } }`, nil, ""), want{status: 403})
	check(t, "unknown input field", gql(reviews, in(`{"pullRequestId":"PR_1","repositoryId":"R_other"}`), ""), want{status: 400})
	// Payloads are the mutation's own objects; what they reach beyond them is judged as
	// everywhere else.
	check(t, "review payload", gql(`mutation { requestReviewsByLogin(input: {pullRequestId: "PR_1", userLogins: ["owner"]}) { actor { login } pullRequest { id title reviewRequests(first: 5) { nodes { requestedReviewer { ... on User { login } ... on Team { slug } } } } } requestedReviewersEdge { node { login } } } }`, nil, ""), ok)
	check(t, "review payload account", gql(`mutation { requestReviewsByLogin(input: {pullRequestId: "PR_1", userLogins: ["owner"]}) { requestedReviewersEdge { node { email } } } }`, nil, ""),
		want{repos: web, level: W, caps: []string{"account"}, write: true})
	check(t, "review payload traversal", gql(`mutation { requestReviewsByLogin(input: {pullRequestId: "PR_1", userLogins: ["owner"]}) { pullRequest { headRepository { object(expression: "HEAD:secret.txt") { id } } } } }`, nil, ""), want{status: 403})
	check(t, "assign payload", gql(`mutation { replaceActorsForAssignable(input: {assignableId: "I_1", actorLogins: ["owner"]}) { assignable { ... on Issue { id title body } assignees(first: 5) { nodes { login } } } } }`, nil, ""), ok)
	check(t, "assign payload traversal", gql(`mutation { replaceActorsForAssignable(input: {assignableId: "I_1", actorLogins: ["owner"]}) { assignable { ... on Issue { parent { body } } } } }`, nil, ""), want{status: 403})
}

// gh 2.103.3, `gh pr checks`, as sent: isRequired takes the pull request's ID again, inside
// the node(...) selection.
const ghPRChecks = `
	query PullRequestStatusChecks($id: ID!, $endCursor: String) {
		node(id: $id) {
			...on PullRequest {
				statusCheckRollup: commits(last: 1) {nodes {commit {statusCheckRollup {contexts(first:100,after:$endCursor) {nodes {__typename...on StatusContext {context,state,targetUrl,createdAt,description,isRequired(pullRequestId: $id)},...on CheckRun {name,checkSuite{workflowRun{event,workflow{name}}},status,conclusion,startedAt,completedAt,detailsUrl,isRequired(pullRequestId: $id)}},pageInfo{hasNextPage,endCursor}}}}}}
			}
		}
	}`

// ID arguments inside a node(...) selection are resolved and attributed with every other ID
// of the call, in the one resolution: the repository of each is a repository the call
// touches, and one that resolves to nothing refuses the call.
func TestNodeSelectionIDs(t *testing.T) {
	check(t, "gh pr checks", gql(ghPRChecks, map[string]any{"id": "PR_1"}, ""), want{repos: web})
	check(t, "gh pr checks next page", gql(ghPRChecks, map[string]any{"id": "PR_1", "endCursor": "Y3Vyc29y"}, ""), want{repos: web})
	res := newRes()
	if _, err := Classify(context.Background(), Request{Host: HostAPI, Method: "POST", Path: "/graphql", Header: http.Header{}, Complete: true,
		Body: mustBody(ghPRChecks, map[string]any{"id": "PR_1"})}, res); err != nil || res.calls != 1 {
		t.Errorf("gh pr checks: %d resolutions, %v", res.calls, err)
	}
	// The check asked about is of PR_1; the pull request it is asked for is the argument's.
	required := func(node, arg string) string {
		return `{ node(id: "` + node + `") { ... on PullRequest { commits(last: 1) { nodes { commit { statusCheckRollup { contexts(first: 5) { nodes { ... on CheckRun { name isRequired(pullRequestId: ` + arg + `) } } } } } } } } } }`
	}
	both := []string{"acme/web", "evil/other"}
	check(t, "inner ID of another repository", gql(required("PR_1", `"I_other"`), nil, ""), want{repos: both})
	if n := needOf(t, "inner ID grant", gql(required("PR_1", `"I_other"`), nil, "")); (ghaccess.Access{Repositories: web, Level: ghaccess.LevelWrite, Caps: []string{}}).Allows(n) {
		t.Errorf("an ID of another repository inside node(...) is allowed by a grant for acme/web: %+v", n)
	}
	check(t, "inner ID unresolved", gql(required("PR_1", `"X_9"`), nil, ""), want{status: 403})
	check(t, "inner ID of a gist", gql(required("PR_1", `"G_gist"`), nil, ""), want{status: 403})
	check(t, "inner ID empty", gql(required("PR_1", `""`), nil, ""), want{status: 403})
	check(t, "inner ID null", gql(required("PR_1", `null`), nil, ""), want{repos: web})
	check(t, "inner ID by variable", gql(`query($other: ID) `+required("PR_1", `$other`), map[string]any{"other": "I_other"}, ""), want{repos: both})
	check(t, "inner ID by absent variable", gql(`query($other: ID) `+required("PR_1", `$other`), nil, ""), want{repos: web})
	check(t, "outer node unresolved", gql(required("X_9", `"PR_1"`), nil, ""), want{status: 403})
	// Through fragments, spread once or twice, and under nodes(ids:).
	const frag = ` fragment C on PullRequest { commits(last: 1) { nodes { commit { statusCheckRollup { contexts(first: 5) { nodes { ...R } } } } } } } fragment R on RequirableByPullRequest { isRequired(pullRequestId: "I_other") }`
	check(t, "inner ID in a fragment", gql(`{ node(id: "PR_1") { ...C } }`+frag, nil, ""), want{repos: both})
	check(t, "inner ID in a fragment spread twice", gql(`{ a: node(id: "PR_1") { ...C } b: node(id: "PR_1") { ...C ...C } }`+frag, nil, ""), want{repos: both})
	check(t, "inner ID under nodes", gql(`{ nodes(ids: ["PR_1"]) { ...C } }`+frag, nil, ""), want{repos: both})
	check(t, "inner ID in an unused fragment", gql(`{ node(id: "PR_1") { id } }`+frag, nil, ""), want{status: 400})
	// A node that is an owner: its selection is foreign, and an ID in it is attributed all the same.
	contrib := func(arg string) string {
		return `{ node(id: "U_alice") { ... on User { contributionsCollection(organizationID: "` + arg + `") { totalCommitContributions } } } }`
	}
	check(t, "inner owner ID", gql(contrib("O_acme"), nil, ""), want{caps: []string{"account"}})
	check(t, "inner repository ID under an owner", gql(contrib("I_other"), nil, ""), want{repos: []string{"evil/other"}, caps: []string{"account"}})
	check(t, "inner unresolved ID under an owner", gql(contrib("X_9"), nil, ""), want{status: 403})
	check(t, "inner project ID", gql(contrib("PVT_1"), nil, ""), want{caps: []string{"account"}})
	// What the selection reads is judged as before: an attributed argument opens nothing.
	check(t, "content beyond the node", gql(`{ node(id: "PR_1") { ... on PullRequest { headRepository { object(expression: "HEAD:secret.txt") { id } } commits(last: 1) { nodes { commit { statusCheckRollup { contexts(first: 5) { nodes { ... on CheckRun { isRequired(pullRequestId: "PR_1") } } } } } } } } } }`, nil, ""), want{status: 403})
	// The same argument under repository(...) was always resolved this way.
	check(t, "under repository", gql(`{ repository(owner: "acme", name: "web") { pullRequest(number: 1) { commits(last: 1) { nodes { commit { statusCheckRollup { contexts(first: 5) { nodes { ... on CheckRun { isRequired(pullRequestId: "I_other") } } } } } } } } } }`, nil, ""), want{repos: both})
}

// gh asks what a type has before it builds a query, and stops when it gets no answer. A query
// made only of __type(name:) lookups names no repository and needs nothing of a grant; what a
// lookup may select is one type's own definition. Everything else about the schema stays
// refused, and nothing may ride along.
func TestTypeIntrospection(t *testing.T) {
	// gh 2.103.3's feature detection: the first five as the audit recorded them on the wire,
	// the last three built the same way from the queries in gh's source.
	for _, q := range []string{
		`query SearchType_enumValues{SearchType: __type(name: "SearchType"){enumValues(includeDeprecated: true){name}}}`,
		`query PullRequest_fields{PullRequest: __type(name: "PullRequest"){fields(includeDeprecated: true){name}},StatusCheckRollupContextConnection: __type(name: "StatusCheckRollupContextConnection"){fields(includeDeprecated: true){name}}}`,
		`query PullRequest_fields2{WorkflowRun: __type(name: "WorkflowRun"){fields(includeDeprecated: true){name}}}`,
		`query LinkedBranchFeature{LinkedBranch: __type(name: "LinkedBranch"){fields{name}}}`,
		`query Release_fields{Release: __type(name: "Release"){fields{name}}}`,
		`query Issue_fields{Issue: __type(name: "Issue"){fields(includeDeprecated: true){name}}}`,
		`query Repository_fields{Repository: __type(name: "Repository"){fields(includeDeprecated: true){name}}}`,
		`query ProjectV2_fields{ProjectV2: __type(name: "ProjectV2"){fields(includeDeprecated: true){name,args{name}}}}`,
	} {
		// gh sends the query alone: no variables, no operationName.
		b, _ := json.Marshal(map[string]any{"query": q})
		r := Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: b}
		check(t, q, r, want{})
		// Any grant allows it, the narrowest included.
		if n := needOf(t, q, r); !(ghaccess.Access{Repositories: []string{"some/repo"}, Level: ghaccess.LevelRead, Caps: []string{}}).Allows(n) {
			t.Errorf("%s: not allowed by a read grant for another repository: %+v", q, n)
		}
	}
	const ref = `type { name kind ofType { name kind ofType { name kind ofType { name kind } } } }`
	for name, q := range map[string]string{
		"everything a lookup may select": `{ __type(name: "Repository") { __typename name kind description fields(includeDeprecated: true) { name description isDeprecated deprecationReason args { name description defaultValue ` + ref + ` } ` + ref + ` } enumValues { name description isDeprecated deprecationReason } inputFields { name description defaultValue ` + ref + ` } } }`,
		"by variable":                    `query($n: String!) { __type(name: $n) { name } }`,
		"with __typename":                `{ __typename a: __typename __type(name: "Issue") { name } }`,
		"four lookups":                   `{ a: __type(name: "A") { name } b: __type(name: "B") { name } c: __type(name: "C") { name } d: __type(name: "D") { name } }`,
		"through fragments":              `{ __type(name: "Issue") { ...T ... on __Type { kind } } } fragment T on __Type { name fields { ...F } } fragment F on __Field { name type { ...R } } fragment R on __Type { name kind ofType { name } }`,
		"an introspection type itself":   `{ __type(name: "__Type") { fields { name } } }`,
		"a type that does not exist":     `{ __type(name: "NoSuchType") { name } }`,
		"under a top-level fragment":     `query { ...Q } fragment Q on Query { __type(name: "Issue") { name } }`,
	} {
		check(t, name, gql(q, map[string]any{"n": "Issue"}, ""), want{})
	}
	// Another operation of the same document does not change what the chosen one is.
	const two = `query A { __type(name: "Issue") { name } } query B { repository(owner: "evil", name: "x") { id } }`
	check(t, "two operations, the lookup chosen", gql(two, nil, "A"), want{})
	check(t, "two operations, the other chosen", gql(two, nil, "B"), want{repos: []string{"evil/x"}})

	for name, q := range map[string]string{
		// The whole schema, in any amount.
		"__schema":                 `{ __schema { queryType { name } } }`,
		"__schema types":           `{ __schema { types { name } } }`,
		"__schema beside a lookup": `{ __type(name: "Issue") { name } __schema { queryType { name } } }`,
		// Nothing rides along with a lookup, attributable or not.
		"with a repository":            `{ __type(name: "Issue") { name } repository(owner: "evil", name: "x") { issues(first: 1) { nodes { body } } } }`,
		"with a granted repository":    `{ __type(name: "Issue") { name } repository(owner: "acme", name: "web") { id } }`,
		"with viewer":                  `{ __type(name: "Issue") { name } viewer { login } }`,
		"with a node":                  `{ __type(name: "Issue") { name } node(id: "I_other") { id } }`,
		"with rateLimit":               `{ rateLimit { remaining } __type(name: "Issue") { name } }`,
		"with a search":                `{ __type(name: "Issue") { name } search(query: "bug", type: ISSUE, first: 5) { issueCount } }`,
		"riding in a fragment":         `query { ...Q } fragment Q on Query { __type(name: "Issue") { name } repository(owner: "evil", name: "x") { id } }`,
		"riding in an inline fragment": `{ __type(name: "Issue") { name } ... on Query { repository(owner: "evil", name: "x") { id } } }`,
		// From the type looked up, no way to another type's fields.
		"fields of a field's type":           `{ __type(name: "Repository") { fields { type { fields { name } } } } }`,
		"fields below ofType":                `{ __type(name: "Repository") { fields { type { ofType { fields { name } } } } } }`,
		"enum values of a field's type":      `{ __type(name: "Repository") { fields { type { enumValues { name } } } } }`,
		"fields of an argument's type":       `{ __type(name: "Repository") { fields { args { type { inputFields { name } } } } } }`,
		"interfaces":                         `{ __type(name: "Repository") { interfaces { name } } }`,
		"possibleTypes":                      `{ __type(name: "Node") { possibleTypes { name } } }`,
		"ofType at the top":                  `{ __type(name: "Repository") { ofType { name } } }`,
		"specifiedByURL":                     `{ __type(name: "URI") { specifiedByURL } }`,
		"a fragment's fields at a reference": `{ __type(name: "Issue") { fields { type { ...T } } } } fragment T on __Type { name fields { name } }`,
		"possibleTypes in a fragment":        `{ __type(name: "Node") { ...T } } fragment T on __Type { possibleTypes { name } }`,
		// One lookup answers once.
		"five lookups":          `{ a: __type(name: "A") { name } b: __type(name: "B") { name } c: __type(name: "C") { name } d: __type(name: "D") { name } e: __type(name: "E") { name } }`,
		"an aliased list":       `{ __type(name: "Repository") { a: fields { name } b: fields { name } } }`,
		"an aliased scalar":     `{ __type(name: "Repository") { fields { n: name } } }`,
		"an aliased __typename": `{ __type(name: "Repository") { fields { a: __typename b: __typename } } }`,
		"references too deep":   `{ __type(name: "Repository") { fields { type { ` + strings.Repeat(`ofType { `, 20) + `name` + strings.Repeat(` }`, 20) + ` } } } }`,
	} {
		check(t, name, gql(q, nil, ""), want{status: 403})
	}
	// What the schema itself does not allow.
	check(t, "a lookup in a mutation", gql(`mutation { __type(name: "Issue") { name } }`, nil, ""), want{status: 400})
	check(t, "a lookup below a repository", gql(`{ repository(owner: "acme", name: "web") { __type(name: "Issue") { name } } }`, nil, ""), want{status: 400})
	check(t, "a lookup without a name", gql(`{ __type { name } }`, nil, ""), want{status: 400})
	check(t, "a field no introspection type has", gql(`{ __type(name: "Issue") { secrets } }`, nil, ""), want{status: 400})
}

func mustBody(query string, vars map[string]any) []byte {
	b, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		panic(err)
	}
	return b
}

// agentAssignment is an input of four mutations; it is refused in each, and each still passes
// without it.
func TestAgentAssignmentRefused(t *testing.T) {
	agent := `agentAssignment:{customInstructions:"x", baseRef:"main"}`
	for name, in := range map[string]string{
		"createIssue":                `repositoryId:"R_web", title:"t"`,
		"updateIssue":                `id:"I_1", title:"t"`,
		"addAssigneesToAssignable":   `assignableId:"I_1", assigneeIds:["U_alice"]`,
		"replaceActorsForAssignable": `assignableId:"I_1", actorIds:["U_alice"]`,
	} {
		check(t, name, gql(`mutation { `+name+`(input:{`+in+`}) { clientMutationId } }`, nil, ""), want{repos: web, level: ghaccess.LevelWrite, write: true})
		check(t, name+" with agentAssignment", gql(`mutation { `+name+`(input:{`+in+`, `+agent+`}) { clientMutationId } }`, nil, ""), want{status: 403})
		check(t, name+" with an agent target", gql(`mutation { `+name+`(input:{`+in+`, agentAssignment:{targetRepositoryId:"R_web"}}) { clientMutationId } }`, nil, ""), want{status: 403})
	}
}

func TestGraphQL(t *testing.T) {
	W := ghaccess.LevelWrite
	rv := map[string]any{"owner": "acme", "repo": "Web", "pr_number": 3, "limit": 30, "name": "web"}
	cases := []struct {
		name string
		r    Request
		w    want
	}{
		{"gh pr view", gql(ghPRView, rv, ""), want{repos: web}},
		{"gh pr view full", gql(ghPRViewFull, rv, ""), want{repos: web}},
		{"gh repo info", gql(`query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id name owner { login } hasIssuesEnabled description hasWikiEnabled viewerPermission defaultBranchRef { name } } }`, rv, ""), want{repos: web}},
		{"gh label list", gql(`query RepositoryLabelList($owner: String!, $repo: String!, $endCursor: String) { repository(owner: $owner, name: $repo) { labels(first: 100, after: $endCursor) { nodes { id name } pageInfo { hasNextPage endCursor } } } }`, rv, ""), want{repos: web}},
		{"gh issue create", gql(`mutation IssueCreate($input: CreateIssueInput!) { createIssue(input: $input) { issue { id url } } }`, map[string]any{"input": map[string]any{"repositoryId": "R_web", "title": "t", "body": "b", "labelIds": []string{"L_1"}}}, ""), want{repos: web, level: W, write: true}},
		{"gh pr for branch", gql(`query PullRequestForBranch($owner: String!, $repo: String!, $headRefName: String!, $states: [PullRequestState!]) { repository(owner: $owner, name: $repo) { pullRequests(headRefName: $headRefName, states: $states, first: 30, orderBy: { field: CREATED_AT, direction: DESC }) { nodes { id number url headRefName baseRefName isCrossRepository headRepositoryOwner { login } } } } }`, map[string]any{"owner": "acme", "repo": "web", "headRefName": "fix-42"}, ""), want{repos: web}},
		{"gh pr metadata", gql(`mutation PullRequestCreateMetadata($input: UpdatePullRequestInput!) { updatePullRequest(input: $input) { clientMutationId } }`, map[string]any{"input": map[string]any{"pullRequestId": "PR_1", "milestoneId": "MI_v1"}}, ""), want{repos: web, level: W, write: true}},
		{"gh pr create network", gql(`query RepositoryNetwork { viewer { login } repo_000: repository(owner: "acme", name: "web") { ...repo parent { ...repo } } } fragment repo on Repository { id name owner { login } viewerPermission defaultBranchRef { name } isPrivate }`, nil, ""), want{repos: web}},
		{"gh pr create repo info", gql(`fragment repo on Repository { id databaseId name owner { login } sshUrl hasIssuesEnabled description hasWikiEnabled viewerPermission defaultBranchRef { name } } query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { ...repo parent { ...repo } mergeCommitAllowed rebaseMergeAllowed squashMergeAllowed } }`, map[string]any{"owner": "acme", "name": "web"}, ""), want{repos: web}},
		{"parent settings ok, content not", gql(`{ repository(owner:"acme", name:"web") { parent { viewerPermission hasIssuesEnabled readme: object(expression:"HEAD:README.md") { id } } } }`, nil, ""), want{status: 403}},
		{"gh delete ref", gql(`mutation($id:ID!){deleteRef(input:{refId:$id}){clientMutationId}}`, map[string]any{"id": "REF_main"}, ""), want{repos: web, level: W, write: true}},
		{"gh repo view full", gql(ghRepoViewFull, rv, ""), want{repos: web}},
		{"gh pr list", gql(ghPRList, rv, ""), want{repos: web}},
		{"gh repo view", gql(ghRepoView, rv, ""), want{repos: web}},
		{"gh issue list", gql(ghIssueList, rv, ""), want{repos: web}},
		{"gh viewer", gql(ghViewer, nil, ""), want{}},
		{"viewer more", gql(`{ viewer { login repositories(first: 5) { nodes { name } } } }`, nil, ""), want{caps: []string{"account"}}},
		{"viewer email", gql(`{ viewer { email } }`, nil, ""), want{caps: []string{"account"}}},
		{"rate limit", gql(`{ rateLimit { remaining } }`, nil, ""), want{}},
		{"gh pr create", gql(ghPRCreate, map[string]any{"input": map[string]any{"repositoryId": "R_web", "baseRefName": "main", "headRefName": "x", "title": "t"}}, ""), want{repos: web, level: W, write: true}},
		{"traversal identity", gql(`{ repository(owner:"acme", name:"web") { parent { nameWithOwner owner { login } } forks(first:3) { totalCount nodes { name } } } }`, nil, ""), want{repos: web}},
		{"traversal content", gql(`{ repository(owner:"acme", name:"web") { parent { issues(first:5) { nodes { body } } } } }`, nil, ""), want{status: 403}},
		{"forks edges", gql(`{ repository(owner:"acme", name:"web") { forks(first:3) { edges { cursor node { nameWithOwner } } } } }`, nil, ""), want{repos: web}},
		{"forks content", gql(`{ repository(owner:"acme", name:"web") { forks(first:3) { edges { node { issues(first:1) { totalCount } } } } } }`, nil, ""), want{status: 403}},
		{"owner repos", gql(`{ repository(owner:"acme", name:"web") { owner { repositories(first:5) { nodes { name } } } } }`, nil, ""), want{repos: web, caps: []string{"account"}}},
		{"head repo content", gql(`{ repository(owner:"acme", name:"web") { pullRequest(number:1) { headRepository { object(expression:"HEAD:secret.txt") { id } } } } }`, nil, ""), want{status: 403}},
		{"head ref target", gql(`{ repository(owner:"acme", name:"web") { pullRequest(number:1) { headRef { target { ... on Commit { message } } } } } }`, nil, ""), want{status: 403}},
		{"head ref name", gql(`{ repository(owner:"acme", name:"web") { pullRequest(number:1) { headRef { name } baseRef { target { ... on Commit { message } } } } } }`, nil, ""), want{repos: web}},
		{"cross reference", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { timelineItems(first:5) { nodes { ... on CrossReferencedEvent { source { ... on Issue { body } } } } } } } }`, nil, ""), want{status: 403}},
		{"cross reference id", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { timelineItems(first:5) { nodes { ... on CrossReferencedEvent { source { ... on Issue { number title url repository { nameWithOwner } } } } } } } } }`, nil, ""), want{repos: web}},
		{"label event", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { timelineItems(first:5) { nodes { ... on LabeledEvent { label { name issues(first:1) { nodes { body } } } } } } } } }`, nil, ""), want{repos: web}},
		{"closing refs", gql(`{ repository(owner:"acme", name:"web") { pullRequest(number:1) { closingIssuesReferences(first:5) { nodes { body } } } } }`, nil, ""), want{status: 403}},
		{"associated prs", gql(`{ repository(owner:"acme", name:"web") { object(expression:"HEAD") { ... on Commit { associatedPullRequests(first:5) { nodes { body } } } } } }`, nil, ""), want{status: 403}},
		{"linked branches", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { linkedBranches(first:5) { nodes { ref { target { oid } } } } } } }`, nil, ""), want{status: 403}},
		{"sub issues", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { subIssues(first:5) { nodes { body } } parent { body } } } }`, nil, ""), want{status: 403}},
		{"project items", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { projectItems(first:5) { nodes { project { title items(first:5) { nodes { content { ... on Issue { body } } } } } } } } } }`, nil, ""), want{status: 403}},
		{"project item fields", gql(`{ repository(owner:"acme", name:"web") { issue(number:1) { projectItems(first:5) { nodes { id project { id title } fieldValueByName(name:"Status") { ... on ProjectV2ItemFieldSingleSelectValue { name optionId } } } } } } }`, nil, ""), want{repos: web}},
		{"viewer repo content", gql(`{ viewer { repositories(first:5) { nodes { name issues(first:1) { nodes { body } } } } } }`, nil, ""), want{status: 403}},
		{"viewer repo names", gql(`{ viewer { repositories(first:5) { nodes { name nameWithOwner isPrivate } } } }`, nil, ""), want{caps: []string{"account"}}},
		{"viewer issues", gql(`{ viewer { issues(first:5) { nodes { number title url body } } } }`, nil, ""), want{status: 403}},
		{"viewer discussion comments", gql(`{ viewer { repositoryDiscussionComments(first:5) { nodes { body } } } }`, nil, ""), want{status: 403}},
		{"org repo", gql(`{ organization(login:"evil") { repository(name:"x") { object(expression:"HEAD:a") { id } } } }`, nil, ""), want{status: 403}},
		{"viewer project", gql(`{ viewer { projectV2(number:1) { items(first:5) { nodes { content { ... on Issue { body } } } } } } }`, nil, ""), want{status: 403}},
		{"gists", gql(`{ viewer { gists(first:5) { nodes { files { text } } } } }`, nil, ""), want{caps: []string{"account", "gists"}}},
		{"node comment", gql(`{ node(id:"DC_1") { ... on DiscussionComment { body replies(first:1) { nodes { body } } } } }`, nil, ""), want{repos: web}},
		{"node project", gql(`{ node(id:"PVT_1") { ... on ProjectV2 { title } } }`, nil, ""), want{caps: []string{"account"}}},
		{"fragment narrows", gql(`{ search(query:"repo:acme/web", type:REPOSITORY, first:5) { nodes { ... on Repository { name } } } }`, nil, ""), want{repos: web}},
		{"fragment content", gql(`{ search(query:"repo:acme/web", type:REPOSITORY, first:5) { nodes { ... on Repository { issues(first:1) { totalCount } } } } }`, nil, ""), want{repos: web}},
		{"limited search bodies", gql(`{ search(query:"repo:acme/web", type:ISSUE, first:5) { nodes { ... on Issue { body } } } }`, nil, ""), want{repos: web}},
		{"semantic search", gql(`{ search(query:"repo:acme/web", type:ISSUE_SEMANTIC, first:5) { issueCount } }`, nil, ""), want{caps: []string{"account"}}},
		{"hybrid search", gql(`{ search(query:"repo:acme/web", type:ISSUE_HYBRID, first:5) { issueCount } }`, nil, ""), want{caps: []string{"account"}}},
		{"user search repo", gql(`{ search(query:"repo:acme/web", type:USER, first:5) { userCount } }`, nil, ""), want{caps: []string{"account"}}},
		{"search type variable", gql(`query($t: SearchType!) { search(query:"repo:acme/web", type:$t, first:5) { issueCount } }`, map[string]any{"t": "ISSUE"}, ""), want{repos: web}},
		{"pr create head owner mismatch", gql(`mutation { createPullRequest(input: {repositoryId: "R_web", baseRefName: "main", headRefName: "acme:fix", headRepositoryId: "R_other", title: "t"}) { clientMutationId } }`, nil, ""), want{status: 403}},
		{"limited search titles", gql(`{ search(query:"repo:acme/web is:open", type:ISSUE, first:5) { issueCount nodes { ... on Issue { number title url } } } }`, nil, ""), want{repos: web}},
		{"search Repo qualifier", gql(`{ search(query:"Repo:acme/web", type:ISSUE, first:5) { issueCount } }`, nil, ""), want{status: 403}},
		{"renamed repository", gql(`{ repository(owner:"acme", name:"old") { name } }`, nil, ""), want{repos: []string{"acme/old", "acme/web"}}},
		{"missing repository", gql(`{ repository(owner:"missing", name:"none") { name } }`, nil, ""), want{status: 403}},
		{"identity owner repository", gql(`{ search(query:"bug", type:USER, first:5) { nodes { ... on User { login repository(name:"secret") { nameWithOwner } } } } }`, nil, ""), want{caps: []string{"account"}}},
		{"identity owner repository content", gql(`{ search(query:"bug", type:USER, first:5) { nodes { ... on User { repository(name:"secret") { object(expression:"HEAD") { id } } } } } }`, nil, ""), want{status: 403}},
		{"identity owner other field", gql(`{ search(query:"bug", type:ISSUE, first:5) { nodes { ... on Issue { author { login } } } } }`, nil, ""), want{status: 403}},
		{"description on issue identity", gql(`{ repository(owner:"acme", name:"web") { pullRequest(number:1) { closingIssuesReferences(first:5) { nodes { number viewerPermission: title } } } } }`, nil, ""), want{repos: web}},
		{"repo description identity", gql(`{ repository(owner:"acme", name:"web") { parent { nameWithOwner description sshUrl viewerPermission } } }`, nil, ""), want{repos: web}},
		{"collaborators graphql", gql(`{ repository(owner:"acme", name:"web") { collaborators(first:5) { nodes { login } } } }`, nil, ""), want{repos: web, caps: []string{"admin"}}},
		{"deploy keys graphql", gql(`{ repository(owner:"acme", name:"web") { deployKeys(first:5) { nodes { key } } } }`, nil, ""), want{repos: web, caps: []string{"admin"}}},
		{"compare fork graphql", gql(`{ repository(owner:"acme", name:"web") { ref(qualifiedName:"main") { compare(headRef:"evil:fix") { aheadBy } } } }`, nil, ""), want{status: 403}},
		{"pr create fork head", gql(`mutation { createPullRequest(input: {repositoryId: "R_web", baseRefName: "main", headRefName: "evil:fix", title: "t"}) { clientMutationId } }`, nil, ""), want{status: 403}},
		{"pr create own owner head", gql(`mutation { createPullRequest(input: {repositoryId: "R_web", baseRefName: "main", headRefName: "acme:fix", title: "t"}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, write: true}},
		{"pr create head repo", gql(`mutation { createPullRequest(input: {repositoryId: "R_web", baseRefName: "main", headRefName: "evil:fix", headRepositoryId: "R_other", title: "t"}) { clientMutationId } }`, nil, ""), want{repos: []string{"acme/web", "evil/other"}, level: W, write: true}},
		{"numeric ID", gql(`query($id: ID!) { node(id: $id) { id } }`, map[string]any{"id": 42}, ""), want{status: 403}},
		{"search wide content", gql(`{ search(query:"bug", type:ISSUE, first:5) { nodes { ... on Issue { body } } } }`, nil, ""), want{status: 403}},
		{"search wide titles", gql(`{ search(query:"bug", type:ISSUE, first:5) { nodes { ... on Issue { number title url repository { nameWithOwner } } } } }`, nil, ""), want{caps: []string{"account"}}},
		{"search OR", gql(`{ search(query:"repo:acme/web OR repo:evil/x", type:ISSUE, first:5) { issueCount } }`, nil, ""), want{status: 403}},
		{"named fragment", gql(`query Q { repository(owner:"acme", name:"web") { ...R } } fragment R on Repository { name issues(first:1) { totalCount } }`, nil, ""), want{repos: web}},
		{"alias two repos", gql(`{ a: repository(owner:"acme", name:"web") { name } b: repository(owner:"evil", name:"other") { name } }`, nil, ""), want{repos: []string{"acme/web", "evil/other"}}},
		{"search wide", gql(`{ search(query:"bug", type:ISSUE, first:5) { issueCount } }`, nil, ""), want{caps: []string{"account"}}},
		{"node repo", gql(`query($id: ID!) { node(id: $id) { ... on Repository { issues(first:1) { totalCount } } } }`, map[string]any{"id": "R_web"}, ""), want{repos: web}},
		{"node pr", gql(`{ node(id: "PR_1") { ... on PullRequest { title body } } }`, nil, ""), want{repos: web}},
		{"nodes mixed", gql(`{ nodes(ids: ["PR_1","I_other"]) { id } }`, nil, ""), want{repos: []string{"acme/web", "evil/other"}}},
		{"node user", gql(`{ node(id: "U_alice") { ... on User { login } } }`, nil, ""), want{}},
		{"node user more", gql(`{ node(id: "U_alice") { ... on User { repositories(first:1) { totalCount } } } }`, nil, ""), want{caps: []string{"account"}}},
		{"node unknown", gql(`{ node(id: "X_9") { id } }`, nil, ""), want{status: 403}},
		{"node gist", gql(`{ node(id: "G_gist") { id } }`, nil, ""), want{status: 403}},
		{"other top", gql(`{ topic(name:"go") { name } }`, nil, ""), want{caps: []string{"account"}}},
		{"resource", gql(`{ resource(url:"https://github.com/acme/web") { url } }`, nil, ""), want{status: 403}},
		{"introspection", gql(`{ __schema { types { name } } }`, nil, ""), want{status: 403}},
		{"typename", gql(`{ __typename }`, nil, ""), want{}},
		{"unknown field", gql(`{ repository(owner:"acme", name:"web") { secretThing } }`, nil, ""), want{status: 400}},
		{"syntax", gql(`{ repository(`, nil, ""), want{status: 400}},
		{"two ops no name", gql(`query A { viewer { login } } query B { viewer { login } }`, nil, ""), want{status: 400}},
		{"two ops named", gql(`query A { viewer { login } } query B { repository(owner:"acme",name:"web"){name} }`, nil, "B"), want{repos: web}},
		{"persisted", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"extensions":{"persistedQuery":{}}}`)}, want{status: 400}},
		{"decoy Query", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"{ viewer { login } }","Query":"{ repository(owner:\"evil\",name:\"x\") { id } }"}`)}, want{status: 400}},
		{"decoy Variables", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"query($id: ID!) { node(id: $id) { id } }","variables":{"id":"PR_1"},"Variables":{"id":"I_other"}}`)}, want{status: 400}},
		{"decoy OperationName", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"query A { viewer { login } } query B { viewer { login } }","operationName":"A","OperationName":"B"}`)}, want{status: 400}},
		{"duplicate query", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"{ viewer { login } }","query":"{ repository(owner:\"evil\",name:\"x\") { id } }"}`)}, want{status: 400}},
		{"duplicate nested", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"query($id: ID!) { node(id: $id) { id } }","variables":{"id":"PR_1","id":"I_other"}}`)}, want{status: 400}},
		{"graphql query string", Request{Host: HostAPI, Method: "POST", Path: "/graphql", RawQuery: "query=x", Body: []byte(`{"query":"{ viewer { login } }"}`)}, want{status: 400}},
		{"bad utf8", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte("{\"query\":\"{ viewer { login } }\xff\"}")}, want{status: 400}},
		{"trailing", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"{ viewer { login } }"} {}`)}, want{status: 400}},
		{"gzip", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Header: http.Header{"Content-Encoding": {"gzip"}}, Body: []byte(`{"query":"{ viewer { login } }"}`)}, want{status: 400}},
		{"sub issue url", gql(`mutation { addSubIssue(input: {issueId: "I_1", subIssueUrl: "https://github.com/evil/x/issues/1"}) { clientMutationId } }`, nil, ""), want{status: 403}},
		{"rename repo", gql(`mutation { updateRepository(input: {repositoryId: "R_web", name: "web2"}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"admin", "delete"}, write: true}},
		{"same name repo", gql(`mutation { updateRepository(input: {repositoryId: "R_web", name: "Web"}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"org ruleset", gql(`mutation { createRepositoryRuleset(input: {sourceId: "O_acme", name: "r", enforcement: ACTIVE, target: BRANCH, conditions: {}}) { clientMutationId } }`, nil, ""), want{owners: []string{"acme"}, level: W, caps: []string{"org"}, write: true}},
		{"repo ruleset", gql(`mutation { createRepositoryRuleset(input: {sourceId: "R_web", name: "r", enforcement: ACTIVE, target: BRANCH, conditions: {}}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"delete org ruleset", gql(`mutation { deleteRepositoryRuleset(input: {repositoryRulesetId: "RRS_org"}) { clientMutationId } }`, nil, ""), want{owners: []string{"acme"}, level: W, caps: []string{"org"}, write: true}},
		{"delete repo ruleset", gql(`mutation { deleteRepositoryRuleset(input: {repositoryRulesetId: "RRS_repo"}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"too big", Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":"{viewer{login}}"}`), Complete: false}, want{}},
		{"approve review", gql(`mutation($pr: ID!) { addPullRequestReview(input: {pullRequestId: $pr, event: APPROVE}) { clientMutationId } }`, map[string]any{"pr": "PR_1"}, ""), want{repos: web, level: W, caps: []string{"approve"}, write: true}},
		{"comment review", gql(`mutation { addPullRequestReview(input: {pullRequestId: "PR_1", event: COMMENT, body: "x"}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, write: true}},
		{"submit approve", gql(`mutation { submitPullRequestReview(input: {pullRequestReviewId: "PRR_1", event: APPROVE}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"approve"}, write: true}},
		{"labels", gql(`mutation { addLabelsToLabelable(input: {labelableId: "I_1", labelIds: ["L_1"]}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, write: true}},
		{"assignees user", gql(`mutation { addAssigneesToAssignable(input: {assignableId: "I_1", assigneeIds: ["U_alice"]}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, write: true}},
		{"transfer issue", gql(`mutation { transferIssue(input: {issueId: "I_1", repositoryId: "R_other"}) { clientMutationId } }`, nil, ""), want{repos: []string{"acme/web", "evil/other"}, level: W, write: true}},
		{"cross repo label", gql(`mutation { addLabelsToLabelable(input: {labelableId: "I_other", labelIds: ["L_1"]}) { clientMutationId } }`, nil, ""), want{repos: []string{"acme/web", "evil/other"}, level: W, write: true}},
		{"commit on branch", gql(`mutation($in: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $in) { commit { oid } } }`, map[string]any{"in": map[string]any{"branch": map[string]any{"repositoryNameWithOwner": "Acme/Web", "branchName": "main"}, "expectedHeadOid": "1111111111111111111111111111111111111111", "message": map[string]any{"headline": "x"}, "fileChanges": map[string]any{"additions": []any{map[string]any{"path": "README.md", "contents": "eA=="}}}}}, ""), want{repos: web, level: W, write: true}},
		{"commit workflow", gql(`mutation($in: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $in) { commit { oid } } }`, map[string]any{"in": map[string]any{"branch": map[string]any{"id": "REF_main"}, "expectedHeadOid": "1111111111111111111111111111111111111111", "message": map[string]any{"headline": "x"}, "fileChanges": map[string]any{"deletions": []any{map[string]any{"path": ".github/workflows/ci.yml"}}}}}, ""), want{repos: web, level: W, caps: []string{"workflows"}, write: true}},
		{"create repo", gql(`mutation { createRepository(input: {name: "Fresh", visibility: PRIVATE}) { repository { id } } }`, nil, ""), want{repos: []string{"owner/fresh"}, level: W, caps: []string{"create"}, write: true}},
		{"create org repo", gql(`mutation { createRepository(input: {name: "fresh", ownerId: "O_acme", visibility: PRIVATE}) { repository { id } } }`, nil, ""), want{repos: []string{"acme/fresh"}, level: W, caps: []string{"create"}, write: true}},
		{"clone template", gql(`mutation { cloneTemplateRepository(input: {repositoryId: "R_web", name: "fresh", ownerId: "U_alice", visibility: PRIVATE}) { repository { id } } }`, nil, ""), want{repos: []string{"acme/web", "alice/fresh"}, level: W, caps: []string{"create"}, write: true}},
		{"update repo", gql(`mutation { updateRepository(input: {repositoryId: "R_web", hasWikiEnabled: false}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"admin"}, write: true}},
		{"project", gql(`mutation { addProjectV2ItemById(input: {projectId: "PVT_1", contentId: "I_1"}) { clientMutationId } }`, nil, ""), want{repos: web, level: W, caps: []string{"account"}, write: true}},
		{"user status", gql(`mutation { changeUserStatus(input: {message: "x"}) { clientMutationId } }`, nil, ""), want{level: W, caps: []string{"user"}, write: true}},
		{"unknown mutation", gql(`mutation { deleteIssue(input: {issueId: "I_1"}) { clientMutationId } updateEnterpriseProfile(input: {enterpriseId: "E", name: "x"}) { clientMutationId } }`, nil, ""), want{status: 403}},
		{"payload traversal", gql(`mutation { closeIssue(input: {issueId: "I_1"}) { issue { repository { owner { repositories(first: 3) { nodes { name } } } } } } }`, nil, ""), want{repos: web, level: W, caps: []string{"account"}, write: true}},
		{"unattributed mutation id", gql(`mutation { addComment(input: {subjectId: "X_9", body: "x"}) { clientMutationId } }`, nil, ""), want{status: 403}},
		{"bad variable", gql(`query($id: ID!) { node(id: $id) { id } }`, nil, ""), want{status: 400}},
	}
	for _, c := range cases {
		r := c.r
		if c.name == "too big" {
			// Complete stays false: the body was cut at the peek limit.
			n, err := Classify(context.Background(), Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: r.Body, Header: http.Header{}}, newRes())
			var rf *Refusal
			if !errors.As(err, &rf) || rf.Status != 413 {
				t.Errorf("too big: %+v %v", n, err)
			}
			continue
		}
		check(t, c.name, r, c.w)
	}
}

func TestGraphQLDepth(t *testing.T) {
	q := `{ repository(owner:"acme", name:"web") { issue(number: 1) { ` + strings.Repeat(`comments(first:1) { nodes { issue { `, 8) + `id` + strings.Repeat(` } } }`, 8) + ` } } }`
	check(t, "deep", gql(q, nil, ""), want{status: 403})
}

func TestFragmentBomb(t *testing.T) {
	var b strings.Builder
	b.WriteString(`query { repository(owner:"acme", name:"web") { ...F0 } } `)
	for i := range 40 {
		fmt.Fprintf(&b, "fragment F%d on Repository { ...F%d ...F%d } ", i, i+1, i+1)
	}
	b.WriteString("fragment F40 on Repository { name } ")
	start := time.Now()
	check(t, "bomb", gql(b.String(), nil, ""), want{status: 403})
	if time.Since(start) > 2*time.Second {
		t.Fatalf("fragment bomb took %v", time.Since(start))
	}
	// Reused fragments within the limit are fine, and walked once.
	q := `query { repository(owner:"acme", name:"web") { ...A ...A issues(first:1) { nodes { ...B } } } } fragment A on Repository { name } fragment B on Issue { title author { login } }`
	check(t, "reuse", gql(q, nil, ""), want{repos: web})
	check(t, "cycle", gql(`query { repository(owner:"acme", name:"web") { ...A } } fragment A on Repository { ...B } fragment B on Repository { ...A }`, nil, ""), want{status: 400})
}

func TestStrictBodies(t *testing.T) {
	ctx := context.Background()
	// GraphQL: the forwarded body is the request as checked, re-serialised.
	r := Request{Host: HostAPI, Method: "POST", Path: "/graphql", Header: http.Header{}, Complete: true,
		Body: []byte(`{"variables":{"owner":"acme","n":1.50},"query":"query($owner: String!) { repository(owner: $owner, name: \"web\") { name } }"}`)}
	n, err := Classify(ctx, r, newRes())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"query":"query($owner: String!) { repository(owner: $owner, name: \"web\") { name } }","variables":{"n":1.50,"owner":"acme"}}`
	if string(n.Body) != want {
		t.Fatalf("body %s", n.Body)
	}
	// A review: an "Event" decoy is not the event GitHub reads.
	r = Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/pulls/1/reviews", Header: http.Header{}, Complete: true,
		Body: []byte(`{"Event":"COMMENT","event":"APPROVE"}`)}
	if n, err = Classify(ctx, r, newRes()); err != nil || !slices.Contains(n.Caps, "approve") || string(n.Body) != `{"Event":"COMMENT","event":"APPROVE"}` {
		t.Fatalf("%+v %v", n, err)
	}
	r.Body = []byte(`{"event":"COMMENT","Event":"APPROVE"}`)
	if n, err = Classify(ctx, r, newRes()); err != nil || slices.Contains(n.Caps, "approve") {
		t.Fatalf("%+v %v", n, err)
	}
	r.Body = []byte(`{"event":"COMMENT","event":"APPROVE"}`)
	if _, err = Classify(ctx, r, newRes()); err == nil {
		t.Fatal("duplicate event accepted")
	}
	r.Body = []byte(`{"comments":[{"path":"a","path":"b"}],"event":"COMMENT"}`)
	if _, err = Classify(ctx, r, newRes()); err == nil {
		t.Fatal("nested duplicate accepted")
	}
	// LFS batch: decided and forwarded as checked.
	r = Request{Host: HostGit, Method: "POST", Path: "/acme/web.git/info/lfs/objects/batch", Header: http.Header{}, Complete: true,
		Body: []byte(`{"operation":"download","Operation":"upload","objects":[]}`)}
	if n, err = Classify(ctx, r, newRes()); err != nil || n.Level != "read" || !strings.Contains(string(n.Body), `"operation":"download"`) {
		t.Fatalf("%+v %v", n, err)
	}
	// Repository creation: the exact "name" key.
	r = Request{Host: HostAPI, Method: "POST", Path: "/user/repos", Header: http.Header{}, Complete: true, Login: "owner",
		Body: []byte(`{"Name":"decoy","name":"real"}`)}
	if n, err = Classify(ctx, r, newRes()); err != nil || !slices.Equal(n.Repositories, []string{"owner/real"}) {
		t.Fatalf("%+v %v", n, err)
	}
	// No body read: no Body to forward.
	r = Request{Host: HostAPI, Method: "POST", Path: "/repos/acme/web/issues", Header: http.Header{}}
	if n, err = Classify(ctx, r, newRes()); err != nil || n.Body != nil {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestSearchRebuilt(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ raw, want string }{
		{"q=repo:acme/web+is:open&per_page=5", "per_page=5&q=repo%3Aacme%2Fweb+is%3Aopen"},
		{"q=repo:acme/web++++bug&page=2", "page=2&q=repo%3Aacme%2Fweb+bug"},
		{"q=repo:acme/web+%22a+b%22+label:%22good+first%22", "q=repo%3Aacme%2Fweb+%22a+b%22+label%3A%22good+first%22"},
	} {
		n, err := Classify(ctx, Request{Host: HostAPI, Method: "GET", Path: "/search/issues", RawQuery: c.raw, Header: http.Header{}}, newRes())
		if err != nil || n.Query == nil || *n.Query != c.want {
			t.Errorf("%s: %v %v", c.raw, err, n.Query)
		}
	}
	for _, bad := range []string{
		"q=repo:acme/web%09%09bug",       // a tab: no separator for GitHub
		"q=Repo:acme/web",                // qualifiers are lower case
		"q=repo:acme/web+x%22y%22",       // a quote inside a term
		"q=repo:%22acme/web%22x",         // a value quote that does not close the value
		"q=repo:acme/web+%22a%5Cb%22",    // a backslash
		"q=repo:acme/web%E2%80%83bug",    // an em space
		"q=repo:acme/web%0Abug",          // a newline
		"q=repo:acme/web+%22a%22%22b%22", // two phrases glued together
		"q=repo:acme/web+%22a",           // unbalanced
	} {
		if _, err := Classify(ctx, Request{Host: HostAPI, Method: "GET", Path: "/search/issues", RawQuery: bad, Header: http.Header{}}, newRes()); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// A document at every limit classifies in tens of milliseconds.
func TestValidationBounded(t *testing.T) {
	ctx := context.Background()
	var docs []string
	// Many fields sharing a response name at every level, as deep as allowed.
	var b strings.Builder
	b.WriteString(`{ repository(owner:"acme", name:"web") { `)
	for range 12 {
		b.WriteString(`issues(first:1) { totalCount } `)
	}
	b.WriteString(`} }`)
	docs = append(docs, b.String())
	// The largest flat document the size limit allows.
	b.Reset()
	b.WriteString(`{ repository(owner:"acme", name:"web") { `)
	for i := range 1900 {
		fmt.Fprintf(&b, "a%d: name ", i)
	}
	b.WriteString(`} }`)
	docs = append(docs, b.String())
	// Fragments re-used up to the limits.
	b.Reset()
	b.WriteString(`query { repository(owner:"acme", name:"web") { ...F0 } } `)
	for i := range 10 {
		fmt.Fprintf(&b, "fragment F%d on Repository { ...F%d issues(first:1) { totalCount nodes { title } } } ", i, i+1)
	}
	b.WriteString("fragment F10 on Repository { name } ")
	docs = append(docs, b.String())
	for i, d := range docs {
		body, _ := json.Marshal(map[string]any{"query": d})
		start := time.Now()
		_, err := Classify(ctx, Request{Host: HostAPI, Method: "POST", Path: "/graphql", Header: http.Header{}, Body: body, Complete: true}, newRes())
		if took := time.Since(start); took > 150*time.Millisecond {
			t.Errorf("document %d took %v (%v)", i, took, err)
		}
	}
	// Over the same-name limit: refused before validation.
	b.Reset()
	b.WriteString(`{ repository(owner:"acme", name:"web") { `)
	for range 13 {
		b.WriteString(`name `)
	}
	b.WriteString(`} }`)
	check(t, "same name", gql(b.String(), nil, ""), want{status: 403})
	check(t, "same name via fragments", gql(`query { repository(owner:"acme", name:"web") { ...A ...B } } fragment A on Repository { `+strings.Repeat("name ", 7)+`} fragment B on Repository { `+strings.Repeat("name ", 7)+`}`, nil, ""), want{status: 403})
}

func TestMutationTableInSchema(t *testing.T) {
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range MutationNames() {
		if s.Mutation.Fields.ForName(name) == nil {
			t.Errorf("mutation %s is not in the embedded schema", name)
		}
	}
}

func TestNodesQuery(t *testing.T) {
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	if _, errs := gqlparserLoad(s, NodesQuery); len(errs) > 0 {
		t.Fatalf("NodesQuery does not validate: %v", errs)
	}
	m, err := ParseNodes([]byte(`{"data":{"nodes":[{"__typename":"Repository","id":"R","nameWithOwner":"Acme/Web"},{"__typename":"Issue","id":"I","repository":{"nameWithOwner":"acme/web"}},{"__typename":"User","id":"U","login":"Alice"},null,{"__typename":"Team","id":"T","organization":{"login":"Acme"}}]}}`))
	if err != nil || m["R"].Repository != "acme/web" || m["I"].Repository != "acme/web" || m["U"].Login != "alice" || m["T"].Login != "acme" || len(m) != 4 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestResolverCalledOnce(t *testing.T) {
	r := newRes()
	_, err := Classify(context.Background(), Request{Host: HostAPI, Method: "POST", Path: "/graphql", Header: http.Header{}, Complete: true,
		Body: []byte(`{"query":"mutation { addLabelsToLabelable(input: {labelableId: \"I_1\", labelIds: [\"L_1\"]}) { clientMutationId } }"}`)}, r)
	if err != nil || r.calls != 1 {
		t.Fatalf("calls=%d err=%v", r.calls, err)
	}
}

func TestAllowsWithNeeds(t *testing.T) {
	g := ghaccess.Access{Repositories: []string{"acme/web"}, Level: ghaccess.LevelWrite, Caps: []string{}}
	n, err := Classify(context.Background(), Request{Host: HostAPI, Method: "PUT", Path: "/repos/acme/web/contents/.github/workflows/x.yml", Header: http.Header{}}, newRes())
	if err != nil || g.Allows(n) {
		t.Fatalf("workflow write allowed without the capability: %v", err)
	}
	if ghaccess.Missing(g, n) != "--cap workflows" {
		t.Fatalf("missing %q", ghaccess.Missing(g, n))
	}
}

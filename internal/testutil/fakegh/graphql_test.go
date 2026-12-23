package fakegh

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/server/ghscope"
)

func gqlPost(t *testing.T, url string, body string) map[string]any {
	t.Helper()
	req, _ := http.NewRequest("POST", url+"/api.github.com/graphql", strings.NewReader(body))
	req.Header.Set("Authorization", "token "+mainTok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s", raw)
	}
	return out
}

func gqlBody(query string, vars map[string]any) string {
	b, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	return string(b)
}

func TestNodesLikeGitHub(t *testing.T) {
	f, srv := newFake(t)
	f.AddLabel("acme/web", "bug", "LA_bug")
	f.AddMilestone("acme/web", "v1", "MI_v1")
	f.AddRef("acme/web", "refs/heads/fix-42", "REF_fix42")
	f.AddNode("U_1", Node{Type: "User", Login: "Alice"})
	f.AddNode("DC_1", Node{Type: "DiscussionComment", Repository: "acme/web"})
	f.AddNode("PVT_1", Node{Type: "ProjectV2", Login: "acme"})
	ids := []string{"R_42", "LA_bug", "MI_v1", "REF_fix42", "U_1", "DC_1", "PVT_1", "NOPE"}
	out := gqlPost(t, srv.URL, gqlBody(ghscope.NodesQuery, map[string]any{"ids": ids}))
	raw, _ := json.Marshal(out)
	got, err := ghscope.ParseNodes(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]ghscope.Node{
		"R_42": {Type: "Repository", Repository: "acme/web"}, "LA_bug": {Type: "Label", Repository: "acme/web"},
		"MI_v1": {Type: "Milestone", Repository: "acme/web"}, "REF_fix42": {Type: "Ref", Repository: "acme/web"},
		"U_1": {Type: "User", Login: "alice"}, "DC_1": {Type: "DiscussionComment", Repository: "acme/web"},
		"PVT_1": {Type: "ProjectV2", Login: "acme"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %+v want %+v (%s)", k, got[k], v, raw)
		}
	}
	// The answer holds exactly what the query asks of each type: a label carries its
	// repository under the alias of its own fragment, a user only a login.
	nodes := out["data"].(map[string]any)["nodes"].([]any)
	if l := nodes[1].(map[string]any); l["aqLabel"] == nil || l["login"] != nil || l["nameWithOwner"] != nil {
		t.Fatalf("label answer %v", l)
	}
	if u := nodes[4].(map[string]any); u["login"] != "Alice" || len(u) != 3 {
		t.Fatalf("user answer %v", u)
	}
	if nodes[7] != nil {
		t.Fatal("an unknown ID resolved")
	}
}

func TestExactKeys(t *testing.T) {
	f, srv := newFake(t)
	// GitHub reads "query" exactly; a "Query" decoy is ignored.
	out := gqlPost(t, srv.URL, `{"Query":"{ repository(owner:\"evil\",name:\"x\") { id } }","query":"{ viewer { login } }"}`)
	if out["data"].(map[string]any)["viewer"].(map[string]any)["login"] != "octo" {
		t.Fatalf("%v", out)
	}
	// REST: "title" exactly.
	_, body := do(t, "POST", srv.URL+"/api.github.com/repos/acme/web/issues", mainTok, map[string]any{"Title": "decoy", "title": "real"})
	if body["title"] != "real" {
		t.Fatalf("%v", body)
	}
	res, body := do(t, "POST", srv.URL+"/api.github.com/repos/acme/web/pulls/1/reviews", mainTok, map[string]any{"Event": "APPROVE", "event": "COMMENT"})
	if res.StatusCode != 200 || body["state"] != "COMMENTED" {
		t.Fatalf("%v", body)
	}
	_ = f
}

// The gh flows the interop suite runs through the proxy, in the shape gh 2.x sends them.
func TestGhFlows(t *testing.T) {
	f, srv := newFake(t)
	f.AddLabel("acme/web", "bug", "LA_bug")
	f.AddMilestone("acme/web", "v1", "MI_v1")
	f.AddRef("acme/web", "refs/heads/fix-42", "REF_fix42")
	repoInfo := `query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id name owner { login } hasIssuesEnabled description hasWikiEnabled viewerPermission defaultBranchRef { name } } }`
	out := gqlPost(t, srv.URL, gqlBody(repoInfo, map[string]any{"owner": "acme", "name": "web"}))
	repo := out["data"].(map[string]any)["repository"].(map[string]any)
	if repo["id"] != "R_42" || repo["hasIssuesEnabled"] != true || repo["defaultBranchRef"].(map[string]any)["name"] != "main" {
		t.Fatalf("%v", out)
	}
	labels := `query RepositoryLabelList($owner: String!, $repo: String!, $endCursor: String) { repository(owner: $owner, name: $repo) { labels(first: 100, after: $endCursor) { nodes { id name } pageInfo { hasNextPage endCursor } } } }`
	out = gqlPost(t, srv.URL, gqlBody(labels, map[string]any{"owner": "acme", "repo": "web"}))
	nodes := out["data"].(map[string]any)["repository"].(map[string]any)["labels"].(map[string]any)["nodes"].([]any)
	if len(nodes) != 1 || nodes[0].(map[string]any)["id"] != "LA_bug" {
		t.Fatalf("%v", out)
	}
	create := `mutation IssueCreate($input: CreateIssueInput!) { createIssue(input: $input) { issue { id url } } }`
	out = gqlPost(t, srv.URL, gqlBody(create, map[string]any{"input": map[string]any{"repositoryId": "R_42", "title": "t", "body": "b", "labelIds": []string{"LA_bug"}}}))
	if !strings.HasSuffix(out["data"].(map[string]any)["createIssue"].(map[string]any)["issue"].(map[string]any)["url"].(string), "/acme/web/issues/1") {
		t.Fatalf("%v", out)
	}
	if is := f.Issues("acme/web"); len(is) != 1 || is[0]["title"] != "t" {
		t.Fatalf("%v", is)
	}
	milestones := `query RepositoryMilestoneList($owner: String!, $repo: String!, $states: [MilestoneState!] = [OPEN], $endCursor: String) { repository(owner: $owner, name: $repo) { milestones(first: 100, after: $endCursor, states: $states) { nodes { title id } pageInfo { hasNextPage endCursor } } } }`
	out = gqlPost(t, srv.URL, gqlBody(milestones, map[string]any{"owner": "acme", "repo": "web"}))
	if !bytes.Contains(mustJSON(out), []byte(`"MI_v1"`)) {
		t.Fatalf("%v", out)
	}
	forBranch := `query PullRequestForBranch($owner: String!, $repo: String!, $headRefName: String!, $states: [PullRequestState!]) { repository(owner: $owner, name: $repo) { pullRequests(headRefName: $headRefName, states: $states, first: 30, orderBy: { field: CREATED_AT, direction: DESC }) { nodes { id number url headRefName baseRefName isCrossRepository headRepositoryOwner { login } } } } }`
	out = gqlPost(t, srv.URL, gqlBody(forBranch, map[string]any{"owner": "acme", "repo": "web", "headRefName": "fix-42", "states": []string{"OPEN"}}))
	if len(out["data"].(map[string]any)["repository"].(map[string]any)["pullRequests"].(map[string]any)["nodes"].([]any)) != 0 {
		t.Fatalf("%v", out)
	}
	prCreate := `mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }`
	out = gqlPost(t, srv.URL, gqlBody(prCreate, map[string]any{"input": map[string]any{"repositoryId": "R_42", "baseRefName": "main", "headRefName": "fix-42", "title": "t", "body": "b", "draft": false}}))
	pr := out["data"].(map[string]any)["createPullRequest"].(map[string]any)["pullRequest"].(map[string]any)
	if !strings.HasSuffix(pr["url"].(string), "/acme/web/pull/2") {
		t.Fatalf("%v", out)
	}
	meta := `mutation PullRequestCreateMetadata($input: UpdatePullRequestInput!) { updatePullRequest(input: $input) { clientMutationId } }`
	out = gqlPost(t, srv.URL, gqlBody(meta, map[string]any{"input": map[string]any{"pullRequestId": pr["id"], "milestoneId": "MI_v1"}}))
	if out["errors"] != nil || f.Pulls("acme/web")[0]["milestoneId"] != "MI_v1" {
		t.Fatalf("%v %v", out, f.Pulls("acme/web"))
	}
	del := `mutation($id:ID!){deleteRef(input:{refId:$id}){clientMutationId}}`
	out = gqlPost(t, srv.URL, gqlBody(del, map[string]any{"id": "REF_fix42"}))
	if out["errors"] != nil || len(f.DeletedRefs()) != 1 {
		t.Fatalf("%v", out)
	}
	out = gqlPost(t, srv.URL, gqlBody(del, map[string]any{"id": "REF_fix42"}))
	if out["errors"] == nil {
		t.Fatal("a deleted ref resolved again")
	}
	// An invalid query answers GitHub-style errors.
	out = gqlPost(t, srv.URL, gqlBody(`{ repository(owner:"acme", name:"web") { noSuchField } }`, nil))
	if out["errors"] == nil {
		t.Fatal("invalid query accepted")
	}
}

// gh's feature detection (`__type` lookups) is answered from the schema, as GitHub answers it.
func TestTypeIntrospection(t *testing.T) {
	_, srv := newFake(t)
	names := func(v any) []string {
		var out []string
		list, _ := v.([]any)
		for _, e := range list {
			out = append(out, e.(map[string]any)["name"].(string))
		}
		return out
	}
	out := gqlPost(t, srv.URL, `{"query":"query PullRequest_fields{PullRequest: __type(name: \"PullRequest\"){fields(includeDeprecated: true){name}},StatusCheckRollupContextConnection: __type(name: \"StatusCheckRollupContextConnection\"){fields(includeDeprecated: true){name}}}"}`)
	data := out["data"].(map[string]any)
	pr := names(data["PullRequest"].(map[string]any)["fields"])
	rollup := names(data["StatusCheckRollupContextConnection"].(map[string]any)["fields"])
	for _, w := range []string{"number", "mergeQueueEntry", "isInMergeQueue"} {
		if !slices.Contains(pr, w) {
			t.Errorf("PullRequest fields lack %s", w)
		}
	}
	if !slices.Contains(rollup, "checkRunCount") || slices.Contains(pr, "__typename") {
		t.Errorf("rollup %v", rollup)
	}
	out = gqlPost(t, srv.URL, `{"query":"query SearchType_enumValues{SearchType: __type(name: \"SearchType\"){enumValues(includeDeprecated: true){name}}}"}`)
	if got := names(out["data"].(map[string]any)["SearchType"].(map[string]any)["enumValues"]); !slices.Contains(got, "ISSUE") || !slices.Contains(got, "ISSUE_ADVANCED") {
		t.Errorf("SearchType %v", got)
	}
	out = gqlPost(t, srv.URL, `{"query":"query ProjectV2_fields{ProjectV2: __type(name: \"ProjectV2\"){name,kind,fields(includeDeprecated: true){name,args{name}}}}"}`)
	p := out["data"].(map[string]any)["ProjectV2"].(map[string]any)
	var itemArgs []string
	for _, f := range p["fields"].([]any) {
		if m := f.(map[string]any); m["name"] == "items" {
			itemArgs = names(m["args"])
		}
	}
	if p["name"] != "ProjectV2" || p["kind"] != "OBJECT" || !slices.Contains(itemArgs, "first") {
		t.Errorf("ProjectV2 %v %v, items args %v", p["name"], p["kind"], itemArgs)
	}
	out = gqlPost(t, srv.URL, `{"query":"{ gone: __type(name: \"NoSuchType\") { fields { name } } }"}`)
	if v, ok := out["data"].(map[string]any)["gone"]; !ok || v != nil {
		t.Errorf("an unknown type answered %v", out)
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

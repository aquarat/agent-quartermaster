package ghscope

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// What the owner is told of is named by the rule that recognises the call: a merge over REST
// (whose audit route reads "pulls/…"), a merge, auto-merge or merge queue over GraphQL
// (written directly or spread from a fragment), an approval and a push.
func TestNotices(t *testing.T) {
	const (
		approve, auto, merge, queue, push = ghaccess.NoticeApprove, ghaccess.NoticeAutoMerge, ghaccess.NoticeMerge, ghaccess.NoticeQueue, ghaccess.NoticePush
	)
	const pr = `(input:{pullRequestId:"PR_1"}) { clientMutationId }`
	receive := []byte(pkt("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/x\x00report-status\n") + "0000PACK")
	for _, c := range []struct {
		name   string
		r      Request
		want   []string
		route  string // a fragment the audit route must hold
		detail string
	}{
		{"pull request merge", api("PUT", "/repos/acme/web/pulls/7/merge"), []string{merge}, "/repos/{o}/{r}/pulls/…", "pulls/7/merge"},
		{"pull request merge by repository ID", api("PUT", "/repositories/42/pulls/7/merge"), []string{merge}, "", "pulls/7/merge"},
		{"pull request merge, upper case", api("PUT", "/repos/Acme/Web/PULLS/7/MERGE"), []string{merge}, "", "pulls/7/merge"},
		{"is it merged (a read)", api("GET", "/repos/acme/web/pulls/7/merge"), nil, "", ""},
		{"branch merge", api("POST", "/repos/acme/web/merges"), []string{merge}, "/repos/{o}/{r}/merges", ""},
		{"a pull request changed", api("PATCH", "/repos/acme/web/pulls/7"), nil, "", ""},
		{"a file whose path ends in merge", api("PUT", "/repos/acme/web/contents/pulls/7/merge"), nil, "", ""},
		{"an issue comment", apiBody("POST", "/repos/acme/web/issues/1/comments", map[string]any{"body": "merge"}), nil, "", ""},
		{"approving review", apiBody("POST", "/repos/acme/web/pulls/1/reviews", map[string]any{"event": "APPROVE"}), []string{approve}, "", ""},
		{"commenting review", apiBody("POST", "/repos/acme/web/pulls/1/reviews", map[string]any{"event": "COMMENT", "body": "x"}), nil, "", ""},
		{"push", gitReq("POST", "/acme/web.git/git-receive-pack", "", receive), []string{push}, "git-receive-pack", "refs/heads/x new 1111111"},
		{"refs before a push", gitReq("GET", "/acme/web.git/info/refs", "service=git-receive-pack", nil), nil, "", ""},
		{"lfs upload", Request{Host: HostGit, Method: "POST", Path: "/acme/web.git/info/lfs/objects/batch", Body: []byte(`{"operation":"upload","objects":[]}`)}, nil, "", ""},
		{"mergePullRequest", gql(`mutation { mergePullRequest`+pr+` }`, nil, ""), []string{merge}, "mutation mergePullRequest", ""},
		{"mergePullRequest as gh sends it", gql(`mutation PullRequestMerge($input: MergePullRequestInput!) { mergePullRequest(input: $input) { clientMutationId } }`,
			map[string]any{"input": map[string]any{"pullRequestId": "PR_1", "mergeMethod": "SQUASH"}}, ""), []string{merge}, "mutation mergePullRequest", ""},
		{"mergePullRequest spread from a fragment", gql(`mutation { ...F } fragment F on Mutation { mergePullRequest`+pr+` }`, nil, ""), []string{merge}, "mutation mergePullRequest", ""},
		{"mergePullRequest in an inline fragment", gql(`mutation { ... on Mutation { m: mergePullRequest`+pr+` } }`, nil, ""), []string{merge}, "mutation mergePullRequest", ""},
		{"mergeBranch", gql(`mutation { mergeBranch(input:{repositoryId:"R_web", base:"main", head:"x"}) { clientMutationId } }`, nil, ""), []string{merge}, "mutation mergeBranch", ""},
		{"auto-merge", gql(`mutation { enablePullRequestAutoMerge`+pr+` }`, nil, ""), []string{auto}, "", ""},
		{"merge queue", gql(`mutation { enqueuePullRequest`+pr+` }`, nil, ""), []string{queue}, "", ""},
		{"approve and merge in one operation", gql(`mutation { addPullRequestReview(input:{pullRequestId:"PR_1", event: APPROVE}) { clientMutationId } ...F } fragment F on Mutation { mergePullRequest`+pr+` }`, nil, ""),
			[]string{approve, merge}, "mutation addPullRequestReview,mergePullRequest", ""},
		{"another mutation", gql(`mutation { closePullRequest`+pr+` }`, nil, ""), nil, "mutation closePullRequest", ""},
		{"a query", gql(`query { repository(owner:"acme", name:"web") { id } }`, nil, ""), nil, "", ""},
	} {
		r := c.r
		r.Header, r.Login = http.Header{}, "owner"
		if r.Body != nil && Peek(r.Host, r.Method, r.Path, r.RawQuery) > 0 {
			r.Complete = true
		}
		n, err := Classify(context.Background(), r, newRes())
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !slices.Equal(n.Notices, c.want) || n.Detail != c.detail || !strings.Contains(n.Route, c.route) {
			t.Errorf("%s: notices %v detail %q route %q, want %v, %q and a route with %q", c.name, n.Notices, n.Detail, n.Route, c.want, c.detail, c.route)
		}
	}
	// A write on a merge path that is not the documented call (another method, a pull request
	// number that is none) is either refused, and then needs no notice, or forwarded, and then
	// it is announced as a merge: it is never forwarded unannounced. Which of the two is the
	// REST catalogue's to decide, not this rule's.
	for _, c := range []struct {
		name   string
		r      Request
		detail string
	}{
		{"pull request merge by another write method", api("POST", "/repos/acme/web/pulls/7/merge"), "pulls/7/merge"},
		{"pull request merge, a number that is none", api("PUT", "/repos/acme/web/pulls/x/merge"), ""},
	} {
		r := c.r
		r.Header, r.Login = http.Header{}, "owner"
		n, err := Classify(context.Background(), r, newRes())
		var rf *Refusal
		switch {
		case errors.As(err, &rf):
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case !slices.Equal(n.Notices, []string{merge}) || n.Detail != c.detail:
			t.Errorf("%s: forwarded with notices %v detail %q, want a merge and %q", c.name, n.Notices, n.Detail, c.detail)
		}
	}
}

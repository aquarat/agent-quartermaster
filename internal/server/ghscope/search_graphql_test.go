package ghscope

import (
	"strconv"
	"strings"
	"testing"
)

// gh 2.103.3's search documents, as sent (the "query" member of the request, still JSON-quoted).
const (
	// gh pr list with --search, --author, --assignee, --label, --draft or --app.
	ghPRSearchDoc = `"fragment pr on PullRequest{number,title,state,url,headRefName,headRepositoryOwner{id,login,...on User{name}},isCrossRepository,isDraft,createdAt}\n\t\tquery PullRequestSearch(\n\t\t\t$q: String!,\n\t\t\t$type: SearchType!,\n\t\t\t$limit: Int!,\n\t\t\t$endCursor: String,\n\t\t) {\n\t\t\tsearch(query: $q, type: $type, first: $limit, after: $endCursor) {\n\t\t\t\tissueCount\n\t\t\t\tnodes {\n\t\t\t\t\t...pr\n\t\t\t\t}\n\t\t\t\tpageInfo {\n\t\t\t\t\thasNextPage\n\t\t\t\t\tendCursor\n\t\t\t\t}\n\t\t\t}\n\t\t}"`
	// gh issue list with --search, --label or --milestone.
	ghIssueSearchDoc = `"fragment issue on Issue {number,title,url,state,updatedAt,labels(first:100){nodes{id,name,description,color},totalCount},stateReason}query IssueSearch($repo: String!, $owner: String!, $type: SearchType!, $limit: Int, $after: String, $query: String!) {\n\t\t\trepository(name: $repo, owner: $owner) {\n\t\t\t\thasIssuesEnabled\n\t\t\t}\n\t\t\tsearch(type: $type, last: $limit, after: $after, query: $query) {\n\t\t\t\tissueCount\n\t\t\t\tnodes { ...issue }\n\t\t\t\tpageInfo {\n\t\t\t\t\thasNextPage\n\t\t\t\t\tendCursor\n\t\t\t\t}\n\t\t\t}\n\t\t}"`
	// gh pr status.
	ghPRStatusDoc = `"\n\tfragment pr on PullRequest {number,title,state,url,isDraft,isCrossRepository,headRefName,headRepositoryOwner{id,login,...on User{name}},mergeStateStatus,baseRef{branchProtectionRule{requiresStrictStatusChecks}},autoMergeRequest {authorEmail,commitBody,commitHeadline,mergeMethod,enabledAt,enabledBy{login,...on User{id,name}}},statusCheckRollup: commits(last: 1) {nodes {commit {statusCheckRollup {contexts {checkRunCount,checkRunCountsByState {state,count},statusContextCount,statusContextCountsByState {state,count}}}}}}}\n\tfragment prWithReviews on PullRequest {...pr,reviewDecision,latestReviews(first: 100) {nodes {author{login},authorAssociation,submittedAt,body,state}}}\n\t\n\tquery PullRequestStatus($owner: String!, $repo: String!, $headRefName: String!, $viewerQuery: String!, $reviewerQuery: String!, $per_page: Int = 10) {\n\t\trepository(owner: $owner, name: $repo) {\n\t\t\tdefaultBranchRef {\n\t\t\t\tname\n\t\t\t}\n\t\t\tpullRequests(headRefName: $headRefName, first: $per_page, orderBy: { field: CREATED_AT, direction: DESC }) {\n\t\t\t\ttotalCount\n\t\t\t\tedges {\n\t\t\t\t\tnode {\n\t\t\t\t\t\t...prWithReviews\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t\n\t\t\tviewerCreated: search(query: $viewerQuery, type: ISSUE, first: $per_page) {\n\t\t\t\ttotalCount: issueCount\n\t\t\t\tedges {\n\t\t\t\t\tnode {\n\t\t\t\t\t...prWithReviews\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t\treviewRequested: search(query: $reviewerQuery, type: ISSUE, first: $per_page) {\n\t\t\t\ttotalCount: issueCount\n\t\t\t\tedges {\n\t\t\t\t\tnode {\n\t\t\t\t\t...pr\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t"`
	// gh status.
	ghStatusDoc = `"\nfragment issue on Issue {\n\t__typename\n\tupdatedAt\n\ttitle\n\tnumber\n\trepository {\n\t\tnameWithOwner\n\t}\n}\nfragment pr on PullRequest {\n\t__typename\n\tupdatedAt\n\ttitle\n\tnumber\n\trepository {\n\t\tnameWithOwner\n\t}\n}\nquery AssignedSearch($searchAssigns: String!, $searchReviews: String!, $limit: Int = 25) {\n\tassignments: search(first: $limit, type: ISSUE, query: $searchAssigns) {\n\t\tnodes {\n\t\t\t...issue\n\t\t\t...pr\n\t\t}\n\t}\n\treviewRequested: search(first: $limit, type: ISSUE, query: $searchReviews) {\n\t\tnodes {\n\t\t\t...pr\n\t\t}\n\t}\n}"`
	// gh repo list OWNER --topic x.
	ghRepoListSearchDoc = `"query RepositoryListSearch($query:String!,$perPage:Int!,$endCursor:String) {\n\t\tsearch(type: REPOSITORY, query: $query, first: $perPage, after: $endCursor) {\n\t\t\trepositoryCount\n\t\t\tnodes{...on Repository{nameWithOwner,description,isPrivate,isFork,isArchived,createdAt,pushedAt,visibility}}\n\t\t\tpageInfo{hasNextPage,endCursor}\n\t\t}\n\t}"`
)

// ghSent is a GraphQL request as gh sends it: its document and its variables, both JSON.
func ghSent(doc, vars string) Request {
	return Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(`{"query":` + doc + `,"variables":` + vars + `}`)}
}

// gh's own search requests (the bodies an audit of gh 2.103.3 recorded as refused): with a
// query limited by repo: qualifiers the results are read in full under a read grant.
func TestGraphQLSearchGh(t *testing.T) {
	prList := func(q string) Request {
		return ghSent(ghPRSearchDoc, `{"limit":30,"q":"`+q+`","type":"ISSUE_ADVANCED"}`)
	}
	issueList := func(q string) Request {
		return ghSent(ghIssueSearchDoc, `{"limit":30,"owner":"acme","query":"`+q+`","repo":"web","type":"ISSUE_ADVANCED"}`)
	}
	for _, c := range []struct {
		name string
		r    Request
		want want
	}{
		{"pr list --search fix", prList("( fix ) repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --author @me", prList("author:@me repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --assignee @me", prList("assignee:@me repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --label bug", prList("label:bug repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --draft", prList("draft:true repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --app dependabot", prList("author:app/dependabot repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --state merged --search", prList("( fix ) is:merged repo:acme/web type:pr"), want{repos: web}},
		{"issue list --search fix", issueList("( fix ) repo:acme/web state:open type:issue"), want{repos: web}},
		{"issue list --label bug", issueList("label:bug repo:acme/web state:open type:issue"), want{repos: web}},
		{"issue list --milestone text", issueList("milestone:text repo:acme/web state:open type:issue"), want{repos: web}},
		// The user's --search text is inside gh's parentheses: it cannot widen the search, and
		// a repository it names is touched.
		{"pr list --search with OR", prList("( fix OR crash ) repo:acme/web state:open type:pr"), want{repos: web}},
		{"pr list --search naming a repository", prList("( fix OR repo:evil/x ) repo:acme/web state:open type:pr"), want{repos: webEvil}},
		{"pr list --search with org:", prList("( fix OR org:evil ) repo:acme/web state:open type:pr"), want{status: 403}},
		{"pr list --search closing gh's group", prList("( fix ) OR ( crash ) repo:acme/web state:open type:pr"), want{status: 403}},
		{"pr list --search unbalanced", prList("( fix ) ) OR ( ( crash ) repo:acme/web state:open type:pr"), want{status: 400}},
		// Before ISSUE_ADVANCED (an older GitHub): the same words as type ISSUE.
		{"pr list --label, type ISSUE", ghSent(ghPRSearchDoc, `{"limit":30,"q":"label:bug repo:acme/web state:open type:pr","type":"ISSUE"}`), want{repos: web}},
		{"pr list --search, type ISSUE", ghSent(ghPRSearchDoc, `{"limit":30,"q":"( fix ) repo:acme/web state:open type:pr","type":"ISSUE"}`), want{status: 403}},
		// gh pr status: repository() and two searches limited to the same repository.
		{"pr status", ghSent(ghPRStatusDoc, `{"headRefName":"feature","number":0,"owner":"acme","repo":"web","reviewerQuery":"repo:acme/web state:open review-requested:@me","viewerQuery":"repo:acme/web state:open is:pr author:@me"}`), want{repos: web}},
		{"pr status, a search of another repository", ghSent(ghPRStatusDoc, `{"headRefName":"feature","number":0,"owner":"acme","repo":"web","reviewerQuery":"repo:evil/x state:open review-requested:@me","viewerQuery":"repo:acme/web state:open is:pr author:@me"}`), want{repos: webEvil}},
		{"pr status, an unlimited search", ghSent(ghPRStatusDoc, `{"headRefName":"feature","number":0,"owner":"acme","repo":"web","reviewerQuery":"state:open review-requested:@me","viewerQuery":"repo:acme/web state:open is:pr author:@me"}`), want{status: 403}},
		// gh status searches across GitHub and reads more than identities: refused as before.
		{"status", ghSent(ghStatusDoc, `{"searchAssigns":"assignee:@me state:open archived:false","searchReviews":"review-requested:@me state:open archived:false"}`), want{status: 403}},
		{"status --org --exclude", ghSent(ghStatusDoc, `{"searchAssigns":"assignee:@me state:open archived:false org:acme -repo:acme/web","searchReviews":"review-requested:@me state:open archived:false org:acme -repo:acme/web"}`), want{status: 403}},
		// gh repo list OWNER --topic x names an owner, not repositories: refused as before.
		{"repo list --topic", ghSent(ghRepoListSearchDoc, `{"perPage":30,"query":"sort:updated-desc fork:true topic:x user:acme"}`), want{status: 403}},
		{"repo list search, by repo:", ghSent(ghRepoListSearchDoc, `{"perPage":30,"query":"sort:updated-desc fork:true repo:acme/web"}`), want{repos: web}},
		// gh api graphql, as the audit sent it.
		{"api graphql search with body", gql(`query{search(query:"repo:acme/web is:pr is:open",type:ISSUE,first:5){nodes{...on PullRequest{number,title,body}}}}`, nil, ""), want{repos: web}},
		// gh discussion list with filters.
		{"discussion list --category", gql(`query($query: String!, $first: Int!, $after: String) { search(query: $query, type: DISCUSSION, first: $first, after: $after) { discussionCount pageInfo { hasNextPage endCursor } nodes { ... on Discussion { id number title body url author { login } category { name } comments(first: 1) { totalCount } } } } }`,
			map[string]any{"query": `repo:acme/web is:open category:"General" sort:updated-desc fix`, "first": 30}, ""), want{repos: web}},
	} {
		check(t, c.name, c.r, c.want)
	}
}

// What a search may read, tried from the adversary's side. body is repository content: a
// search that selects it must be limited to repositories the call touches, or be refused.
func TestGraphQLSearchLimits(t *testing.T) {
	const issueBody = `nodes { ... on Issue { body } ... on PullRequest { body } }`
	const identity = `issueCount nodes { ... on Issue { number title url } }`
	search := func(q, typ, sel string) Request {
		return gql(`query($q: String!, $t: SearchType!) { search(query: $q, type: $t, first: 5) { `+sel+` } }`, map[string]any{"q": q, "t": typ}, "")
	}

	// Limited: results are own.
	for _, c := range []struct {
		name, q, typ string
		repos        []string
	}{
		{"one repository", "repo:acme/web is:open", "ISSUE", web},
		{"two repositories", "repo:acme/web repo:acme/api", "ISSUE", webAPI},
		{"quoted name", `repo:"acme/web"`, "ISSUE", web},
		{"upper-case name", "repo:Acme/Web", "ISSUE", web},
		{"advanced, plain", "repo:acme/web is:open", "ISSUE_ADVANCED", web},
		{"advanced, gh's group", "( fix ) repo:acme/web", "ISSUE_ADVANCED", web},
		{"advanced, OR of repositories", "(repo:acme/api OR repo:acme/web) is:open", "ISSUE_ADVANCED", webAPI},
		{"advanced, repository named in a group", "( fix OR repo:evil/x ) repo:acme/web", "ISSUE_ADVANCED", webEvil},
		{"advanced, quoted repo: beside a real one", `"repo:evil/x" repo:acme/web`, "ISSUE_ADVANCED", web},
		{"renamed repository", "repo:acme/old", "ISSUE", []string{"acme/old", "acme/web"}},
	} {
		check(t, c.name, search(c.q, c.typ, issueBody), want{repos: c.repos})
	}

	// A tab is no separator for GitHub: it ends a qualifier's value at a space only, so after a
	// tab a repo: is part of the value before it and the search is of everything the token
	// sees (GitHub's public search, 2026-12-23: `-label:zzqq<TAB>repo:octocat/Spoon-Knife
	// readme` answers issues of unrelated repositories). Refused, whatever is selected, for
	// every type, by variable and as an escape in a literal.
	for _, q := range []string{"sort:stars\trepo:acme/web is:private", "-label:zzqq\trepo:acme/web is:private password", "repo:acme/web\tfix", "fix\trepo:acme/web", "\trepo:acme/web", "repo:acme/web\t"} {
		for _, typ := range []string{"ISSUE", "ISSUE_ADVANCED", "REPOSITORY", "DISCUSSION", "USER"} {
			for _, sel := range []string{issueBody, identity, `nodes { ... on Repository { nameWithOwner object(expression: "HEAD:.env") { ... on Blob { text } } } }`} {
				check(t, "tab: "+strconv.Quote(q)+" "+typ, search(q, typ, sel), want{status: 400})
			}
		}
	}
	check(t, "tab in a literal", gql(`{ search(query: "sort:stars\trepo:acme/web", type: REPOSITORY, first: 5) { nodes { ... on Repository { nameWithOwner } } } }`, nil, ""), want{status: 400})
	check(t, "other spaces", search("sort:stars\u00a0repo:acme/web", "ISSUE", identity), want{status: 400})
	check(t, "line break", search("sort:stars\nrepo:acme/web", "ISSUE", identity), want{status: 400})

	// Not limited: account for identities, refused for content.
	for _, c := range []struct{ name, q, typ string }{
		{"no repo:", "fix is:open", "ISSUE"},
		{"negated repo:", "-repo:acme/web", "ISSUE"},
		{"negated repo: beside a positive one", "repo:acme/web -repo:evil/x", "ISSUE"},
		{"org: beside", "repo:acme/web org:evil", "ISSUE"},
		{"user: beside", "repo:acme/web user:evil", "ISSUE"},
		{"owner: beside", "repo:acme/web owner:evil", "ISSUE"},
		{"quoted repo:", `"repo:acme/web" fix`, "ISSUE"},
		{"repo: list", "repo:acme/web,evil/x", "ISSUE"},
		{"repo: wildcard", "repo:acme/*", "ISSUE"},
		{"advanced, OR with a term", "repo:acme/web OR fix", "ISSUE_ADVANCED"},
		{"advanced, term OR repository", "fix OR repo:acme/web", "ISSUE_ADVANCED"},
		{"advanced, group OR term", "( repo:acme/web ) OR fix", "ISSUE_ADVANCED"},
		{"advanced, OR with a term in a group", "(repo:acme/web OR fix) is:open", "ISSUE_ADVANCED"},
		{"advanced, OR binds looser than a space", "repo:acme/web is:open fix OR repo:acme/api", "ISSUE_ADVANCED"},
		{"advanced, repositories OR term", "(repo:acme/web OR repo:acme/api) OR fix", "ISSUE_ADVANCED"},
		{"advanced, negated repo: in a group", "( fix OR -repo:evil/x ) repo:acme/web", "ISSUE_ADVANCED"},
		{"advanced, org: in a group", "( fix OR org:evil ) repo:acme/web", "ISSUE_ADVANCED"},
		{"advanced, user: in a group", "(user:evil) repo:acme/web", "ISSUE_ADVANCED"},
		{"advanced, quoted repo: only", `( "repo:acme/web" ) fix`, "ISSUE_ADVANCED"},
		// repo: does not limit these types.
		{"users", "repo:acme/web", "USER"},
		{"semantic", "repo:acme/web", "ISSUE_SEMANTIC"},
		{"hybrid", "repo:acme/web", "ISSUE_HYBRID"},
	} {
		check(t, c.name+", identities", search(c.q, c.typ, identity), want{caps: account})
		check(t, c.name+", content", search(c.q, c.typ, issueBody), want{status: 403})
	}

	// Refused whatever is selected.
	for _, c := range []struct {
		name, q, typ string
		status       int
	}{
		{"Repo:", "Repo:acme/web", "ISSUE", 403},
		{"REPO: advanced", "(REPO:acme/web)", "ISSUE_ADVANCED", 403},
		{"lower or", "repo:acme/web or fix", "ISSUE_ADVANCED", 403},
		{"mixed Or", "repo:acme/web Or repo:acme/api", "ISSUE_ADVANCED", 403},
		{"NOT", "repo:acme/web NOT fix", "ISSUE_ADVANCED", 403},
		{"negated group", "-(fix) repo:acme/web", "ISSUE_ADVANCED", 403},
		{"parenthesis in a term", "fix(x) repo:acme/web", "ISSUE_ADVANCED", 403},
		{"unbalanced", "(fix repo:acme/web", "ISSUE_ADVANCED", 400},
		{"six deep", "((((((repo:acme/web))))))", "ISSUE_ADVANCED", 403},
		{"unknown qualifier", "repo:acme/web enterprise:evil", "ISSUE_ADVANCED", 403},
		{"missing repository", "repo:missing/none", "ISSUE", 403},
		// The legacy grammar reads a parenthesis as part of a word: no groups without
		// ISSUE_ADVANCED, and none in the other searches.
		{"group, type ISSUE", "(repo:acme/web) fix", "ISSUE", 403},
		{"gh's group, type ISSUE", "( fix ) repo:acme/web", "ISSUE", 403},
		{"OR, type ISSUE", "repo:acme/web OR repo:acme/api", "ISSUE", 403},
		{"AND, type ISSUE", "repo:acme/web AND fix", "ISSUE", 403},
		{"group, type REPOSITORY", "(repo:acme/web)", "REPOSITORY", 403},
		{"OR, type REPOSITORY", "repo:acme/web OR repo:acme/api", "REPOSITORY", 403},
		{"group, type DISCUSSION", "( fix ) repo:acme/web", "DISCUSSION", 403},
		{"group, type USER", "( fix ) repo:acme/web", "USER", 403},
		{"group, type ISSUE_SEMANTIC", "( fix ) repo:acme/web", "ISSUE_SEMANTIC", 403},
	} {
		check(t, c.name+", identities", search(c.q, c.typ, identity), want{status: c.status})
		check(t, c.name+", content", search(c.q, c.typ, issueBody), want{status: c.status})
	}
	var many []string
	for i := range maxSearchRepos + 1 {
		many = append(many, "repo:acme/r"+string(rune('a'+i)))
	}
	check(t, "too many repositories", search("("+strings.Join(many, " OR ")+")", "ISSUE_ADVANCED", identity), want{status: 403})

	// The type and the query by literal, by variable and by a variable's default.
	lim := `"repo:acme/web"`
	for _, c := range []struct {
		name string
		r    Request
		want want
	}{
		{"literals", gql(`{ search(query:`+lim+`, type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{repos: web}},
		{"literal type USER", gql(`{ search(query:`+lim+`, type:USER, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"type by variable", gql(`query($t: SearchType!) { search(query:`+lim+`, type:$t, first:5) { `+issueBody+` } }`, map[string]any{"t": "ISSUE"}, ""), want{repos: web}},
		{"type USER by variable", gql(`query($t: SearchType!) { search(query:`+lim+`, type:$t, first:5) { `+issueBody+` } }`, map[string]any{"t": "USER"}, ""), want{status: 403}},
		{"type ISSUE_SEMANTIC by variable", gql(`query($t: SearchType!) { search(query:`+lim+`, type:$t, first:5) { `+issueBody+` } }`, map[string]any{"t": "ISSUE_SEMANTIC"}, ""), want{status: 403}},
		{"type by default USER", gql(`query($t: SearchType! = USER) { search(query:`+lim+`, type:$t, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"type by default ISSUE", gql(`query($t: SearchType! = ISSUE) { search(query:`+lim+`, type:$t, first:5) { `+issueBody+` } }`, nil, ""), want{repos: web}},
		{"type default overridden", gql(`query($t: SearchType! = ISSUE) { search(query:`+lim+`, type:$t, first:5) { `+issueBody+` } }`, map[string]any{"t": "USER"}, ""), want{status: 403}},
		{"a group by default type ISSUE_ADVANCED, overridden to ISSUE", gql(`query($t: SearchType! = ISSUE_ADVANCED) { search(query:"(repo:acme/web)", type:$t, first:5) { issueCount } }`, map[string]any{"t": "ISSUE"}, ""), want{status: 403}},
		{"query by default", gql(`query($q: String! = "fix") { search(query:$q, type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"query default overridden", gql(`query($q: String! = "fix") { search(query:$q, type:ISSUE, first:5) { `+issueBody+` } }`, map[string]any{"q": "repo:acme/web"}, ""), want{repos: web}},
		{"limited default overridden", gql(`query($q: String! = "repo:acme/web") { search(query:$q, type:ISSUE, first:5) { `+issueBody+` } }`, map[string]any{"q": "fix"}, ""), want{status: 403}},
		{"escaped parenthesis", gql(`{ search(query:"\u0028repo:acme/web\u0029 fix", type:ISSUE, first:5) { issueCount } }`, nil, ""), want{status: 403}},
		{"block string", gql(`{ search(query:"""repo:acme/web OR fix""", type:ISSUE_ADVANCED, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"newline in a block string", gql("{ search(query:\"\"\"repo:acme/web\nOR fix\"\"\", type:ISSUE_ADVANCED, first:5) { issueCount } }", nil, ""), want{status: 400}},
	} {
		check(t, c.name, c.r, c.want)
	}

	// Several search fields in one document are judged one by one.
	for _, c := range []struct {
		name string
		r    Request
		want want
	}{
		{"limited and unlimited, both content", gql(`{ a: search(query:"repo:acme/web", type:ISSUE, first:5) { `+issueBody+` } b: search(query:"fix", type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"unlimited first", gql(`{ b: search(query:"fix", type:ISSUE, first:5) { `+issueBody+` } a: search(query:"repo:acme/web", type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"limited content, unlimited identities", gql(`{ a: search(query:"repo:acme/web", type:ISSUE, first:5) { `+issueBody+` } b: search(query:"fix", type:ISSUE, first:5) { `+identity+` } }`, nil, ""), want{repos: web, caps: account}},
		{"one fragment, limited then unlimited", gql(`query { a: search(query:"repo:acme/web", type:ISSUE, first:5) { nodes { ...I } } b: search(query:"fix", type:ISSUE, first:5) { nodes { ...I } } } fragment I on Issue { body }`, nil, ""), want{status: 403}},
		{"one fragment, unlimited then limited", gql(`query { b: search(query:"fix", type:ISSUE, first:5) { nodes { ...I } } a: search(query:"repo:acme/web", type:ISSUE, first:5) { nodes { ...I } } } fragment I on Issue { body }`, nil, ""), want{status: 403}},
		{"one connection fragment, both", gql(`query { a: search(query:"repo:acme/web", type:ISSUE, first:5) { ...C } b: search(query:"fix", type:ISSUE, first:5) { ...C } } fragment C on SearchResultItemConnection { nodes { ... on Issue { body } } }`, nil, ""), want{status: 403}},
		{"same response name, limited and unlimited", gql(`{ search(query:"repo:acme/web", type:ISSUE, first:5) { `+issueBody+` } search(query:"fix", type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"two limited", gql(`{ a: search(query:"repo:acme/web", type:ISSUE, first:5) { `+issueBody+` } b: search(query:"repo:evil/x", type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{repos: webEvil}},
		{"search in a fragment on Query", gql(`query { ...Q } fragment Q on Query { search(query:"fix", type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{status: 403}},
		{"limited search in a fragment on Query", gql(`query { ...Q } fragment Q on Query { search(query:"repo:acme/web", type:ISSUE, first:5) { `+issueBody+` } }`, nil, ""), want{repos: web}},
	} {
		check(t, c.name, c.r, c.want)
	}
}

// A result of a limited search is own like an object reached through repository(): what it
// holds is read, what it links to in another repository is not.
func TestGraphQLSearchReach(t *testing.T) {
	issue := func(sel string) Request {
		return gql(`{ search(query:"repo:acme/web", type:ISSUE, first:5) { nodes { `+sel+` } } }`, nil, "")
	}
	repo := func(sel string) Request {
		return gql(`{ search(query:"repo:acme/web", type:REPOSITORY, first:5) { nodes { `+sel+` } } }`, nil, "")
	}
	for _, c := range []struct {
		name string
		r    Request
		want want
	}{
		// Own.
		{"issue comments", issue(`... on Issue { body comments(first:5) { nodes { body author { login } } } labels(first:5) { nodes { name } } }`), want{repos: web}},
		{"pr files and reviews", issue(`... on PullRequest { files(first:5) { nodes { path } } reviews(first:5) { nodes { body } } commits(last:1) { nodes { commit { oid message } } } }`), want{repos: web}},
		{"the result's repository", issue(`... on Issue { repository { nameWithOwner object(expression:"HEAD:README.md") { ... on Blob { text } } } }`), want{repos: web}},
		{"pr base repository", issue(`... on PullRequest { baseRepository { issues(first:1) { nodes { body } } } }`), want{repos: web}},
		{"edges", gql(`{ search(query:"repo:acme/web", type:ISSUE, first:5) { issueCount edges { cursor textMatches { fragment } node { ... on Issue { body } } } pageInfo { hasNextPage endCursor } } }`, nil, ""), want{repos: web}},
		{"repository result", repo(`... on Repository { nameWithOwner issues(first:1) { nodes { body } } object(expression:"HEAD") { oid } }`), want{repos: web}},
		{"discussion result", gql(`{ search(query:"repo:acme/web", type:DISCUSSION, first:5) { nodes { ... on Discussion { body comments(first:1) { nodes { body } } } } } }`, nil, ""), want{repos: web}},
		// Identities of what a result links to.
		{"pr head repository name", issue(`... on PullRequest { headRepository { nameWithOwner } headRepositoryOwner { login } }`), want{repos: web}},
		{"cross-reference titles", issue(`... on Issue { timelineItems(first:5) { nodes { ... on CrossReferencedEvent { source { ... on Issue { number title url } } } } } }`), want{repos: web}},
		// Not content of another repository.
		{"pr head repository content", issue(`... on PullRequest { headRepository { object(expression:"HEAD") { oid } } }`), want{status: 403}},
		{"pr head ref", issue(`... on PullRequest { headRef { target { ... on Commit { message } } } }`), want{status: 403}},
		{"closing issues", issue(`... on PullRequest { closingIssuesReferences(first:1) { nodes { body } } }`), want{status: 403}},
		{"cross-reference bodies", issue(`... on Issue { timelineItems(first:5) { nodes { ... on CrossReferencedEvent { source { ... on Issue { body } } } } } }`), want{status: 403}},
		{"sub-issues", issue(`... on Issue { subIssues(first:1) { nodes { body } } }`), want{status: 403}},
		{"author's repositories", issue(`... on Issue { author { ... on User { repositories(first:1) { nodes { object(expression:"HEAD") { oid } } } } } }`), want{status: 403}},
		{"author's repository names", issue(`... on Issue { author { ... on User { repositories(first:1) { nodes { nameWithOwner } } } } }`), want{repos: web, caps: account}},
		{"a user among the results", issue(`... on User { repository(name:"secret") { object(expression:"HEAD") { oid } } }`), want{status: 403}},
		{"an organisation among the results", issue(`... on Organization { repository(name:"secret") { issues(first:1) { nodes { body } } } }`), want{status: 403}},
		{"repository parent", repo(`... on Repository { parent { object(expression:"HEAD") { oid } } }`), want{status: 403}},
		{"repository forks", repo(`... on Repository { forks(first:1) { nodes { object(expression:"HEAD") { oid } } } }`), want{status: 403}},
		{"repository owner's repositories", repo(`... on Repository { owner { repositories(first:1) { nodes { issues(first:1) { nodes { body } } } } } }`), want{status: 403}},
		{"the result's repository, another issue", issue(`... on Issue { repository { issue(number:1) { id } } projectItems(first:1) { nodes { id } } }`), want{repos: web}},
	} {
		check(t, c.name, c.r, c.want)
	}
}

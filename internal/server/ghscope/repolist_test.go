package ghscope

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2/ast"
)

// An owner's repository list under `account` (decision 261223-144007-01).

// The bodies gh 2.103.3 sends for `gh repo list` and `gh repo list acme`, byte for byte.
const (
	ghRepoListViewerBody = `{"query":"query RepositoryList($perPage:Int!,$endCursor:String,$privacy:RepositoryPrivacy,$fork:Boolean) {\n\t\trepositoryOwner: viewer {\n\t\t\tlogin\n\t\t\trepositories(first: $perPage, after: $endCursor, privacy: $privacy, isFork: $fork, ownerAffiliations: OWNER, orderBy: { field: PUSHED_AT, direction: DESC }) {\n\t\t\t\tnodes{nameWithOwner,description,isPrivate,isFork,isArchived,createdAt,pushedAt,visibility}\n\t\t\t\ttotalCount\n\t\t\t\tpageInfo{hasNextPage,endCursor}\n\t\t\t}\n\t\t}\n\t}","variables":{"perPage":30}}`
	ghRepoListOwnerBody  = `{"query":"query RepositoryList($perPage:Int!,$endCursor:String,$privacy:RepositoryPrivacy,$fork:Boolean,$owner:String!) {\n\t\trepositoryOwner(login: $owner) {\n\t\t\tlogin\n\t\t\trepositories(first: $perPage, after: $endCursor, privacy: $privacy, isFork: $fork, ownerAffiliations: OWNER, orderBy: { field: PUSHED_AT, direction: DESC }) {\n\t\t\t\tnodes{nameWithOwner,description,isPrivate,isFork,isArchived,createdAt,pushedAt,visibility}\n\t\t\t\ttotalCount\n\t\t\t\tpageInfo{hasNextPage,endCursor}\n\t\t\t}\n\t\t}\n\t}","variables":{"owner":"acme","perPage":30}}`
)

// ghRepoListQuery is gh's RepositoryList document around a node selection (pkg/cmd/repo/list).
func ghRepoListQuery(owner bool, nodes string) string {
	inputs, conn := "$perPage:Int!,$endCursor:String,$privacy:RepositoryPrivacy,$fork:Boolean", "repositoryOwner: viewer"
	if owner {
		inputs, conn = inputs+",$owner:String!", "repositoryOwner(login: $owner)"
	}
	return "query RepositoryList(" + inputs + ") {\n\t\t" + conn + " {\n\t\t\tlogin\n\t\t\trepositories(first: $perPage, after: $endCursor, privacy: $privacy, isFork: $fork, ownerAffiliations: OWNER, orderBy: { field: PUSHED_AT, direction: DESC }) {\n\t\t\t\tnodes{" + nodes + "}\n\t\t\t\ttotalCount\n\t\t\t\tpageInfo{hasNextPage,endCursor}\n\t\t\t}\n\t\t}\n\t}"
}

// ghRepoListFields is every field `gh repo list --json` offers (gh 2.103.3,
// api.RepositoryFields, in its order), with the selection api.RepositoryGraphQL writes for it
// and whether an owner's repository list may select it.
var ghRepoListFields = []struct {
	name, sel string
	ok        bool
}{
	{"id", "id", true},
	{"name", "name", true},
	{"nameWithOwner", "nameWithOwner", true},
	{"owner", "owner{id,login}", true},
	{"parent", "parent{id,name,owner{id,login}}", true},
	{"templateRepository", "templateRepository{id,name,owner{id,login}}", true},
	{"description", "description", true},
	{"homepageUrl", "homepageUrl", true},
	{"openGraphImageUrl", "openGraphImageUrl", false}, // a link that serves an image to anyone who holds it
	{"usesCustomOpenGraphImage", "usesCustomOpenGraphImage", true},
	{"url", "url", true},
	{"sshUrl", "sshUrl", true},
	{"mirrorUrl", "mirrorUrl", true},
	{"securityPolicyUrl", "securityPolicyUrl", true},
	{"createdAt", "createdAt", true},
	{"pushedAt", "pushedAt", true},
	{"updatedAt", "updatedAt", true},
	{"archivedAt", "archivedAt", true},
	{"isBlankIssuesEnabled", "isBlankIssuesEnabled", true},
	{"isSecurityPolicyEnabled", "isSecurityPolicyEnabled", true},
	{"hasIssuesEnabled", "hasIssuesEnabled", true},
	{"hasProjectsEnabled", "hasProjectsEnabled", true},
	{"hasWikiEnabled", "hasWikiEnabled", true},
	{"hasDiscussionsEnabled", "hasDiscussionsEnabled", true},
	{"mergeCommitAllowed", "mergeCommitAllowed", true},
	{"squashMergeAllowed", "squashMergeAllowed", true},
	{"rebaseMergeAllowed", "rebaseMergeAllowed", true},
	{"forkCount", "forkCount", true},
	{"stargazerCount", "stargazerCount", true},
	{"watchers", "watchers{totalCount}", true},
	{"issues", "issues(states:OPEN){totalCount}", true},
	{"pullRequests", "pullRequests(states:OPEN){totalCount}", true},
	{"codeOfConduct", "codeOfConduct{key,name,url}", true},
	{"contactLinks", "contactLinks{about,name,url}", false}, // read from a file of the repository
	{"defaultBranchRef", "defaultBranchRef{name}", true},
	{"deleteBranchOnMerge", "deleteBranchOnMerge", true},
	{"diskUsage", "diskUsage", true},
	{"fundingLinks", "fundingLinks{platform,url}", false}, // read from a file of the repository
	{"isArchived", "isArchived", true},
	{"isEmpty", "isEmpty", true},
	{"isFork", "isFork", true},
	{"isInOrganization", "isInOrganization", true},
	{"isMirror", "isMirror", true},
	{"isPrivate", "isPrivate", true},
	{"visibility", "visibility", true},
	{"isTemplate", "isTemplate", true},
	{"isUserConfigurationRepository", "isUserConfigurationRepository", true},
	{"licenseInfo", "licenseInfo{key,name,nickname}", true},
	{"viewerCanAdminister", "viewerCanAdminister", true},
	{"viewerDefaultCommitEmail", "viewerDefaultCommitEmail", false}, // the owner's e-mail addresses: `user`
	{"viewerDefaultMergeMethod", "viewerDefaultMergeMethod", true},
	{"viewerHasStarred", "viewerHasStarred", true},
	{"viewerPermission", "viewerPermission", true},
	{"viewerPossibleCommitEmails", "viewerPossibleCommitEmails", false}, // the owner's e-mail addresses: `user`
	{"viewerSubscription", "viewerSubscription", true},
	{"repositoryTopics", "repositoryTopics(first:100){nodes{topic{name}}}", true},
	{"primaryLanguage", "primaryLanguage{name}", true},
	{"languages", "languages(first:100){edges{size,node{name}}}", true},
	{"issueTemplates", "issueTemplates{name,title,body,about}", false},                                               // files of the repository
	{"pullRequestTemplates", "pullRequestTemplates{body,filename}", false},                                           // files of the repository
	{"labels", "labels(first:100){nodes{id,color,name,description}}", false},                                         // the repository's own data
	{"milestones", "milestones(first:100,states:OPEN){nodes{number,title,description,dueOn}}", false},                // planning text
	{"latestRelease", "latestRelease{publishedAt,tagName,name,url}", false},                                          // release names and tags
	{"assignableUsers", "assignableUsers(first:100){nodes{id,login,name}}", false},                                   // who has access
	{"mentionableUsers", "mentionableUsers(first:100){nodes{id,login,name}}", false},                                 // who has access
	{"projects", "projects(first:100,states:OPEN){nodes{id,name,number,body,resourcePath}}", false},                  // projects
	{"projectsV2", "projectsV2(first:100,query:\"is:open\"){nodes{id,number,title,resourcePath,closed,url}}", false}, // projects
}

func TestRepoListAsGhSendsIt(t *testing.T) {
	acct := want{caps: []string{"account"}}
	raw := func(body string) Request {
		return Request{Host: HostAPI, Method: "POST", Path: "/graphql", Body: []byte(body)}
	}
	check(t, "gh repo list", raw(ghRepoListViewerBody), acct)
	check(t, "gh repo list acme", raw(ghRepoListOwnerBody), acct)
	// The helper writes the same documents.
	for owner, body := range map[bool]string{false: ghRepoListViewerBody, true: ghRepoListOwnerBody} {
		if q := ghRepoListQuery(owner, "nameWithOwner,description,isPrivate,isFork,isArchived,createdAt,pushedAt,visibility"); !strings.Contains(body, strings.NewReplacer("\n", `\n`, "\t", `\t`).Replace(q)) {
			t.Errorf("ghRepoListQuery(%t) is not gh's document", owner)
		}
	}
	// --visibility, --fork and --source only set variables.
	for _, vars := range []map[string]any{
		{"perPage": 30, "privacy": "PRIVATE"}, {"perPage": 30, "privacy": "PUBLIC"}, {"perPage": 30, "fork": true},
		{"perPage": 30, "fork": false}, {"perPage": 100, "endCursor": "Y3Vyc29yOnYyOpK5"},
	} {
		check(t, "gh repo list variables", gql(ghRepoListQuery(false, "nameWithOwner,description,isPrivate,isFork,isArchived,createdAt,pushedAt"), vars, ""), acct)
	}

	// Every --json field, one at a time and all the allowed ones together.
	if len(ghRepoListFields) != 67 {
		t.Fatalf("gh 2.103.3 offers 67 fields, the table has %d", len(ghRepoListFields))
	}
	var allowed []string
	for _, f := range ghRepoListFields {
		w := acct
		if !f.ok {
			w = want{status: 403}
		} else {
			allowed = append(allowed, f.sel)
		}
		check(t, "gh repo list --json "+f.name, gql(ghRepoListQuery(false, f.sel), map[string]any{"perPage": 30}, ""), w)
		check(t, "gh repo list acme --json "+f.name, gql(ghRepoListQuery(true, f.sel), map[string]any{"perPage": 30, "owner": "acme"}, ""), w)
	}
	check(t, "gh repo list --json (every allowed field)", gql(ghRepoListQuery(false, strings.Join(allowed, ",")), map[string]any{"perPage": 30}, ""), acct)
	check(t, "gh repo list acme --json (every allowed field)", gql(ghRepoListQuery(true, strings.Join(allowed, ",")), map[string]any{"perPage": 30, "owner": "acme"}, ""), acct)
}

// Without `account` the list is refused with the flag that would allow it, whatever
// repositories the grant names; with it, no repository is needed.
func TestRepoListNeedsAccount(t *testing.T) {
	for _, body := range []string{ghRepoListViewerBody, ghRepoListOwnerBody} {
		n, err := Classify(context.Background(), Request{Host: HostAPI, Method: "POST", Path: "/graphql", Header: http.Header{}, Body: []byte(body), Complete: true, Login: "owner"}, newRes())
		if err != nil {
			t.Fatal(err)
		}
		if len(n.Repositories) != 0 || !slices.Equal(n.Caps, []string{ghaccess.CapAccount}) || n.Level != ghaccess.LevelRead || n.Write {
			t.Fatalf("need %+v", n)
		}
		for _, g := range []ghaccess.Access{
			{Repositories: []string{"acme/web"}, Level: ghaccess.LevelRead, Caps: []string{}},
			{Repositories: []string{"acme/*"}, Level: ghaccess.LevelWrite, Caps: []string{ghaccess.CapAdmin, ghaccess.CapGists}},
		} {
			if g.Allows(n) {
				t.Errorf("allowed without account: %+v", g)
			}
			if m := ghaccess.Missing(g, n); m != "--cap account" {
				t.Errorf("missing %q", m)
			}
		}
		if g := (ghaccess.Access{Repositories: []string{}, Level: ghaccess.LevelRead, Caps: []string{ghaccess.CapAccount}}); !g.Allows(n) {
			t.Errorf("refused with account")
		}
	}
}

func TestRepoListMetadataOnly(t *testing.T) {
	acct := want{caps: []string{"account"}}
	no := want{status: 403}
	list := func(nodes string) Request {
		return gql(`{ viewer { repositories(first: 5) { nodes { `+nodes+` } } } }`, nil, "")
	}
	cases := []struct {
		name, nodes string
		w           want
	}{
		// Content, by every way a repository offers it.
		{"blob", `object(expression:"HEAD:README.md") { ... on Blob { text } }`, no},
		{"object id", `object(expression:"HEAD") { id }`, no},
		{"ref", `ref(qualifiedName:"main") { name }`, no},
		{"refs", `refs(refPrefix:"refs/heads/", first:5) { nodes { name } }`, no},
		{"default branch target", `defaultBranchRef { name target { oid } }`, no},
		{"default branch history", `defaultBranchRef { target { ... on Commit { history(first:1) { nodes { message } } } } }`, no},
		{"issue nodes", `issues(first:5) { nodes { title } }`, no},
		{"issue nodes with the count", `issues(states:OPEN) { totalCount nodes { id } }`, no},
		{"issue edges", `issues(states:OPEN) { edges { node { number } } }`, no},
		{"one issue", `issue(number:1) { title }`, no},
		{"pull request nodes", `pullRequests(first:5) { nodes { title } }`, no},
		{"discussions", `discussions(first:5) { totalCount }`, no},
		{"releases", `releases(first:5) { nodes { name description } }`, no},
		{"latest release", `latestRelease { tagName }`, no},
		{"milestones", `milestones(first:5) { nodes { title } }`, no},
		{"labels", `labels(first:5) { nodes { name } }`, no},
		{"labels count", `labels { totalCount }`, no},
		{"projects", `projectsV2(first:5) { nodes { title } }`, no},
		{"collaborators", `collaborators(first:5) { nodes { login } }`, no},
		{"mentionable users", `mentionableUsers(first:5) { nodes { login } }`, no},
		{"stargazers", `stargazers(first:5) { nodes { login } }`, no},
		{"watcher nodes", `watchers(first:5) { nodes { login } }`, no},
		{"deploy keys", `deployKeys(first:5) { nodes { key } }`, no},
		{"clone token", `tempCloneToken`, no},
		{"vulnerability alerts", `vulnerabilityAlerts(first:5) { totalCount }`, no},
		{"vulnerability switch", `hasVulnerabilityAlertsEnabled`, no},
		{"branch protection", `branchProtectionRules(first:5) { nodes { pattern } }`, no},
		{"rulesets", `rulesets(first:5) { totalCount }`, no},
		{"environments", `environments(first:5) { nodes { name } }`, no},
		{"deployments", `deployments(first:5) { totalCount }`, no},
		{"packages", `packages(first:5) { nodes { name } }`, no},
		{"submodules", `submodules(first:5) { nodes { gitUrl } }`, no},
		{"codeowners", `codeowners { errors { message } }`, no},
		{"contributing", `contributingGuidelines { body }`, no},
		{"issue templates", `issueTemplates { body }`, no},
		{"code of conduct body", `codeOfConduct { name body }`, no},
		{"licence text", `licenseInfo { body }`, no},
		{"custom properties", `repositoryCustomPropertyValues(first:5) { totalCount }`, no},
		{"commit e-mails", `viewerPossibleCommitEmails`, no},
		{"forks of a listed repository", `forks(first:5) { nodes { nameWithOwner } }`, no},
		// Counts answer for a state at most: no argument that asks about the content.
		{"count", `issues { totalCount } pullRequests(states:[OPEN, MERGED]) { totalCount } watchers { totalCount }`, acct},
		{"count by label", `issues(labels:["secret-project"]) { totalCount }`, no},
		{"count by filter", `issues(filterBy:{mentioned:"alice"}) { totalCount }`, no},
		{"count by branch", `pullRequests(headRefName:"release-2027") { totalCount }`, no},
		{"count page info", `issues(states:OPEN) { pageInfo { endCursor } }`, no},
		// Traversal: the parent and the template are identities, as everywhere else.
		{"parent identity", `parent { nameWithOwner description isPrivate owner { login } defaultBranchRef { name } }`, acct},
		{"parent metadata", `parent { pushedAt }`, no},
		{"parent languages", `parent { languages(first:5) { nodes { name } } }`, no},
		{"parent content", `parent { object(expression:"HEAD:README.md") { id } }`, no},
		{"parent issues", `parent { issues(first:5) { nodes { body } } }`, no},
		{"parent count", `parent { issues { totalCount } }`, no},
		{"parent of parent", `parent { parent { name } }`, no},
		{"template content", `templateRepository { name object(expression:"HEAD") { oid } }`, no},
		{"owner identity", `owner { id login url avatarUrl ... on Organization { name } }`, acct},
		{"owner lists", `owner { repositories(first:5) { nodes { name } } }`, no},
		{"owner e-mail", `owner { ... on User { email } }`, no},
		{"owner members", `owner { ... on Organization { membersWithRole(first:5) { nodes { login } } } }`, no},
		{"topic repositories", `repositoryTopics(first:5) { nodes { topic { name repositories(first:5) { nodes { name } } } } }`, no},
		{"topic related", `repositoryTopics(first:5) { nodes { topic { relatedTopics { name } } } }`, no},
		{"languages", `primaryLanguage { id name color } languages(first:10, orderBy:{field:SIZE, direction:DESC}) { totalCount totalSize pageInfo { hasNextPage endCursor } nodes { name color } edges { cursor size node { id name } } }`, acct},
		{"topics", `repositoryTopics(first:10) { totalCount nodes { id url resourcePath topic { id name } } edges { cursor node { topic { name } } } }`, acct},
		{"licence and conduct", `licenseInfo { id key name nickname spdxId url pseudoLicense } codeOfConduct { id key name url resourcePath }`, acct},
		{"more metadata", `databaseId resourcePath descriptionHTML shortDescriptionHTML(limit:80) isLocked isDisabled lockReason forkingAllowed webCommitSignoffRequired autoMergeAllowed allowUpdateBranch hasPullRequestsEnabled hasSponsorshipsEnabled __typename`, acct},
		// Aliases: the field decides, not the name it is answered under.
		{"alias hides a token", `description: tempCloneToken`, no},
		{"alias hides content", `name: object(expression:"HEAD:.env") { ... on Blob { description: text } }`, no},
		{"alias hides issues", `watchers: issues(first:5) { totalCount: nodes { title } }`, no},
		{"alias of metadata", `about: description pushed: pushedAt stars: stargazerCount open: issues(states:OPEN) { n: totalCount }`, acct},
		// Fragments.
		{"inline fragment", `... on Repository { description ... on Node { id } ... on RepositoryInfo { pushedAt licenseInfo { key } } ... on Starrable { stargazerCount } }`, acct},
		{"inline fragment content", `... on Repository { description ... on RepositoryInfo { name } ... { object(expression:"HEAD") { id } } }`, no},
		{"inline fragment stargazers", `... on Starrable { stargazers(first:5) { nodes { login } } }`, no},
		{"inline fragment projects", `... on ProjectV2Recent { recentProjects(first:5) { nodes { title } } }`, no},
		{"inline fragment in a count", `issues { ... on IssueConnection { totalCount nodes { title } } }`, no},
		{"directives", `description @include(if: true) pushedAt @skip(if: false)`, acct},
	}
	for _, c := range cases {
		check(t, c.name, list(c.nodes), c.w)
		if c.w.status != 0 {
			// Refused by the list, not by something else on the way.
			r := list(c.nodes)
			r.Header, r.Complete = http.Header{}, true
			if _, err := Classify(context.Background(), r, newRes()); err == nil || !strings.Contains(err.Error(), "is not repository metadata") {
				t.Errorf("%s: refused for another reason: %v", c.name, err)
			}
		}
		// The same through edges, and in another user's and an organisation's list.
		check(t, c.name+" (edges)", gql(`{ viewer { repositories(first: 5) { edges { cursor node { `+c.nodes+` } } } } }`, nil, ""), c.w)
		check(t, c.name+" (user)", gql(`{ user(login:"alice") { repositories(first: 5) { nodes { `+c.nodes+` } } } }`, nil, ""), c.w)
		check(t, c.name+" (organisation)", gql(`{ organization(login:"acme") { repositories(first: 5) { totalCount totalDiskUsage pageInfo { hasNextPage } nodes { `+c.nodes+` } } } }`, nil, ""), c.w)
	}

	docs := []struct {
		name, query string
		w           want
	}{
		// Named fragments.
		{"named fragment", `{ viewer { repositories(first:5) { ...L } } } fragment L on RepositoryConnection { totalCount nodes { ...R } } fragment R on Repository { nameWithOwner description ...M } fragment M on Repository { pushedAt languages(first:3) { nodes { ...G } } } fragment G on Language { name }`, acct},
		{"named fragment content", `{ viewer { repositories(first:5) { nodes { ...R } } } } fragment R on Repository { nameWithOwner ...M } fragment M on Repository { pushedAt object(expression:"HEAD") { id } }`, no},
		{"named fragment on the connection", `{ viewer { repositories(first:5) { ...L } } } fragment L on RepositoryConnection { edges { node { issues(first:1) { nodes { body } } } } }`, no},
		{"named fragment on an interface", `{ viewer { repositories(first:5) { nodes { ...S } } } } fragment S on Starrable { stargazerCount stargazers(first:1) { totalCount } }`, no},
		// One fragment, used in the list (metadata) and on a granted repository (anything).
		{"fragment in two places", `{ repository(owner:"acme", name:"web") { ...R } viewer { repositories(first:5) { nodes { ...R } } } } fragment R on Repository { name pushedAt issues(states:OPEN) { totalCount } }`, want{repos: web, caps: []string{"account"}}},
		{"fragment in two places, content", `{ repository(owner:"acme", name:"web") { ...R } viewer { repositories(first:5) { nodes { ...R } } } } fragment R on Repository { name issues(first:1) { nodes { body } } }`, no},
		{"fragment in two places, content first in the list", `{ viewer { repositories(first:5) { nodes { ...R } } } repository(owner:"acme", name:"web") { ...R } } fragment R on Repository { name issues(first:1) { nodes { body } } }`, no},
		// Every way to an owner's list.
		{"repository owner", `{ repositoryOwner(login:"acme") { repositories(first:5) { nodes { description pushedAt } } } }`, acct},
		{"owner as a type", `{ repositoryOwner(login:"acme") { ... on Organization { repositories(first:5) { nodes { description } } } ... on User { repositories(first:5) { nodes { pushedAt } } } } }`, acct},
		{"node user", `{ node(id:"U_alice") { ... on User { repositories(first:5) { nodes { description pushedAt } } } } }`, acct},
		{"node organisation", `{ node(id:"O_acme") { ... on Organization { repositories(first:5) { nodes { description } } } } }`, acct},
		{"owner of a granted repository", `{ repository(owner:"acme", name:"web") { owner { repositories(first:5) { nodes { description pushedAt } } } } }`, want{repos: web, caps: []string{"account"}}},
		{"owner of a granted repository, content", `{ repository(owner:"acme", name:"web") { owner { repositories(first:5) { nodes { object(expression:"HEAD") { id } } } } } }`, no},
		{"list arguments", `{ viewer { repositories(first:100, affiliations:[OWNER, COLLABORATOR, ORGANIZATION_MEMBER], ownerAffiliations:[OWNER], visibility:PRIVATE, isArchived:false, isLocked:false, hasIssuesEnabled:true, orderBy:{field:NAME, direction:ASC}) { nodes { nameWithOwner pushedAt } } } }`, acct},

		// The same fields outside an owner's `repositories` list: identities only, as before.
		{"one repository by name", `{ viewer { repository(name:"secret") { nameWithOwner pushedAt } } }`, no},
		{"one repository by name, identity", `{ viewer { repository(name:"secret") { nameWithOwner description } } }`, acct},
		{"organisation repository by name", `{ organization(login:"acme") { repository(name:"secret") { languages(first:3) { nodes { name } } } } }`, no},
		{"starred", `{ viewer { starredRepositories(first:5) { nodes { pushedAt } } } }`, no},
		{"watching", `{ viewer { watching(first:5) { nodes { pushedAt } } } }`, no},
		{"contributed to", `{ viewer { repositoriesContributedTo(first:5) { nodes { pushedAt } } } }`, no},
		{"top repositories", `{ viewer { topRepositories(first:5, orderBy:{field:PUSHED_AT, direction:DESC}) { nodes { pushedAt } } } }`, no},
		{"pinned", `{ viewer { pinnedItems(first:5) { nodes { ... on Repository { pushedAt } } } } }`, no},
		{"team repositories", `{ organization(login:"acme") { teams(first:5) { nodes { repositories(first:5) { nodes { pushedAt } } } } } }`, no},
		{"topic repositories", `{ topic(name:"go") { repositories(first:5) { nodes { pushedAt } } } }`, no},
		{"forks of a granted repository", `{ repository(owner:"acme", name:"web") { forks(first:5) { nodes { pushedAt } } } }`, no},
		{"parent of a granted repository", `{ repository(owner:"acme", name:"web") { parent { pushedAt } } }`, no},
		{"head repository", `{ repository(owner:"acme", name:"web") { pullRequest(number:1) { headRepository { languages(first:3) { nodes { name } } } } } }`, no},
		{"search results", `{ search(query:"user:acme", type:REPOSITORY, first:5) { nodes { ... on Repository { nameWithOwner pushedAt } } } }`, no},
		{"an owner in search results", `{ search(query:"bug", type:USER, first:5) { nodes { ... on User { repositories(first:5) { nodes { pushedAt } } } } } }`, no},
		{"an owner in search results, names", `{ search(query:"bug", type:USER, first:5) { nodes { ... on User { repositories(first:5) { nodes { nameWithOwner } } } } } }`, acct},

		// Other lists of an owner stay as they were.
		{"viewer issues", `{ viewer { issues(first:5) { nodes { number title url body } } } }`, no},
		{"viewer pull requests", `{ viewer { pullRequests(first:5) { nodes { title bodyText } } } }`, no},
		{"gh project list", `query ViewerProjects($first:Int!){viewer{projectsV2(first: $first){totalCount,nodes{number,url,shortDescription,public,closed,title,id,readme,items(first: 5){nodes{content{__typename,... on Issue{body,title}}}}}},login}}`, no},
		{"gh project view", `query ViewerProject($number:Int!){viewer{projectV2(number: $number){number,url,shortDescription,public,closed,title,id,readme}}}`, no},
	}
	for _, c := range docs {
		vars := map[string]any{}
		if strings.Contains(c.query, "$first") {
			vars["first"] = 30
		}
		if strings.Contains(c.query, "$number") {
			vars["number"] = 1
		}
		check(t, c.name, gql(c.query, vars, ""), c.w)
	}
}

// The list names fields of the embedded schema, a leaf is a scalar or an enum there, and it
// holds everything a foreign repository could already select (nothing that classified before
// is refused now).
func TestRepoListMetaInSchema(t *testing.T) {
	sch, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"User", "Organization", "RepositoryOwner"} {
		if f := sch.Types[owner].Fields.ForName("repositories"); f == nil || f.Type.Name() != "RepositoryConnection" {
			t.Errorf("%s.repositories is not a RepositoryConnection", owner)
		}
	}
	// No other owner type has such a list (the hook would take it for the same thing).
	tb := tablesFor(sch)
	for name, d := range sch.Types {
		if f := d.Fields.ForName("repositories"); f != nil && tb.owner(name) && f.Type.Name() == "RepositoryConnection" && !slices.Contains([]string{"User", "Organization", "RepositoryOwner"}, name) {
			t.Errorf("%s.repositories is a repository list this change did not look at", name)
		}
	}
	var visit func(path, typ string, spec *metaSpec)
	visit = func(path, typ string, spec *metaSpec) {
		d := sch.Types[typ]
		if d == nil {
			t.Errorf("%s: no type %s", path, typ)
			return
		}
		for name, sub := range spec.fields {
			f := d.Fields.ForName(name)
			if f == nil {
				t.Errorf("%s.%s is not in the embedded schema", path, name)
				continue
			}
			for _, a := range sub.args {
				if f.Arguments.ForName(a) == nil {
					t.Errorf("%s.%s has no argument %s", path, name, a)
				}
			}
			ft := sch.Types[f.Type.Name()]
			switch {
			case sub.identity == "owner":
				if !tb.owner(ft.Name) {
					t.Errorf("%s.%s is not an owner", path, name)
				}
			case sub.identity != "":
				if ft.Name != sub.identity {
					t.Errorf("%s.%s is a %s, not a %s", path, name, ft.Name, sub.identity)
				}
			case sub.fields == nil:
				if ft.Kind != ast.Scalar && ft.Kind != ast.Enum {
					t.Errorf("%s.%s is a leaf of the list but a %s in the schema", path, name, ft.Kind)
				}
			default:
				visit(path+"."+name, ft.Name, sub)
			}
		}
	}
	visit("RepositoryConnection", "RepositoryConnection", repoListSpec)
	repo := sch.Types["Repository"]
	for _, m := range []map[string]bool{identityScalars, repoIdentityScalars} {
		for name := range m {
			if name != "__typename" && repo.Fields.ForName(name) != nil && repoListMeta.fields[name] == nil {
				t.Errorf("Repository.%s is an identity field but not in the list", name)
			}
		}
	}
	for _, name := range []string{"owner", "defaultBranchRef", "parent", "templateRepository"} {
		if s := repoListMeta.fields[name]; s == nil || s.identity == "" {
			t.Errorf("Repository.%s must follow the identity rule", name)
		}
	}
	// Never on the list, whatever else changes.
	for _, name := range []string{"tempCloneToken", "object", "ref", "refs", "issue", "pullRequest", "collaborators", "deployKeys",
		"vulnerabilityAlerts", "releases", "discussions", "projectsV2", "projects", "milestones", "labels", "mentionableUsers",
		"assignableUsers", "viewerPossibleCommitEmails", "viewerDefaultCommitEmail", "forks", "stargazers", "packages", "submodules"} {
		if repo.Fields.ForName(name) == nil {
			t.Errorf("Repository.%s is not in the embedded schema", name)
		}
		if repoListMeta.fields[name] != nil {
			t.Errorf("Repository.%s must not be in the list", name)
		}
	}
}

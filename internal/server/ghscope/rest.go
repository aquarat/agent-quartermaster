package ghscope

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// api classifies a call to api.github.com.
func (c *call) api() (Need, error) {
	l := c.low
	if len(l) == 0 {
		if c.read() {
			return c.free("/"), nil
		}
		return Need{}, refused("nothing to write at the API root")
	}
	switch l[0] {
	case "graphql":
		if len(l) == 1 && c.r.Method == http.MethodPost {
			return c.graphql()
		}
		return Need{}, refused("GraphQL is POST /graphql")
	case "repos":
		if len(l) < 3 {
			return Need{}, refused("name a repository: /repos/{owner}/{repo}")
		}
		name, err := repoName(c.segs[1], c.segs[2])
		if err != nil {
			return Need{}, err
		}
		return c.repo(name, 3, "/repos/{o}/{r}")
	case "repositories":
		if len(l) == 1 {
			return c.account("/repositories"), nil
		}
		name, err := c.repoByID(l[1])
		if err != nil {
			return Need{}, err
		}
		return c.repo(name, 2, "/repositories/{id}")
	case "user":
		return c.user()
	case "users":
		return c.users()
	case "orgs":
		return c.orgs()
	case "gists":
		return c.need(routeOf("/gists", c.low[1:]), nil, ghaccess.CapGists), nil
	case "search":
		return c.search()
	case "networks":
		if len(l) >= 4 && l[3] == "events" && c.read() {
			name, err := repoName(c.segs[1], c.segs[2])
			if err != nil {
				return Need{}, err
			}
			return c.need("/networks/{o}/{r}/events", []string{name}), nil
		}
		return Need{}, refused("unknown /networks route")
	case "rate_limit", "meta", "octocat", "zen", "emojis", "versions", "licenses", "gitignore", "codes_of_conduct":
		if c.read() {
			return c.free("/" + l[0]), nil
		}
		return Need{}, refused("read-only route")
	case "notifications", "issues", "feeds", "events", "organizations", "marketplace_listing", "markdown", "projects":
		return c.account("/" + l[0]), nil
	case "teams":
		return Need{}, refused("/teams/{id} cannot be attributed to an organisation: use /orgs/{org}/teams/{slug}")
	}
	return Need{}, refused("this API route cannot be attributed to a grant")
}

// repoByID maps a numeric repository ID (a decimal string) to its name.
func (c *call) repoByID(s string) (string, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != s {
		return "", badPath("not a repository ID")
	}
	name, err := c.res.RepoByID(c.ctx, id)
	if err != nil {
		return "", refused("repository " + s + " could not be resolved")
	}
	name = ghaccess.Normalise(name)
	if !ghaccess.ValidName(name) {
		return "", refused("repository " + s + " could not be resolved")
	}
	return name, nil
}

// free is a call any grant allows.
func (c *call) free(route string) Need {
	return Need{Level: ghaccess.LevelRead, Route: c.r.Method + " " + c.r.Host + route}
}

// account is an account-wide call: CapAccount at the call's level.
func (c *call) account(route string) Need { return c.need(route, nil, ghaccess.CapAccount) }

// routeOf is a path template: the base, the first segment of rest and "/…" for the rest.
func routeOf(base string, rest []string) string {
	switch len(rest) {
	case 0:
		return base
	case 1:
		return base + "/" + rest[0]
	}
	return base + "/" + rest[0] + "/…"
}

var adminRoutes = map[string]bool{"hooks": true, "keys": true, "collaborators": true, "invitations": true, "autolinks": true,
	"topics": true, "properties": true, "interaction-limits": true, "vulnerability-alerts": true, "automated-security-fixes": true,
	"private-vulnerability-reporting": true, "rulesets": true, "environments": true, "pages": true, "lfs": true,
	"immutable-releases": true, "code-security-configuration": true, "teams": true}

var adminActions = map[string]bool{"runners": true, "permissions": true, "oidc": true, "runner-groups": true, "hosted-runners": true}

var secretActions = map[string]bool{"secrets": true, "variables": true, "organization-secrets": true, "organization-variables": true}

// repo classifies a call under /repos/{o}/{r} (or /repositories/{id}); rest starts at segs[at].
func (c *call) repo(name string, at int, base string) (Need, error) {
	rest, raw := c.low[at:], c.segs[at:]
	repos := []string{name}
	route := routeOf(base, rest)
	m := c.r.Method
	r0, r1 := "", ""
	if len(rest) > 0 {
		r0 = rest[0]
	}
	if len(rest) > 1 {
		r1 = rest[1]
	}
	switch {
	case len(rest) == 0:
		switch m {
		case http.MethodGet, http.MethodHead:
			return c.need(route, repos), nil
		case http.MethodPatch:
			// Settings and visibility; a new name moves the repository (CapDelete).
			body, err := c.strictObject(true)
			if err != nil {
				return Need{}, err
			}
			n := c.need(route, repos, ghaccess.CapAdmin)
			newName, ok := str(body, "name")
			if !ok {
				return Need{}, badReq("name must be a string")
			}
			if newName != "" && !strings.EqualFold(name[strings.IndexByte(name, '/')+1:], newName) {
				n.Caps = append(n.Caps, ghaccess.CapDelete)
			}
			return withBody(n, body)
		case http.MethodDelete:
			return c.need(route, repos, ghaccess.CapDelete), nil
		}
		return c.need(route, repos), nil
	case r0 == "transfer":
		return c.need(route, repos, ghaccess.CapDelete), nil
	case r0 == "generate" && len(rest) == 1 && m == http.MethodPost:
		body, err := c.strictObject(false)
		if err != nil {
			return Need{}, err
		}
		owner, ok1 := str(body, "owner")
		newName, ok2 := str(body, "name")
		if !ok1 || !ok2 {
			return Need{}, badReq("owner and name must be strings")
		}
		if owner == "" {
			owner = c.login
		}
		target, err := repoName(owner, newName)
		if err != nil {
			return Need{}, badReq("the new repository's owner and name are needed")
		}
		return withBody(c.need(route, []string{name, target}, ghaccess.CapCreate), body)
	case r0 == "forks" && len(rest) == 1 && m == http.MethodPost:
		// The fork is a new repository: it must be granted too.
		body, err := c.strictObject(true)
		if err != nil {
			return Need{}, err
		}
		org, ok1 := str(body, "organization")
		fname, ok2 := str(body, "name")
		if !ok1 || !ok2 {
			return Need{}, badReq("organization and name must be strings")
		}
		owner := org
		if owner == "" {
			owner = c.login
		}
		if fname == "" {
			fname = name[strings.IndexByte(name, '/')+1:]
		}
		target, err := repoName(owner, fname)
		if err != nil || owner == "" {
			return Need{}, refused("the fork's owner and name cannot be determined")
		}
		n := Need{Repositories: []string{name, target}, Level: ghaccess.LevelRead, Caps: []string{ghaccess.CapForks}, Write: true, Route: m + " " + c.r.Host + route}
		return withBody(n, body)
	case r0 == "actions" && secretActions[r1],
		(r0 == "dependabot" || r0 == "codespaces") && r1 == "secrets",
		r0 == "environments" && len(rest) >= 3 && (rest[2] == "secrets" || rest[2] == "variables"):
		return c.need(route, repos, ghaccess.CapSecrets), nil
	case m == http.MethodPost && (r0 == "codespaces" && len(rest) == 1 || r0 == "pulls" && len(rest) == 3 && rest[2] == "codespaces"):
		// A new codespace receives the Codespaces secrets.
		return c.need(route, repos, ghaccess.CapSecrets), nil
	case r0 == "contents" && len(raw) >= 2 && (m == http.MethodPut || m == http.MethodDelete) && workflowPath(strings.Join(raw[1:], "/")):
		return c.need(route, repos, ghaccess.CapWorkflows), nil
	case r0 == "pulls" && m == http.MethodPost && (len(rest) == 3 && rest[2] == "reviews" || len(rest) == 5 && rest[2] == "reviews" && rest[4] == "events"):
		body, err := c.strictObject(true)
		if err != nil {
			return Need{}, err
		}
		ev, ok := str(body, "event")
		if !ok {
			return Need{}, badReq("event must be a string")
		}
		n := c.need(route, repos)
		if strings.EqualFold(strings.TrimSpace(ev), "APPROVE") {
			n.Caps = []string{ghaccess.CapApprove}
		}
		return withBody(n, body)
	case r0 == "issues" && len(rest) >= 3 && (rest[2] == "sub_issues" || rest[2] == "sub_issue") && !c.read():
		return Need{}, refused("sub-issue changes name an issue by its global ID, which aqmas cannot attribute to a repository; use the GraphQL addSubIssue/removeSubIssue mutations with node IDs")
	case c.read():
		return c.need(route, repos), nil
	case adminRoutes[r0], r0 == "actions" && adminActions[r1], r0 == "branches" && len(rest) >= 3 && rest[2] == "protection",
		r0 == "code-scanning" && r1 == "default-setup":
		return c.need(route, repos, ghaccess.CapAdmin), nil
	case r0 == "actions", r0 == "dispatches", r0 == "deployments",
		(r0 == "check-suites" || r0 == "check-runs") && len(rest) == 3 && rest[2] == "rerequest":
		return c.need(route, repos, ghaccess.CapActions), nil
	}
	return c.need(route, repos), nil
}

// workflowPath reports whether a repository path is a workflow file (or the directory).
func workflowPath(p string) bool {
	p = strings.ToLower(strings.Trim(p, "/"))
	return p == ".github/workflows" || strings.HasPrefix(p, ".github/workflows/")
}

var userCaps = map[string]bool{"keys": true, "gpg_keys": true, "ssh_signing_keys": true, "emails": true, "public_emails": true,
	"email": true, "blocks": true, "social_accounts": true, "interaction-limits": true, "migrations": true}

func (c *call) user() (Need, error) {
	l := c.low
	route := routeOf("/user", l[1:])
	if len(l) == 1 {
		if c.read() {
			return c.free("/user"), nil
		}
		return c.need(route, nil, ghaccess.CapUser), nil
	}
	switch {
	case l[1] == "codespaces":
		return c.userCodespaces(route)
	case userCaps[l[1]]:
		return c.need(route, nil, ghaccess.CapUser), nil
	case l[1] == "repos" && len(l) == 2 && c.r.Method == http.MethodPost:
		return c.createIn(c.login, route)
	case c.read():
		return c.account(route), nil
	case l[1] == "starred" || l[1] == "following" || l[1] == "subscriptions" || l[1] == "repository_invitations":
		return c.account(route), nil
	}
	return c.need(route, nil, ghaccess.CapUser), nil
}

// userCodespaces: the owner's codespaces are the user's; creating or starting one hands it the
// Codespaces secrets (CapSecrets), and a new one is for a repository the grant must cover.
func (c *call) userCodespaces(route string) (Need, error) {
	if c.read() {
		return c.need(route, nil, ghaccess.CapUser), nil
	}
	if len(c.low) != 2 || c.r.Method != http.MethodPost {
		return c.need(route, nil, ghaccess.CapUser, ghaccess.CapSecrets), nil
	}
	body, err := c.strictObject(false)
	if err != nil {
		return Need{}, err
	}
	id := body["repository_id"]
	if pr, ok := body["pull_request"].(map[string]any); ok && id == nil {
		id = pr["repository_id"]
	}
	num, ok := id.(json.Number)
	if !ok {
		return Need{}, refused("a new codespace must name its repository by repository_id")
	}
	name, err := c.repoByID(num.String())
	if err != nil {
		return Need{}, err
	}
	return withBody(c.need(route, []string{name}, ghaccess.CapUser, ghaccess.CapSecrets), body)
}

// createIn is a repository creation in owner's account: the name comes from the body.
func (c *call) createIn(owner, route string) (Need, error) {
	body, err := c.strictObject(false)
	if err != nil {
		return Need{}, err
	}
	n, ok := str(body, "name")
	if !ok {
		return Need{}, badReq("name must be a string")
	}
	if owner == "" {
		return Need{}, refused("the owner of the new repository is unknown")
	}
	name, err := repoName(owner, n)
	if err != nil {
		return Need{}, badReq("the new repository's name is needed")
	}
	return withBody(c.need(route, []string{name}, ghaccess.CapCreate), body)
}

func (c *call) users() (Need, error) {
	l := c.low
	if len(l) < 2 || !ghaccess.ValidOwner(strings.TrimSuffix(l[1], "[bot]")) {
		return Need{}, refused("name a user: /users/{login}")
	}
	if !c.read() {
		return Need{}, refused("read-only route")
	}
	if len(l) == 2 {
		return c.free("/users/{login}"), nil
	}
	return c.account(routeOf("/users/{login}", l[2:])), nil
}

func (c *call) orgs() (Need, error) {
	l := c.low
	if len(l) < 2 || !ghaccess.ValidOwner(l[1]) {
		return Need{}, refused("name an organisation: /orgs/{org}")
	}
	org := l[1]
	route := routeOf("/orgs/{org}", l[2:])
	if len(l) == 3 && l[2] == "repos" && c.r.Method == http.MethodPost {
		return c.createIn(org, route)
	}
	orgNeed := func() Need {
		n := c.need(route, nil, ghaccess.CapOrg)
		n.Owners = []string{org}
		return n
	}
	if !c.read() || len(l) > 2 && l[2] == "migrations" {
		return orgNeed(), nil
	}
	if len(l) == 2 {
		return c.free("/orgs/{org}"), nil
	}
	for _, s := range l[2:] {
		if strings.Contains(s, "secret") || strings.Contains(s, "variable") || s == "hooks" || s == "credential-authorizations" || s == "audit-log" || s == "personal-access-tokens" || s == "personal-access-token-requests" {
			return orgNeed(), nil
		}
	}
	return c.account(route), nil
}

// search: a search limited to granted repositories needs read on them; otherwise issue,
// repository, user and topic search need account, and code and commit search (content) are
// refused: account never reads repository content outside the grant.
func (c *call) search() (Need, error) {
	if !c.read() || len(c.low) != 2 {
		return Need{}, refused("search is GET /search/{kind}")
	}
	v, err := url.ParseQuery(c.r.RawQuery)
	if err != nil {
		return Need{}, badPath("invalid query")
	}
	kind := c.low[1]
	route := "/search/" + kind
	if kind == "labels" {
		name, err := c.repoByID(v.Get("repository_id"))
		if err != nil {
			return Need{}, err
		}
		return c.need(route, []string{name}), nil
	}
	repos, limited, err := searchRepos(v.Get("q"))
	if err != nil {
		return Need{}, err
	}
	if limited {
		return c.need(route, repos), nil
	}
	if kind == "code" || kind == "commits" {
		return Need{}, refused("code and commit search return repository content: limit it with repo: qualifiers naming granted repositories")
	}
	return c.account(route), nil
}

var searchQualifiers = map[string]bool{"repo": true, "org": true, "user": true, "owner": true, "is": true, "state": true,
	"label": true, "author": true, "assignee": true, "mentions": true, "commenter": true, "involves": true, "in": true,
	"language": true, "type": true, "created": true, "updated": true, "closed": true, "merged": true, "sort": true,
	"no": true, "base": true, "head": true, "milestone": true, "review": true, "reviewed-by": true,
	"review-requested": true, "user-review-requested": true, "team-review-requested": true, "draft": true,
	"status": true, "archived": true, "comments": true, "reactions": true, "interactions": true, "linked": true,
	"path": true, "filename": true, "extension": true, "size": true, "fork": true, "stars": true, "forks": true,
	"topic": true, "topics": true, "pushed": true, "license": true, "followers": true, "location": true, "repos": true,
	"fullname": true, "team": true, "app": true, "reason": true, "symbol": true, "content": true, "hash": true,
	"parent": true, "tree": true, "committer": true, "author-name": true, "author-email": true, "committer-name": true,
	"committer-email": true, "author-date": true, "committer-date": true, "merge": true, "visibility": true}

// searchRepos reads a search query: it refuses boolean operators, parentheses and unknown
// qualifiers, and returns the repo: qualifiers with limited true when they are what limits the
// search (at least one, none negated, no org:, user: or owner:).
func searchRepos(q string) (repos []string, limited bool, err error) {
	toks, ok := searchTokens(q)
	if !ok {
		return nil, false, badReq("search query: unbalanced quotes")
	}
	widened := false
	for _, t := range toks {
		if strings.HasPrefix(t, "\"") {
			continue // a quoted phrase is a term
		}
		switch t {
		case "AND", "OR", "NOT":
			return nil, false, refused("search query: boolean operators are not supported through aqmas")
		}
		if strings.ContainsAny(t, "()") {
			return nil, false, refused("search query: parentheses are not supported through aqmas")
		}
		neg := strings.HasPrefix(t, "-")
		k, v, isQual := strings.Cut(strings.TrimPrefix(t, "-"), ":")
		if !isQual {
			continue
		}
		k = strings.ToLower(k)
		if !searchQualifiers[k] {
			return nil, false, refused("search query: qualifier " + k + ": is not one aqmas knows")
		}
		switch k {
		case "repo":
			r := ghaccess.Normalise(strings.Trim(v, "\""))
			if neg || !ghaccess.ValidName(r) {
				widened = true
				continue
			}
			repos = append(repos, r)
		case "org", "user", "owner":
			widened = true
		}
	}
	if len(repos) == 0 || widened {
		return nil, false, nil
	}
	slices.Sort(repos)
	return slices.Compact(repos), true, nil
}

// searchTokens splits on spaces outside double quotes.
func searchTokens(q string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	in := false
	for _, r := range q {
		switch {
		case r == '"':
			in = !in
			cur.WriteRune(r)
		case (r == ' ' || r == '\t' || r == '\n') && !in:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out, !in
}

// uploads classifies uploads.github.com: release assets only.
func (c *call) uploads() (Need, error) {
	l := c.low
	if len(l) == 6 && l[0] == "repos" && l[3] == "releases" && l[5] == "assets" && c.r.Method == http.MethodPost {
		name, err := repoName(c.segs[1], c.segs[2])
		if err != nil {
			return Need{}, err
		}
		return c.need("/repos/{o}/{r}/releases/{id}/assets", []string{name}), nil
	}
	return Need{}, refused("uploads.github.com serves release asset uploads only")
}

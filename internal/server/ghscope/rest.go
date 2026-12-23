package ghscope

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
		if len(l) >= 2 && isNumeric(l[1]) {
			// GET /user/{account_id}: a user by ID, as /users/{login}.
			login, err := c.ownerByID(false, l[1])
			if err != nil {
				return Need{}, err
			}
			return c.users(login, 2)
		}
		return c.user()
	case "users":
		if len(l) < 2 {
			return Need{}, refused("name a user: /users/{login}")
		}
		return c.users(l[1], 2)
	case "orgs":
		if len(l) < 2 {
			return Need{}, refused("name an organisation: /orgs/{org}")
		}
		return c.orgs(l[1], 2)
	case "organizations":
		if len(l) == 1 {
			return c.account("/organizations"), nil
		}
		// /organizations/{id}/...: the organisation by ID, exactly as /orgs/{login}/...
		login, err := c.ownerByID(true, l[1])
		if err != nil {
			return Need{}, err
		}
		return c.orgs(login, 2)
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
	case "notifications", "issues", "feeds", "events", "marketplace_listing", "markdown", "projects":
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

func isNumeric(s string) bool {
	if s == "" || len(s) > 19 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ownerByID maps a numeric organisation (org) or user ID to its login.
func (c *call) ownerByID(org bool, s string) (string, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != s {
		return "", badPath("not an account ID")
	}
	login, err := c.res.OwnerByID(c.ctx, org, id)
	if err != nil {
		return "", refused("account " + s + " could not be resolved")
	}
	login = strings.ToLower(login)
	if !ghaccess.ValidOwner(strings.TrimSuffix(login, "[bot]")) {
		return "", refused("account " + s + " could not be resolved")
	}
	return login, nil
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

var adminReads = map[string]bool{"hooks": true, "keys": true, "collaborators": true, "invitations": true, "teams": true}

var adminReadActions = map[string]bool{"runners": true, "runner-groups": true, "hosted-runners": true}

// compareRepos reads a compare base...head (or base..head) of repository name: the
// repositories other than name it names. OWNER:BRANCH names a fork the proxy cannot attribute,
// unless OWNER is name's own owner.
func compareRepos(name, basehead string) ([]string, error) {
	sides := strings.SplitN(basehead, "...", 2)
	if len(sides) != 2 {
		sides = strings.SplitN(basehead, "..", 2)
	}
	if len(sides) != 2 {
		sides = []string{basehead} // a single ref: the same rules
	}
	owner := name[:strings.IndexByte(name, '/')]
	var out []string
	for _, s := range sides {
		p := strings.Split(s, ":")
		switch len(p) {
		case 1:
		case 2:
			if !strings.EqualFold(p[0], owner) {
				return nil, refused("compare with OWNER:BRANCH names a fork aqmas cannot attribute; use OWNER:REPO:BRANCH")
			}
		case 3:
			r, err := repoName(p[0], p[1])
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		default:
			return nil, badPath("invalid compare")
		}
	}
	return out, nil
}

// newPull: POST /repos/{o}/{r}/pulls. A head in another repository (head_repo, or a head
// OWNER:BRANCH of another owner, which names a fork aqmas cannot attribute) is touched too.
func (c *call) newPull(name, route string) (Need, error) {
	body, err := c.strictObject(false)
	if err != nil {
		return Need{}, err
	}
	head, ok1 := str(body, "head")
	base, ok2 := str(body, "base")
	headRepo, ok3 := str(body, "head_repo")
	if !ok1 || !ok2 || !ok3 {
		return Need{}, badReq("head, base and head_repo must be strings")
	}
	owner := name[:strings.IndexByte(name, '/')]
	repos := []string{name}
	if strings.Contains(base, ":") {
		return Need{}, badReq("base is a branch of this repository")
	}
	if o, _, ok := strings.Cut(head, ":"); ok && !strings.EqualFold(o, owner) {
		if headRepo == "" {
			return Need{}, refused("a head OWNER:BRANCH of another owner names a fork aqmas cannot attribute; give head_repo")
		}
	}
	if headRepo != "" {
		ho, hn, ok := strings.Cut(headRepo, "/")
		if !ok {
			ho, hn = owner, headRepo
			if o, _, has := strings.Cut(head, ":"); has {
				ho = o
			}
		}
		r, err := repoName(ho, hn)
		if err != nil {
			return Need{}, badReq("head_repo is not a repository name")
		}
		// A head OWNER:BRANCH must be in head_repo: another owner would name another fork.
		if o, _, has := strings.Cut(head, ":"); has && !strings.EqualFold(o, r[:strings.IndexByte(r, '/')]) {
			return Need{}, refused("head OWNER:BRANCH and head_repo name different owners")
		}
		repos = append(repos, r)
	}
	return withBody(c.need(route, repos), body)
}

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
	case r0 == "merge-upstream":
		return Need{}, refused("merge-upstream reads the fork's parent, which aqmas cannot attribute; fetch the parent and push instead")
	case r0 == "compare" && len(raw) >= 2:
		// base...head, each side a branch of this repository, OWNER:BRANCH (a fork of OWNER)
		// or OWNER:REPO:BRANCH: the other repository is touched too.
		others, err := compareRepos(name, strings.Join(raw[1:], "/"))
		if err != nil {
			return Need{}, err
		}
		return c.need(route, append(repos, others...)), nil
	case r0 == "pulls" && len(rest) == 1 && m == http.MethodPost:
		return c.newPull(name, route)
	case adminReads[r0], r0 == "actions" && adminReadActions[r1]:
		// Webhooks (with their deliveries), deploy keys, collaborators, invitations, teams and
		// runners: administration even to read.
		return c.need(route, repos, ghaccess.CapAdmin), nil
	case c.read():
		return c.need(route, repos), nil
	case adminRoutes[r0], r0 == "actions" && adminActions[r1], r0 == "branches" && len(rest) >= 3 && slices.Contains(rest[2:], "protection"),
		r0 == "code-scanning" && r1 == "default-setup":
		// A branch's name may hold "/" (branches/release/1.0/protection, or release%2F1.0), so
		// "protection" anywhere after the first segment of the name is taken for the route word.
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
	"email": true, "blocks": true, "social_accounts": true, "interaction-limits": true}

// keyRoutes add keys to the account that outlive any grant.
var keyRoutes = map[string]bool{"keys": true, "gpg_keys": true, "ssh_signing_keys": true}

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
	case keyRoutes[l[1]] && !c.read(), l[1] == "migrations",
		l[1] == "installations" && len(l) >= 4 && l[3] == "repositories" && !c.read():
		// Keys outlive the grant (an SSH key is git access to everything the owner reaches);
		// migrations export repositories; adding a repository to an installation hands an
		// app access to it.
		return c.need(route, nil, ghaccess.CapUserKeys), nil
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
	if len(c.low) >= 3 && c.low[2] == "secrets" {
		// The owner's Codespaces secrets, like a repository's.
		return c.need(route, nil, ghaccess.CapUser, ghaccess.CapSecrets), nil
	}
	if len(c.low) >= 4 && (c.low[3] == "exports" || c.low[3] == "publish") {
		// Exporting a codespace's changes, or publishing it as a repository.
		return c.need(route, nil, ghaccess.CapUser, ghaccess.CapUserKeys), nil
	}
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
	if pr, ok := body["pull_request"].(map[string]any); ok {
		if id != nil {
			return Need{}, badReq("name the codespace's repository once: repository_id or pull_request.repository_id")
		}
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

// users classifies /users/{login}/... (rest starts at c.low[at]); /user/{id} comes here too.
func (c *call) users(login string, at int) (Need, error) {
	rest := c.low[at:]
	if !ghaccess.ValidOwner(strings.TrimSuffix(login, "[bot]")) {
		return Need{}, refused("name a user: /users/{login}")
	}
	if !c.read() {
		return Need{}, refused("read-only route")
	}
	if len(rest) == 0 {
		return c.free("/users/{login}"), nil
	}
	return c.account(routeOf("/users/{login}", rest)), nil
}

// orgs classifies /orgs/{org}/... (rest starts at c.low[at]); /organizations/{id}/... comes here
// too, with the same rules.
func (c *call) orgs(org string, at int) (Need, error) {
	rest := c.low[at:]
	if !ghaccess.ValidOwner(org) {
		return Need{}, refused("name an organisation: /orgs/{org}")
	}
	route := routeOf("/orgs/{org}", rest)
	if len(rest) == 1 && rest[0] == "repos" && c.r.Method == http.MethodPost {
		return c.createIn(org, route)
	}
	orgNeed := func() Need {
		n := c.need(route, nil, ghaccess.CapOrg)
		n.Owners = []string{org}
		return n
	}
	if !c.read() || len(rest) > 0 && rest[0] == "migrations" {
		return orgNeed(), nil
	}
	if len(rest) == 0 {
		return c.free("/orgs/{org}"), nil
	}
	for _, s := range rest {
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
	for k := range v {
		if !searchParams[k] && !(kind == "labels" && k == "repository_id") {
			return Need{}, badReq("search parameter " + k + " is not supported through aqmas (q, sort, order, per_page, page)")
		}
	}
	repos, limited, canon, err := searchRepos(v.Get("q"))
	if err != nil {
		return Need{}, err
	}
	// GitHub gets the query as aqmas read it: q rebuilt from its tokens, the parameters
	// re-encoded.
	if v.Has("q") {
		v.Set("q", canon)
	}
	query := v.Encode()
	withQuery := func(n Need) (Need, error) { n.Query = &query; return n, nil }
	if kind == "labels" {
		name, err := c.repoByID(v.Get("repository_id"))
		if err != nil {
			return Need{}, err
		}
		return withQuery(c.need(route, []string{name}))
	}
	if limited && kind != "users" && kind != "topics" { // repo: does not limit those
		return withQuery(c.need(route, repos))
	}
	if kind == "code" || kind == "commits" {
		return Need{}, refused("code and commit search return repository content: limit it with repo: qualifiers naming granted repositories")
	}
	return withQuery(c.account(route))
}

var searchParams = map[string]bool{"q": true, "sort": true, "order": true, "per_page": true, "page": true}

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

// searchRepos reads a search query strictly and returns it rebuilt (canon: its tokens joined by
// single spaces, which is how GitHub gets it), and the repo: qualifiers with limited true when
// they are what limits the search (at least one, none negated, no org:, user: or owner:).
//
// A token is a term, a quoted phrase ("..."), or QUALIFIER:VALUE with an exact lower-case
// qualifier from searchQualifiers and a bare or quoted value, each optionally negated with "-".
// A quote anywhere else, a backslash, control or unusual space characters, boolean operators,
// parentheses and unknown qualifiers are refused.
func searchRepos(q string) (repos []string, limited bool, canon string, err error) {
	toks, err := searchTokens(q)
	if err != nil {
		return nil, false, "", err
	}
	widened := false
	for _, t := range toks {
		neg := strings.HasPrefix(t, "-")
		body := strings.TrimPrefix(t, "-")
		switch strings.ToLower(body) {
		case "and", "or", "not":
			// Operators in any case (the search may read them so); as words, quote them.
			return nil, false, "", refused("search query: and, or and not are not supported through aqmas as bare words; quote them to search for the word")
		}
		if strings.HasPrefix(body, "\"") {
			if !quotedPhrase(body) {
				return nil, false, "", badReq("search query: a quoted phrase is one \"...\" token")
			}
			continue
		}
		if strings.ContainsAny(body, "()") {
			return nil, false, "", refused("search query: parentheses are not supported through aqmas")
		}
		k, v, isQual := strings.Cut(body, ":")
		if !isQual {
			if strings.Contains(body, "\"") {
				return nil, false, "", badReq("search query: a quote may only open a whole \"...\" phrase")
			}
			continue
		}
		if !searchQualifiers[k] {
			return nil, false, "", refused("search query: qualifier " + k + ": is not one aqmas knows (qualifiers are lower case)")
		}
		if strings.Contains(v, "\"") && !quotedPhrase(v) {
			return nil, false, "", badReq("search query: a quoted value is one \"...\" phrase")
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
	canon = strings.Join(toks, " ")
	if len(repos) == 0 || widened {
		return nil, false, canon, nil
	}
	slices.Sort(repos)
	return slices.Compact(repos), true, canon, nil
}

// quotedPhrase: exactly "..." with no quote or backslash inside.
func quotedPhrase(s string) bool {
	return len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && !strings.ContainsAny(s[1:len(s)-1], "\"\\")
}

// searchTokens splits on spaces outside double quotes. Only the ASCII space and tab separate
// tokens; any other control or space character is refused.
func searchTokens(q string) ([]string, error) {
	var out []string
	var cur strings.Builder
	in := false
	for _, r := range q {
		switch {
		case r == '\\':
			return nil, badReq("search query: backslashes are not supported through aqmas")
		case r == '"':
			in = !in
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !in:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		case r < 0x20 || r == 0x7f || r != ' ' && unicode.IsSpace(r) || unicode.Is(unicode.Cf, r):
			return nil, badReq("search query: control and unusual space characters are not supported")
		default:
			cur.WriteRune(r)
		}
	}
	if in {
		return nil, badReq("search query: unbalanced quotes")
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out, nil
}

// uploads classifies uploads.github.com: release assets, and the files attached to issues,
// pull requests and their comments (`gh ... --attach`).
func (c *call) uploads() (Need, error) {
	l := c.low
	if len(l) == 6 && l[0] == "repos" && l[3] == "releases" && l[5] == "assets" && c.r.Method == http.MethodPost {
		name, err := repoName(c.segs[1], c.segs[2])
		if err != nil {
			return Need{}, err
		}
		return c.need("/repos/{o}/{r}/releases/{id}/assets", []string{name}), nil
	}
	// The path exactly as written: the proxy picks the body limit by it.
	if c.r.Path == AttachmentPath && c.r.Method == http.MethodPost {
		return c.attachment()
	}
	return Need{}, refused("uploads.github.com serves release asset uploads (POST /repos/{owner}/{repo}/releases/{id}/assets) and attachments (POST /user-attachments/assets) only")
}

// AttachmentPath is the upload of a file to attach to an issue, a pull request or a comment.
const AttachmentPath = "/user-attachments/assets"

// attachmentParams are the query parameters of an attachment upload, all required: nothing in
// the path names the repository, so the call is attributed by repository_id.
var attachmentParams = []string{"content_type", "name", "repository_id"}

// attachment: POST /user-attachments/assets?name=&content_type=&repository_id=, the body the
// file's bytes. It writes to the repository repository_id names. GitHub gets the query rebuilt
// from the three parameters as read here.
func (c *call) attachment() (Need, error) {
	v, err := url.ParseQuery(c.r.RawQuery)
	if err != nil {
		return Need{}, badPath("invalid query")
	}
	for k := range v {
		if !slices.Contains(attachmentParams, k) {
			return Need{}, badReq("attachment parameter " + strconv.Quote(k) + " is not supported through aqmas (name, content_type, repository_id)")
		}
	}
	// Without a repository the upload cannot be attributed to a grant: refused, not malformed.
	id := v.Get("repository_id")
	if n, err := strconv.ParseInt(id, 10, 64); !isNumeric(id) || id[0] == '0' || err != nil || n <= 0 {
		return Need{}, refused("an attachment upload is attributed by repository_id, the repository's numeric ID: it is missing or not one")
	}
	// The body is the file and nothing else: a form or JSON body could name a repository too,
	// and GitHub might read it. gh sends application/octet-stream, uncompressed.
	if mt, _, _ := strings.Cut(c.r.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(mt), "application/octet-stream") || len(c.r.Header.Values("Content-Type")) != 1 {
		return Need{}, badReq("an attachment's body is the file's bytes: send it as Content-Type: application/octet-stream")
	}
	if ce := strings.TrimSpace(c.r.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return Need{}, badReq("an attachment's body is the file's bytes: send it without a Content-Encoding")
	}
	if !attachmentName(v.Get("name")) {
		return Need{}, badReq("name is the attached file's base name")
	}
	if !mediaType(v.Get("content_type")) {
		return Need{}, badReq("content_type is a media type such as image/png")
	}
	name, err := c.repoByID(id)
	if err != nil {
		return Need{}, err
	}
	query := v.Encode()
	n := c.need(AttachmentPath, []string{name})
	n.Query = &query
	return n, nil
}

// attachmentName: a file's base name of at most 255 bytes: no path separator, no control
// character, not a dot segment.
func attachmentName(s string) bool {
	if s == "" || len(s) > 255 || s == "." || s == ".." || !utf8.ValidString(s) || strings.ContainsAny(s, `/\`) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// mediaType: type/subtype in RFC 6838's restricted names, without parameters.
func mediaType(s string) bool {
	t, sub, ok := strings.Cut(s, "/")
	return ok && len(s) <= 127 && restrictedName(t) && restrictedName(sub)
}

func restrictedName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && strings.IndexByte("!#$&-^_.+", c) >= 0:
		default:
			return false
		}
	}
	return true
}

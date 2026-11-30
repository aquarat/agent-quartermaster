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
		id, err := strconv.ParseInt(l[1], 10, 64)
		if err != nil || id <= 0 {
			return Need{}, badPath("not a repository ID")
		}
		name, err := c.res.RepoByID(c.ctx, id)
		if err != nil {
			return Need{}, refused("repository " + l[1] + " could not be resolved")
		}
		name = ghaccess.Normalise(name)
		if !ghaccess.ValidName(name) {
			return Need{}, refused("repository " + l[1] + " could not be resolved")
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
	r0 := ""
	if len(rest) > 0 {
		r0 = rest[0]
	}
	r1 := ""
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
			n := c.need(route, repos, ghaccess.CapAdmin)
			var body map[string]any
			if !c.r.Complete || json.Unmarshal(c.r.Body, &body) != nil {
				n.Caps = append(n.Caps, ghaccess.CapDelete) // cannot tell: assume a rename
			} else if v, ok := body["name"].(string); ok && !strings.EqualFold(name[strings.IndexByte(name, '/')+1:], v) {
				n.Caps = append(n.Caps, ghaccess.CapDelete)
			}
			return n, nil
		case http.MethodDelete:
			return c.need(route, repos, ghaccess.CapDelete), nil
		}
		return c.need(route, repos), nil
	case r0 == "transfer":
		return c.need(route, repos, ghaccess.CapDelete), nil
	case r0 == "generate" && len(rest) == 1 && m == http.MethodPost:
		var body struct {
			Owner string `json:"owner"`
			Name  string `json:"name"`
		}
		if err := c.jsonBody(&body); err != nil {
			return Need{}, err
		}
		owner := body.Owner
		if owner == "" {
			owner = c.login
		}
		target, err := repoName(owner, body.Name)
		if err != nil {
			return Need{}, badReq("the new repository's owner and name are needed")
		}
		return c.need(route, []string{name, target}, ghaccess.CapCreate), nil
	case r0 == "forks" && len(rest) == 1 && m == http.MethodPost:
		return Need{Repositories: repos, Level: ghaccess.LevelRead, Caps: []string{ghaccess.CapForks}, Write: true, Route: m + " " + c.r.Host + route}, nil
	case r0 == "actions" && secretActions[r1],
		(r0 == "dependabot" || r0 == "codespaces") && r1 == "secrets",
		r0 == "environments" && len(rest) >= 3 && (rest[2] == "secrets" || rest[2] == "variables"):
		return c.need(route, repos, ghaccess.CapSecrets), nil
	case r0 == "contents" && len(raw) >= 2 && (m == http.MethodPut || m == http.MethodDelete) && workflowPath(strings.Join(raw[1:], "/")):
		return c.need(route, repos, ghaccess.CapWorkflows), nil
	case r0 == "pulls" && m == http.MethodPost && (len(rest) == 3 && rest[2] == "reviews" || len(rest) == 5 && rest[2] == "reviews" && rest[4] == "events"):
		var body struct {
			Event string `json:"event"`
		}
		if err := c.jsonBody(&body); err != nil {
			return Need{}, err
		}
		if strings.EqualFold(body.Event, "APPROVE") {
			return c.need(route, repos, ghaccess.CapApprove), nil
		}
		return c.need(route, repos), nil
	case c.read():
		return c.need(route, repos), nil
	case adminRoutes[r0], r0 == "actions" && adminActions[r1], r0 == "branches" && len(rest) >= 3 && rest[2] == "protection",
		r0 == "code-scanning" && r1 == "default-setup":
		return c.need(route, repos, ghaccess.CapAdmin), nil
	case r0 == "actions", r0 == "dispatches", r0 == "deployments":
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
	"email": true, "blocks": true, "social_accounts": true, "interaction-limits": true, "codespaces": true, "migrations": true}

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

// createIn is a repository creation in owner's account: the name comes from the body.
func (c *call) createIn(owner, route string) (Need, error) {
	var body struct {
		Name string `json:"name"`
	}
	if err := c.jsonBody(&body); err != nil {
		return Need{}, err
	}
	if owner == "" {
		return Need{}, refused("the owner of the new repository is unknown")
	}
	name, err := repoName(owner, body.Name)
	if err != nil {
		return Need{}, badReq("the new repository's name is needed")
	}
	return c.need(route, []string{name}, ghaccess.CapCreate), nil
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
	if c.read() {
		if len(l) == 2 {
			return c.free("/orgs/{org}"), nil
		}
		for _, s := range l[2:] {
			if strings.Contains(s, "secret") || strings.Contains(s, "variable") || s == "hooks" || s == "credential-authorizations" || s == "audit-log" || s == "personal-access-tokens" || s == "personal-access-token-requests" {
				n := c.need(route, nil, ghaccess.CapOrg)
				n.Owners = []string{org}
				return n, nil
			}
		}
		return c.account(route), nil
	}
	n := c.need(route, nil, ghaccess.CapOrg)
	n.Owners = []string{org}
	return n, nil
}

// search allows a search limited to granted repositories at read, anything else with account.
func (c *call) search() (Need, error) {
	if !c.read() || len(c.low) != 2 {
		return Need{}, refused("search is GET /search/{kind}")
	}
	v, err := url.ParseQuery(c.r.RawQuery)
	if err != nil {
		return Need{}, badPath("invalid query")
	}
	route := "/search/" + c.low[1]
	if c.low[1] == "labels" {
		if id, err := strconv.ParseInt(v.Get("repository_id"), 10, 64); err == nil && id > 0 {
			if name, err := c.res.RepoByID(c.ctx, id); err == nil && ghaccess.ValidName(ghaccess.Normalise(name)) {
				return c.need(route, []string{ghaccess.Normalise(name)}), nil
			}
		}
		return c.account(route), nil
	}
	if repos, ok := searchRepos(v.Get("q")); ok {
		return c.need(route, repos), nil
	}
	return c.account(route), nil
}

// searchRepos returns the repo: qualifiers of a search query when they are what limits it: at
// least one, every one a repository name, nothing that widens it (a negated repo:, org:,
// user:, owner:).
func searchRepos(q string) ([]string, bool) {
	var repos []string
	for _, t := range strings.Fields(q) {
		t = strings.ToLower(strings.Trim(t, "()"))
		neg := strings.HasPrefix(t, "-") || strings.HasPrefix(t, "not:")
		t = strings.TrimPrefix(t, "-")
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		v = strings.Trim(v, "\"")
		switch k {
		case "repo":
			if neg || !ghaccess.ValidName(ghaccess.Normalise(v)) {
				return nil, false
			}
			repos = append(repos, ghaccess.Normalise(v))
		case "org", "user", "owner", "in-org", "-repo":
			return nil, false
		}
	}
	if len(repos) == 0 {
		return nil, false
	}
	slices.Sort(repos)
	return slices.Compact(repos), true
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

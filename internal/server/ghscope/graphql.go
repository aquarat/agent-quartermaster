package ghscope

import (
	"net/http"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/validator"
)

// GraphQL attribution (docs/GITHUB.md §3.3). The document is validated against the embedded
// schema; then every field is walked with its type:
//
//   - Top-level query fields: repository(owner, name) touches that repository and its subtree is
//     the repository's own; node/nodes IDs are resolved and each node's selection is walked as
//     its resolved type; viewer, user, organization, repositoryOwner, enterprise are owners;
//     search follows the REST search rule; rateLimit, meta, license(s), codeOfConduct(s) are free;
//     resource(url) is refused (it cannot be attributed); any other top-level field needs
//     CapAccount.
//   - An owner (User, Organization, Bot, Mannequin, Team, Enterprise, RepositoryOwner, Actor,
//     ...) reached anywhere may select identity fields only (id, login, name, databaseId, url,
//     avatarUrl, resourcePath, slug); anything more needs CapAccount.
//   - A Repository reached by traversal (a field returning Repository or a connection or edge
//     of them, or a fragment narrowing to Repository) may select identity fields only (id, name,
//     nameWithOwner, owner{identity}, url, isFork, isPrivate, isArchived, databaseId,
//     resourcePath, visibility, defaultBranchRef{name}); anything more needs CapAccount. This is
//     the choice the package makes for "identity only unless account".
//   - Content of other repositories reachable through objects that are not repositories (a
//     cross-reference in a granted repository's timeline, say) is read as part of the granted
//     repository.
//   - Mutations: only those in mutationRules, each with its capabilities; every ID-typed
//     argument and input field is resolved and must belong to a repository (which the call then
//     touches) or be a user, bot, team, organisation, mannequin or enterprise (contributing
//     nothing; an organisation counts as an owner for CapOrg) or a ProjectV2 node (CapAccount).
//   - Introspection beyond __typename, subscriptions, documents over 64 KiB and depth over 20
//     are refused; so is anything the schema does not know.

const maxDepth = 20

var ownerTypes = map[string]bool{"User": true, "Organization": true, "Bot": true, "Mannequin": true, "Team": true,
	"Enterprise": true, "EnterpriseUserAccount": true, "RepositoryOwner": true, "Actor": true, "EnterpriseMember": true,
	"Sponsorable": true, "ProfileOwner": true, "Assignee": true, "RequestedReviewer": true}

var ownerIdentity = map[string]bool{"id": true, "login": true, "name": true, "databaseId": true, "url": true,
	"avatarUrl": true, "resourcePath": true, "slug": true, "combinedSlug": true, "__typename": true}

var repoIdentity = map[string]bool{"id": true, "name": true, "nameWithOwner": true, "url": true, "isFork": true,
	"isPrivate": true, "isArchived": true, "databaseId": true, "resourcePath": true, "visibility": true, "__typename": true}

var freeTop = map[string]bool{"rateLimit": true, "meta": true, "license": true, "licenses": true, "codeOfConduct": true, "codesOfConduct": true}

var ownerTop = map[string]bool{"viewer": true, "user": true, "organization": true, "repositoryOwner": true, "enterprise": true}

type gqlWalk struct {
	c      *call
	sch    *ast.Schema
	vars   map[string]any
	repos  []string
	owners []string
	caps   map[string]bool
	ids    []string
	// nodeSels are the selections of node/nodes fields, walked once their IDs are resolved.
	nodeSels []nodeSel
	// creates are repositories a mutation creates, named after an owner ID is resolved.
	creates []pendingCreate
	orgMut  bool
	err     error
}

type nodeSel struct {
	ids   []string
	sel   ast.SelectionSet
	depth int
}

type pendingCreate struct {
	ownerID string // "" = the token's own login
	name    string
}

func (g *gqlWalk) fail(e *Refusal) {
	if g.err == nil {
		g.err = e
	}
}

func (g *gqlWalk) need(c string) { g.caps[c] = true }

func (c *call) graphql() (Need, error) {
	var b struct {
		Query         string         `json:"query"`
		Variables     map[string]any `json:"variables"`
		OperationName string         `json:"operationName"`
	}
	if err := c.jsonBody(&b); err != nil {
		return Need{}, err
	}
	if strings.TrimSpace(b.Query) == "" {
		return Need{}, badReq("GraphQL query required (persisted queries are not supported)")
	}
	sch, err := Schema()
	if err != nil {
		return Need{}, refused("GraphQL schema unavailable")
	}
	doc, errs := gqlparser.LoadQuery(sch, b.Query)
	if len(errs) > 0 {
		return Need{}, badReq("GraphQL: " + errs[0].Message)
	}
	var op *ast.OperationDefinition
	switch {
	case b.OperationName != "":
		op = doc.Operations.ForName(b.OperationName)
	case len(doc.Operations) == 1:
		op = doc.Operations[0]
	}
	if op == nil {
		return Need{}, badReq("GraphQL: name the operation to run (operationName)")
	}
	if b.Variables == nil {
		b.Variables = map[string]any{}
	}
	vars, verr := validator.VariableValues(sch, op, b.Variables)
	if verr != nil {
		return Need{}, badReq("GraphQL variables: " + verr.Error())
	}
	g := &gqlWalk{c: c, sch: sch, vars: vars, caps: map[string]bool{}}
	n := Need{Level: ghaccess.LevelRead, Route: "POST api.github.com/graphql " + string(op.Operation)}
	switch op.Operation {
	case ast.Query:
		g.query(op.SelectionSet)
	case ast.Mutation:
		n.Level, n.Write = ghaccess.LevelWrite, true
		g.mutation(op.SelectionSet)
		var names []string
		for _, s := range op.SelectionSet {
			if f, ok := s.(*ast.Field); ok {
				names = append(names, f.Name)
			}
		}
		n.Route += " " + strings.Join(names, ",")
	default:
		return Need{}, refused("GraphQL subscriptions are not supported")
	}
	if g.err == nil {
		g.resolve()
	}
	if g.err != nil {
		return Need{}, g.err
	}
	n.Repositories = g.repos
	n.Owners = g.owners
	for k := range g.caps {
		n.Caps = append(n.Caps, k)
	}
	return n, nil
}

// ---- queries ----

func (g *gqlWalk) query(sel ast.SelectionSet) {
	for _, f := range fields(sel, g) {
		if g.err != nil {
			return
		}
		switch {
		case f.Name == "__typename":
		case strings.HasPrefix(f.Name, "__"):
			g.fail(refused("GraphQL introspection is not supported through aqmas"))
		case f.Name == "repository":
			args := f.ArgumentMap(g.vars)
			owner, _ := args["owner"].(string)
			name, _ := args["name"].(string)
			repo, err := repoName(owner, name)
			if err != nil {
				g.fail(badReq("GraphQL repository(owner, name) is not a repository name"))
				return
			}
			g.repos = append(g.repos, repo)
			g.walk(f.SelectionSet, "Repository", 1)
		case f.Name == "node" || f.Name == "nodes":
			ids := g.idArgs(f)
			if len(ids) == 0 {
				g.fail(badReq("GraphQL node ID required"))
				return
			}
			g.nodeSels = append(g.nodeSels, nodeSel{ids: ids, sel: f.SelectionSet, depth: 1})
		case ownerTop[f.Name]:
			if !identityOnly(f.SelectionSet, ownerIdentity) {
				g.need(ghaccess.CapAccount)
			}
		case f.Name == "search":
			q, _ := f.ArgumentMap(g.vars)["query"].(string)
			if repos, ok := searchRepos(q); ok {
				g.repos = append(g.repos, repos...)
			} else {
				g.need(ghaccess.CapAccount)
			}
			g.walk(f.SelectionSet, f.Definition.Type.Name(), 1)
		case freeTop[f.Name]:
		case f.Name == "resource":
			g.fail(refused("GraphQL resource(url:) cannot be attributed to a repository; use repository() or node()"))
		default:
			g.need(ghaccess.CapAccount)
		}
	}
}

// fields flattens the top-level selection (fragments included).
func fields(sel ast.SelectionSet, g *gqlWalk) []*ast.Field {
	var out []*ast.Field
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			out = append(out, x)
		case *ast.InlineFragment:
			out = append(out, fields(x.SelectionSet, g)...)
		case *ast.FragmentSpread:
			if x.Definition != nil {
				out = append(out, fields(x.Definition.SelectionSet, g)...)
			}
		}
	}
	return out
}

// walk checks a selection of parent type: traversal to other repositories and to owners is
// identity only, or needs CapAccount.
func (g *gqlWalk) walk(sel ast.SelectionSet, parent string, depth int) {
	if depth > maxDepth {
		g.fail(refused("GraphQL query too deep"))
		return
	}
	for _, s := range sel {
		if g.err != nil {
			return
		}
		switch x := s.(type) {
		case *ast.Field:
			if x.Name == "__typename" {
				continue
			}
			if strings.HasPrefix(x.Name, "__") {
				g.fail(refused("GraphQL introspection is not supported through aqmas"))
				return
			}
			if x.Definition == nil {
				g.fail(badReq("GraphQL field unknown to the schema: " + x.Name))
				return
			}
			t := x.Definition.Type.Name()
			g.idArgsAnywhere(x)
			switch shape := repoShape(g.sch, t); {
			case shape != "":
				if shape == "repo" {
					shape = "Repository"
				}
				if !repoIdentityOnly(x.SelectionSet, shape) {
					g.need(ghaccess.CapAccount)
				}
			case ownerTypes[t]:
				if !identityOnly(x.SelectionSet, ownerIdentity) {
					g.need(ghaccess.CapAccount)
				}
			default:
				g.walk(x.SelectionSet, t, depth+1)
			}
		case *ast.InlineFragment:
			g.fragment(x.TypeCondition, x.SelectionSet, parent, depth)
		case *ast.FragmentSpread:
			if x.Definition != nil {
				g.fragment(x.Definition.TypeCondition, x.Definition.SelectionSet, parent, depth)
			}
		}
	}
}

func (g *gqlWalk) fragment(cond string, sel ast.SelectionSet, parent string, depth int) {
	switch {
	case cond == "" || cond == parent:
		g.walk(sel, parent, depth)
	case cond == "Repository" || cond == "RepositoryInfo":
		if !repoIdentityOnly(sel, "Repository") {
			g.need(ghaccess.CapAccount)
		}
	case ownerTypes[cond]:
		if !identityOnly(sel, ownerIdentity) {
			g.need(ghaccess.CapAccount)
		}
	default:
		g.walk(sel, cond, depth)
	}
}

// idArgsAnywhere refuses ID arguments below the top level that the walk cannot attribute:
// a nested field taking an ID (rare) is resolved like a node.
func (g *gqlWalk) idArgsAnywhere(f *ast.Field) {
	if len(f.Arguments) == 0 {
		return
	}
	g.ids = append(g.ids, g.idArgs(f)...)
}

// identityOnly reports whether sel selects only allowed fields (through fragments), none with
// a sub-selection of its own.
func identityOnly(sel ast.SelectionSet, allowed map[string]bool) bool {
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			if !allowed[x.Name] || len(x.SelectionSet) > 0 {
				return false
			}
		case *ast.InlineFragment:
			if !identityOnly(x.SelectionSet, allowed) {
				return false
			}
		case *ast.FragmentSpread:
			if x.Definition == nil || !identityOnly(x.Definition.SelectionSet, allowed) {
				return false
			}
		}
	}
	return true
}

// repoShape says whether a type is a repository ("repo": Repository, RepositoryInfo), a
// connection of them ("conn": nodes are repositories) or an edge of them ("edge").
func repoShape(sch *ast.Schema, t string) string {
	if t == "Repository" || t == "RepositoryInfo" {
		return "repo"
	}
	def := sch.Types[t]
	if def == nil || def.Kind != ast.Object {
		return ""
	}
	if f := def.Fields.ForName("nodes"); f != nil && repoShape(sch, f.Type.Name()) == "repo" {
		return "conn"
	}
	if f := def.Fields.ForName("node"); f != nil && repoShape(sch, f.Type.Name()) == "repo" {
		return "edge"
	}
	return ""
}

// repoIdentityOnly is identityOnly for a repository, a connection or an edge of them (shape
// as repoShape).
func repoIdentityOnly(sel ast.SelectionSet, t string) bool {
	if t == "RepositoryInfo" {
		t = "Repository"
	}
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			switch {
			case x.Name == "__typename":
			case t == "conn" && (x.Name == "totalCount" || x.Name == "pageInfo" || x.Name == "isOverLimit" || x.Name == "totalDiskUsage"):
			case t == "conn" && x.Name == "nodes", t == "edge" && x.Name == "node":
				if !repoIdentityOnly(x.SelectionSet, "Repository") {
					return false
				}
			case t == "conn" && x.Name == "edges":
				if !repoIdentityOnly(x.SelectionSet, "edge") {
					return false
				}
			case t == "edge" && (x.Name == "cursor" || x.Name == "starredAt"):
			case t == "Repository" && x.Name == "owner":
				if !identityOnly(x.SelectionSet, ownerIdentity) {
					return false
				}
			case t == "Repository" && x.Name == "defaultBranchRef":
				if !identityOnly(x.SelectionSet, map[string]bool{"name": true, "id": true, "__typename": true}) {
					return false
				}
			case t == "Repository" && repoIdentity[x.Name] && len(x.SelectionSet) == 0:
			default:
				return false
			}
		case *ast.InlineFragment:
			if !repoIdentityOnly(x.SelectionSet, t) {
				return false
			}
		case *ast.FragmentSpread:
			if x.Definition == nil || !repoIdentityOnly(x.Definition.SelectionSet, t) {
				return false
			}
		}
	}
	return true
}

// ---- IDs ----

// idArgs collects every ID-typed value in a field's arguments, input objects included.
func (g *gqlWalk) idArgs(f *ast.Field) []string {
	if f.Definition == nil {
		return nil
	}
	args := f.ArgumentMap(g.vars)
	var out []string
	for _, a := range f.Definition.Arguments {
		g.collectIDs(a.Type, args[a.Name], &out, 0)
	}
	return out
}

func (g *gqlWalk) collectIDs(t *ast.Type, v any, out *[]string, depth int) {
	if v == nil || t == nil || depth > 10 {
		return
	}
	if t.Elem != nil {
		if list, ok := v.([]any); ok {
			for _, e := range list {
				g.collectIDs(t.Elem, e, out, depth+1)
			}
		} else {
			g.collectIDs(t.Elem, v, out, depth+1)
		}
		return
	}
	if t.NamedType == "ID" {
		if s, ok := v.(string); ok && s != "" {
			*out = append(*out, s)
		}
		return
	}
	def := g.sch.Types[t.NamedType]
	if def == nil || def.Kind != ast.InputObject {
		return
	}
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for _, fd := range def.Fields {
		g.collectIDs(fd.Type, m[fd.Name], out, depth+1)
	}
}

// resolve looks every collected ID up once and applies the attribution rules.
func (g *gqlWalk) resolve() {
	all := slices.Clone(g.ids)
	for _, ns := range g.nodeSels {
		all = append(all, ns.ids...)
	}
	for _, p := range g.creates {
		if p.ownerID != "" {
			all = append(all, p.ownerID)
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	nodes := map[string]Node{}
	if len(all) > 0 {
		if len(all) > 100 {
			g.fail(refused("GraphQL call names too many node IDs"))
			return
		}
		var err error
		if nodes, err = g.c.res.Nodes(g.c.ctx, all); err != nil {
			g.fail(refuse(http.StatusBadGateway, "upstream", "GraphQL node IDs could not be resolved"))
			return
		}
	}
	attribute := func(id string) (Node, bool) {
		n, ok := nodes[id]
		if !ok {
			g.fail(refused("GraphQL node ID " + id + " cannot be attributed to a repository"))
			return n, false
		}
		switch {
		case n.Repository != "":
			r := ghaccess.Normalise(n.Repository)
			if !ghaccess.ValidName(r) {
				g.fail(refused("GraphQL node ID " + id + " cannot be attributed to a repository"))
				return n, false
			}
			g.repos = append(g.repos, r)
		case ownerTypes[n.Type]:
			if n.Type == "Organization" && g.orgMut && n.Login != "" {
				g.owners = append(g.owners, strings.ToLower(n.Login))
			}
		case strings.HasPrefix(n.Type, "ProjectV2"):
			g.need(ghaccess.CapAccount)
		default:
			g.fail(refused("GraphQL node ID " + id + " (" + n.Type + ") belongs to no repository"))
			return n, false
		}
		return n, true
	}
	for _, id := range g.ids {
		if _, ok := attribute(id); !ok {
			return
		}
	}
	resolved := len(g.ids)
	defer func() {
		// An ID argument met while walking a node's selection was never resolved.
		if len(g.ids) > resolved {
			g.fail(refused("GraphQL node ID arguments inside node(...) selections cannot be attributed; query them separately"))
		}
	}()
	for _, ns := range g.nodeSels {
		for _, id := range ns.ids {
			n, ok := attribute(id)
			if !ok {
				return
			}
			switch {
			case n.Repository != "" && n.Type == "Repository":
				g.walk(ns.sel, "Repository", ns.depth)
			case n.Repository != "":
				g.walk(ns.sel, n.Type, ns.depth)
			case ownerTypes[n.Type]:
				if !identityOnly(ns.sel, ownerIdentity) {
					g.need(ghaccess.CapAccount)
				}
			default:
				g.walk(ns.sel, n.Type, ns.depth)
			}
		}
	}
	for _, p := range g.creates {
		owner := g.c.login
		if p.ownerID != "" {
			n := nodes[p.ownerID]
			if !ownerTypes[n.Type] || n.Login == "" {
				g.fail(refused("the owner of the new repository cannot be resolved"))
				return
			}
			owner = strings.ToLower(n.Login)
		}
		name, err := repoName(owner, p.name)
		if err != nil || owner == "" {
			g.fail(badReq("the new repository's owner and name are needed"))
			return
		}
		g.repos = append(g.repos, name)
	}
	if g.orgMut && len(g.owners) == 0 {
		g.fail(refused("the organisation this mutation administers cannot be attributed"))
	}
}

// ---- mutations ----

type mutRule struct {
	caps []string
	org  bool // administers an organisation named by an ID argument (CapOrg)
	// special inspects the arguments for what the table cannot say.
	special func(g *gqlWalk, args map[string]any)
}

func caps(c ...string) mutRule { return mutRule{caps: c} }

var write = mutRule{}

func approveEvent(g *gqlWalk, args map[string]any) {
	in, _ := args["input"].(map[string]any)
	if ev, _ := in["event"].(string); strings.EqualFold(ev, "APPROVE") {
		g.need(ghaccess.CapApprove)
	}
}

func commitOnBranch(g *gqlWalk, args map[string]any) {
	in, _ := args["input"].(map[string]any)
	if br, ok := in["branch"].(map[string]any); ok {
		if nwo, ok := br["repositoryNameWithOwner"].(string); ok && nwo != "" {
			o, n, _ := strings.Cut(nwo, "/")
			r, err := repoName(o, n)
			if err != nil {
				g.fail(badReq("createCommitOnBranch: repositoryNameWithOwner is not a repository name"))
				return
			}
			g.repos = append(g.repos, r)
		}
	}
	fc, _ := in["fileChanges"].(map[string]any)
	for _, k := range []string{"additions", "deletions"} {
		list, _ := fc[k].([]any)
		for _, e := range list {
			m, _ := e.(map[string]any)
			if p, _ := m["path"].(string); workflowPath(p) {
				g.need(ghaccess.CapWorkflows)
			}
		}
	}
}

func createRepo(g *gqlWalk, args map[string]any) {
	in, _ := args["input"].(map[string]any)
	name, _ := in["name"].(string)
	owner, _ := in["ownerId"].(string)
	g.creates = append(g.creates, pendingCreate{ownerID: owner, name: name})
}

// mutationRules: every mutation the proxy forwards, with its capabilities (level write).
var mutationRules = map[string]mutRule{
	// Pull requests and reviews.
	"createPullRequest": write, "updatePullRequest": write, "updatePullRequestBranch": write, "mergePullRequest": write,
	"closePullRequest": write, "reopenPullRequest": write, "markPullRequestReadyForReview": write,
	"convertPullRequestToDraft": write, "enablePullRequestAutoMerge": write, "disablePullRequestAutoMerge": write,
	"enqueuePullRequest": write, "dequeuePullRequest": write, "revertPullRequest": write,
	"addPullRequestReview":    {special: approveEvent},
	"submitPullRequestReview": {special: approveEvent},
	"updatePullRequestReview": write, "deletePullRequestReview": write, "dismissPullRequestReview": write,
	"addPullRequestReviewComment": write, "updatePullRequestReviewComment": write, "deletePullRequestReviewComment": write,
	"addPullRequestReviewThread": write, "addPullRequestReviewThreadReply": write,
	"resolveReviewThread": write, "unresolveReviewThread": write, "requestReviews": write,
	"markFileAsViewed": write, "unmarkFileAsViewed": write,
	// Issues, comments, labels, assignees, reactions.
	"createIssue": write, "updateIssue": write, "closeIssue": write, "reopenIssue": write, "deleteIssue": write,
	"transferIssue": write, "pinIssue": write, "unpinIssue": write, "addSubIssue": write, "removeSubIssue": write,
	"reprioritizeSubIssue": write, "addComment": write, "updateIssueComment": write, "deleteIssueComment": write,
	"minimizeComment": write, "unminimizeComment": write, "lockLockable": write, "unlockLockable": write,
	"addLabelsToLabelable": write, "removeLabelsFromLabelable": write, "clearLabelsFromLabelable": write,
	"addAssigneesToAssignable": write, "removeAssigneesFromAssignable": write,
	"addReaction": write, "removeReaction": write, "createLinkedBranch": write, "deleteLinkedBranch": write,
	// Discussions.
	"createDiscussion": write, "updateDiscussion": write, "deleteDiscussion": write, "closeDiscussion": write,
	"reopenDiscussion": write, "addDiscussionComment": write, "updateDiscussionComment": write,
	"deleteDiscussionComment": write, "markDiscussionCommentAsAnswer": write, "unmarkDiscussionCommentAsAnswer": write,
	"addDiscussionPollVote": write, "addUpvote": write, "removeUpvote": write,
	// Refs and commits.
	"createRef": write, "updateRef": write, "updateRefs": write, "deleteRef": write, "mergeBranch": write,
	"createCommitOnBranch": {special: commitOnBranch},
	// Checks (re-requesting a suite runs CI: actions).
	"createCheckRun": write, "updateCheckRun": write, "createCheckSuite": write,
	"rerequestCheckSuite": caps(ghaccess.CapActions), "updateCheckSuitePreferences": caps(ghaccess.CapAdmin),
	// Deployments run workflows with secrets: actions.
	"createDeployment": caps(ghaccess.CapActions), "createDeploymentStatus": caps(ghaccess.CapActions),
	"approveDeployments": caps(ghaccess.CapActions), "rejectDeployments": caps(ghaccess.CapActions),
	"deleteDeployment": caps(ghaccess.CapActions),
	// Projects (owned by users and organisations: account).
	"addProjectV2DraftIssue": caps(ghaccess.CapAccount), "addProjectV2ItemById": caps(ghaccess.CapAccount),
	"archiveProjectV2Item": caps(ghaccess.CapAccount), "unarchiveProjectV2Item": caps(ghaccess.CapAccount),
	"clearProjectV2ItemFieldValue": caps(ghaccess.CapAccount), "convertProjectV2DraftIssueItemToIssue": caps(ghaccess.CapAccount),
	"deleteProjectV2Item": caps(ghaccess.CapAccount), "updateProjectV2ItemFieldValue": caps(ghaccess.CapAccount),
	"updateProjectV2ItemPosition": caps(ghaccess.CapAccount), "updateProjectV2DraftIssue": caps(ghaccess.CapAccount),
	"createProjectV2": caps(ghaccess.CapAccount), "updateProjectV2": caps(ghaccess.CapAccount),
	"deleteProjectV2": caps(ghaccess.CapAccount), "linkProjectV2ToRepository": caps(ghaccess.CapAccount),
	"unlinkProjectV2FromRepository": caps(ghaccess.CapAccount), "createProjectV2Field": caps(ghaccess.CapAccount),
	"updateProjectV2Field": caps(ghaccess.CapAccount), "deleteProjectV2Field": caps(ghaccess.CapAccount),
	"copyProjectV2": caps(ghaccess.CapAccount), "markProjectV2AsTemplate": caps(ghaccess.CapAccount),
	"unmarkProjectV2AsTemplate": caps(ghaccess.CapAccount),
	// Account state.
	"addStar": caps(ghaccess.CapAccount), "removeStar": caps(ghaccess.CapAccount),
	"followUser": caps(ghaccess.CapAccount), "unfollowUser": caps(ghaccess.CapAccount),
	"followOrganization": caps(ghaccess.CapAccount), "unfollowOrganization": caps(ghaccess.CapAccount),
	"updateSubscription": caps(ghaccess.CapAccount),
	// Repository administration.
	"updateRepository": caps(ghaccess.CapAdmin), "archiveRepository": caps(ghaccess.CapAdmin),
	"unarchiveRepository": caps(ghaccess.CapAdmin), "updateTopics": caps(ghaccess.CapAdmin),
	"createBranchProtectionRule": caps(ghaccess.CapAdmin), "updateBranchProtectionRule": caps(ghaccess.CapAdmin),
	"deleteBranchProtectionRule": caps(ghaccess.CapAdmin), "createRepositoryRuleset": caps(ghaccess.CapAdmin),
	"updateRepositoryRuleset": caps(ghaccess.CapAdmin), "deleteRepositoryRuleset": caps(ghaccess.CapAdmin),
	"createEnvironment": caps(ghaccess.CapAdmin), "updateEnvironment": caps(ghaccess.CapAdmin),
	"deleteEnvironment": caps(ghaccess.CapAdmin), "updateRepositoryWebCommitSignoffSetting": caps(ghaccess.CapAdmin),
	"createLabel": write, "updateLabel": write, "deleteLabel": write,
	// Repository creation.
	"createRepository":        {caps: []string{ghaccess.CapCreate}, special: createRepo},
	"cloneTemplateRepository": {caps: []string{ghaccess.CapCreate}, special: createRepo},
	// The owner's account.
	"changeUserStatus": caps(ghaccess.CapUser),
	// Organisation administration.
	"updateOrganizationAllowPrivateRepositoryForkingSetting": {caps: []string{ghaccess.CapOrg}, org: true},
	"updateOrganizationWebCommitSignoffSetting":              {caps: []string{ghaccess.CapOrg}, org: true},
	"createIpAllowListEntry":                                 {caps: []string{ghaccess.CapOrg}, org: true},
	"updateIpAllowListEnabledSetting":                        {caps: []string{ghaccess.CapOrg}, org: true},
	"updateIpAllowListForInstalledAppsEnabledSetting":        {caps: []string{ghaccess.CapOrg}, org: true},
	"updateNotificationRestrictionSetting":                   {caps: []string{ghaccess.CapOrg}, org: true},
}

// MutationNames lists the mutations the proxy knows (tests, docs).
func MutationNames() []string {
	out := make([]string, 0, len(mutationRules))
	for k := range mutationRules {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (g *gqlWalk) mutation(sel ast.SelectionSet) {
	for _, f := range fields(sel, g) {
		if g.err != nil {
			return
		}
		if f.Name == "__typename" {
			continue
		}
		rule, ok := mutationRules[f.Name]
		if !ok {
			g.fail(refused("GraphQL mutation " + f.Name + " is not one aqmas knows how to attribute"))
			return
		}
		for _, c := range rule.caps {
			g.need(c)
		}
		if rule.org {
			g.orgMut = true
		}
		g.ids = append(g.ids, g.idArgs(f)...)
		if rule.special != nil {
			rule.special(g, f.ArgumentMap(g.vars))
		}
		if f.Definition != nil {
			g.walk(f.SelectionSet, f.Definition.Type.Name(), 1)
		}
	}
}

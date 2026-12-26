package ghscope

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
	"github.com/vektah/gqlparser/v2/validator/rules"
)

// GraphQL attribution (docs/GITHUB.md §3.3). The request body is decoded strictly (exactly the
// keys query, variables, operationName) and forwarded re-serialised. The document's size after
// expanding fragments is bounded before it is validated against the embedded schema; then every
// selection is walked with its type and a context: "own" (the object belongs to a repository
// the call touches) or "foreign".
//
//   - Entry points: repository(owner, name) touches that repository and is own; node/nodes IDs
//     are resolved, and a repository-scoped node touches its repository and is own (a
//     repository(owner, name) also touches its canonical name); ID-typed arguments of the
//     fields selected anywhere below are resolved in the same resolution and attributed the
//     same way (isRequired(pullRequestId:) in `gh pr checks`); a search limited by repo:
//     qualifiers (search.go) touches the repositories they name and its results are own, any
//     other search needs CapAccount and its results are foreign (identities only); viewer,
//     user, organization, repositoryOwner, enterprise and any other top-level field are foreign.
//   - Deny by default: a field whose type can belong to a repository (scope.go: repositories,
//     anything with a repository field, git objects, discussions, projects, events, ...) stays
//     own only along an edge the schema guarantees to stay inside the same repository
//     (sameRepo, e.g. Repository.issues, Issue.comments, PullRequest.commits). Anywhere else it
//     may select identity fields only (id, url, number, title, name, state, oid, ...); anything
//     more is refused, with or without CapAccount.
//   - Owners (users, organisations, bots, teams, ...): identity fields are free; any other field
//     of an owner needs CapAccount (lists: repositories, organisations, stars, ...), inside a
//     fragment on an interface the owner shares with other types too (under). In an
//     owner's `repositories` list a repository may also select metadata from a closed list
//     (repolist.go), never content.
//   - Gists need CapGists.
//   - Fields of an own object that need a capability (fieldCaps: collaborators and deploy keys
//     CapAdmin, the token owner's commit e-mail addresses CapUser), and fields refused whatever
//     the grant (refusedFields: a repository's clone token and other credentials, the
//     administration data of an organisation or an enterprise).
//   - Mutations: only those in mutationRules, with their capabilities; every ID-typed argument
//     and input field is resolved and must belong to a repository (which the call then touches)
//     or be an owner; a ProjectV2 node needs CapAccount; an organisation-owned ruleset needs
//     CapOrg for that organisation. URL-typed arguments are refused except plain links
//     (homepage, details, target). Payloads are own (they show what the mutation touched).
//     Of Projects only an issue or pull request of a granted repository can be put on a project
//     or taken off it (projectItem); every other Projects mutation is refused.
//   - Introspection: __typename anywhere; a query made only of __type(name:) lookups, limited
//     to one type's own definition each (introFields), needs nothing of a grant. __schema and
//     anything else are refused.
//   - Subscriptions, documents over 64 KiB, more than maxVisits selections after expanding
//     fragments, and depth over maxDepth are refused, as is anything the schema does not know.

const (
	maxDepth  = 20
	maxVisits = 2000
	// maxSameName bounds the fields sharing a response name in one selection (GitHub's
	// validation compares them pairwise, and the validator here did until queryRules).
	maxSameName = 12
)

var ownerIdentity = map[string]bool{"id": true, "login": true, "name": true, "databaseId": true, "url": true,
	"avatarUrl": true, "resourcePath": true, "slug": true, "combinedSlug": true, "__typename": true, "organization": true}

var freeTop = map[string]bool{"rateLimit": true, "meta": true, "license": true, "licenses": true, "codeOfConduct": true, "codesOfConduct": true}

var ownerTop = map[string]bool{"viewer": true, "user": true, "organization": true, "repositoryOwner": true, "enterprise": true}

// URI arguments that are only links shown on GitHub, never something GitHub fetches or attaches.
var linkArgs = map[string]bool{"homepageUrl": true, "detailsUrl": true, "targetUrl": true, "logUrl": true, "environmentUrl": true}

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
	// posts decide what only the resolved nodes can tell.
	posts    []func(nodes map[string]Node)
	orgMut   bool
	resolved bool
	visits   int
	memo     map[string]bool
	err      error
	scope    *scopeTables
}

type nodeSel struct {
	ids []string
	sel ast.SelectionSet
	// inner are the ID-typed arguments inside sel, collected before resolution (the selection
	// itself is walked only afterwards, when the node's type and repository are known).
	inner []string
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

// queryRules are the validation rules a document must pass: GraphQL's, without "overlapping
// fields can be merged". GitHub applies that rule more loosely than the specification: it
// accepts two fields of one response name whose types differ when their parent types cannot
// both apply, and gh relies on it (`gh pr edit` selects `name` on a User, where it is String,
// and on a Team, where it is String!, under one `requestedReviewer`). The rule is about the
// shape of the answer, which is GitHub's to enforce. Nothing here rests on it: the walk
// judges every field of the document, whatever its response name.
var queryRules = sync.OnceValue(func() *rules.Rules {
	r := rules.NewDefaultRules()
	r.RemoveRule(rules.OverlappingFieldsCanBeMergedRule.Name)
	return r
})

// LoadQuery parses a GraphQL document and validates it against the schema as the proxy does.
func LoadQuery(sch *ast.Schema, query string) (*ast.QueryDocument, gqlerror.List) {
	return gqlparser.LoadQueryWithRules(sch, query, queryRules())
}

func (c *call) graphql() (Need, error) {
	if c.r.RawQuery != "" {
		return Need{}, badReq("GraphQL takes no query string")
	}
	body, err := c.strictObject(false)
	if err != nil {
		return Need{}, err
	}
	for k := range body {
		if k != "query" && k != "variables" && k != "operationName" {
			return Need{}, badReq("GraphQL request: unknown member " + quoteKey(k) + " (only query, variables, operationName)")
		}
	}
	query, ok1 := body["query"].(string)
	opName, ok2 := str(body, "operationName")
	vars := map[string]any{}
	switch v := body["variables"].(type) {
	case nil:
	case map[string]any:
		vars = v
	default:
		return Need{}, badReq("GraphQL variables must be an object")
	}
	if !ok1 || strings.TrimSpace(query) == "" {
		return Need{}, badReq("GraphQL query required (persisted queries are not supported)")
	}
	if !ok2 {
		return Need{}, badReq("GraphQL operationName must be a string")
	}
	sch, err := Schema()
	if err != nil {
		return Need{}, refused("GraphQL schema unavailable")
	}
	if err := complexity(query); err != nil {
		return Need{}, err
	}
	doc, errs := LoadQuery(sch, query)
	if len(errs) > 0 {
		return Need{}, badReq("GraphQL: " + errs[0].Message)
	}
	var op *ast.OperationDefinition
	switch {
	case opName != "":
		op = doc.Operations.ForName(opName)
	case len(doc.Operations) == 1:
		op = doc.Operations[0]
	}
	if op == nil {
		return Need{}, badReq("GraphQL: name the operation to run (operationName)")
	}
	coerced, verr := validator.VariableValues(sch, op, plain(vars).(map[string]any))
	if verr != nil {
		return Need{}, badReq("GraphQL variables: " + verr.Error())
	}
	g := &gqlWalk{c: c, sch: sch, vars: coerced, caps: map[string]bool{}, memo: map[string]bool{}, scope: tablesFor(sch)}
	n := Need{Level: ghaccess.LevelRead, Route: "POST api.github.com/graphql " + string(op.Operation)}
	switch op.Operation {
	case ast.Query:
		g.query(op.SelectionSet)
	case ast.Mutation:
		n.Level, n.Write = ghaccess.LevelWrite, true
		g.mutation(op.SelectionSet)
		// Every mutation the operation runs, those spread from a fragment too.
		var names []string
		for _, f := range fields(op.SelectionSet) {
			names = append(names, f.Name)
			if what, ok := noticeMutations[f.Name]; ok {
				n.Notices = append(n.Notices, what)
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
	return withBody(n, body)
}

// complexity bounds a document before validation: selections after expanding fragments, and
// depth, with fragment cycles refused. Fragment sizes are memoised, so a fragment bomb costs
// time linear in the document.
func complexity(query string) *Refusal {
	doc, err := parser.ParseQuery(&ast.Source{Name: "request", Input: query})
	if err != nil {
		return badReq("GraphQL: " + err.Error())
	}
	frags := map[string]*ast.FragmentDefinition{}
	for _, f := range doc.Fragments {
		frags[f.Name] = f
	}
	type cost struct{ size, depth int }
	memo := map[string]cost{}
	visiting := map[string]bool{}
	var walk func(sel ast.SelectionSet) (cost, bool)
	walk = func(sel ast.SelectionSet) (cost, bool) {
		var c cost
		for _, s := range sel {
			var sub cost
			var ok bool
			switch x := s.(type) {
			case *ast.Field:
				sub, ok = walk(x.SelectionSet)
				sub.size++
				sub.depth++
			case *ast.InlineFragment:
				sub, ok = walk(x.SelectionSet)
			case *ast.FragmentSpread:
				if m, seen := memo[x.Name]; seen {
					sub, ok = m, true
					break
				}
				f := frags[x.Name]
				if f == nil || visiting[x.Name] {
					return c, false
				}
				visiting[x.Name] = true
				sub, ok = walk(f.SelectionSet)
				visiting[x.Name] = false
				memo[x.Name] = sub
			}
			if !ok {
				return c, false
			}
			c.size = min(c.size+sub.size, 1<<40)
			c.depth = max(c.depth, sub.depth)
		}
		return c, true
	}
	total := 0
	for _, op := range doc.Operations {
		c, ok := walk(op.SelectionSet)
		if !ok {
			return badReq("GraphQL: unknown or cyclic fragment")
		}
		total = min(total+c.size, 1<<40)
		if c.depth > maxDepth {
			return refused("GraphQL query too deep")
		}
	}
	if total > maxVisits {
		return refused("GraphQL query too large after expanding fragments")
	}
	// Fields sharing a response name in one selection (through its fragments) are compared
	// pairwise by validation: bound how many there may be.
	nameMemo := map[string]map[string]int{}
	var names func(sel ast.SelectionSet, depth int) map[string]int
	names = func(sel ast.SelectionSet, depth int) map[string]int {
		out := map[string]int{}
		if depth > maxDepth {
			return out
		}
		add := func(m map[string]int) {
			for k, v := range m {
				out[k] = min(out[k]+v, 1<<20)
			}
		}
		for _, s := range sel {
			switch x := s.(type) {
			case *ast.Field:
				key := x.Alias
				if key == "" {
					key = x.Name
				}
				out[key]++
			case *ast.InlineFragment:
				add(names(x.SelectionSet, depth+1))
			case *ast.FragmentSpread:
				m, seen := nameMemo[x.Name]
				if !seen {
					nameMemo[x.Name] = map[string]int{} // cycles were refused above
					if f := frags[x.Name]; f != nil {
						m = names(f.SelectionSet, depth+1)
					}
					nameMemo[x.Name] = m
				}
				add(m)
			}
		}
		return out
	}
	var check func(sel ast.SelectionSet) *Refusal
	check = func(sel ast.SelectionSet) *Refusal {
		for _, n := range names(sel, 0) {
			if n > maxSameName {
				return refused("GraphQL query repeats one response name too often in a selection")
			}
		}
		for _, s := range sel {
			var sub ast.SelectionSet
			switch x := s.(type) {
			case *ast.Field:
				sub = x.SelectionSet
			case *ast.InlineFragment:
				sub = x.SelectionSet
			}
			if len(sub) > 0 {
				if rf := check(sub); rf != nil {
					return rf
				}
			}
		}
		return nil
	}
	for _, op := range doc.Operations {
		if rf := check(op.SelectionSet); rf != nil {
			return rf
		}
	}
	for _, f := range doc.Fragments {
		if rf := check(f.SelectionSet); rf != nil {
			return rf
		}
	}
	return nil
}

// ---- queries ----

// fields flattens the top-level selection (fragments included).
func fields(sel ast.SelectionSet) []*ast.Field {
	var out []*ast.Field
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			out = append(out, x)
		case *ast.InlineFragment:
			out = append(out, fields(x.SelectionSet)...)
		case *ast.FragmentSpread:
			if x.Definition != nil {
				out = append(out, fields(x.Definition.SelectionSet)...)
			}
		}
	}
	return out
}

// Type introspection (docs/GITHUB.md §3.3, decision 261223-143804-01). gh asks GitHub what a
// type has before it builds a query (`PullRequest: __type(name: "PullRequest") { fields(
// includeDeprecated: true) { name } }`) and stops when it gets no answer. The schema is public
// and names no repository, so such a query needs nothing of a grant; it is forwarded, so the
// answer is the live API's. What is accepted is a query whose top-level fields are __type
// lookups (and __typename) and nothing else, at most maxTypeLookups of them, each selecting
// only what introFields lists. __schema and every other introspection stay refused.
const maxTypeLookups = 4

// introRef is the mode of a type reference: its name, kind and what it wraps, never its fields.
const introRef = "ref"

// introFields: what may be selected at each place of a type lookup. The value is the place
// the field's own selection is judged at ("" for a scalar). No path leads from the type looked
// up to the fields of another type: `type` and `ofType` are references, and interfaces and
// possibleTypes are left out, and no field inside a lookup may carry an alias (fields of one
// name merge into one answer). An answer is therefore bounded by one type's own definition.
var introFields = map[string]map[string]string{
	"__Type": {"name": "", "kind": "", "description": "", "fields": "__Field", "enumValues": "__EnumValue",
		"inputFields": "__InputValue"},
	"__Field": {"name": "", "description": "", "isDeprecated": "", "deprecationReason": "", "args": "__InputValue",
		"type": introRef},
	"__InputValue": {"name": "", "description": "", "defaultValue": "", "isDeprecated": "", "deprecationReason": "",
		"type": introRef},
	"__EnumValue": {"name": "", "description": "", "isDeprecated": "", "deprecationReason": ""},
	introRef:      {"name": "", "kind": "", "ofType": introRef},
}

const introRefusal = "GraphQL introspection through aqmas is limited to __type(name:) lookups in a query of their own (name, kind, description, fields, enumValues, inputFields, with their names, descriptions, deprecation, arguments and type references)"

// introspection judges a query that has a __type lookup at its top level.
func (g *gqlWalk) introspection(top []*ast.Field) {
	lookups := 0
	for _, f := range top {
		switch f.Name {
		case "__typename":
		case "__type":
			if lookups++; lookups > maxTypeLookups {
				g.fail(refused("GraphQL: at most " + strconv.Itoa(maxTypeLookups) + " __type lookups in one query"))
				return
			}
			g.intro(f.SelectionSet, "__Type", 1)
		default:
			g.fail(refused(introRefusal + ": " + f.Name + " cannot ride along"))
		}
		if g.err != nil {
			return
		}
	}
}

// intro checks the selection of a type lookup at one place (a key of introFields).
func (g *gqlWalk) intro(sel ast.SelectionSet, place string, depth int) {
	if depth > maxDepth {
		g.fail(refused("GraphQL query too deep"))
		return
	}
	for _, s := range sel {
		if g.err != nil {
			return
		}
		if g.visits++; g.visits > maxVisits {
			g.fail(refused("GraphQL query too large"))
			return
		}
		switch x := s.(type) {
		case *ast.Field:
			// An alias would let one query ask for the same list any number of times.
			if x.Alias != "" && x.Alias != x.Name {
				g.fail(refused(introRefusal + ": no aliases inside a lookup"))
				return
			}
			if x.Name == "__typename" {
				continue
			}
			next, ok := introFields[place][x.Name]
			if !ok {
				g.fail(refused(introRefusal + ": " + x.Name + " is outside it here"))
				return
			}
			if next != "" {
				g.intro(x.SelectionSet, next, depth+1)
			}
		case *ast.InlineFragment:
			g.intro(x.SelectionSet, place, depth+1)
		case *ast.FragmentSpread:
			if x.Definition != nil {
				g.intro(x.Definition.SelectionSet, place, depth+1)
			}
		}
	}
}

func (g *gqlWalk) query(sel ast.SelectionSet) {
	top := fields(sel)
	if slices.ContainsFunc(top, func(f *ast.Field) bool { return f.Name == "__type" }) {
		g.introspection(top)
		return
	}
	for _, f := range top {
		if g.err != nil {
			return
		}
		if f.Definition == nil {
			g.fail(badReq("GraphQL field unknown to the schema: " + f.Name))
			return
		}
		t := f.Definition.Type.Name()
		switch {
		case f.Name == "__typename":
		case strings.HasPrefix(f.Name, "__"):
			g.fail(refused(introRefusal + ": " + f.Name + " is not supported"))
		case f.Name == "repository":
			args := f.ArgumentMap(g.vars)
			owner, _ := args["owner"].(string)
			name, _ := args["name"].(string)
			repo, err := repoName(owner, name)
			if err != nil {
				g.fail(badReq("GraphQL repository(owner, name) is not a repository name"))
				return
			}
			// GitHub answers an old name with the repository it moved to: the grant must cover
			// the repository GitHub will actually read.
			canon, err := g.c.res.Canonical(g.c.ctx, repo)
			canon = ghaccess.Normalise(canon)
			if err != nil || !ghaccess.ValidName(canon) {
				g.fail(refused("GraphQL repository " + repo + " could not be resolved"))
				return
			}
			g.repos = append(g.repos, repo, canon)
			g.walk(f.SelectionSet, t, true, 1)
		case f.Name == "node" || f.Name == "nodes":
			ids := g.idArgs(f)
			if len(ids) == 0 {
				g.fail(badReq("GraphQL node ID required"))
				return
			}
			var inner []string
			g.selIDs(f.SelectionSet, map[string]bool{}, &inner, 1)
			g.nodeSels = append(g.nodeSels, nodeSel{ids: ids, sel: f.SelectionSet, inner: inner})
		case f.Name == "search":
			g.search(f, t)
		case ownerTop[f.Name]:
			g.args(f)
			g.walk(f.SelectionSet, t, false, 1)
		case freeTop[f.Name]:
			g.walk(f.SelectionSet, t, false, 1)
		case f.Name == "resource":
			g.fail(refused("GraphQL resource(url:) cannot be attributed to a repository; use repository() or node()"))
		default:
			g.need(ghaccess.CapAccount)
			g.args(f)
			g.walk(f.SelectionSet, t, false, 1)
		}
	}
}

// walk checks a selection of parent type, in an own or foreign context (see the package
// comment).
func (g *gqlWalk) walk(sel ast.SelectionSet, parent string, own bool, depth int) {
	if depth > maxDepth {
		g.fail(refused("GraphQL query too deep"))
		return
	}
	for _, s := range sel {
		if g.err != nil {
			return
		}
		if g.visits++; g.visits > maxVisits {
			g.fail(refused("GraphQL query too large"))
			return
		}
		switch x := s.(type) {
		case *ast.Field:
			if x.Name == "__typename" {
				continue
			}
			if strings.HasPrefix(x.Name, "__") {
				g.fail(refused(introRefusal + ": " + x.Name + " is not supported here"))
				return
			}
			if x.Definition == nil {
				g.fail(badReq("GraphQL field unknown to the schema: " + x.Name))
				return
			}
			g.args(x)
			if g.scope.owner(parent) && !ownerIdentity[x.Name] {
				g.need(ghaccess.CapAccount)
			}
			if why, ok := refusedFields[fieldOf(parent, x)]; ok {
				g.fail(refused("GraphQL " + fieldOf(parent, x) + " is not available through aqmas: " + why))
				return
			}
			if c, ok := fieldCaps[fieldOf(parent, x)]; ok {
				g.need(c)
			}
			if parent == "Ref" && x.Name == "compare" {
				if h, _ := x.ArgumentMap(g.vars)["headRef"].(string); strings.Contains(h, ":") {
					g.fail(refused("GraphQL compare with OWNER:BRANCH names a fork aqmas cannot attribute"))
					return
				}
			}
			t := x.Definition.Type.Name()
			if strings.HasPrefix(t, "Gist") {
				g.need(ghaccess.CapGists)
			}
			switch {
			case !g.scope.scoped(t):
				g.walk(x.SelectionSet, t, own, depth+1)
			case own && g.scope.sameRepo(parent, x.Name, t):
				g.walk(x.SelectionSet, t, true, depth+1)
			case g.repoList(parent, x.Name, t):
				// An owner's repository list: repository metadata (repolist.go).
				g.need(ghaccess.CapAccount)
				if !g.meta(x.SelectionSet, repoListSpec, t, depth+1) {
					return
				}
			case !g.identity(x.SelectionSet, t, depth+1):
				if g.err == nil {
					g.fail(refused("GraphQL " + parent + "." + x.Name + " can reach a repository the call cannot attribute: select only identity fields there (id, url, number, title, name, state, nameWithOwner, oid)"))
				}
				return
			}
		case *ast.InlineFragment:
			g.walk(x.SelectionSet, g.under(parent, x.TypeCondition), own, depth+1)
		case *ast.FragmentSpread:
			if x.Definition == nil {
				continue
			}
			key := "walk|" + x.Name + "|" + parent + "|" + strconv.FormatBool(own)
			if g.memo[key] {
				continue
			}
			g.memo[key] = true
			g.walk(x.Definition.SelectionSet, g.under(parent, x.Definition.TypeCondition), own, depth+1)
		}
	}
}

// under is the type a fragment's selection is judged as: the type the fragment is on, except
// that a selection whose matching runtime types are owners stays an owner inside a fragment on
// a shared interface (ProjectV2Owner, PackageOwner, Subscribable, Node), whether parent is an
// owner type or a union mixing owners with apps (PushAllowanceActor, BypassActor).
func (g *gqlWalk) under(parent, cond string) string {
	return g.scope.under(parent, cond)
}

var identityScalars = map[string]bool{"id": true, "__typename": true, "url": true, "resourcePath": true, "number": true,
	"title": true, "name": true, "nameWithOwner": true, "state": true, "databaseId": true, "oid": true,
	"abbreviatedOid": true, "isFork": true, "isPrivate": true, "isArchived": true, "visibility": true, "prefix": true,
	"closed": true}

// repoIdentityScalars are allowed on a Repository only: its settings and the owner's own
// permission, metadata gh reads about the parent of a fork (`gh pr create`), never repository
// content.
var repoIdentityScalars = map[string]bool{"viewerPermission": true, "sshUrl": true, "description": true, "isEmpty": true,
	"isTemplate": true, "isInOrganization": true, "hasIssuesEnabled": true, "hasWikiEnabled": true,
	"hasDiscussionsEnabled": true, "hasProjectsEnabled": true, "mergeCommitAllowed": true, "rebaseMergeAllowed": true,
	"squashMergeAllowed": true, "deleteBranchOnMerge": true}

// fieldCaps are fields of an own object that need a capability to read. The two e-mail fields
// answer with the token owner's addresses, which REST keeps behind CapUser (/user/emails).
var fieldCaps = map[string]string{"Repository.collaborators": ghaccess.CapAdmin, "Repository.deployKeys": ghaccess.CapAdmin,
	"Repository.viewerPossibleCommitEmails": ghaccess.CapUser, "Repository.viewerDefaultCommitEmail": ghaccess.CapUser}

// refusedFields are refused whatever the grant, with the reason the refusal gives. A field
// that answers with a credential is one: the answer works without the proxy and for as long
// as GitHub honours it, so the grant's address binding, its audit and its revocation would
// not apply to it. TestCredentialFieldsJudged holds the embedded schema to this list. The
// administration data of an organisation or an enterprise is another: over REST its like
// needs CapOrg for an owner of a granted repository, and the walk does not know which
// organisation a selection stands under, so CapAccount would read it for every one.
var refusedFields = map[string]string{
	"Repository.tempCloneToken":                "a clone token works without aqmas and outlives the grant; clone with git through aqmas gh",
	"EnterpriseIdentityProvider.recoveryCodes": "single sign-on recovery codes are credentials",
	"Organization.samlIdentityProvider":        orgAdminData,
	"Organization.ipAllowListEntries":          orgAdminData,
	"Organization.domains":                     orgAdminData,
	"Enterprise.ownerInfo":                     "an enterprise's administration data (administrators, single sign-on, allow lists, policies) is outside what a grant describes",
}

const orgAdminData = "an organisation's single sign-on identities, IP allow list and verified domains are administration data, outside what account reads"

// fieldOf names a field by the type whose selection it stands in, as validation matched it
// (the type a fragment is on, where there is one), else by the walk's parent.
func fieldOf(parent string, x *ast.Field) string {
	if x.ObjectDefinition != nil {
		return x.ObjectDefinition.Name + "." + x.Name
	}
	return parent + "." + x.Name
}

// identity reports whether sel selects only identity fields of a repository-scoped object of
// type t (or a connection or edge of them): identity scalars, repository { identity },
// owner { identity }, defaultBranchRef { identity }, through fragments.
func (g *gqlWalk) identity(sel ast.SelectionSet, t string, depth int) bool {
	if depth > maxDepth {
		g.fail(refused("GraphQL query too deep"))
		return false
	}
	wrapper := g.scope.wrapper(t)
	for _, s := range sel {
		if g.visits++; g.visits > maxVisits {
			g.fail(refused("GraphQL query too large"))
			return false
		}
		switch x := s.(type) {
		case *ast.Field:
			ft := ""
			if x.Definition != nil {
				ft = x.Definition.Type.Name()
			}
			g.args(x)
			owner := g.scope.owner(t)
			switch {
			case x.Name == "__typename":
			case owner && x.Name == "organization":
				if !g.ownerOnly(x.SelectionSet, depth+1) {
					return false
				}
			case owner && (x.Name == "repository" || x.Name == "repositories") && ft != "" && g.scope.scoped(ft):
				// An owner's repositories by name: a list (account), identities only.
				g.need(ghaccess.CapAccount)
				if !g.identity(x.SelectionSet, ft, depth+1) {
					return false
				}
			case owner:
				if !ownerIdentity[x.Name] || len(x.SelectionSet) > 0 {
					return false
				}
			case (t == "Repository" || t == "RepositoryInfo") && repoIdentityScalars[x.Name] && len(x.SelectionSet) == 0:
			case wrapper && (x.Name == "totalCount" || x.Name == "cursor"):
			case wrapper && x.Name == "pageInfo":
			case wrapper && (x.Name == "nodes" || x.Name == "node" || x.Name == "edges"):
				if !g.identity(x.SelectionSet, ft, depth+1) {
					return false
				}
			case !wrapper && identityScalars[x.Name] && len(x.SelectionSet) == 0:
			case !wrapper && (x.Name == "repository" || x.Name == "defaultBranchRef") && ft != "" && g.scope.scoped(ft):
				if !g.identity(x.SelectionSet, ft, depth+1) {
					return false
				}
			case !wrapper && x.Name == "owner" && g.scope.owner(ft):
				if !g.ownerOnly(x.SelectionSet, depth+1) {
					return false
				}
			default:
				return false
			}
		case *ast.InlineFragment:
			cond := x.TypeCondition
			if cond == "" {
				cond = t
			}
			if !g.identity(x.SelectionSet, cond, depth+1) {
				return false
			}
		case *ast.FragmentSpread:
			if x.Definition == nil {
				return false
			}
			key := "id|" + x.Name + "|" + t
			if ok, seen := g.memo[key]; seen {
				if !ok {
					return false
				}
				continue
			}
			ok := g.identity(x.Definition.SelectionSet, x.Definition.TypeCondition, depth+1)
			g.memo[key] = ok
			if !ok {
				return false
			}
		}
	}
	return true
}

// ownerOnly reports whether sel selects only identity fields of an owner.
func (g *gqlWalk) ownerOnly(sel ast.SelectionSet, depth int) bool {
	if depth > maxDepth {
		return false
	}
	for _, s := range sel {
		if g.visits++; g.visits > maxVisits {
			g.fail(refused("GraphQL query too large"))
			return false
		}
		switch x := s.(type) {
		case *ast.Field:
			switch {
			case x.Name == "organization":
				if !g.ownerOnly(x.SelectionSet, depth+1) {
					return false
				}
			case !ownerIdentity[x.Name] || len(x.SelectionSet) > 0:
				return false
			}
		case *ast.InlineFragment:
			if !g.ownerOnly(x.SelectionSet, depth+1) {
				return false
			}
		case *ast.FragmentSpread:
			if x.Definition == nil || !g.ownerOnly(x.Definition.SelectionSet, depth+1) {
				return false
			}
		}
	}
	return true
}

// ---- arguments: IDs and URLs ----

// args collects the ID-typed values of a field's arguments (resolved later; after resolution a
// new one is refused) and refuses URL-typed arguments that are not plain links.
func (g *gqlWalk) args(f *ast.Field) {
	if len(f.Arguments) == 0 || f.Definition == nil {
		return
	}
	g.ids = append(g.ids, g.idArgs(f)...)
}

// idArgs collects every ID-typed value in a field's arguments, input objects included.
func (g *gqlWalk) idArgs(f *ast.Field) []string {
	if f.Definition == nil {
		return nil
	}
	args := f.ArgumentMap(g.vars)
	var out []string
	for _, a := range f.Definition.Arguments {
		g.collectIDs(a.Name, a.Type, args[a.Name], &out, 0)
	}
	return out
}

// selIDs collects the ID-typed argument values of every field in a selection, through its
// fragments (each once: a fragment's arguments do not depend on where it is spread), and
// refuses URL-typed arguments as args does. It is how the IDs inside a node(...) selection
// reach the one resolution: that selection is walked only after it.
func (g *gqlWalk) selIDs(sel ast.SelectionSet, seen map[string]bool, out *[]string, depth int) {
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
			if len(x.Arguments) > 0 {
				*out = append(*out, g.idArgs(x)...)
			}
			g.selIDs(x.SelectionSet, seen, out, depth+1)
		case *ast.InlineFragment:
			g.selIDs(x.SelectionSet, seen, out, depth+1)
		case *ast.FragmentSpread:
			if x.Definition == nil || seen[x.Name] {
				continue
			}
			seen[x.Name] = true
			g.selIDs(x.Definition.SelectionSet, seen, out, depth+1)
		}
	}
}

func (g *gqlWalk) collectIDs(name string, t *ast.Type, v any, out *[]string, depth int) {
	if v == nil || t == nil || depth > 20 {
		return
	}
	if t.Elem != nil {
		if list, ok := v.([]any); ok {
			for _, e := range list {
				g.collectIDs(name, t.Elem, e, out, depth+1)
			}
		} else {
			g.collectIDs(name, t.Elem, v, out, depth+1)
		}
		return
	}
	isURL := t.NamedType == "URI" || strings.HasSuffix(name, "Url") || strings.HasSuffix(name, "URL") || strings.HasSuffix(name, "Uri")
	if isURL && !linkArgs[name] {
		if s, ok := v.(string); !ok || s != "" {
			g.fail(refused("GraphQL argument " + name + " names something by URL, which aqmas cannot attribute; use the node ID"))
		}
		return
	}
	if t.NamedType == "ID" {
		s, ok := v.(string)
		if !ok || s == "" {
			g.fail(refused("GraphQL ID argument " + name + " must be a non-empty string"))
			return
		}
		*out = append(*out, s)
		return
	}
	def := g.sch.Types[t.NamedType]
	if def == nil || def.Kind != ast.InputObject {
		return
	}
	m, ok := v.(map[string]any)
	if !ok {
		g.fail(badReq("GraphQL input " + name + " must be an object"))
		return
	}
	for _, fd := range def.Fields {
		g.collectIDs(fd.Name, fd.Type, m[fd.Name], out, depth+1)
	}
}

// resolve looks every collected ID up once and applies the attribution rules.
func (g *gqlWalk) resolve() {
	all := slices.Clone(g.ids)
	for _, ns := range g.nodeSels {
		all = append(all, ns.ids...)
		all = append(all, ns.inner...)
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
	attributed := map[string]bool{}
	attribute := func(id string) (Node, bool) {
		n, ok := nodes[id]
		if !ok {
			g.fail(refused("GraphQL node ID " + id + " cannot be attributed to a repository"))
			return n, false
		}
		attributed[id] = true
		switch {
		case n.Repository != "":
			r := ghaccess.Normalise(n.Repository)
			if !ghaccess.ValidName(r) {
				g.fail(refused("GraphQL node ID " + id + " cannot be attributed to a repository"))
				return n, false
			}
			g.repos = append(g.repos, r)
		case g.scope.owner(n.Type):
			if n.Type == "Organization" && g.orgMut && n.Login != "" {
				g.owners = append(g.owners, strings.ToLower(n.Login))
			}
		case strings.HasPrefix(n.Type, "ProjectV2") && n.Login != "":
			g.need(ghaccess.CapAccount)
		case n.Type == "RepositoryRuleset" && n.Login != "":
			// An organisation's ruleset: organisation administration.
			g.need(ghaccess.CapOrg)
			g.owners = append(g.owners, strings.ToLower(n.Login))
		default:
			g.fail(refused("GraphQL node ID " + id + " (" + n.Type + ") belongs to no repository aqmas can name"))
			return n, false
		}
		return n, true
	}
	for _, id := range g.ids {
		if _, ok := attribute(id); !ok {
			return
		}
	}
	// ID arguments inside node(...) selections: attributed like every other ID, before the
	// selections are walked.
	for _, ns := range g.nodeSels {
		for _, id := range ns.inner {
			if _, ok := attribute(id); !ok {
				return
			}
		}
	}
	resolved := len(g.ids)
	for _, ns := range g.nodeSels {
		for _, id := range ns.ids {
			n, ok := attribute(id)
			if !ok {
				return
			}
			switch {
			case n.Repository != "":
				g.walk(ns.sel, n.Type, true, 1)
			default:
				if !g.scope.owner(n.Type) {
					g.need(ghaccess.CapAccount)
				}
				g.walk(ns.sel, n.Type, false, 1)
			}
		}
	}
	// The walk of a node(...) selection met its ID arguments again. Each must be one that was
	// resolved and attributed above; one that was not (the two passes over the selection would
	// have to disagree) reaches GitHub unattributed, so the call is refused.
	for _, id := range g.ids[resolved:] {
		if !attributed[id] {
			g.fail(refused("GraphQL node ID arguments inside node(...) selections cannot be attributed; query them separately"))
			return
		}
	}
	for _, p := range g.creates {
		owner := g.c.login
		if p.ownerID != "" {
			n := nodes[p.ownerID]
			if !g.scope.owner(n.Type) || n.Login == "" {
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
	for _, post := range g.posts {
		post(nodes)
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

func input(args map[string]any) map[string]any {
	in, _ := args["input"].(map[string]any)
	return in
}

func approveEvent(g *gqlWalk, args map[string]any) {
	if ev, _ := input(args)["event"].(string); strings.EqualFold(ev, "APPROVE") {
		g.need(ghaccess.CapApprove)
	}
}

// newPullRequest: a head in another repository is named by headRepositoryId (resolved like
// every ID); a headRefName OWNER:BRANCH of another owner names a fork aqmas cannot attribute.
func newPullRequest(g *gqlWalk, args map[string]any) {
	in := input(args)
	if base, _ := in["baseRefName"].(string); strings.Contains(base, ":") {
		g.fail(badReq("createPullRequest: baseRefName is a branch of the repository"))
		return
	}
	head, _ := in["headRefName"].(string)
	owner, _, ok := strings.Cut(head, ":")
	if !ok {
		return
	}
	// The head's owner must own the head repository (headRepositoryId, resolved and granted
	// like every ID) or, without one, the base repository: another owner names another fork.
	repoID, _ := in["repositoryId"].(string)
	if hr, _ := in["headRepositoryId"].(string); hr != "" {
		repoID = hr
	}
	g.posts = append(g.posts, func(nodes map[string]Node) {
		r := nodes[repoID].Repository
		if r == "" || !strings.EqualFold(r[:strings.IndexByte(r, '/')], owner) {
			g.fail(refused("createPullRequest: a headRefName OWNER:BRANCH whose owner does not own the head repository names a fork aqmas cannot attribute"))
		}
	})
}

func commitOnBranch(g *gqlWalk, args map[string]any) {
	in := input(args)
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
	in := input(args)
	name, _ := in["name"].(string)
	owner, _ := in["ownerId"].(string)
	g.creates = append(g.creates, pendingCreate{ownerID: owner, name: name})
}

// replaceActors: the agentAssignment input of replaceActorsForAssignable, createIssue,
// updateIssue and addAssigneesToAssignable configures the coding agent that assigning Copilot
// starts (a target repository, a base ref, a custom agent, instructions). Nothing gh sends
// carries it and what GitHub reads in its strings was not tried: refused in all four until
// something needs it. The assignable, the actor IDs and assignees[].actorId are resolved like
// every ID; logins name accounts, never a repository.
func replaceActors(g *gqlWalk, args map[string]any) {
	if input(args)["agentAssignment"] != nil {
		g.fail(refused("agentAssignment (configuring the agent an assignment starts) is not supported through aqmas"))
	}
}

// rulesetSource: a ruleset of a repository is the repository's administration; one of an
// organisation is the organisation's (decided by the resolved source or ruleset node).
func rulesetSource(field string) func(g *gqlWalk, args map[string]any) {
	return func(g *gqlWalk, args map[string]any) {
		id, _ := input(args)[field].(string)
		g.posts = append(g.posts, func(nodes map[string]Node) {
			n := nodes[id]
			switch {
			case n.Repository != "":
				g.need(ghaccess.CapAdmin)
			case n.Login != "" && (n.Type == "Organization" || n.Type == "RepositoryRuleset"):
				g.need(ghaccess.CapOrg)
				g.owners = append(g.owners, strings.ToLower(n.Login))
			default:
				g.fail(refused("the ruleset's repository or organisation cannot be attributed"))
			}
		})
	}
}

// renameRepo: updateRepository with a new name moves the repository (CapDelete).
func renameRepo(g *gqlWalk, args map[string]any) {
	in := input(args)
	name, ok := in["name"].(string)
	id, _ := in["repositoryId"].(string)
	if !ok || name == "" {
		return
	}
	g.posts = append(g.posts, func(nodes map[string]Node) {
		r := nodes[id].Repository
		if r == "" || !strings.EqualFold(r[strings.IndexByte(r, '/')+1:], name) {
			g.need(ghaccess.CapDelete)
		}
	})
}

// projectItem: of Projects the proxy forwards what gh's issue and pull request commands send
// (--project, --add-project, --remove-project): addProjectV2ItemById and deleteProjectV2Item.
// A project belongs to a user or an organisation, not to a repository, so the call is tied to
// the grant through the issue or pull request: the ID in field must resolve to one of types in
// a repository, which the call then touches (level write there), and the project's node needs
// CapAccount. An item is resolved to the repository of the issue or pull request it holds
// (nodes.go); a draft, which exists in the project alone, resolves to none and stays where
// it is.
func projectItem(field string, types ...string) func(g *gqlWalk, args map[string]any) {
	return func(g *gqlWalk, args map[string]any) {
		id, _ := input(args)[field].(string)
		g.posts = append(g.posts, func(nodes map[string]Node) {
			if n := nodes[id]; n.Repository == "" || !slices.Contains(types, n.Type) {
				what := "an issue or a pull request of a repository"
				if field == "itemId" {
					what = "a project item that holds " + what + " (a draft is not supported)"
				}
				g.fail(refused("Projects through aqmas: " + field + " must name " + what))
			}
		})
	}
}

// projectsRefusal: every other Projects mutation creates, changes, publishes, copies or
// deletes a project, its fields, drafts or item values. No repository names what such a call
// touches, and it reaches every project the token can write, so no grant describes it.
const projectsRefusal = "changing a project, its fields, drafts or item values is not supported through aqmas; with write and account an issue or pull request of a granted repository can be put on a project (addProjectV2ItemById) or taken off it (deleteProjectV2Item)"

// mutationRules: every mutation the proxy forwards, with its capabilities (level write).
var mutationRules = map[string]mutRule{
	// Pull requests and reviews.
	"createPullRequest": {special: newPullRequest}, "updatePullRequest": write, "updatePullRequestBranch": write, "mergePullRequest": write,
	"closePullRequest": write, "reopenPullRequest": write, "markPullRequestReadyForReview": write,
	"convertPullRequestToDraft": write, "enablePullRequestAutoMerge": write, "disablePullRequestAutoMerge": write,
	"enqueuePullRequest": write, "dequeuePullRequest": write, "revertPullRequest": write,
	"addPullRequestReview":    {special: approveEvent},
	"submitPullRequestReview": {special: approveEvent},
	"updatePullRequestReview": write, "deletePullRequestReview": write, "dismissPullRequestReview": write,
	"addPullRequestReviewComment": write, "updatePullRequestReviewComment": write, "deletePullRequestReviewComment": write,
	"addPullRequestReviewThread": write, "addPullRequestReviewThreadReply": write,
	"resolveReviewThread": write, "unresolveReviewThread": write, "requestReviews": write,
	// Reviewers by login, as gh names them (users, bots, ORG/TEAM slugs).
	"requestReviewsByLogin": write,
	"markFileAsViewed":      write, "unmarkFileAsViewed": write,
	// Issues, comments, labels, assignees, reactions.
	"createIssue": {special: replaceActors}, "updateIssue": {special: replaceActors}, "closeIssue": write, "reopenIssue": write, "deleteIssue": write,
	"transferIssue": write, "pinIssue": write, "unpinIssue": write, "addSubIssue": write, "removeSubIssue": write,
	"reprioritizeSubIssue": write, "addComment": write, "updateIssueComment": write, "deleteIssueComment": write,
	"minimizeComment": write, "unminimizeComment": write, "lockLockable": write, "unlockLockable": write,
	"addLabelsToLabelable": write, "removeLabelsFromLabelable": write, "clearLabelsFromLabelable": write,
	"addAssigneesToAssignable": {special: replaceActors}, "removeAssigneesFromAssignable": write,
	// Assignees by login or ID, as gh sets them.
	"replaceActorsForAssignable": {special: replaceActors},
	"addReaction":                write, "removeReaction": write, "createLinkedBranch": write, "deleteLinkedBranch": write,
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
	// Projects: an issue or pull request of a granted repository put on a project or taken
	// off it (projectItem), nothing else (projectsRefusal).
	"addProjectV2ItemById": {caps: []string{ghaccess.CapAccount}, special: projectItem("contentId", "Issue", "PullRequest")},
	"deleteProjectV2Item":  {caps: []string{ghaccess.CapAccount}, special: projectItem("itemId", "ProjectV2Item")},
	// Account state.
	"addStar": caps(ghaccess.CapAccount), "removeStar": caps(ghaccess.CapAccount),
	"followUser": caps(ghaccess.CapAccount), "unfollowUser": caps(ghaccess.CapAccount),
	"followOrganization": caps(ghaccess.CapAccount), "unfollowOrganization": caps(ghaccess.CapAccount),
	"updateSubscription": caps(ghaccess.CapAccount),
	// Repository administration.
	"updateRepository":    {caps: []string{ghaccess.CapAdmin}, special: renameRepo},
	"archiveRepository":   caps(ghaccess.CapAdmin),
	"unarchiveRepository": caps(ghaccess.CapAdmin), "updateTopics": caps(ghaccess.CapAdmin),
	"createBranchProtectionRule": caps(ghaccess.CapAdmin), "updateBranchProtectionRule": caps(ghaccess.CapAdmin),
	"deleteBranchProtectionRule": caps(ghaccess.CapAdmin),
	"createRepositoryRuleset":    {special: rulesetSource("sourceId")},
	"updateRepositoryRuleset":    {special: rulesetSource("repositoryRulesetId")},
	"deleteRepositoryRuleset":    {special: rulesetSource("repositoryRulesetId")},
	"createEnvironment":          caps(ghaccess.CapAdmin), "updateEnvironment": caps(ghaccess.CapAdmin),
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
	for _, f := range fields(sel) {
		if g.err != nil {
			return
		}
		if f.Name == "__typename" {
			continue
		}
		rule, ok := mutationRules[f.Name]
		if !ok && strings.Contains(f.Name, "ProjectV2") {
			g.fail(refused("GraphQL mutation " + f.Name + ": " + projectsRefusal))
			return
		}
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
		g.args(f)
		if rule.special != nil {
			rule.special(g, f.ArgumentMap(g.vars))
		}
		if f.Definition != nil {
			// The payload shows what the mutation touched: own.
			g.walk(f.SelectionSet, f.Definition.Type.Name(), true, 1)
		}
	}
}

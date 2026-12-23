package ghscope

import (
	"slices"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/vektah/gqlparser/v2/ast"
)

// An owner's repository list under CapAccount (docs/GITHUB.md §3.3, decision
// 261223-144007-01): `repositories` of a User, an Organization or a RepositoryOwner, the list
// `gh repo list [OWNER]` reads. Its repositories are foreign (the call touches none of them),
// and anywhere else a foreign repository selects identity fields only. In this list it may
// also select the metadata below: what describes a repository without showing what is in it.
// The list is closed: a field, a sub-field or an argument that is not written here is refused,
// with or without CapAccount, so nothing leads from a listed repository to its content.
//
// The yardstick is REST: `GET /user/repos`, `/users/{login}/repos` and `/orgs/{org}/repos`
// need CapAccount and answer with GitHub's repository object (description, visibility, dates,
// language, licence, topics, sizes, counts, settings, the owner's permissions).

// metaSpec says what one field of the list may select.
type metaSpec struct {
	// args are the arguments the field may take (none unless listed).
	args []string
	// fields are the sub-fields it may select; nil for a leaf (a scalar or an enum).
	fields map[string]*metaSpec
	// identity: the field is judged by the rule every foreign object already follows:
	// "owner" (owner identity fields) or the type of a repository-scoped object (its
	// identity fields).
	identity string
}

var (
	metaLeaf  = &metaSpec{}
	metaPaged = []string{"first", "last", "after", "before"}
)

func metaObject(fields ...string) *metaSpec {
	m := map[string]*metaSpec{}
	for _, f := range fields {
		m[f] = metaLeaf
	}
	return &metaSpec{fields: m}
}

// metaList is a connection whose nodes are plain metadata.
func metaList(args []string, node *metaSpec, connection, edge []string) *metaSpec {
	e := metaObject(append([]string{"cursor"}, edge...)...)
	e.fields["node"] = node
	c := metaObject(append([]string{"totalCount"}, connection...)...)
	c.fields["pageInfo"] = metaObject("hasNextPage", "hasPreviousPage", "startCursor", "endCursor")
	c.fields["nodes"], c.fields["edges"] = node, e
	c.args = args
	return c
}

// metaCount is a connection read for its size only, by state at most: no nodes, and no
// argument that would make the count answer a question about the content (a label, a branch,
// an author).
func metaCount(args ...string) *metaSpec {
	return &metaSpec{args: args, fields: map[string]*metaSpec{"totalCount": metaLeaf}}
}

// repoListMeta are the fields of a Repository in an owner's repository list.
var repoListMeta = func() *metaSpec {
	r := metaObject(
		// Identity, as on every foreign repository.
		"id", "databaseId", "name", "nameWithOwner", "url", "resourcePath", "sshUrl",
		// Description and links shown on the repository's page.
		"description", "descriptionHTML", "homepageUrl", "mirrorUrl", "securityPolicyUrl",
		// Visibility and kind.
		"visibility", "isPrivate", "isFork", "isArchived", "isTemplate", "isMirror", "isEmpty", "isLocked",
		"isDisabled", "lockReason", "isInOrganization", "isUserConfigurationRepository", "usesCustomOpenGraphImage",
		// Dates.
		"createdAt", "updatedAt", "pushedAt", "archivedAt",
		// Sizes and counts.
		"diskUsage", "forkCount", "stargazerCount",
		// Settings (switches, never what they guard).
		"hasIssuesEnabled", "hasWikiEnabled", "hasProjectsEnabled", "hasDiscussionsEnabled", "hasPullRequestsEnabled",
		"hasSponsorshipsEnabled", "isBlankIssuesEnabled", "isSecurityPolicyEnabled", "mergeCommitAllowed",
		"squashMergeAllowed", "rebaseMergeAllowed", "autoMergeAllowed", "allowUpdateBranch", "deleteBranchOnMerge",
		"forkingAllowed", "webCommitSignoffRequired",
		// The owner's own relation to the repository.
		"viewerPermission", "viewerCanAdminister", "viewerHasStarred", "viewerSubscription", "viewerDefaultMergeMethod",
	)
	f := r.fields
	f["shortDescriptionHTML"] = &metaSpec{args: []string{"limit"}}
	// Who owns it, what it was forked or generated from, the default branch's name: identities.
	f["owner"] = &metaSpec{identity: "owner"}
	f["parent"] = &metaSpec{identity: "Repository"}
	f["templateRepository"] = &metaSpec{identity: "Repository"}
	f["defaultBranchRef"] = &metaSpec{identity: "Ref"}
	// Languages, topics, the licence and the code of conduct by name.
	lang := metaObject("id", "name", "color")
	f["primaryLanguage"] = lang
	f["languages"] = metaList(append([]string{"orderBy"}, metaPaged...), lang, []string{"totalSize"}, []string{"size"})
	topic := metaObject("id", "url", "resourcePath")
	topic.fields["topic"] = metaObject("id", "name")
	f["repositoryTopics"] = metaList(metaPaged, topic, nil, nil)
	f["licenseInfo"] = metaObject("id", "key", "name", "nickname", "spdxId", "url", "pseudoLicense")
	f["codeOfConduct"] = metaObject("id", "key", "name", "url", "resourcePath")
	// Counts.
	f["watchers"] = metaCount()
	f["issues"] = metaCount("states")
	f["pullRequests"] = metaCount("states")
	return r
}()

// repoListSpec is the list itself: a RepositoryConnection.
var repoListSpec = metaList(nil, repoListMeta, []string{"totalDiskUsage"}, nil)

// repoList reports whether owner.field is an owner's repository list.
func (g *gqlWalk) repoList(owner, field, fieldType string) bool {
	return g.scope.owner(owner) && field == "repositories" && fieldType == "RepositoryConnection"
}

// meta reports whether sel selects only what spec allows, through fragments: a type
// condition changes nothing, since the object is the one the list holds and the schema has
// already matched each field to it. Fields are judged by name, never by alias.
func (g *gqlWalk) meta(sel ast.SelectionSet, spec *metaSpec, parent string, depth int) bool {
	if depth > maxDepth {
		g.fail(refused("GraphQL query too deep"))
		return false
	}
	for _, s := range sel {
		if g.err != nil {
			return false
		}
		if g.visits++; g.visits > maxVisits {
			g.fail(refused("GraphQL query too large"))
			return false
		}
		switch x := s.(type) {
		case *ast.Field:
			if x.Name == "__typename" {
				continue
			}
			if x.Definition == nil {
				g.fail(badReq("GraphQL field unknown to the schema: " + x.Name))
				return false
			}
			name := parent + "." + x.Name
			if x.ObjectDefinition != nil {
				name = x.ObjectDefinition.Name + "." + x.Name
			}
			sub := spec.fields[x.Name]
			if sub == nil {
				g.fail(notMetadata(name))
				return false
			}
			for _, a := range x.Arguments {
				if !slices.Contains(sub.args, a.Name) {
					g.fail(notMetadata(name + "(" + a.Name + ":)"))
					return false
				}
			}
			t := x.Definition.Type.Name()
			ok := true
			switch {
			case sub.identity == "owner":
				ok = g.scope.owner(t) && g.ownerOnly(x.SelectionSet, depth+1)
			case sub.identity != "":
				ok = t == sub.identity && g.identity(x.SelectionSet, t, depth+1)
			case sub.fields == nil:
				ok = len(x.SelectionSet) == 0
			default:
				if !g.meta(x.SelectionSet, sub, t, depth+1) {
					return false
				}
			}
			if !ok {
				g.fail(notMetadata(name + " beyond its identity fields"))
				return false
			}
		case *ast.InlineFragment:
			if !g.meta(x.SelectionSet, spec, parent, depth+1) {
				return false
			}
		case *ast.FragmentSpread:
			if x.Definition == nil {
				g.fail(badReq("GraphQL: unknown fragment " + x.Name))
				return false
			}
			if !g.meta(x.Definition.SelectionSet, spec, parent, depth+1) {
				return false
			}
		}
	}
	return true
}

func notMetadata(what string) *Refusal {
	return refused("GraphQL " + what + " is not repository metadata: in an owner's repository list (" + ghaccess.CapAccount +
		") a repository may select its name, description, visibility, dates, languages, topics, licence, settings and counts, never its content; read more with repository(owner, name) under a grant for that repository")
}

package ghscope

import (
	"strings"
	"sync"

	"github.com/vektah/gqlparser/v2/ast"
)

// The type tables of the GraphQL walk (graphql.go), computed once from the schema and
// read-only afterwards.

// ownerBase are the owner object types; an interface or union is an owner when every type it
// can be is one.
var ownerBase = map[string]bool{"User": true, "Organization": true, "Bot": true, "Mannequin": true, "Team": true,
	"Enterprise": true, "EnterpriseTeam": true, "EnterpriseUserAccount": true}

// scopedExtra are object types that belong to a repository without a repository field of their
// own (or with one that takes arguments).
var scopedExtra = map[string]bool{"Repository": true, "Ref": true, "Commit": true, "Blob": true, "Tree": true, "Tag": true,
	"TreeEntry": true, "DiscussionComment": true, "DeploymentStatus": true, "PullRequestCommit": true, "ReleaseAsset": true,
	"StatusContext": true, "Status": true, "StatusCheckRollup": true, "WorkflowRun": true, "Workflow": true,
	"WorkflowRunFile": true, "RepositoryRuleset": true, "LinkedBranch": true, "DraftIssue": true, "Comparison": true,
	"MergeQueueEntry": true, "PullRequestStack": true, "PullRequestStackEntry": true, "Project": true,
	"ProjectCard": true, "ProjectColumn": true, "Environment": true, "PackageVersion": true, "PackageFile": true,
	"PackageTag": true, "PinnedIssueComment": true, "CheckAnnotation": true, "CheckStep": true}

// sameRepoEdges: from an object of the key type that belongs to a repository the call touches,
// these fields stay inside the same repository (the schema guarantees it). Everything else that
// can reach a repository is identity-only.
var sameRepoEdges = map[string][]string{
	"Repository": {"issues", "issue", "issueOrPullRequest", "pullRequests", "pullRequest", "refs", "ref", "object",
		"defaultBranchRef", "discussions", "discussion", "discussionCategories", "discussionCategory",
		"pinnedDiscussions", "labels", "label", "milestones", "milestone", "releases", "release", "latestRelease",
		"deployments", "environments", "environment", "pinnedIssues", "pinnedEnvironments", "branchProtectionRules",
		"rulesets", "ruleset", "vulnerabilityAlerts", "vulnerabilityAlert", "commitComments", "issueTemplates",
		"pullRequestTemplates", "packages", "projects", "project", "mergeQueue", "repository"},
	"Issue": {"comments", "labels", "milestone", "repository", "timelineItems", "timeline", "userContentEdits",
		"projectItems", "projectCards", "pinnedIssueComment", "reactions"},
	"PullRequest": {"comments", "commits", "files", "reviews", "reviewThreads", "reviewRequests", "latestReviews",
		"latestOpinionatedReviews", "timelineItems", "timeline", "labels", "milestone", "repository",
		"baseRepository", "baseRef", "mergeCommit", "potentialMergeCommit", "projectItems", "projectCards",
		"userContentEdits", "autoMergeRequest", "mergeQueueEntry", "reactions"},
	"PullRequestCommit":        {"commit", "pullRequest"},
	"PullRequestReview":        {"comments", "commit", "pullRequest", "repository", "userContentEdits"},
	"PullRequestReviewThread":  {"comments", "pullRequest", "repository"},
	"PullRequestReviewComment": {"commit", "originalCommit", "pullRequest", "pullRequestReview", "replyTo", "repository", "userContentEdits"},
	"IssueComment":             {"issue", "pullRequest", "repository", "userContentEdits"},
	"CommitComment":            {"commit", "repository", "userContentEdits"},
	"Ref":                      {"target", "repository", "branchProtectionRule", "refUpdateRule", "rules", "compare"},
	"Comparison":               {"baseTarget", "headTarget", "commits"},
	"Commit":                   {"history", "parents", "tree", "repository", "status", "statusCheckRollup", "checkSuites", "comments", "deployments", "file"},
	"Tree":                     {"entries", "repository"},
	"TreeEntry":                {"object", "repository"},
	"Blob":                     {"repository"},
	"Tag":                      {"target", "repository"},
	"Release":                  {"releaseAssets", "tagCommit", "tag", "repository"},
	"ReleaseAsset":             {"release"},
	"Milestone":                {"issues", "pullRequests", "repository"},
	"Label":                    {"issues", "pullRequests", "repository"},
	"Discussion":               {"comments", "category", "repository", "answer", "labels", "poll", "userContentEdits"},
	"DiscussionComment":        {"replies", "discussion", "replyTo", "userContentEdits"},
	"DiscussionCategory":       {"repository"},
	"CheckSuite":               {"checkRuns", "commit", "repository", "branch", "workflowRun"},
	"CheckRun":                 {"checkSuite", "repository", "steps", "annotations", "deployment"},
	"StatusCheckRollup":        {"contexts", "commit"},
	"Status":                   {"contexts", "commit", "combinedContexts"},
	"StatusContext":            {"commit"},
	"Deployment":               {"statuses", "commit", "ref", "repository", "latestStatus"},
	"DeploymentStatus":         {"deployment"},
	"WorkflowRun":              {"workflow", "checkSuite", "file"},
	"Workflow":                 {"runs"},
	"BranchProtectionRule":     {"repository", "matchingRefs"},
	"ProjectV2Item":            {"fieldValueByName", "fieldValues", "content"},
	"ProjectCard":              {"content", "column"},
	"Labelable":                {"labels"},
	"RepositoryNode":           {"repository"},
	"Comment":                  {"userContentEdits"},
	"LabeledEvent":             {"label", "labelable"},
	"UnlabeledEvent":           {"label", "labelable"},
	"MergedEvent":              {"commit", "mergeRef", "pullRequest"},
	"BaseRefForcePushedEvent":  {"beforeCommit", "afterCommit", "ref", "pullRequest"},
	"ReviewDismissedEvent":     {"review", "pullRequest"},
	"DeployedEvent":            {"deployment", "ref", "pullRequest"},
}

type scopeTables struct {
	owners   map[string]bool
	scopedT  map[string]bool
	wrappers map[string]bool
	same     map[string]bool
	possible map[string]map[string]bool
}

var (
	tablesOnce sync.Once
	tables     *scopeTables
)

func tablesFor(sch *ast.Schema) *scopeTables {
	tablesOnce.Do(func() { tables = buildTables(sch) })
	return tables
}

func (t *scopeTables) owner(name string) bool   { return t.owners[name] }
func (t *scopeTables) scoped(name string) bool  { return t.scopedT[name] }
func (t *scopeTables) wrapper(name string) bool { return t.wrappers[name] }

// under is the type a fragment on cond inside parent is judged as. Where every runtime type
// that can match both parent and cond is an owner (User under ProjectV2Owner, or
// PushAllowanceActor = App | Team | User under ProjectV2Owner, where only User matches both),
// the selection is an owner's: keep parent when it is already an owner, else take the matched
// owner type. Where parent mixes owners with non-scoped types (App | Team | User) and cond
// keeps both (Node), keep parent so a nested fragment inside it still narrows to the owner.
func (t *scopeTables) under(parent, cond string) string {
	if cond == "" {
		return parent
	}
	if t.owners[cond] {
		return cond
	}
	pp, cp := t.possible[parent], t.possible[cond]
	if len(pp) == 0 || len(cp) == 0 {
		if t.owners[parent] {
			return parent
		}
		return cond
	}
	var anyOwner, anyOther bool
	firstOwner := ""
	for name := range pp {
		if !cp[name] {
			continue
		}
		if t.owners[name] {
			if firstOwner == "" || name < firstOwner {
				firstOwner = name
			}
			anyOwner = true
		} else {
			anyOther = true
		}
	}
	switch {
	case anyOwner && !anyOther:
		if t.owners[parent] {
			return parent
		}
		return firstOwner
	case anyOwner && !t.scopedT[parent]:
		return parent
	}
	return cond
}

// sameRepo reports whether parent.field keeps an object inside the same repository.
func (t *scopeTables) sameRepo(parent, field, fieldType string) bool {
	if t.wrappers[parent] && (field == "nodes" || field == "node" || field == "edges") {
		return true
	}
	if strings.HasSuffix(parent, "Payload") {
		return !strings.HasPrefix(fieldType, "ProjectV2")
	}
	return t.same[parent+"."+field]
}

func buildTables(sch *ast.Schema) *scopeTables {
	t := &scopeTables{
		owners:   map[string]bool{},
		scopedT:  map[string]bool{},
		wrappers: map[string]bool{},
		same:     map[string]bool{},
		possible: map[string]map[string]bool{},
	}
	for p, fs := range sameRepoEdges {
		for _, f := range fs {
			t.same[p+"."+f] = true
		}
	}
	abstract := func(d *ast.Definition) bool { return d.Kind == ast.Interface || d.Kind == ast.Union }
	for name, d := range sch.Types {
		switch {
		case d.Kind == ast.Object:
			t.possible[name] = map[string]bool{name: true}
		case abstract(d):
			m := map[string]bool{}
			for _, p := range sch.PossibleTypes[name] {
				m[p.Name] = true
			}
			t.possible[name] = m
		}
	}
	// Owners.
	for name, d := range sch.Types {
		if ownerBase[name] {
			t.owners[name] = true
			continue
		}
		if abstract(d) {
			pt := sch.PossibleTypes[name]
			all := len(pt) > 0
			for _, p := range pt {
				if !ownerBase[p.Name] {
					all = false
				}
			}
			t.owners[name] = all
		}
	}
	// Wrappers (connections and edges) and their node types.
	nodeOf := map[string]string{}
	for name, d := range sch.Types {
		if d.Kind != ast.Object {
			continue
		}
		if f := d.Fields.ForName("nodes"); f != nil && f.Type.Elem != nil {
			t.wrappers[name], nodeOf[name] = true, f.Type.Name()
		} else if e := d.Fields.ForName("edges"); e != nil && e.Type.Elem != nil && d.Fields.ForName("pageInfo") != nil {
			t.wrappers[name], nodeOf[name] = true, "edge:"+e.Type.Name()
		} else if n := d.Fields.ForName("node"); n != nil && d.Fields.ForName("cursor") != nil {
			t.wrappers[name], nodeOf[name] = true, n.Type.Name()
		}
	}
	// Repository-scoped objects.
	for name, d := range sch.Types {
		if d.Kind != ast.Object || t.owners[name] || t.wrappers[name] || name == "Query" || name == "Mutation" {
			continue
		}
		switch {
		case scopedExtra[name], strings.HasPrefix(name, "ProjectV2"), strings.HasSuffix(name, "Event"):
			t.scopedT[name] = true
		default:
			if f := d.Fields.ForName("repository"); f != nil && f.Type.Name() == "Repository" && !requiredArgs(f) {
				t.scopedT[name] = true
			}
		}
	}
	// Interfaces and unions: scoped when a type they can be is.
	for name, d := range sch.Types {
		if !abstract(d) || t.owners[name] {
			continue
		}
		for _, p := range sch.PossibleTypes[name] {
			if t.scopedT[p.Name] {
				t.scopedT[name] = true
				break
			}
		}
	}
	// Wrappers: scoped when their nodes are.
	var wrapScoped func(name string, depth int) bool
	wrapScoped = func(name string, depth int) bool {
		n := nodeOf[name]
		if e, ok := strings.CutPrefix(n, "edge:"); ok {
			if depth > 3 {
				return false
			}
			return wrapScoped(e, depth+1)
		}
		return t.scopedT[n]
	}
	for name := range t.wrappers {
		if wrapScoped(name, 0) {
			t.scopedT[name] = true
		}
	}
	return t
}

func requiredArgs(f *ast.FieldDefinition) bool {
	for _, a := range f.Arguments {
		if a.Type.NonNull && a.DefaultValue == nil {
			return true
		}
	}
	return false
}

package ghscope

import (
	"encoding/json"
	"errors"
	"strings"
)

// nodeRepoTypes have a repository field of their own (besides RepositoryNode's implementers).
var nodeRepoTypes = []string{"Blob", "BranchProtectionRule", "CheckRun", "CheckSuite", "Commit", "DependencyGraphManifest",
	"Deployment", "Label", "MergeQueue", "Milestone", "Package", "PinnedEnvironment", "PinnedIssue", "PullRequestReviewThread",
	"PullRequestThread", "Push", "Ref", "Release", "Tag", "Tree"}

// nodePaths reach the repository (or owner) of node types without a repository field.
var nodePaths = []string{
	`... on DiscussionComment { aqDisc: discussion { aqRepo: repository { nameWithOwner } } }`,
	`... on DeploymentStatus { aqDep: deployment { aqRepo: repository { nameWithOwner } } }`,
	`... on ReleaseAsset { aqRel: release { aqRepo: repository { nameWithOwner } } }`,
	`... on PullRequestCommit { aqPR: pullRequest { aqRepo: repository { nameWithOwner } } }`,
	`... on StatusContext { aqCtx: commit { aqRepo: repository { nameWithOwner } } }`,
	`... on Status { aqStatus: commit { aqRepo: repository { nameWithOwner } } }`,
	`... on StatusCheckRollup { aqRollup: commit { aqRepo: repository { nameWithOwner } } }`,
	`... on WorkflowRun { aqSuite: checkSuite { aqRepo: repository { nameWithOwner } } }`,
	`... on LinkedBranch { aqLinkRef: ref { aqRepo: repository { nameWithOwner } } }`,
	`... on RepositoryRuleset { aqSource: source { __typename ... on Repository { nameWithOwner } ... on Organization { login } } }`,
	`... on ProjectV2 { aqOwner: owner { __typename ... on User { login } ... on Organization { login } } }`,
	// An item that holds an issue or a pull request belongs to that one's repository; a draft
	// (or content the token cannot see) leaves it with the project's owner.
	`... on ProjectV2Item { aqItemContent: content { __typename ... on Issue { aqRepo: repository { nameWithOwner } } ... on PullRequest { aqRepo: repository { nameWithOwner } } } aqItemProject: project { aqOwner: owner { __typename ... on User { login } ... on Organization { login } } } }`,
	`... on ProjectV2Field { aqFieldProject: project { aqOwner: owner { __typename ... on User { login } ... on Organization { login } } } }`,
	`... on ProjectV2SingleSelectField { aqSelProject: project { aqOwner: owner { __typename ... on User { login } ... on Organization { login } } } }`,
	`... on ProjectV2IterationField { aqIterProject: project { aqOwner: owner { __typename ... on User { login } ... on Organization { login } } } }`,
	`... on ProjectV2View { aqViewProject: project { aqOwner: owner { __typename ... on User { login } ... on Organization { login } } } }`,
	`... on Actor { login }`,
	`... on Team { aqOrg: organization { login } }`,
}

// NodesQuery is the GraphQL query a Resolver sends (with the owner's token, as
// {"query": NodesQuery, "variables": {"ids": [...]}}) to resolve node IDs; ParseNodes reads its
// answer. At most 100 IDs a call (GitHub's limit for nodes). Every node type the mutation table
// accepts an ID for resolves to a repository or an owner login; anything else is refused.
var NodesQuery = buildNodesQuery()

func buildNodesQuery() string {
	var b strings.Builder
	b.WriteString(`query AqmasNodes($ids: [ID!]!) { nodes(ids: $ids) { __typename id `)
	b.WriteString(`... on Repository { nameWithOwner } `)
	b.WriteString(`... on RepositoryNode { aqNode: repository { nameWithOwner } } `)
	for _, t := range nodeRepoTypes {
		b.WriteString(`... on ` + t + ` { aq` + t + `: repository { nameWithOwner } } `)
	}
	for _, p := range nodePaths {
		b.WriteString(p + " ")
	}
	b.WriteString(`} }`)
	return b.String()
}

// ParseNodes reads the answer to NodesQuery. IDs GitHub could not resolve (null entries, or
// absent) are left out of the map.
func ParseNodes(body []byte) (map[string]Node, error) {
	var out struct {
		Data struct {
			Nodes []map[string]any `json:"nodes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("unreadable nodes answer")
	}
	m := map[string]Node{}
	for _, n := range out.Data.Nodes {
		if n == nil {
			continue
		}
		id, _ := n["id"].(string)
		typ, _ := n["__typename"].(string)
		if id == "" || typ == "" {
			continue
		}
		x := Node{Type: typ}
		if typ == "Repository" {
			s, _ := n["nameWithOwner"].(string)
			x.Repository = strings.ToLower(s)
		} else {
			x.Repository = strings.ToLower(findNested(n, "nameWithOwner"))
		}
		if x.Repository == "" {
			if s, ok := n["login"].(string); ok {
				x.Login = strings.ToLower(s)
			} else {
				x.Login = strings.ToLower(findNested(n, "login"))
			}
		}
		m[id] = x
	}
	return m, nil
}

// findNested finds a string member key in the objects below m (not m itself).
func findNested(m map[string]any, key string) string {
	for k, v := range m {
		if k == "__typename" {
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			if s, ok := sub[key].(string); ok && s != "" {
				return s
			}
			if s := findNested(sub, key); s != "" {
				return s
			}
		}
	}
	return ""
}

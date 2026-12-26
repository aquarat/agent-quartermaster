package ghscope

import (
	"slices"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// noticeMutations are the GraphQL mutations the owner is told of (docs/GITHUB.md §3.2): the
// ones that merge, and the two that have GitHub merge later with no further call.
var noticeMutations = map[string]string{
	"mergePullRequest":           ghaccess.NoticeMerge,
	"mergeBranch":                ghaccess.NoticeMerge,
	"enablePullRequestAutoMerge": ghaccess.NoticeAutoMerge,
	"enqueuePullRequest":         ghaccess.NoticeQueue,
}

// notices adds to a classified write what the owner is told of: a push, a merge over REST
// (a pull request's, or a branch's with POST merges) and an approval. It reads the call's own
// segments, as the rules do, not the route text of the audit row, which shortens a path after
// its first word. A merge is known by its path whatever the write method, should GitHub take
// another in PUT's or POST's place. GraphQL mutations are named in graphql().
func (c *call) notices(n *Need) {
	if !n.Write {
		return
	}
	var rest []string // what follows the repository in a REST path
	switch c.r.Host {
	case HostGit:
		if len(c.low) == 3 && c.low[2] == "git-receive-pack" {
			n.Notices = append(n.Notices, ghaccess.NoticePush)
		}
	case HostAPI:
		switch {
		case len(c.low) > 3 && c.low[0] == "repos":
			rest = c.low[3:]
		case len(c.low) > 2 && c.low[0] == "repositories":
			rest = c.low[2:]
		}
	}
	switch {
	case len(rest) == 1 && rest[0] == "merges":
		n.Notices = append(n.Notices, ghaccess.NoticeMerge)
	case len(rest) == 3 && rest[0] == "pulls" && rest[2] == "merge":
		n.Notices = append(n.Notices, ghaccess.NoticeMerge)
		if n.Detail == "" && isNumeric(rest[1]) {
			// The audit row's route reads "pulls/…": say which pull request, and that it was merged.
			n.Detail = "pulls/" + rest[1] + "/merge"
		}
	}
	if slices.Contains(n.Caps, ghaccess.CapApprove) {
		n.Notices = append(n.Notices, ghaccess.NoticeApprove)
	}
}

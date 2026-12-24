package server

import (
	"fmt"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/notify"
)

// appliedNotice is the text of the notice of one applied decision (appliedText): the fixed
// part whole, then the requester's own text, shortened to the room that is left.
func appliedNotice(a canon.Action) string {
	return notify.Fit(appliedText(a))
}

// ghWriteNotice is the notice of a forwarded GitHub write the owner is told of (need.Notices):
// the host, what it did and the Ref of the grant's request (id), whole; then the repositories
// and the detail (a push's ref updates, the pull request), which the caller chose.
func ghWriteNotice(host string, need ghaccess.Need, id string) string {
	var did []string
	for _, n := range need.Notices {
		switch n {
		case ghaccess.NoticePush:
			did = append(did, "pushed")
		case ghaccess.NoticeMerge:
			did = append(did, "merged")
		case ghaccess.NoticeAutoMerge:
			did = append(did, "set a pull request to merge automatically")
		case ghaccess.NoticeQueue:
			did = append(did, "queued a pull request to merge")
		case ghaccess.NoticeApprove:
			did = append(did, "approved a pull request")
		}
	}
	fixed := fmt.Sprintf("aqmas: %s %s [ref %s]", host, strings.Join(did, " and "), ref(id))
	return notify.Fit(fixed, strings.TrimSpace(strings.Join(need.Repositories, ",")+" "+need.Detail))
}

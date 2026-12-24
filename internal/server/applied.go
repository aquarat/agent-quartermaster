package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/notify"
)

// appliedNotice is the text of the notice of one applied decision (appliedText): the fixed
// part whole, then the requester's own text, shortened to the room that is left.
func appliedNotice(a canon.Action) string {
	return notify.Fit(appliedText(a))
}

// appliedNoticeBy is appliedNotice for a decision that was not a tap of its own: how (in which
// batch, under which window) follows the fixed part and is never cut either.
func appliedNoticeBy(a canon.Action, how string) string {
	fixed, chosen := appliedText(a)
	return notify.Fit(fixed+" "+how, chosen)
}

// batchMemberNotice is the notice of one applied member of a batch, read from the text that
// was signed for it: a request decision (as appliedText says it), an env release decision or
// a description proposal accepted as proposed (the item, the action, the host, the duration
// and the Ref). how names the batch and the member's place in it.
func batchMemberNotice(text, how string) string {
	if !isEnvItem(text) && !isDescribeItem(text) {
		sg, err := canon.Parse(text)
		if err != nil {
			return "aqmas: a decision " + how // not reached: the member was parsed to be applied
		}
		return appliedNoticeBy(sg.Action, how)
	}
	var m struct {
		ID       string `json:"id"`
		Action   string `json:"action"`
		TTL      int    `json:"ttl_seconds"`
		Metadata string `json:"metadata"`
	}
	var meta struct {
		Path string `json:"path"`
		Host string `json:"host"`
	}
	_ = json.Unmarshal([]byte(text), &m)
	_ = json.Unmarshal([]byte(m.Metadata), &meta)
	if isDescribeItem(text) {
		return fmt.Sprintf("%s: aqmas: accept %s's description [ref %s] %s", meta.Path, meta.Host, ref(m.ID), how)
	}
	// A batch carries finite env approvals and denials only (envOrdinary).
	return fmt.Sprintf("%s: aqmas: %s env release for %s, ttl %ds [ref %s] %s", meta.Path, m.Action, meta.Host, m.TTL, ref(m.ID), how)
}

// autoRenewNotice is the notice of a renewed automatic approval: until when its requests are
// approved with no tap again, the Ref of the setting (id), then which setting.
func autoRenewNotice(what string, until time.Time, id string) string {
	return notify.Fit(fmt.Sprintf("aqmas: automatic approval renewed until %s [ref %s]", until.UTC().Format("2006-01-02 15:04 UTC"), ref(id)), what)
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

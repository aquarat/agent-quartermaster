package server

import (
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/notify"
)

// appliedNotice is the text of the notice of one applied decision (appliedText): the fixed
// part whole, then the requester's own text, shortened to the room that is left.
func appliedNotice(a canon.Action) string {
	return notify.Fit(appliedText(a))
}

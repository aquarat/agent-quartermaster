package canon

import (
	"errors"
	"regexp"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// ObjectAutoApproval is the owner's renewal of a policy automatic approval (decision
// 261217-120000-01): v1, key "params" = the compact JSON of api.AutoApprovalRecord; id
// api.AutoApprovalID of its kind and key. Turning one off only takes access away and needs no
// signature. Whether the record matches the current policy is checked at the challenge and
// again inside the transaction that applies it.
const ObjectAutoApproval = "auto_approval"

// AutoApprovalRenew keeps a setting on for the record's seconds from the tap.
const AutoApprovalRenew = "renew"

func init() {
	objectKeys[ObjectAutoApproval] = []string{"params"}
	objectActions[ObjectAutoApproval] = []string{AutoApprovalRenew}
}

// AutoApprovalParamsMax bounds the params of a renewal.
const AutoApprovalParamsMax = 2 << 10

var autoApprovalID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// validateAutoApproval checks the shape of a renewal without the store: params is exactly the
// encoding/json form of the record, of a known kind, for a positive number of seconds, naming
// the action's id.
func validateAutoApproval(a Action) error {
	if len(a.Params) > AutoApprovalParamsMax || !autoApprovalID.MatchString(a.ID) {
		return errors.New("invalid auto-approval renewal")
	}
	var r api.AutoApprovalRecord
	if err := strictDecode(a.Params, &r); err != nil {
		return errors.New("invalid auto-approval record")
	}
	if r.Kind != api.AutoKindCloudflare && r.Kind != api.AutoKindExec || r.Key == "" || r.OrgID == "" || r.What == "" || r.Seconds <= 0 {
		return errors.New("invalid auto-approval record")
	}
	b, err := marshalCompact(r)
	if err != nil || b != a.Params || api.AutoApprovalID(r.Kind, r.Key) != a.ID {
		return errors.New("noncanonical auto-approval record")
	}
	return nil
}

// AutoApprovalParams is the canonical params text of a record.
func AutoApprovalParams(r api.AutoApprovalRecord) (string, error) { return marshalCompact(r) }

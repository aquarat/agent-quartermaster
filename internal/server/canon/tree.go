package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/treepath"
)

// ObjectTree is an owner decision about aqmas's own data tree (docs/TREE.md, decision
// 261215-150000-02): v1, key "params" = the compact JSON of api.TreeReadRecord (read-approve,
// read-deny) or api.TreeWriteRecord (write-approve, write-deny); id the request's ID. Whether
// the record matches the store, and for a write that every old value is still current, is
// checked at the challenge and again inside the transaction that applies it.
const ObjectTree = "tree"

// Tree actions.
const (
	TreeReadApprove  = "read-approve"
	TreeReadDeny     = "read-deny"
	TreeWriteApprove = "write-approve"
	TreeWriteDeny    = "write-deny"
)

// The canonical actions a tree write maps to (each path to exactly one; docs/TREE.md). The
// write is checked and applied by that action's own code.
const (
	TreeActionFleetOff  = "fleet:off"
	TreeActionOrgPolicy = "org_policy:replace"
	// Stage 1, second increment (2026-12-17).
	TreeActionAllowReveal   = "vault:policy"              // an organisation's allow_reveal off
	TreeActionStandingCap   = "vault:standing-cap"        // an env set's, secret's or SSH key's "don't ask again" limit lower
	TreeActionHandout       = "vault:ssh-key-handout"     // an SSH key's hand-out off
	TreeActionGitHubBounds  = "vault:github-bounds"       // a GitHub item's bounds narrower
	TreeActionForgejoBounds = "vault:forgejo-bounds"      // a Forgejo item's bounds narrower
	TreeActionWindows       = "window-policy:replace"     // an organisation's approval windows off or shorter
	TreeActionGrantRevoke   = "grant:revoke"              // one of the host's grants
	TreeActionStandingEnd   = "standing:revoke"           // one of the host's "don't ask again" rules
	TreeActionWLGrant       = "workload_grant:revoke"     // a grant of one of the host's workloads
	TreeActionWLEnd         = "workload:end"              // one of the host's workloads, and its grants
	TreeActionWLPrincipal   = "workload_principal:revoke" // one of the host's workload principals
	TreeActionCloseAll      = "seal-control:close-all"    // close every bucket
	TreeActionServiceCreate = "service:create"            // an empty application service
	TreeActionSetCreate     = "credential_set:create"     // an empty env set
)

// TreeActions are every action a tree write may map to.
var TreeActions = []string{TreeActionFleetOff, TreeActionOrgPolicy, TreeActionAllowReveal, TreeActionStandingCap, TreeActionHandout, TreeActionGitHubBounds,
	TreeActionForgejoBounds, TreeActionWindows, TreeActionGrantRevoke, TreeActionStandingEnd, TreeActionWLGrant, TreeActionWLEnd, TreeActionWLPrincipal,
	TreeActionCloseAll, TreeActionServiceCreate, TreeActionSetCreate}

// TreeCreates reports whether a tree action creates something (its old value is null).
func TreeCreates(action string) bool {
	return action == TreeActionServiceCreate || action == TreeActionSetCreate
}

// TreeCreateTitle is the only value a creation at path may write: the new item's name (the
// path's segment before "title") as a JSON string. An empty service or env set made through
// the tree is titled with its name (owner, 2026-12-17); the owner renames it in the Vault.
func TreeCreateTitle(path string) []byte {
	segs := strings.Split(path, "/")
	if len(segs) < 2 {
		return nil
	}
	b, _ := json.Marshal(segs[len(segs)-2])
	return b
}

func init() {
	objectKeys[ObjectTree] = []string{"params"}
	objectActions[ObjectTree] = []string{TreeReadApprove, TreeReadDeny, TreeWriteApprove, TreeWriteDeny}
}

// TreeParamsMax bounds a tree decision's params.
const TreeParamsMax = 16 << 10

var treeHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// IsTreeRead reports whether a tree action decides a read request (else a write batch).
func IsTreeRead(action string) bool { return action == TreeReadApprove || action == TreeReadDeny }

// validateTree checks the shape a tree decision can have without the store: params is exactly
// the encoding/json form of the record its action takes, naming the action's id; paths are
// canonical; durations within the fixed ceilings; every written value a canonical scalar.
func validateTree(a Action) error {
	if len(a.Params) > TreeParamsMax || !orgRequestID.MatchString(a.ID) {
		return errors.New("invalid tree decision")
	}
	var rec any
	var id string
	if IsTreeRead(a.Action) {
		var r api.TreeReadRecord
		if err := strictDecode(a.Params, &r); err != nil {
			return errors.New("invalid tree read record")
		}
		if _, err := treepath.Parse(r.Path); err != nil || !treeHost.MatchString(r.Host) || r.Enrollment == "" || r.Address == "" ||
			r.TTLSeconds <= 0 || r.TTLSeconds > api.TreeMaxReadSeconds || r.StandingSeconds < 0 || r.StandingSeconds > api.TreeMaxRuleSeconds ||
			a.Action == TreeReadDeny && r.StandingSeconds != 0 {
			return errors.New("invalid tree read record")
		}
		rec, id = r, r.Request
	} else {
		var r api.TreeWriteRecord
		if err := strictDecode(a.Params, &r); err != nil {
			return errors.New("invalid tree write record")
		}
		if !treeHost.MatchString(r.Host) || r.Enrollment == "" || r.Address == "" || len(r.Writes) == 0 || len(r.Writes) > api.TreeMaxWrites {
			return errors.New("invalid tree write record")
		}
		seen := map[string]bool{}
		for _, w := range r.Writes {
			if err := ValidTreeChange(w); err != nil || seen[w.Path] {
				return errors.New("invalid tree write record")
			}
			// An approval creates nothing titled other than its name; a refusal of a batch
			// proposed before that rule stays possible.
			if a.Action == TreeWriteApprove && TreeCreates(w.Action) && !bytes.Equal(w.New, TreeCreateTitle(w.Path)) {
				return errors.New("invalid tree write record: a new item's title is its name")
			}
			seen[w.Path] = true
		}
		rec, id = r, r.Request
	}
	b, err := marshalCompact(rec)
	if err != nil || b != a.Params || id != a.ID {
		return errors.New("noncanonical tree decision")
	}
	return nil
}

// ValidTreeChange checks one change's form: a canonical path, a known action, canonical old
// and new values that differ, a revision. The old value is null exactly when the action
// creates something.
func ValidTreeChange(w api.TreeChange) error {
	if _, err := treepath.Parse(w.Path); err != nil {
		return err
	}
	if !slices.Contains(TreeActions, w.Action) || w.Revision < 0 {
		return errors.New("unknown tree action")
	}
	o, err1 := treepath.OldValue(w.Old)
	n, err2 := treepath.Value(w.New)
	if err1 != nil || err2 != nil || !bytes.Equal(o, w.Old) || !bytes.Equal(n, w.New) || bytes.Equal(o, n) || bytes.Equal(o, treepath.Absent) != TreeCreates(w.Action) {
		return errors.New("invalid tree value")
	}
	return nil
}

// TreeParams is the canonical params text of a record.
func TreeParams(rec any) (string, error) { return marshalCompact(rec) }

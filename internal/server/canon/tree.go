package canon

import (
	"bytes"
	"errors"
	"regexp"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/treepath"
)

// ObjectTree is an owner decision about aqmas's own data tree (docs/TREE.md, decision
// 261215-150000-01): v1, key "params" = the compact JSON of api.TreeReadRecord (read-approve,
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
)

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
// and new values that differ, a revision.
func ValidTreeChange(w api.TreeChange) error {
	if _, err := treepath.Parse(w.Path); err != nil {
		return err
	}
	if w.Action != TreeActionFleetOff && w.Action != TreeActionOrgPolicy || w.Revision < 0 {
		return errors.New("unknown tree action")
	}
	o, err1 := treepath.Value(w.Old)
	n, err2 := treepath.Value(w.New)
	if err1 != nil || err2 != nil || !bytes.Equal(o, w.Old) || !bytes.Equal(n, w.New) || bytes.Equal(o, n) {
		return errors.New("invalid tree value")
	}
	return nil
}

// TreeParams is the canonical params text of a record.
func TreeParams(rec any) (string, error) { return marshalCompact(rec) }

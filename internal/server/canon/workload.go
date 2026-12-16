package canon

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// ObjectWorkload is an owner decision about workload grants (docs/WORKLOADS.md): v1, key
// "params" = the compact JSON of api.WorkloadPrincipalRecord (principal-approve,
// principal-deny; id the principal's ID), api.WorkloadGrantRecord (grant-approve, grant-deny;
// id the grant's ID) or api.WorkloadAutomaticRecord (automatic-on; id the launcher's ID,
// decision 261215-160000-01). Whether the record matches the store is checked at the challenge
// and again inside the transaction that applies it.
const ObjectWorkload = "workload"

// Workload actions.
const (
	WorkloadPrincipalApprove = "principal-approve"
	WorkloadPrincipalDeny    = "principal-deny"
	WorkloadGrantApprove     = "grant-approve"
	WorkloadGrantDeny        = "grant-deny"
	// WorkloadAutomaticOn signs the subset of a launcher's ceiling whose grants are approved
	// without a tap. Turning it off only takes access away and needs no signature.
	WorkloadAutomaticOn = "automatic-on"
)

func init() {
	objectKeys[ObjectWorkload] = []string{"params"}
	objectActions[ObjectWorkload] = []string{WorkloadPrincipalApprove, WorkloadPrincipalDeny, WorkloadGrantApprove, WorkloadGrantDeny, WorkloadAutomaticOn}
}

// WorkloadParamsMax bounds a workload decision's params (the page refuses longer ones too).
const WorkloadParamsMax = 8 << 10

// IsWorkloadPrincipal reports whether a workload action decides a principal.
func IsWorkloadPrincipal(action string) bool {
	return action == WorkloadPrincipalApprove || action == WorkloadPrincipalDeny
}

// IsWorkloadGrant reports whether a workload action decides a grant.
func IsWorkloadGrant(action string) bool {
	return action == WorkloadGrantApprove || action == WorkloadGrantDeny
}

// validateWorkload checks the shape a workload decision can have without the store: params is
// exactly the encoding/json form of the record its action takes, naming the action's id.
func validateWorkload(a Action) error {
	if len(a.Params) > WorkloadParamsMax || !orgRequestID.MatchString(a.ID) {
		return errors.New("invalid workload decision")
	}
	var rec any
	var id string
	switch {
	case IsWorkloadPrincipal(a.Action):
		var p api.WorkloadPrincipalRecord
		if err := strictDecode(a.Params, &p); err != nil {
			return errors.New("invalid workload principal record")
		}
		if (p.Role == api.WorkloadLauncher) != (p.Ceiling != nil) || p.Role != api.WorkloadLauncher && p.Role != api.WorkloadResource || (p.Role == api.WorkloadResource) == (p.Audience == "") {
			return errors.New("invalid workload principal record")
		}
		rec, id = p, p.Principal
	case a.Action == WorkloadAutomaticOn:
		var r api.WorkloadAutomaticRecord
		if err := strictDecode(a.Params, &r); err != nil {
			return errors.New("invalid workload automatic record")
		}
		x := r.Automatic
		if x.DurationSeconds <= 0 || x.MaxGrantsPerHour <= 0 || x.MaxTTLSeconds <= 0 || x.MaxUses <= 0 || len(x.Audiences) == 0 || len(x.Operations) == 0 ||
			len(x.Organisations) == 0 || len(x.Projects) == 0 || len(x.Resources) == 0 {
			return errors.New("invalid workload automatic record")
		}
		rec, id = r, r.Principal
	default:
		var g api.WorkloadGrantRecord
		if err := strictDecode(a.Params, &g); err != nil {
			return errors.New("invalid workload grant record")
		}
		if g.TTLSeconds <= 0 || g.MaxUses <= 0 {
			return errors.New("invalid workload grant record")
		}
		rec, id = g, g.Grant
	}
	b, err := marshalCompact(rec)
	if err != nil || b != a.Params || id != a.ID {
		return errors.New("noncanonical workload decision")
	}
	return nil
}

func strictDecode(s string, v any) error {
	d := json.NewDecoder(bytes.NewReader([]byte(s)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

func marshalCompact(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// WorkloadParams is the canonical params text of a record.
func WorkloadParams(rec any) (string, error) { return marshalCompact(rec) }

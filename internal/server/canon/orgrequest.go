package canon

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// ObjectOrgRequest is a host's organisation request (docs/API.md "Organisation requests"):
// action "create" (create the organisation and admit the host, one tap) or "deny"; id = the
// request's ID; key "plan" = api.OrgRequestCreatePlan or api.OrgRequestDenyPlan as compact
// JSON. Admitting a host to an organisation that exists is the ordinary org_host:admit.
const ObjectOrgRequest = "org_request"

func init() {
	objectActions[ObjectOrgRequest] = []string{"create", ActionDeny}
}

var (
	orgRequestID    = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`) // a ULID (ids.New)
	orgRequestTitle = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}$`)
)

// validRecord checks a signed request record against the action's id. The reason is not in
// it: free text the host wrote is never signed.
func validRecord(a Action, r api.OrgRequestRecord) bool {
	ref := r.ID
	if len(ref) > 6 {
		ref = ref[len(ref)-6:]
	}
	return r.ID == a.ID && orgRequestID.MatchString(r.ID) && r.Ref == strings.ToUpper(ref) && config.ValidName(r.Host) && r.Address != "" &&
		config.ValidName(r.Slug) && (r.Create && orgRequestTitle.MatchString(r.Title) && strings.TrimSpace(r.Title) == r.Title || !r.Create && r.Title == "")
}

// validateOrgRequest checks a signed organisation request decision: the exact encoding and
// what the plan can contain without the store. Whether it matches the request, the host and
// the catalogue is checked at challenge and again inside the apply transaction.
func validateOrgRequest(a Action) error {
	if len(a.Plan) > 16<<10 {
		return errors.New("invalid organisation request plan")
	}
	switch a.Action {
	case "create":
		var p api.OrgRequestCreatePlan
		if json.Unmarshal([]byte(a.Plan), &p) != nil {
			return errors.New("invalid organisation request plan")
		}
		b, err := json.Marshal(p)
		if err != nil || string(b) != a.Plan || p.Auto == nil {
			return errors.New("noncanonical organisation request plan")
		}
		h := p.Host
		if !lowerHex(p.Owner, 32) || !validRecord(a, p.Request) || !lowerHex(p.Org.ID, 32) || p.Org.Slug != p.Request.Slug || p.Org.Revision != 0 ||
			!orgRequestTitle.MatchString(p.Org.Title) || strings.TrimSpace(p.Org.Title) != p.Org.Title || p.ResultRevision != 1 {
			return errors.New("invalid organisation request binding")
		}
		if h.ID <= 0 || h.Enrollment == "" || h.Name != p.Request.Host || h.Fingerprint == "" || (h.Class != "agent" && h.Class != "owner-device") || h.Active || h.Generation != 0 || p.Generation != 1 || len(p.Auto) != 0 {
			return errors.New("invalid organisation request admission")
		}
		pol := p.Policy
		if pol.Default <= 0 || pol.Default > pol.Soft || pol.Soft > 315360000 || pol.StandingDefault < 0 || pol.StandingDefault > pol.StandingSoft || pol.StandingSoft > 315360000 {
			return errors.New("invalid organisation request policy")
		}
	case ActionDeny:
		var p api.OrgRequestDenyPlan
		if json.Unmarshal([]byte(a.Plan), &p) != nil {
			return errors.New("invalid organisation request plan")
		}
		b, err := json.Marshal(p)
		if err != nil || string(b) != a.Plan {
			return errors.New("noncanonical organisation request plan")
		}
		if !lowerHex(p.Owner, 32) || !validRecord(a, p.Request) {
			return errors.New("invalid organisation request binding")
		}
	default:
		return errors.New("invalid organisation request action")
	}
	return nil
}

package canon

import (
	"encoding/base64"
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

// ObjectOrgRequestSettings is the broker-wide settings of organisation requests: action
// "replace", id OrgRequestSettingsID, key "plan" = api.OrgRequestSettingsPlan as compact JSON.
const (
	ObjectOrgRequestSettings = "org_request_settings"
	OrgRequestSettingsID     = "org-requests"
)

func init() {
	objectActions[ObjectOrgRequest] = []string{"create", ActionDeny}
	objectActions[ObjectOrgRequestSettings] = []string{"replace"}
}

// validPolicy is the policy record's own bounds (aqmasd adds the configured minimum).
func validPolicy(p api.DurationPolicy) bool {
	return p.Default > 0 && p.Default <= p.Soft && p.Soft <= 315360000 && p.StandingDefault >= 0 && p.StandingDefault <= p.StandingSoft && p.StandingSoft <= 315360000
}

// validateOrgRequestSettings checks a signed settings replacement: the exact encoding, the
// fixed id, and each default policy's bounds. Whether old and the revision are current is
// checked at challenge and inside the apply transaction.
func validateOrgRequestSettings(a Action) error {
	var p api.OrgRequestSettingsPlan
	if len(a.Plan) > 8<<10 || json.Unmarshal([]byte(a.Plan), &p) != nil {
		return errors.New("invalid organisation request settings")
	}
	b, err := json.Marshal(p)
	if err != nil || string(b) != a.Plan {
		return errors.New("noncanonical organisation request settings")
	}
	if a.Action != "replace" || a.ID != OrgRequestSettingsID || !lowerHex(p.Owner, 32) || p.ResultRevision < 1 {
		return errors.New("invalid organisation request settings binding")
	}
	for _, s := range []api.OrgRequestSettings{p.Old, p.New} {
		if s.DefaultPolicy != nil && !validPolicy(*s.DefaultPolicy) {
			return errors.New("invalid default policy")
		}
	}
	return nil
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
		if k := p.ScopeKey; k != nil && (!rawB64Len(k.Credential, 1, 1023) || !rawB64Len(k.Salt, 32, 32) || !rawB64Len(k.Public, 65, 65)) {
			return errors.New("invalid organisation scope key binding")
		}
		if k := p.ScopeKey; k != nil {
			if pub, _ := base64.RawURLEncoding.DecodeString(k.Public); pub[0] != 4 {
				return errors.New("invalid organisation scope key binding")
			}
		}
		if !validPolicy(p.Policy) {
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

// rawB64Len: canonical unpadded base64url of min..max bytes.
func rawB64Len(s string, min, max int) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && base64.RawURLEncoding.EncodeToString(b) == s && len(b) >= min && len(b) <= max
}

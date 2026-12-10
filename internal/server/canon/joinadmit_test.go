package canon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// An enrolment approval that also admits the host (decision 261210-160000-01).
func TestJoinAdmitText(t *testing.T) {
	auto, services := []api.AutoAccess{}, []api.CatalogueService{}
	plan := func(edit func(*api.CatalogueChange)) string {
		c := api.CatalogueChange{Owner: strings.Repeat("f", 32), Org: api.CatalogueNode{ID: strings.Repeat("a", 32), Slug: "client-a", Title: "Client A", Revision: 3}, Auto: &auto, Resources: &services, ResultRevision: 1}
		if edit != nil {
			edit(&c)
		}
		b, _ := json.Marshal(c)
		return string(b)
	}
	enrol := Action{Action: ActionApprove, Object: ObjectEnrollment, ID: "01ENROL", RequestingHost: "kiosk-3", Kind: "enrollment", KeyFingerprint: "SHA256:k", Class: "agent", Address: "192.0.2.40"}

	t.Run("v2 with the plan, round trip", func(t *testing.T) {
		a := enrol
		a.Plan = plan(nil)
		text, err := Build(a, NewNonce(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, `"v":2`) || !strings.Contains(text, `"plan":`) {
			t.Fatalf("text %s", text)
		}
		s, err := Parse(text)
		if err != nil || s.Plan != a.Plan || s.RequestingHost != "kiosk-3" {
			t.Fatalf("parse: %v %+v", err, s)
		}
	})
	t.Run("without a plan: v1, byte for byte as before", func(t *testing.T) {
		at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		text, err := Build(enrol, "NONCE", at)
		want := `{"action":"approve","address":"192.0.2.40","class":"agent","id":"01ENROL","issued_at":"2026-12-10T12:00:00Z","key_fingerprint":"SHA256:k","kind":"enrollment","nonce":"NONCE","object":"enrollment","replaces":false,"replaces_id":"","requesting_host":"kiosk-3","standing_hours":0,"ttl_seconds":0,"v":1}`
		if err != nil || text != want {
			t.Fatalf("got %s (%v)", text, err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		bad := map[string]Action{}
		withPlan := func(p string, edit func(*Action)) Action {
			a := enrol
			a.Plan = p
			if edit != nil {
				edit(&a)
			}
			return a
		}
		bad["a deny"] = withPlan(plan(nil), func(a *Action) { a.Action = ActionDeny })
		bad["a ttl"] = withPlan(plan(nil), func(a *Action) { a.TTLSeconds = 60 })
		bad["a host in the plan"] = withPlan(plan(func(c *api.CatalogueChange) { c.Host = &api.CatalogueHost{Enrollment: "01ENROL"} }), nil)
		bad["result revision 2"] = withPlan(plan(func(c *api.CatalogueChange) { c.ResultRevision = 2 }), nil)
		bad["no automatic access list"] = withPlan(plan(func(c *api.CatalogueChange) { c.Auto = nil }), nil)
		bad["another field"] = withPlan(plan(func(c *api.CatalogueChange) { c.Kind = "env-set" }), nil)
		bad["not canonical JSON"] = withPlan(strings.Replace(plan(nil), `{"owner_id"`, `{ "owner_id"`, 1), nil)
		bad["an org binding"] = withPlan(plan(nil), func(a *Action) { a.OrgID = strings.Repeat("a", 32) })
		for name, a := range bad {
			if text, err := Build(a, NewNonce(), time.Now()); err == nil {
				t.Errorf("%s: built %s", name, text)
			}
		}
		// A v2 enrolment text without its plan, or a v1 one with a plan, does not parse.
		a := enrol
		a.Plan = plan(nil)
		text, err := Build(a, NewNonce(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(text), &m)
		delete(m, "plan")
		noPlan, _ := json.Marshal(m)
		m["plan"], m["v"] = a.Plan, 1
		v1Plan, _ := json.Marshal(m)
		for _, x := range []string{string(noPlan), string(v1Plan)} {
			if _, err := Parse(x); err == nil {
				t.Errorf("parsed %s", x)
			}
		}
	})
}

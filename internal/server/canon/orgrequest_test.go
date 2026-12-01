package canon

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The vectors are shared with the web UI's verifier (web/test/orgrequests.test.ts): what one
// side signs the other must parse, and both must refuse the same malformed or contradictory
// text.
func TestOrgRequestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../web/test/fixtures/org-request-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Valid           []struct{ Action, Note, Text string }
		Invalid         []struct{ Why, Text string }
		SettingsValid   []struct{ Note, Text string } `json:"settings_valid"`
		SettingsInvalid []struct{ Why, Text string }  `json:"settings_invalid"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) < 3 || len(v.Invalid) < 20 {
		t.Fatalf("vectors missing: %d valid, %d invalid", len(v.Valid), len(v.Invalid))
	}
	for _, c := range v.Valid {
		sg, err := Parse(c.Text)
		if err != nil {
			t.Errorf("valid %s vector refused: %v\n%s", c.Note, err, c.Text)
			continue
		}
		if sg.Object != ObjectOrgRequest || sg.Action.Action != c.Action || sg.V != 2 || sg.OrgID != "" || sg.Kind != "" {
			t.Errorf("parsed %+v", sg.Action)
		}
		if again, err := Build(sg.Action, sg.Nonce, sg.IssuedAt); err != nil || again != c.Text {
			t.Errorf("round trip: %v\n%s\n%s", err, c.Text, again)
		}
	}
	for _, c := range v.Invalid {
		if _, err := Parse(c.Text); err == nil {
			t.Errorf("invalid vector accepted (%s): %s", c.Why, c.Text)
		}
	}
	if len(v.SettingsValid) < 2 || len(v.SettingsInvalid) < 10 {
		t.Fatalf("settings vectors missing: %d valid, %d invalid", len(v.SettingsValid), len(v.SettingsInvalid))
	}
	for _, c := range v.SettingsValid {
		sg, err := Parse(c.Text)
		if err != nil || sg.Object != ObjectOrgRequestSettings || sg.ID != OrgRequestSettingsID || sg.V != 2 {
			t.Errorf("valid settings vector %s: %v", c.Note, err)
			continue
		}
		if again, err := Build(sg.Action, sg.Nonce, sg.IssuedAt); err != nil || again != c.Text {
			t.Errorf("round trip: %v\n%s\n%s", err, c.Text, again)
		}
	}
	for _, c := range v.SettingsInvalid {
		if _, err := Parse(c.Text); err == nil {
			t.Errorf("invalid settings vector accepted (%s): %s", c.Why, c.Text)
		}
	}
}

// The plans are encoded in declaration order with Go's escaping; the free-form reason has no
// field to go in.
func TestOrgRequestPlanEncoding(t *testing.T) {
	rec := api.OrgRequest{ID: "01KB2F8Z6S0N4J6C1R9V7Y3QWX", Ref: "7Y3QWX", Host: "build-1", Address: "192.0.2.21", Slug: "acme", Title: "A<b>&c", Reason: "never signed", Create: true}.Record()
	p := api.OrgRequestCreatePlan{Owner: strings.Repeat("0", 32), Request: rec, Org: api.CatalogueNode{ID: strings.Repeat("f", 32), Slug: "acme", Title: "Acme"},
		Policy: api.DurationPolicy{Default: 60, Soft: 60}, ResultRevision: 1, Host: api.CatalogueHost{ID: 1, Enrollment: "E", Name: "build-1", Fingerprint: "ab", Class: "agent"}, Generation: 1, Auto: []api.AutoAccess{}}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"owner_id":"00000000000000000000000000000000","request":{"id":"01KB2F8Z6S0N4J6C1R9V7Y3QWX","ref":"7Y3QWX","host":"build-1","address":"192.0.2.21","slug":"acme","title":"A\u003cb\u003e\u0026c","create":true},` +
		`"organisation":{"id":"ffffffffffffffffffffffffffffffff","slug":"acme","title":"Acme","revision":0},"new_policy":{"default_seconds":60,"soft_cap_seconds":60,"indefinite":false,"standing_default_seconds":0,"standing_soft_cap_seconds":0,"standing_indefinite":false},` +
		`"result_revision":1,"host":{"row_id":1,"enrollment":"E","name":"build-1","fingerprint":"ab","class":"agent","active":false,"generation":0},"admission_generation":1,"auto_access":[]}`
	if string(b) != want {
		t.Fatalf("plan\n%s\nwant\n%s", b, want)
	}
	if strings.Contains(string(b), "never signed") {
		t.Fatal("the reason is in the plan")
	}
	// A title the catalogue refuses cannot be signed (the record's title follows the same rule).
	a := Action{Object: ObjectOrgRequest, Action: "create", ID: rec.ID, Plan: string(b)}
	if _, err := Build(a, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", time.Now()); err == nil {
		t.Fatal("a title with markup was accepted")
	}
	p.Request.Title = "Acme"
	b, _ = json.Marshal(p)
	a.Plan = string(b)
	if _, err := Build(a, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Nothing but the plan rides along.
	a.TTLSeconds = 60
	if _, err := Build(a, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", time.Now()); err == nil {
		t.Fatal("a duration was carried")
	}
}

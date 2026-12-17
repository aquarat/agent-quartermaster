package canon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

const treeID = "01JBBBBBBBBBBBBBBBBBBBBBBB"

func TestTreeReadCanonical(t *testing.T) {
	r := api.TreeReadRecord{Address: "192.0.2.7", Enrollment: "E", Host: "web-01", Path: "fleet/hosts/web-01", Request: treeID, StandingSeconds: 3600, TTLSeconds: 1800}
	params, err := TreeParams(r)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"address":"192.0.2.7","enrollment":"E","host":"web-01","path":"fleet/hosts/web-01","request":"` + treeID + `","standing_seconds":3600,"ttl_seconds":1800}`; params != want {
		t.Fatalf("params\n got %s\nwant %s", params, want)
	}
	text, err := Build(Action{Object: ObjectTree, Action: TreeReadApprove, ID: treeID, Params: params}, NewNonce(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if sg, err := Parse(text); err != nil || sg.Params != params || sg.V != 1 {
		t.Fatalf("parse: %v %+v", err, sg)
	}
	// A refusal adds no "don't ask again"; nothing beyond the ceilings; no other id; paths
	// only in canonical form.
	bad := []api.TreeReadRecord{r, r, r, r, r, r, r}
	bad[0].StandingSeconds = api.TreeMaxRuleSeconds + 1
	bad[1].TTLSeconds = api.TreeMaxReadSeconds + 1
	bad[2].TTLSeconds = 0
	bad[3].Path = "fleet/../audit"
	bad[4].Request = "01JCCCCCCCCCCCCCCCCCCCCCCC"
	bad[5].Path = "secrets/x"
	bad[6].StandingSeconds = -1
	for i, b := range bad {
		p, _ := TreeParams(b)
		if _, err := Build(Action{Object: ObjectTree, Action: TreeReadApprove, ID: treeID, Params: p}, NewNonce(), time.Now()); err == nil {
			t.Errorf("bad read record %d accepted", i)
		}
	}
	if _, err := Build(Action{Object: ObjectTree, Action: TreeReadDeny, ID: treeID, Params: params}, NewNonce(), time.Now()); err == nil {
		t.Error("a refusal with standing_seconds accepted")
	}
	// Not the canonical spelling: refused.
	if _, err := Build(Action{Object: ObjectTree, Action: TreeReadApprove, ID: treeID, Params: strings.Replace(params, `"address"`, ` "address"`, 1)}, NewNonce(), time.Now()); err == nil {
		t.Error("noncanonical params accepted")
	}
	if _, err := Build(Action{Object: ObjectTree, Action: TreeReadApprove, ID: treeID, Params: strings.Replace(params, `{`, `{"extra":1,`, 1)}, NewNonce(), time.Now()); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestTreeWriteCanonical(t *testing.T) {
	w := api.TreeWriteRecord{Address: "192.0.2.7", Enrollment: "E", Host: "web-01", Request: treeID, Writes: []api.TreeChange{
		{Action: TreeActionFleetOff, New: json.RawMessage(`"off"`), Old: json.RawMessage(`"follow"`), Path: "fleet/autoupgrade", Revision: 3},
		{Action: TreeActionOrgPolicy, New: json.RawMessage(`600`), Old: json.RawMessage(`3600`), Path: "catalogue/acme/policy/default_seconds", Revision: 2},
	}}
	params, err := TreeParams(w)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(params, `{"action":"fleet:off","new":"off","old":"follow","path":"fleet/autoupgrade","revision":3}`) {
		t.Fatalf("params %s", params)
	}
	if _, err := Build(Action{Object: ObjectTree, Action: TreeWriteApprove, ID: treeID, Params: params}, NewNonce(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for i, mut := range []func(*api.TreeWriteRecord){
		func(r *api.TreeWriteRecord) { r.Writes = nil },
		func(r *api.TreeWriteRecord) { r.Writes[0].Action = "passkey:remove" },
		func(r *api.TreeWriteRecord) { r.Writes[0].New = json.RawMessage(`"follow"`) }, // old == new
		func(r *api.TreeWriteRecord) { r.Writes[1].New = json.RawMessage(`6e2`) },
		func(r *api.TreeWriteRecord) { r.Writes[1].New = json.RawMessage(`"Long free text"`) },
		func(r *api.TreeWriteRecord) { r.Writes[1].Path = r.Writes[0].Path },
		func(r *api.TreeWriteRecord) { r.Writes[1].Path = "catalogue/acme/policy/../x" },
		func(r *api.TreeWriteRecord) { r.Host = "Web 01" },
		func(r *api.TreeWriteRecord) { r.Writes[1].Old = json.RawMessage(`null`) },    // only a creation replaces nothing
		func(r *api.TreeWriteRecord) { r.Writes[1].New = json.RawMessage(`null`) },    // nothing is written as null
		func(r *api.TreeWriteRecord) { r.Writes[1].Action = TreeActionServiceCreate }, // a creation replaces nothing
	} {
		r := w
		r.Writes = append([]api.TreeChange(nil), w.Writes...)
		mut(&r)
		p, _ := TreeParams(r)
		if _, err := Build(Action{Object: ObjectTree, Action: TreeWriteApprove, ID: treeID, Params: p}, NewNonce(), time.Now()); err == nil {
			t.Errorf("bad write record %d accepted", i)
		}
	}
	// Every action of the second increment, a creation with a null old value among them.
	all := api.TreeWriteRecord{Address: "192.0.2.7", Enrollment: "E", Host: "web-01", Request: treeID}
	for i, a := range TreeActions {
		c := api.TreeChange{Action: a, New: json.RawMessage(`false`), Old: json.RawMessage(`true`), Path: "catalogue/acme/x" + string(rune('a'+i)), Revision: i}
		if a == TreeActionServiceCreate {
			c.New, c.Old, c.Path = json.RawMessage(`"billing"`), json.RawMessage(`null`), "catalogue/acme/services/billing/title"
		}
		if a == TreeActionSetCreate {
			c.New, c.Old, c.Path = json.RawMessage(`"invoices"`), json.RawMessage(`null`), "catalogue/acme/services/billing/invoices/title"
		}
		all.Writes = append(all.Writes, c)
	}
	p, _ := TreeParams(all)
	if _, err := Build(Action{Object: ObjectTree, Action: TreeWriteApprove, ID: treeID, Params: p}, NewNonce(), time.Now()); err != nil {
		t.Fatalf("every action: %v", err)
	}
	if !strings.Contains(p, `"new":"billing","old":null`) {
		t.Fatalf("a creation's old value: %s", p)
	}
	// The same change the page's test encodes (web/test/tree.dom.test.ts), byte for byte.
	one, _ := TreeParams(api.TreeChange{Action: TreeActionServiceCreate, New: json.RawMessage(`"billing"`), Old: json.RawMessage(`null`), Path: "catalogue/acme/services/billing/title", Revision: 2})
	if want := `{"action":"service:create","new":"billing","old":null,"path":"catalogue/acme/services/billing/title","revision":2}`; one != want {
		t.Fatalf("creation\n got %s\nwant %s", one, want)
	}
	// A creation stored and read back (json.RawMessage null) is the same record.
	var back api.TreeWriteRecord
	if err := json.Unmarshal([]byte(p), &back); err != nil {
		t.Fatal(err)
	}
	if again, _ := TreeParams(back); again != p {
		t.Fatalf("round trip\n got %s\nwant %s", again, p)
	}
}

// An approval never creates an item titled other than its name (owner, 2026-12-17); a refusal
// of such a batch (proposed before the rule) still verifies, so the owner can clear the card.
func TestTreeCreateTitleIsName(t *testing.T) {
	for _, c := range []struct {
		path, title string
		ok          bool
	}{
		{"catalogue/acme/services/billing/title", `"billing"`, true},
		{"catalogue/acme/services/billing/a1/title", `"a1"`, true},
		{"catalogue/acme/services/billing/a1/title", `"production"`, false},
		{"catalogue/acme/services/billing/title", `"invoices"`, false},
	} {
		action := TreeActionSetCreate
		if strings.Count(c.path, "/") == 4 {
			action = TreeActionServiceCreate
		}
		rec := api.TreeWriteRecord{Address: "192.0.2.7", Enrollment: "E", Host: "web-01", Request: treeID,
			Writes: []api.TreeChange{{Action: action, New: json.RawMessage(c.title), Old: json.RawMessage(`null`), Path: c.path, Revision: 1}}}
		p, _ := TreeParams(rec)
		_, err := Build(Action{Object: ObjectTree, Action: TreeWriteApprove, ID: treeID, Params: p}, NewNonce(), time.Now())
		if (err == nil) != c.ok {
			t.Fatalf("%s = %s: approve err %v, want ok %v", c.path, c.title, err, c.ok)
		}
		if _, err := Build(Action{Object: ObjectTree, Action: TreeWriteDeny, ID: treeID, Params: p}, NewNonce(), time.Now()); err != nil {
			t.Fatalf("%s = %s: a refusal must verify: %v", c.path, c.title, err)
		}
	}
	if got := string(TreeCreateTitle("catalogue/acme/services/billing/a1/title")); got != `"a1"` {
		t.Fatalf("TreeCreateTitle: %s", got)
	}
}

package canon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

func execAction() Action {
	a := Action{Object: ObjectRequest, Action: ActionApprove, ID: "request", Kind: KindExec, TTLSeconds: 60, Class: "agent", Address: "192.0.2.5", RequestingHost: "builder",
		Target: "web-1", TargetAddress: "192.0.2.61", TargetPort: 22, LoginUser: "alice", Principal: "alice@web-1", KeyFingerprint: "SHA256:k",
		Argv: `["systemctl","status","nginx.service"]`, Env: `[]`, ExecFlags: "", ExecAnalysis: `[]`, ExecHelper: ".local/bin/aqmas",
		ScopeBinding: api.ScopeBinding{OrgID: strings.Repeat("a", 32), OrgTitle: "personal", OrgSlug: "personal", ServiceID: strings.Repeat("b", 32), ServiceTitle: "fleet", ServiceSlug: "fleet",
			SetID: strings.Repeat("c", 32), SetSlug: "web-1", SetTitle: "web-1", PolicyRevision: 1, SetRevision: 1, ServiceRevision: 1, AdmissionGeneration: 3, HostID: "enrollment",
			ProfileRevision: strings.Repeat("e", 64), SSHCA: "SHA256:ca", HostKey: "unpinned", CertProfile: execspec.CertProfile, SoftCap: 3600, HardCap: 7200, OffersStanding: true, StandingSoftCap: 86400}}
	return a
}

func TestExecRoundTrip(t *testing.T) {
	a := execAction()
	text, err := Build(a, NewNonce(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(text)
	if err != nil || s.V != 2 || s.Action != a {
		t.Fatal("exec canonical did not round trip", err)
	}
	if !strings.Contains(text, `"argv":"[\"systemctl\",\"status\",\"nginx.service\"]"`) {
		t.Fatal(text)
	}
	a.StandingSeconds = 3600
	if _, err := Build(a, NewNonce(), time.Now()); err != nil {
		t.Fatal("ordinary exec with don't-ask-again:", err)
	}
	for _, bad := range []string{
		strings.Replace(text, `"cert_profile":"source-address;force-command"`, `"cert_profile":"source-address;permit-pty;permit-port-forwarding"`, 1),
		strings.Replace(text, `"ttl_seconds":60`, `"ttl_seconds":1800`, 1),
		strings.Replace(text, `"env":"[]"`, `"env":"[ ]"`, 1),
		strings.Replace(text, `"stdin_bytes":0`, `"stdin_bytes":3`, 1),
		strings.Replace(text, `\"systemctl\"`, `\"bash\"`, 1), // flags would be "interpreter"
		strings.Replace(text, `"template":""`, `"template":"x"`, 1),
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	mods := map[string]func(*Action){
		"high with standing": func(a *Action) { a.Argv, a.ExecFlags, a.StandingSeconds = `["sudo","id"]`, "privilege", 60 },
		"root unflagged":     func(a *Action) { a.LoginUser, a.Principal = "root", "root@web-1" },
		"unsorted env":       func(a *Action) { a.Env = `["B=1","A=1"]` },
		"bad helper":         func(a *Action) { a.ExecHelper = "~/aqmas" },
		"v1":                 func(a *Action) { a.ScopeBinding = api.ScopeBinding{CertProfile: execspec.CertProfile} },
		"standing hours":     func(a *Action) { a.StandingHours = 1 },
	}
	for name, f := range mods {
		b := execAction()
		f(&b)
		if _, err := Build(b, NewNonce(), time.Now()); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	b := execAction()
	b.LoginUser, b.Principal, b.ExecFlags = "root", "root@web-1", "root"
	if _, err := Build(b, NewNonce(), time.Now()); err != nil {
		t.Fatal("root exec:", err)
	}
}

// The static analysis's findings are signed (exec_analysis); a high one adds the flag
// "analysis", which is then required: the signed flags are exactly the classifier's plus it.
func TestExecAnalysisSigned(t *testing.T) {
	rm := `[{"code":"destructive.rm-broad","severity":"high","word":2,"start":0,"end":1}]`
	ok := map[string]func(*Action){
		"a high finding": func(a *Action) { a.Argv, a.ExecAnalysis, a.ExecFlags = `["rm","-rf","/"]`, rm, "analysis" },
		"an info finding": func(a *Action) {
			a.Argv, a.ExecAnalysis = `["rm","-r","/tmp/x"]`, `[{"code":"destructive.rm-recursive","severity":"info","word":2,"start":0,"end":6}]`
		},
		"with other flags": func(a *Action) {
			a.Argv, a.ExecAnalysis, a.ExecFlags = `["sudo","rm","-rf","/"]`, `[{"code":"destructive.rm-broad","severity":"high","word":3,"start":0,"end":1}]`, "analysis,privilege"
		},
		"a finding on stdin": func(a *Action) {
			a.Argv, a.StdinBytes, a.StdinSHA256, a.ExecAnalysis, a.ExecFlags = `["sh"]`, 20, strings.Repeat("a", 64), `[{"code":"service.reboot","severity":"high","word":-1,"start":0,"end":6}]`, "analysis,interpreter"
		},
	}
	for name, f := range ok {
		a := execAction()
		f(&a)
		text, err := Build(a, NewNonce(), time.Now())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s, err := Parse(text); err != nil || s.Action != a {
			t.Errorf("%s: round trip: %v", name, err)
		}
	}
	bad := map[string]func(*Action){
		"high finding, flag missing":  func(a *Action) { a.Argv, a.ExecAnalysis = `["rm","-rf","/"]`, rm },
		"flag without a high finding": func(a *Action) { a.ExecFlags = "analysis" },
		"no analysis key value":       func(a *Action) { a.ExecAnalysis = "" },
		"refuse signed": func(a *Action) {
			a.ExecAnalysis = `[{"code":"dynamic.eval","severity":"refuse","word":0,"start":0,"end":1}]`
		},
		"wrong severity": func(a *Action) {
			a.Argv, a.ExecAnalysis = `["rm","-rf","/"]`, `[{"code":"destructive.rm-broad","severity":"info","word":2,"start":0,"end":1}]`
		},
		"span outside the word": func(a *Action) {
			a.ExecAnalysis, a.ExecFlags = `[{"code":"service.reboot","severity":"high","word":0,"start":0,"end":99}]`, "analysis"
		},
		"stdin finding without stdin": func(a *Action) {
			a.ExecAnalysis, a.ExecFlags = `[{"code":"service.reboot","severity":"high","word":-1,"start":0,"end":0}]`, "analysis"
		},
		"other flag invented": func(a *Action) { a.Argv, a.ExecAnalysis, a.ExecFlags = `["rm","-rf","/"]`, rm, "analysis,interpreter" },
	}
	for name, f := range bad {
		a := execAction()
		f(&a)
		if _, err := Build(a, NewNonce(), time.Now()); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	// Only requests carry it.
	a := execAction()
	a.Object, a.Action, a.ExecHelper, a.ExecAnalysis, a.TTLSeconds = ObjectGrant, ActionRevoke, "", rm, 0
	if _, err := Build(a, NewNonce(), time.Now()); err == nil {
		t.Error("a grant carried exec_analysis")
	}
}

func TestExecTemplatesPlan(t *testing.T) {
	min, max := int64(1), int64(500)
	tp := api.ExecTemplate{ID: strings.Repeat("1", 32), Name: "unit-status", Targets: []string{strings.Repeat("c", 32)}, Users: []string{"alice"},
		Argv: []string{"systemctl", "status", "--lines={n}", "nginx.service"}, Params: []api.ExecParam{{Name: "n", Type: "int", Min: &min, Max: &max}}, Approval: "auto", MaxPerHour: 60}
	c := api.ExecTemplatesChange{Owner: strings.Repeat("f", 32), Org: api.CatalogueNode{ID: strings.Repeat("a", 32), Slug: "personal", Title: "personal", Revision: 0},
		Old: []api.ExecTemplate{}, New: []api.ExecTemplate{tp}, ResultRevision: 1}
	plan, _ := json.Marshal(c)
	a := Action{Object: ObjectExecTemplates, Action: "replace", ID: c.Org.ID, Plan: string(plan)}
	text, err := Build(a, NewNonce(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Parse(text); err != nil || s.V != 2 || s.Plan != a.Plan {
		t.Fatal(err)
	}
	c.New[0].Argv[0] = "bash"
	plan, _ = json.Marshal(c)
	if _, err := Build(Action{Object: ObjectExecTemplates, Action: "replace", ID: c.Org.ID, Plan: string(plan)}, NewNonce(), time.Now()); err == nil {
		t.Fatal("auto shell template signed")
	}
	// The list being replaced may hold an auto template stored under older lists that carries
	// a flag by today's: the change that removes it (or makes it a tap template) can be signed.
	c.Old, c.New, c.Org.Revision, c.ResultRevision = []api.ExecTemplate{c.New[0]}, []api.ExecTemplate{}, 1, 2
	plan, _ = json.Marshal(c)
	if _, err := Build(Action{Object: ObjectExecTemplates, Action: "replace", ID: c.Org.ID, Plan: string(plan)}, NewNonce(), time.Now()); err != nil {
		t.Fatalf("removing a stored template that is flagged now: %v", err)
	}
	c.Old[0].Users = []string{"root"}
	plan, _ = json.Marshal(c)
	if _, err := Build(Action{Object: ObjectExecTemplates, Action: "replace", ID: c.Org.ID, Plan: string(plan)}, NewNonce(), time.Now()); err == nil {
		t.Fatal("a malformed current list signed")
	}
}

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

type execEnv struct {
	*env
	agent *http.Client
}

func newExecEnv(t *testing.T) *execEnv {
	t.Helper()
	cfg := testConfig(t.TempDir())
	cfg.Targets[0].ExecHelper = ".local/bin/aqmas"
	cfg.Targets = append(cfg.Targets,
		config.Target{Name: "web-1", Address: "192.0.2.62", Port: 22, Users: []string{"alice", "root"}, ExecHelper: "/usr/local/bin/aqmas", ExecCAFile: "/etc/ssh/aqmas_user_ca.pub"},
		config.Target{Name: "vault-1", Address: "192.0.2.63", Port: 22, Users: []string{"alice"}, HighRisk: true, ExecHelper: ".local/bin/aqmas"},
		config.Target{Name: "plain-1", Address: "192.0.2.64", Port: 22, Users: []string{"alice"}})
	requireNoError(t, cfg.Validate())
	e := newEnvWith(t, cfg, nil)
	e.setupOwner()
	cert := e.enrollHost("workload")
	organise(t, e)
	return &execEnv{env: e, agent: e.agentClient(&cert)}
}

func (x *execEnv) ask(target, user string, argv []string, mod func(*api.ExecRequest)) (api.RequestCreated, ssh.PublicKey, int) {
	x.t.Helper()
	pub, line := newSSHKey(x.t)
	er := &api.ExecRequest{TargetHost: target, LoginUser: user, PublicKey: line, Argv: argv}
	if mod != nil {
		mod(er)
	}
	var rc api.RequestCreated
	st, err := agentDo(x.t, x.agent, "POST", x.env.agent.URL+"/v1/requests", api.AccessRequest{Kind: api.KindExec, Exec: er, Reason: "test", Requester: api.Requester{Tool: "other", User: "alice"}}, &rc)
	requireNoError(x.t, err)
	return rc, pub, st
}

// scopedChallenge is e.challenge for canonical v2 (uiCheck is the v1 page's check).
func (x *execEnv) scopedChallenge(path string, req api.ChallengeRequest) (challengeResp, canon.Signed, int) {
	x.t.Helper()
	var cr challengeResp
	st := x.webDo("POST", path+"/challenge", req, &cr)
	if st != 200 {
		return cr, canon.Signed{}, st
	}
	sg, err := canon.Parse(cr.Canonical)
	requireNoError(x.t, err)
	return cr, sg, st
}

func (x *execEnv) decideExec(id string, req api.ChallengeRequest) (canon.Signed, int) {
	x.t.Helper()
	cr, sg, st := x.scopedChallenge("/api/ui/requests/"+id, req)
	if st != 200 {
		return sg, st
	}
	return sg, x.decide("/api/ui/requests/"+id, "decide", cr, nil)
}

func (x *execEnv) certOf(rs api.RequestStatus) *ssh.Certificate {
	x.t.Helper()
	if rs.Grant == nil || rs.Grant.SSH == nil || rs.Grant.SSH.Certificate == "" {
		x.t.Fatalf("no certificate in %+v", rs)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rs.Grant.SSH.Certificate))
	requireNoError(x.t, err)
	return k.(*ssh.Certificate)
}

func (x *execEnv) audited(action string) int {
	var n int
	requireNoError(x.t, x.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action=?`, action).Scan(&n))
	return n
}

func TestExecApproveOnceAndCertificate(t *testing.T) {
	x := newExecEnv(t)
	argv := []string{"systemctl", "status", "--no-pager", "nginx.service"}
	rc, pub, st := x.ask("db-1", "alice", argv, func(r *api.ExecRequest) { r.Stdin = []byte("hello\n"); r.Env = []string{"APP_B=2", "APP_A=1 x"} })
	mustStatus(t, "create", st, 201)
	if rc.Status != api.StatusPending {
		t.Fatalf("status %s", rc.Status)
	}
	var item api.PendingItem
	mustStatus(t, "card", x.webDo("GET", "/api/ui/requests/"+rc.ID, nil, &item), 200)
	if item.Kind != api.KindExec || item.Exec == nil || !slices.Equal(item.Exec.Argv, argv) || item.Exec.Tier != "ordinary" || string(item.Exec.Stdin) != "hello\n" ||
		item.Exec.Env[0] != "APP_A=1 x" || item.Exec.Helper != ".local/bin/aqmas" || item.TTLMax != 60 {
		t.Fatalf("card %+v", item.Exec)
	}
	sg, st := x.decideExec(rc.ID, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "approve", st, 200)
	if sg.Kind != api.KindExec || sg.Argv != execspec.EncodeArgv(argv) || sg.Env != `["APP_A=1 x","APP_B=2"]` || sg.StdinBytes != 6 || sg.CertProfile != execspec.CertProfile || sg.TTLSeconds != 60 {
		t.Fatalf("signed %+v", sg.Action)
	}
	rs, st := x.status(x.agent, rc.ID, "")
	mustStatus(t, "status", st, 200)
	cert := x.certOf(rs)
	if rs.DecidedBy != "owner" || len(cert.Extensions) != 0 || len(cert.CriticalOptions) != 2 || cert.CriticalOptions["source-address"] == "" || cert.ValidPrincipals[0] != "alice@db-1" ||
		cert.ValidBefore-cert.ValidAfter != 120 || string(cert.Key.Marshal()) != string(pub.Marshal()) {
		t.Fatalf("certificate %+v", cert.Permissions)
	}
	h, tok, err := execspec.ParseForceCommand(cert.CriticalOptions["force-command"])
	requireNoError(t, err)
	tk, err := execspec.ParseTicket(tok, x.s.pki.SSHPublic)
	requireNoError(t, err)
	if h.Path != ".local/bin/aqmas" || !slices.Equal(tk.Argv, argv) || tk.User != "alice" || tk.Target != "db-1" || tk.Grant != rs.Grant.ID || tk.StdinSHA256 != execspec.StdinSHA256([]byte("hello\n")) ||
		rs.Grant.Exec.ForceCommand != cert.CriticalOptions["force-command"] {
		t.Fatalf("ticket %+v", tk)
	}
	again, _ := x.status(x.agent, rc.ID, "")
	if again.Status != api.StatusApproved || again.Grant.SSH.Certificate != "" || !strings.Contains(again.DecisionNote, "once") {
		t.Fatalf("second collection %+v", again)
	}
	if x.audited("exec_cert_delivered") != 1 {
		t.Fatal("delivery not audited once")
	}
}

func TestExecNotCollectedInTime(t *testing.T) {
	x := newExecEnv(t)
	rc, _, _ := x.ask("db-1", "alice", []string{"uptime"}, nil)
	_, st := x.decideExec(rc.ID, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "approve", st, 200)
	x.clock.Advance(3 * time.Minute)
	rs, _ := x.status(x.agent, rc.ID, "")
	if rs.Status != api.StatusRevoked || rs.Grant != nil {
		t.Fatalf("late collection %+v", rs)
	}
}

func TestExecRefusals(t *testing.T) {
	x := newExecEnv(t)
	cases := []struct {
		name, target, user string
		argv               []string
		mod                func(*api.ExecRequest)
		want               int
	}{
		{"no helper", "plain-1", "alice", []string{"id"}, nil, 400},
		{"forgejo", "forgejo", "git", []string{"id"}, nil, 400},
		{"unknown target", "nowhere", "alice", []string{"id"}, nil, 404},
		{"newline", "db-1", "alice", []string{"echo", "a\nb"}, nil, 400},
		{"dash program", "db-1", "alice", []string{"-x"}, nil, 400},
		{"PATH", "db-1", "alice", []string{"id"}, func(r *api.ExecRequest) { r.Env = []string{"PATH=/tmp"} }, 400},
		{"relative cwd", "db-1", "alice", []string{"id"}, func(r *api.ExecRequest) { r.Cwd = "tmp" }, 400},
		{"stdin size", "db-1", "alice", []string{"cat"}, func(r *api.ExecRequest) { r.Stdin = make([]byte, execspec.MaxStdin+1) }, 400},
	}
	for _, c := range cases {
		_, _, st := x.ask(c.target, c.user, c.argv, c.mod)
		if st != c.want {
			t.Errorf("%s: %d, want %d", c.name, st, c.want)
		}
	}
	_, line := newSSHKey(t)
	for name, req := range map[string]api.AccessRequest{
		"ttl":       {Kind: api.KindExec, Reason: "x", TTLSeconds: 600, Exec: &api.ExecRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line, Argv: []string{"id"}}},
		"no reason": {Kind: api.KindExec, Exec: &api.ExecRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line, Argv: []string{"id"}}},
		"ssh too":   {Kind: api.KindExec, Reason: "x", SSH: &api.SSHRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line}, Exec: &api.ExecRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line, Argv: []string{"id"}}},
	} {
		if st, _ := agentDo(t, x.agent, "POST", x.env.agent.URL+"/v1/requests", req, nil); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
}

func TestExecHighTier(t *testing.T) {
	x := newExecEnv(t)
	for _, c := range []struct {
		target, user string
		argv         []string
		flag         string
	}{
		{"web-1", "root", []string{"id"}, "root"},
		{"vault-1", "alice", []string{"id"}, "high-risk-target"},
		{"db-1", "alice", []string{"bash", "-c", "id"}, "interpreter"},
		{"db-1", "alice", []string{"/usr/bin/sudo", "id"}, "privilege"},
	} {
		rc, _, st := x.ask(c.target, c.user, c.argv, nil)
		mustStatus(t, c.flag, st, 201)
		var item api.PendingItem
		x.webDo("GET", "/api/ui/requests/"+rc.ID, nil, &item)
		if item.Risk != "high" || item.Exec.Tier != "high" || !slices.Contains(item.Exec.Flags, c.flag) {
			t.Fatalf("%s: card %+v", c.flag, item.Exec)
		}
		if _, _, st := x.scopedChallenge("/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", StandingSeconds: 3600}); st/100 == 2 {
			t.Fatalf("%s: standing offered on the high tier", c.flag)
		}
		sg, st := x.decideExec(rc.ID, api.ChallengeRequest{Action: "approve"})
		mustStatus(t, c.flag+" approve", st, 200)
		if !strings.Contains(sg.ExecFlags, c.flag) || ordinaryRisk(sg.Action, &store.Request{TTLRequested: 60}, false) {
			t.Fatalf("%s: signed flags %q or batch-eligible", c.flag, sg.ExecFlags)
		}
	}
}

func TestExecStandingRules(t *testing.T) {
	x := newExecEnv(t)
	argv := []string{"df", "-h"}
	rc, _, _ := x.ask("db-1", "alice", argv, nil)
	_, st := x.decideExec(rc.ID, api.ChallengeRequest{Action: "approve", StandingSeconds: 3600})
	mustStatus(t, "approve with don't ask again", st, 200)
	again, _, st := x.ask("db-1", "alice", argv, nil)
	mustStatus(t, "again", st, 201)
	if again.Status != api.StatusApproved {
		t.Fatal("exact command was not approved by its rule")
	}
	if rs, _ := x.status(x.agent, again.ID, ""); rs.DecidedBy != "standing" || rs.Grant.SSH.Certificate == "" {
		t.Fatalf("standing status %+v", rs)
	}
	other, _, _ := x.ask("db-1", "alice", []string{"df", "-i"}, nil)
	if other.Status != api.StatusPending {
		t.Fatal("a different command used the rule")
	}
	// An SSH standing rule ("approve similar requests") covers ordinary exec on that target.
	ssh1, _, st := x.request(x.agent, "web-1", "alice", 600)
	mustStatus(t, "ssh request", st, 201)
	_, st = x.decideExec(ssh1.ID, api.ChallengeRequest{Action: "approve", StandingSeconds: 3600})
	mustStatus(t, "ssh approve", st, 200)
	covered, _, _ := x.ask("web-1", "alice", []string{"uptime"}, nil)
	if covered.Status != api.StatusApproved {
		t.Fatal("SSH standing rule did not cover an ordinary exec")
	}
	shell, _, _ := x.ask("web-1", "alice", []string{"sh", "-c", "uptime"}, nil)
	if shell.Status != api.StatusPending {
		t.Fatal("SSH standing rule approved a high-tier exec")
	}
}

func (x *execEnv) catalogue() api.Catalogue {
	x.t.Helper()
	var c api.Catalogue
	mustStatus(x.t, "catalogue", x.webDo("GET", "/api/ui/catalogue", nil, &c), 200)
	return c
}

func (x *execEnv) setID(c api.Catalogue, slug string) string {
	for _, o := range c.Orgs {
		for _, v := range o.Services {
			for _, s := range v.Sets {
				if s.Slug == slug && s.Kind == "ssh-ca" {
					return s.ID
				}
			}
		}
	}
	x.t.Fatalf("no set %s", slug)
	return ""
}

// replaceTemplates signs exec_templates:replace for the first organisation.
func (x *execEnv) replaceTemplates(l []api.ExecTemplate) int {
	x.t.Helper()
	c := x.catalogue()
	o := c.Orgs[0]
	var cur []api.ExecTemplates
	mustStatus(x.t, "templates", x.webDo("GET", "/api/ui/exec-templates", nil, &cur), 200)
	change := api.ExecTemplatesChange{Owner: c.OwnerID, Org: api.CatalogueNode{ID: o.ID, Slug: o.Slug, Title: o.Title, Revision: cur[0].Revision}, Old: cur[0].Templates, New: l, ResultRevision: cur[0].Revision + 1}
	plan, _ := json.Marshal(change)
	path := "/api/ui/catalogue/exec_templates/" + o.ID
	cr, sg, st := x.scopedChallenge(path, api.ChallengeRequest{Action: "replace", Plan: string(plan)})
	if st != 200 {
		return st
	}
	if sg.Object != canon.ObjectExecTemplates || sg.Plan != string(plan) {
		x.t.Fatal("signed plan differs")
	}
	return x.decide(path, "decide", cr, nil)
}

func i64p(n int64) *int64 { return &n }

func TestExecTemplates(t *testing.T) {
	x := newExecEnv(t)
	c := x.catalogue()
	db1, vault1 := x.setID(c, "db-1"), x.setID(c, "vault-1")
	tp := api.ExecTemplate{ID: strings.Repeat("1", 32), Name: "unit-status", Targets: []string{db1}, Users: []string{"alice"},
		Argv:   []string{"systemctl", "status", "--no-pager", "--lines={n}", "{unit}"},
		Params: []api.ExecParam{{Name: "n", Type: "int", Min: i64p(1), Max: i64p(500)}, {Name: "unit", Type: "enum", Values: []string{"nginx.service"}}}, Approval: "auto", MaxPerHour: 2}
	bad := tp
	bad.Targets = []string{vault1}
	if st := x.replaceTemplates([]api.ExecTemplate{bad}); st != 400 {
		t.Fatalf("auto template on a high-risk target: %d", st)
	}
	shell := tp
	shell.Argv, shell.Params = []string{"bash", "-c", "uptime"}, []api.ExecParam{}
	if st := x.replaceTemplates([]api.ExecTemplate{shell}); st != 400 {
		t.Fatalf("auto shell template: %d", st)
	}
	mustStatus(t, "replace", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	if x.audited("exec_templates_replace") != 1 {
		t.Fatal("not audited")
	}
	match := []string{"systemctl", "status", "--no-pager", "--lines=50", "nginx.service"}
	for i := range 2 {
		rc, _, st := x.ask("db-1", "alice", match, nil)
		mustStatus(t, "templated", st, 201)
		if rc.Status != api.StatusApproved {
			t.Fatalf("use %d not approved by the template", i)
		}
		rs, _ := x.status(x.agent, rc.ID, "")
		if rs.DecidedBy != "template:unit-status" || rs.Grant.Exec.Template != tp.ID {
			t.Fatalf("status %+v", rs)
		}
		x.certOf(rs)
	}
	over, _, _ := x.ask("db-1", "alice", match, nil)
	if over.Status != api.StatusPending {
		t.Fatal("hourly cap not applied")
	}
	var item api.PendingItem
	x.webDo("GET", "/api/ui/requests/"+over.ID, nil, &item)
	if item.Exec.Template != tp.ID || !strings.Contains(item.Exec.TemplateNote, "limit") || item.Exec.TemplateName != "unit-status" {
		t.Fatalf("card %+v", item.Exec)
	}
	if _, sg, st := x.scopedChallenge("/api/ui/requests/"+over.ID, api.ChallengeRequest{Action: "approve"}); st != 200 || sg.Template != tp.ID || sg.TemplateRevision != 1 {
		t.Fatalf("tap template not signed: %d %+v", st, sg.Action)
	}
	notMatch, _, _ := x.ask("db-1", "alice", []string{"systemctl", "status", "--no-pager", "--lines 50", "nginx.service"}, nil)
	if notMatch.Status != api.StatusPending {
		t.Fatal("non-canonical form matched")
	}
	withEnv, _, _ := x.ask("db-1", "alice", match, func(r *api.ExecRequest) { r.Env = []string{"APP_X=1"} })
	if withEnv.Status != api.StatusPending {
		t.Fatal("a request with env matched a template")
	}
	// Discovery is off: hosts are not shown templates. The catalogue lists none.
	var hc api.HostCatalogue
	st, _ := agentDo(t, x.agent, "GET", x.env.agent.URL+"/v2/catalogue", nil, &hc)
	mustStatus(t, "host catalogue", st, 200)
	if len(hc.Targets) != 0 {
		t.Fatal("listing off, targets listed")
	}
}

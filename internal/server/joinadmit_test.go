package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Letting a host join and admitting it in one tap (decision 261210-160000-01).
func TestJoinAndAdmitInOneTap(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	e.enrollHost("first")
	organise(t, e)

	pending := func(name string) string {
		t.Helper()
		_, csr := newCSR(t, name)
		var er api.EnrollResponse
		if st, err := agentDo(t, e.agentClient(nil), "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: name, CSRPEM: csr, Note: "test"}, &er); err != nil || st != 201 {
			t.Fatalf("enroll %s: %d %v", name, st, err)
		}
		return er.ID
	}
	catalogue := func() api.Catalogue {
		t.Helper()
		var c api.Catalogue
		mustStatus(t, "catalogue", e.webDo("GET", "/api/ui/catalogue", nil, &c), 200)
		return c
	}
	// The plan as the page makes it: the org_host admit change without its host.
	plan := func(cat api.Catalogue, edit func(*api.CatalogueChange)) string {
		t.Helper()
		o := cat.Orgs[0]
		auto, services := o.Auto, o.Services
		if auto == nil {
			auto = []api.AutoAccess{}
		}
		if services == nil {
			services = []api.CatalogueService{}
		}
		c := api.CatalogueChange{Owner: cat.OwnerID, Org: o.CatalogueNode, Auto: &auto, Resources: &services, ResultRevision: 1}
		if edit != nil {
			edit(&c)
		}
		b, err := json.Marshal(c)
		requireNoError(t, err)
		return string(b)
	}
	hostIn := func(cat api.Catalogue, id string) *api.CatalogueHost {
		for _, h := range cat.Orgs[0].Hosts {
			if h.Enrollment == id {
				return &h
			}
		}
		return nil
	}
	path := func(id string) string { return "/api/ui/enrollments/" + id }

	t.Run("one signature joins and admits", func(t *testing.T) {
		id := pending("joiner")
		cat := catalogue()
		p := plan(cat, nil)
		cr, st := e.challenge(path(id), api.ChallengeRequest{Action: "approve", Plan: p})
		mustStatus(t, "challenge", st, 200)
		c := uiCheck(t, cr)
		if c["v"].(json.Number).String() != "2" || c["plan"] != p || c["requesting_host"] != "joiner" || c["kind"] != "enrollment" {
			t.Fatalf("canonical %v", c)
		}
		mustStatus(t, "decide", e.decide(path(id), "decide", cr, nil), 200)
		h := hostIn(catalogue(), id)
		if h == nil || !h.Active || h.Generation != 1 {
			t.Fatalf("admitted host %+v", h)
		}
		var audit int
		requireNoError(t, e.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action IN ('enroll_approve','org_host_admit') AND object IN (?, ?)`, "enrollment:"+id, "org_host:"+id).Scan(&audit))
		if audit != 2 {
			t.Fatalf("audit rows %d", audit)
		}
	})

	t.Run("the organisation changed after the challenge: neither happens", func(t *testing.T) {
		id := pending("late-joiner")
		cr, st := e.challenge(path(id), api.ChallengeRequest{Action: "approve", Plan: plan(catalogue(), nil)})
		mustStatus(t, "challenge", st, 200)
		// A signed policy change (as Settings makes it) moves the organisation's revision on.
		cat := catalogue()
		o := cat.Orgs[0]
		old, next := o.Policy, o.Policy
		next.Default++
		rules := append([]api.CatalogueRule{}, o.Rules...)
		raw, _ := json.Marshal(api.CatalogueChange{Owner: cat.OwnerID, Org: o.CatalogueNode, OldPolicy: &old, Policy: &next, OldRules: &o.Rules, Rules: &rules, ResultRevision: o.Revision + 1})
		var pc challengeResp
		mustStatus(t, "policy challenge", e.webDo("POST", "/api/ui/catalogue/org_policy/"+o.ID+"/challenge", api.ChallengeRequest{Action: "replace", Plan: string(raw)}, &pc), 200)
		mustStatus(t, "policy", e.decide("/api/ui/catalogue/org_policy/"+o.ID, "decide", pc, nil), 200)
		mustStatus(t, "decide", e.decide(path(id), "decide", cr, nil), 409)
		var status string
		requireNoError(t, e.s.store.DB().QueryRow(`SELECT status FROM enrollments WHERE id=?`, id).Scan(&status))
		if status != api.StatusPending {
			t.Fatalf("enrolment %s after a refused admission", status)
		}
		if hostIn(catalogue(), id) != nil {
			t.Fatal("a host was created")
		}
	})

	t.Run("refused at the challenge", func(t *testing.T) {
		id := pending("odd-joiner")
		cat := catalogue()
		cases := map[string]struct {
			req  api.ChallengeRequest
			want int
		}{
			"deny with a plan":        {api.ChallengeRequest{Action: "deny", Plan: plan(cat, nil)}, 400},
			"a host in the plan":      {api.ChallengeRequest{Action: "approve", Plan: plan(cat, func(c *api.CatalogueChange) { c.Host = &api.CatalogueHost{Enrollment: id} })}, 400},
			"another result revision": {api.ChallengeRequest{Action: "approve", Plan: plan(cat, func(c *api.CatalogueChange) { c.ResultRevision = 2 })}, 400},
			"less automatic access":   {api.ChallengeRequest{Action: "approve", Plan: plan(cat, func(c *api.CatalogueChange) { none := []api.AutoAccess{}; c.Auto = &none })}, 409},
			"an old revision":         {api.ChallengeRequest{Action: "approve", Plan: plan(cat, func(c *api.CatalogueChange) { c.Org.Revision-- })}, 409},
			"not JSON":                {api.ChallengeRequest{Action: "approve", Plan: "{"}, 400},
		}
		if len(cat.Orgs[0].Auto) == 0 {
			delete(cases, "less automatic access")
		}
		for name, c := range cases {
			var out api.Error
			if st := e.webDo("POST", path(id)+"/challenge", c.req, &out); st != c.want {
				t.Errorf("%s: %d (%s), want %d", name, st, out.Message, c.want)
			}
		}
	})

	t.Run("without a plan, an approval is the v1 text it always was", func(t *testing.T) {
		id := pending("plain-joiner")
		cr, st := e.challenge(path(id), api.ChallengeRequest{Action: "approve"})
		mustStatus(t, "challenge", st, 200)
		if !strings.Contains(cr.Canonical, `"v":1`) || strings.Contains(cr.Canonical, `"plan"`) {
			t.Fatalf("canonical %s", cr.Canonical)
		}
	})
}

// The same on a sealed store (the internal CA bucket opens in the tap), and for a host that
// replaces one already admitted there.
func TestJoinAndAdmitSealed(t *testing.T) {
	v := newVault(t)
	enrol := func(name string) string {
		t.Helper()
		_, csr := newCSR(t, name)
		var er api.EnrollResponse
		if st, err := agentDo(t, v.agentClient(nil), "POST", v.env.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: name, CSRPEM: csr, Note: "test"}, &er); err != nil || st != 201 {
			t.Fatalf("enroll %s: %d %v", name, st, err)
		}
		return er.ID
	}
	join := func(id string) (api.Catalogue, int) {
		t.Helper()
		var cat api.Catalogue
		mustStatus(t, "catalogue", v.web("GET", "/api/ui/catalogue", nil, &cat), 200)
		var plan string
		for _, o := range cat.Orgs {
			if o.ID == v.org {
				b, _ := json.Marshal(api.CatalogueChange{Owner: cat.OwnerID, Org: o.CatalogueNode, Auto: &o.Auto, Resources: &o.Services, ResultRevision: 1})
				plan = string(b)
			}
		}
		st := v.decideTap(v.auth, "/api/ui/enrollments/"+id, api.ChallengeRequest{Action: "approve", Plan: plan})
		mustStatus(t, "catalogue", v.web("GET", "/api/ui/catalogue", nil, &cat), 200)
		return cat, st
	}
	admitted := func(cat api.Catalogue, id string) *api.CatalogueHost {
		for _, o := range cat.Orgs {
			if o.ID != v.org {
				continue
			}
			for _, h := range o.Hosts {
				if h.Enrollment == id {
					return &h
				}
			}
		}
		return nil
	}

	id := enrol("joiner")
	cat, st := join(id)
	mustStatus(t, "join", st, 200)
	if h := admitted(cat, id); h == nil || !h.Active || h.Generation != 1 {
		t.Fatalf("admitted %+v", h)
	}

	// "other" is enrolled and admitted to Client A; a new enrolment of that name replaces it.
	old := ""
	for _, h := range admittedHosts(cat, v.org) {
		if h.Name == "other" {
			old = h.Enrollment
		}
	}
	if old == "" {
		t.Fatal("no admitted host named other")
	}
	repl := enrol("other")
	cat, st = join(repl)
	mustStatus(t, "replace", st, 200)
	if h := admitted(cat, repl); h == nil || !h.Active {
		t.Fatalf("replacement %+v", h)
	}
	var revoked int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='host_revoke' AND detail LIKE ?`, "%replaced by enrollment "+repl+"%").Scan(&revoked))
	if revoked != 1 {
		t.Fatalf("host_revoke rows %d", revoked)
	}
}

func admittedHosts(cat api.Catalogue, org string) []api.CatalogueHost {
	for _, o := range cat.Orgs {
		if o.ID == org {
			return o.Hosts
		}
	}
	return nil
}

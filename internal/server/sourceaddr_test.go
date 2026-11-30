package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// unboundConfig is the test configuration with the forgejo target set to source_address = false.
func unboundConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := testConfig(t.TempDir())
	no := false
	cfg.Targets[1].SourceAddress = &no
	requireNoError(t, cfg.Validate())
	if tg, _ := cfg.Target("forgejo"); !tg.Unbound() || tg.MaxTTLSeconds != config.UnboundMaxTTLSeconds {
		t.Fatalf("fixture: %+v", tg)
	}
	return cfg
}

// TestUnboundTarget: a target with source_address = false gets certificates without the
// source-address option, and only under a signature that says so. The owner's card and signed
// text name the unbound profile, the grant is capped at an hour, and nothing but the owner's
// own tap issues one.
func TestUnboundTarget(t *testing.T) {
	ctx := t.Context()
	e := newEnvWith(t, unboundConfig(t), nil)
	e.setupOwner()
	cert := e.enrollHost("build-box")
	organise(t, e)
	host := e.agentClient(&cert)
	s := e.s

	// The catalogue tells the agent (listing on), and never offers an auto-approval.
	_, err := s.store.DB().Exec(`INSERT INTO org_flags SELECT id,revision,1,0 FROM organisations`)
	requireNoError(t, err)
	var cat api.HostCatalogue
	st, err := agentDo(t, host, "GET", e.agent.URL+"/v2/catalogue", nil, &cat)
	requireNoError(t, err)
	mustStatus(t, "catalogue", st, 200)
	seen := map[string]api.HostTarget{}
	for _, tg := range cat.Targets {
		seen[tg.Name] = tg
	}
	if f := seen["forgejo"]; !f.Unbound || f.Approval != "owner" || f.MaxSeconds != config.UnboundMaxTTLSeconds {
		t.Fatalf("catalogue forgejo %+v", f)
	}
	if d := seen["db-1"]; d.Unbound || d.Approval != "owner-or-standing" {
		t.Fatalf("catalogue db-1 %+v", d)
	}

	// Asking for two hours gets the unbound cap.
	unbound, unboundPub, st := e.request(host, "forgejo", "git", 7200)
	mustStatus(t, "request forgejo", st, 201)
	unboundPriv := lastSSHPriv
	bound, _, st := e.request(host, "db-1", "alice", 600)
	mustStatus(t, "request db-1", st, 201)

	var state api.UIState
	mustStatus(t, "state", e.webDo("GET", "/api/ui/state", nil, &state), 200)
	cards := map[string]api.PendingItem{}
	for _, p := range state.Pending {
		cards[p.ID] = p
	}
	if c := cards[unbound.ID]; c.Risk != "high" || c.TTLRequested != config.UnboundMaxTTLSeconds || c.ScopedFacts["cert_profile"] != canon.ProfileSSHUnbound || c.ScopedFacts["offers_standing"] != false {
		t.Fatalf("unbound card %+v", c)
	}
	if c := cards[bound.ID]; c.Risk != "normal" || c.ScopedFacts["cert_profile"] != canon.ProfileSSH {
		t.Fatalf("bound card %+v", c)
	}

	// (e.challenge applies the legacy page's checks, which refuse an organisations canonical.)
	challenge := func(path string, req api.ChallengeRequest) (challengeResp, int) {
		var cr challengeResp
		st := e.webDo("POST", path+"/challenge", req, &cr)
		return cr, st
	}
	// What the owner signs names the profile of the certificate that will be issued.
	crU, st := challenge("/api/ui/requests/"+unbound.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300})
	mustStatus(t, "challenge unbound", st, 200)
	crB, st := challenge("/api/ui/requests/"+bound.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300})
	mustStatus(t, "challenge bound", st, 200)
	if !strings.Contains(crU.Canonical, `"cert_profile":"no-source-address;permit-pty;permit-port-forwarding"`) || strings.Contains(crU.Canonical, `"cert_profile":"source-address`) {
		t.Fatalf("unbound canonical does not say so: %s", crU.Canonical)
	}
	if !strings.Contains(crB.Canonical, `"cert_profile":"source-address;permit-pty;permit-port-forwarding"`) {
		t.Fatalf("bound canonical: %s", crB.Canonical)
	}
	// No standing approval, no longer than an hour, no batch or approval window.
	if _, st := challenge("/api/ui/requests/"+unbound.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300, StandingHours: 1}); st != 400 {
		t.Fatalf("standing approval for an unbound target: %d", st)
	}
	if _, st := challenge("/api/ui/requests/"+unbound.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 3601}); st != 400 {
		t.Fatalf("unbound approval above an hour: %d", st)
	}
	sess := ids.Hash(e.sess)
	pk, err := s.store.Q().SessionPasskeyID(ctx, sess)
	requireNoError(t, err)
	err = s.store.Tx(ctx, func(q *store.Q) error {
		_, err := s.ordinary(ctx, q, sess, pk, ordinaryChoice{unbound.ID, "approve", 300})
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "individual passkey tap") {
		t.Fatalf("unbound request accepted into a batch or window: %v", err)
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		_, err := s.ordinary(ctx, q, sess, pk, ordinaryChoice{bound.ID, "approve", 300})
		return err
	})
	requireNoError(t, err)

	// An approval that does not state the unbound profile issues nothing for this target.
	rq, err := s.store.Q().GetRequest(ctx, unbound.ID)
	requireNoError(t, err)
	err = s.store.Tx(ctx, func(q *store.Q) error {
		_, err := s.issueGrant(ctx, q, rq, 300, s.now(), canon.ProfileSSH)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "certificate profile") {
		t.Fatalf("unbound certificate issued on a bound approval: %v", err)
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		_, err := s.issueGrant(ctx, q, rq, 3601, s.now(), canon.ProfileSSHUnbound)
		return err
	})
	if err == nil {
		t.Fatal("unbound certificate issued for more than an hour")
	}

	// A signature made while the target was bound does not carry over to an unbound target.
	no := false
	s.cfg.Targets[0].SourceAddress = &no
	if st := e.decide("/api/ui/requests/"+bound.ID, "decide", crB, nil); st != 409 {
		t.Fatalf("bound signature applied to a target that became unbound: %d", st)
	}
	s.cfg.Targets[0].SourceAddress = nil

	approvedAt := e.clock.Now()
	mustStatus(t, "decide unbound", e.decide("/api/ui/requests/"+unbound.ID, "decide", crU, nil), 200)
	crB, st = challenge("/api/ui/requests/"+bound.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300})
	mustStatus(t, "challenge bound again", st, 200)
	mustStatus(t, "decide bound", e.decide("/api/ui/requests/"+bound.ID, "decide", crB, nil), 200)

	rs, st := e.status(host, unbound.ID, "5s")
	mustStatus(t, "status unbound", st, 200)
	if rs.Status != "approved" || rs.Grant == nil || rs.Grant.SSH == nil {
		t.Fatalf("status %+v", rs)
	}
	uc := parseCert(t, rs.Grant.SSH.Certificate)
	if len(uc.CriticalOptions) != 0 {
		t.Fatalf("unbound certificate carries critical options %v", uc.CriticalOptions)
	}
	if !slices.Equal(uc.ValidPrincipals, []string{"alice@forgejo"}) || string(uc.Key.Marshal()) != string(unboundPub.Marshal()) ||
		!time.Unix(int64(uc.ValidBefore), 0).Equal(approvedAt.Add(300*time.Second)) || len(uc.Extensions) != 2 {
		t.Fatalf("unbound certificate %+v", uc)
	}
	rs, st = e.status(host, bound.ID, "5s")
	mustStatus(t, "status bound", st, 200)
	bc := parseCert(t, rs.Grant.SSH.Certificate)
	if bc.CriticalOptions["source-address"] != "127.0.0.1/32" || len(bc.CriticalOptions) != 1 {
		t.Fatalf("bound certificate critical options %v", bc.CriticalOptions)
	}

	// A server that declares no supported critical options (x/crypto CheckCert, as Forgejo's
	// built-in server uses it) accepts the unbound certificate and refuses the bound one.
	caPub := s.PKI().SSHSigner.PublicKey()
	strict := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool { return string(auth.Marshal()) == string(caPub.Marshal()) },
		Clock:           func() time.Time { return approvedAt },
	}
	requireNoError(t, strict.CheckCert("alice@forgejo", uc))
	if err := strict.CheckCert("alice@db-1", bc); err == nil || !strings.Contains(err.Error(), "source-address") {
		t.Fatalf("bound certificate passed a checker without critical options: %v", err)
	}
	// The trade-off, shown: the unbound certificate logs in from an address that is not the
	// requester's (127.0.0.1), on a server that does enforce source-address.
	enforcing := &ssh.CertChecker{IsUserAuthority: strict.IsUserAuthority, Clock: strict.Clock, SupportedCriticalOptions: []string{"source-address"}}
	if err := sshLogin(t, enforcing, uc, unboundPriv, "127.0.0.2", "alice@forgejo"); err != nil {
		t.Fatalf("unbound certificate refused from another address: %v", err)
	}

	// The page's active grants say which certificate is not address-bound (read from the
	// certificate itself).
	mustStatus(t, "state", e.webDo("GET", "/api/ui/state", nil, &state), 200)
	marked := map[string]bool{}
	for _, g := range state.Grants {
		marked[g.TargetHost] = g.NotAddressBound
	}
	if !marked["forgejo"] || marked["db-1"] {
		t.Fatalf("grants marked %v", marked)
	}

	// The audit trail says which kind was issued.
	var n int
	requireNoError(t, s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='approve' AND detail LIKE '%NOT bound to the source address%'`).Scan(&n))
	if n != 1 {
		t.Fatalf("%d approvals audited as unbound, want 1", n)
	}
}

// On a cut-over broker, turning source_address off is a configuration change like any other
// (ws/config-review): the target is held, the review names source_address, and after the
// re-pin the target gets the unbound treatment: its earlier auto-approval ended, the policy row
// of an added unbound set takes no standing approval, the card is high risk, and the signed
// text names the unbound profile.
func TestUnboundTargetAfterRepin(t *testing.T) {
	r := newReviewEnv(t)
	no := false
	r.edit(func(cfg *config.Config) {
		for i := range cfg.Targets {
			if cfg.Targets[i].Name == "forgejo" {
				cfg.Targets[i].SourceAddress = &no
			}
		}
		cfg.Targets = append(cfg.Targets, config.Target{Name: "git-2", Address: "192.0.2.81", Users: []string{"git"}, SourceAddress: &no})
	})
	if st, e := r.ask("forgejo", "git", 600); st != 409 || e.Code != api.ErrConfigReview {
		t.Fatalf("held forgejo: %d %+v", st, e)
	}
	rv := r.review()
	fields := map[string][]string{}
	for _, c := range rv.Targets {
		for _, f := range c.Fields {
			fields[c.Name] = append(fields[c.Name], f.Key+":"+f.Old+">"+f.New)
		}
	}
	if !slices.Contains(fields["forgejo"], "source_address:>false") || !slices.Contains(fields["git-2"], "source_address:>false") || !rv.Complete {
		t.Fatalf("review fields %v complete %t", fields, rv.Complete)
	}
	r.repin()
	if !r.revoked("standing", "source_request_id", r.granted["forgejo"]) {
		t.Fatal("the bound auto-approval survived the change to unbound")
	}
	if r.one(`SELECT p.standing FROM set_policies p JOIN credential_sets s ON s.id=p.set_id WHERE s.slug='git-2' ORDER BY p.revision DESC LIMIT 1`) != 0 {
		t.Fatal("an added unbound set offers standing approvals")
	}
	if r.one(`SELECT p.standing FROM set_policies p JOIN credential_sets s ON s.id=p.set_id WHERE s.slug='forgejo' AND s.kind='ssh-ca' ORDER BY p.revision DESC LIMIT 1`) != 0 {
		t.Fatal("a revised target that became unbound keeps standing approvals in its policy")
	}
	for _, target := range []string{"forgejo", "git-2"} {
		rc, _, st := r.request(r.client(), target, "git", 600)
		if st != 201 || rc.Status != api.StatusPending {
			t.Fatalf("%s after the re-pin: %d %+v", target, st, rc)
		}
		var state api.UIState
		mustStatus(t, "state", r.webDo("GET", "/api/ui/state", nil, &state), 200)
		for _, p := range state.Pending {
			if p.ID == rc.ID && (p.Risk != "high" || p.ScopedFacts["cert_profile"] != canon.ProfileSSHUnbound || p.ScopedFacts["offers_standing"] != false) {
				t.Fatalf("%s card %+v", target, p)
			}
		}
		if st := r.decideScoped("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 600, StandingHours: 1}); st != 400 {
			t.Fatalf("%s: standing approval on an unbound target: %d", target, st)
		}
		mustStatus(t, target+" approve", r.decideScoped("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 600}), 200)
		rs, st := r.status(r.client(), rc.ID, "5s")
		mustStatus(t, target+" status", st, 200)
		if c := parseCert(t, rs.Grant.SSH.Certificate); len(c.CriticalOptions) != 0 {
			t.Fatalf("%s: certificate carries %v", target, c.CriticalOptions)
		}
	}
}

// A revised target's standing flag follows its risk, both ways, as an added set's does: high
// risk (or unbound) turns it off, back to normal turns it on; the durations stay.
func TestRepinRederivesStanding(t *testing.T) {
	r := newReviewEnv(t)
	standing := func() (int, int) {
		t.Helper()
		var st, def int
		requireNoError(t, r.s.store.DB().QueryRow(`SELECT p.standing,p.default_seconds FROM set_policies p JOIN credential_sets s ON s.id=p.set_id WHERE s.slug='app-1' ORDER BY p.revision DESC LIMIT 1`).Scan(&st, &def))
		return st, def
	}
	_, err := r.s.store.DB().Exec(`UPDATE set_policies SET default_seconds=900 WHERE set_id=(SELECT id FROM credential_sets WHERE slug='app-1')`)
	requireNoError(t, err)
	set := func(f func(*config.Target)) {
		r.edit(func(cfg *config.Config) {
			for i := range cfg.Targets {
				if cfg.Targets[i].Name == "app-1" {
					f(&cfg.Targets[i])
				}
			}
		})
		r.repin()
	}
	no := false
	for _, step := range []struct {
		name string
		f    func(*config.Target)
		want int
	}{
		{"high risk", func(t *config.Target) { t.HighRisk = true }, 0},
		{"normal again", func(t *config.Target) { t.HighRisk = false }, 1},
		{"unbound", func(t *config.Target) { t.SourceAddress = &no }, 0},
		{"bound again", func(t *config.Target) { t.SourceAddress, t.MaxTTLSeconds = nil, 0 }, 1},
	} {
		set(step.f)
		if st, def := standing(); st != step.want || def != 900 {
			t.Fatalf("%s: standing %d default %d", step.name, st, def)
		}
	}
}

// Before the organisations cutover the signed text has no certificate profile, so an unbound
// certificate cannot be approved knowingly: such a target is refused outright.
func TestUnboundTargetNeedsOrganisations(t *testing.T) {
	e := newEnvWith(t, unboundConfig(t), nil)
	e.setupOwner()
	cert := e.enrollHost("build-box")
	host := e.agentClient(&cert)
	if _, _, st := e.request(host, "forgejo", "git", 300); st != http.StatusConflict {
		t.Fatalf("legacy request for an unbound target: %d", st)
	}
	rc, _, st := e.request(host, "db-1", "alice", 300)
	mustStatus(t, "bound target", st, 201)
	// And should one exist anyway, nothing is issued for it.
	rq, err := e.s.store.Q().GetRequest(t.Context(), rc.ID)
	requireNoError(t, err)
	tg, _ := e.s.cfg.Target("forgejo")
	rq.TargetHost, rq.LoginUser, rq.Principal, rq.TargetAddress, rq.TargetPort = tg.Name, "git", tg.Principal("git"), tg.Address, tg.Port
	err = e.s.store.Tx(t.Context(), func(q *store.Q) error {
		_, err := e.s.issueGrant(t.Context(), q, rq, 300, e.s.now(), canon.ProfileSSHUnbound)
		return err
	})
	if err == nil {
		t.Fatal("unbound certificate issued without the organisations catalogue")
	}
}

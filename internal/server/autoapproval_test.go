package server

import (
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
)

func (e *env) autoView() api.AutoApprovalView {
	e.t.Helper()
	var v api.AutoApprovalView
	mustStatus(e.t, "automatic approvals", e.webDo("GET", "/api/ui/auto-approvals", nil, &v), 200)
	return v
}

// autoRenew signs the renewal of one setting, checking the record it signs.
func (e *env) autoRenew(it api.AutoApproval, seconds int) int {
	e.t.Helper()
	var cr challengeResp
	if st := e.webDo("POST", "/api/ui/auto-approvals/challenge", api.AutoApprovalIn{ID: it.ID}, &cr); st != 200 {
		return st
	}
	sg, err := canon.Parse(cr.Canonical)
	requireNoError(e.t, err)
	var rec api.AutoApprovalRecord
	requireNoError(e.t, json.Unmarshal([]byte(sg.Params), &rec))
	if sg.Object != canon.ObjectAutoApproval || sg.Action.Action != canon.AutoApprovalRenew || sg.ID != it.ID ||
		rec != (api.AutoApprovalRecord{Kind: it.Kind, Key: it.Key, OrgID: it.OrgID, Organisation: it.Organisation, What: it.What, Seconds: seconds}) {
		e.t.Fatalf("the renewal signs something else: %s", cr.Canonical)
	}
	return e.decide("/api/ui/auto-approvals", "renew", cr, nil)
}

// Policy automatic approvals lapse (the owner's answer on issue #23, 2026-12-17): an exec
// template whose approval is auto approves for [ttl] auto_approval_hours after the tap that
// made it so, then its requests are cards again until the owner renews it (a tap) or turns it
// on again in its policy; the owner can turn it off without a tap. Before it lapses the owner
// is told, and the lapse is audited.
func TestAutoApprovalLapsesAndRenews(t *testing.T) {
	x := newExecEnv(t)
	c := x.catalogue()
	tp := api.ExecTemplate{ID: strings.Repeat("4", 32), Name: "uptime", Targets: []string{x.setID(c, "db-1")}, Users: []string{"alice"}, Argv: []string{"uptime"},
		Params: []api.ExecParam{}, Approval: "auto", MaxPerHour: 60}
	mustStatus(t, "templates", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	ask := func() api.RequestCreated {
		t.Helper()
		rc, _, st := x.ask("db-1", "alice", []string{"uptime"}, nil)
		mustStatus(t, "ask", st, 201)
		return rc
	}
	if ask().Status != api.StatusApproved {
		t.Fatal("a new auto template did not approve")
	}
	now := x.clock.Now()
	v := x.autoView()
	if len(v.Items) != 1 || v.Seconds != 86400 {
		t.Fatalf("view: %+v", v)
	}
	it := v.Items[0]
	if it.Kind != api.AutoKindExec || it.What != "exec template uptime" || !it.Live || it.ArmedBy != "policy" || it.ExpiresAt != now.Add(24*time.Hour).UnixMilli() || it.ID != api.AutoApprovalID(it.Kind, it.Key) {
		t.Fatalf("item: %+v", it)
	}
	// Shortly before the end the owner is told, once; after it the lapse is audited, once.
	x.clock.Advance(23*time.Hour + 30*time.Minute)
	x.login() // the session is eight hours long
	x.s.autoApprovalSweep(t.Context())
	x.s.autoApprovalSweep(t.Context())
	var noticed int
	requireNoError(t, x.s.store.DB().QueryRow(`SELECT noticed FROM auto_approvals`).Scan(&noticed))
	if noticed != 1 || x.audited("auto_approval_lapsed") != 0 {
		t.Fatalf("before the end: noticed %d", noticed)
	}
	if ask().Status != api.StatusApproved {
		t.Fatal("lapsed before its time")
	}
	x.clock.Advance(31 * time.Minute)
	rc, _, _ := x.ask("db-1", "alice", []string{"uptime"}, nil)
	var item api.PendingItem
	x.webDo("GET", "/api/ui/requests/"+rc.ID, nil, &item)
	if rc.Status != api.StatusPending || item.Exec == nil || !strings.Contains(item.Exec.TemplateNote, "lapsed") {
		t.Fatalf("after the time limit: %s %+v", rc.Status, item.Exec)
	}
	x.s.autoApprovalSweep(t.Context())
	x.s.autoApprovalSweep(t.Context())
	if x.audited("auto_approval_lapsed") != 1 {
		t.Fatal("the lapse was not audited once")
	}
	if it = x.autoView().Items[0]; it.Live || it.Off {
		t.Fatalf("lapsed: %+v", it)
	}

	// Renew: a tap over the setting and its time; it approves again for the full time, and the
	// owner is told what was renewed and until when.
	var mu sync.Mutex
	var sent []string
	x.s.notify.Dispatch = func(title, text, _ string) {
		mu.Lock()
		sent = append(sent, title+"|"+text)
		mu.Unlock()
	}
	mustStatus(t, "renew", x.autoRenew(it, 86400), 200)
	mu.Lock()
	renewed := slices.Clone(sent)
	mu.Unlock()
	if want := "aqmas: automatic approval|aqmas: automatic approval renewed until " + x.clock.Now().Add(24*time.Hour).UTC().Format("2006-01-02 15:04 UTC") + " [ref " + ref(it.ID) + "]: exec template uptime"; !slices.Contains(renewed, want) {
		t.Fatalf("notices of the renewal %q, want %q", renewed, want)
	}
	if ask().Status != api.StatusApproved || x.audited("auto_approval_renew") != 1 {
		t.Fatal("not on again after renewing")
	}
	if it = x.autoView().Items[0]; !it.Live || it.ArmedBy != "renew" || it.ExpiresAt != x.clock.Now().Add(24*time.Hour).UnixMilli() {
		t.Fatalf("renewed: %+v", it)
	}
	// Off, without a tap: it stops at once; the policy is unchanged; Renew turns it on again.
	mustStatus(t, "off", x.webDo("POST", "/api/ui/auto-approvals/off", api.AutoApprovalIn{ID: it.ID}, nil), 200)
	if ask().Status != api.StatusPending || x.audited("auto_approval_off") != 1 {
		t.Fatal("still approving after it was turned off")
	}
	if it = x.autoView().Items[0]; it.Live || !it.Off {
		t.Fatalf("off: %+v", it)
	}
	if st := x.webDo("POST", "/api/ui/auto-approvals/off", api.AutoApprovalIn{ID: it.ID}, nil); st != 409 {
		t.Fatalf("off twice: %d", st)
	}
	// The time is the configuration's ([ttl] auto_approval_hours), signed in the renewal.
	x.s.cfg.TTL.AutoApprovalHours = 2
	mustStatus(t, "renew for 2 h", x.autoRenew(it, 7200), 200)
	if it = x.autoView().Items[0]; !it.Live || it.ExpiresAt != x.clock.Now().Add(2*time.Hour).UnixMilli() {
		t.Fatalf("renewed for 2 h: %+v", it)
	}
	x.s.cfg.TTL.AutoApprovalHours = 0
	// Turned off in its policy and on again: a new time limit from that tap.
	tp.Approval = "tap"
	mustStatus(t, "templates: tap", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	if n := len(x.autoView().Items); n != 0 {
		t.Fatalf("%d automatic approvals with none on", n)
	}
	x.clock.Advance(time.Hour)
	tp.Approval = "auto"
	mustStatus(t, "templates: auto", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	if it = x.autoView().Items[0]; !it.Live || it.ArmedBy != "policy" || it.ExpiresAt != x.clock.Now().Add(24*time.Hour).UnixMilli() {
		t.Fatalf("on again: %+v", it)
	}
	// Renewing something that is not on is refused.
	if st := x.webDo("POST", "/api/ui/auto-approvals/challenge", api.AutoApprovalIn{ID: strings.Repeat("0", 32)}, nil); st != 409 {
		t.Fatalf("renewing nothing: %d", st)
	}
}

// At the upgrade to 0.24.0 an automatic approval that is already on gets the full time from
// the first start, not an immediate lapse; a later restart changes nothing.
func TestAutoApprovalGraceAtUpgrade(t *testing.T) {
	x := newExecEnv(t)
	c := x.catalogue()
	tp := api.ExecTemplate{ID: strings.Repeat("5", 32), Name: "uptime", Targets: []string{x.setID(c, "db-1")}, Users: []string{"alice"}, Argv: []string{"uptime"},
		Params: []api.ExecParam{}, Approval: "auto", MaxPerHour: 60}
	mustStatus(t, "templates", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	// As a store a 0.23.0 broker kept: the template is on, there is no time limit at all.
	_, err := x.s.store.DB().Exec(`DROP TABLE auto_approvals`)
	requireNoError(t, err)
	x.clock.Advance(240 * time.Hour) // made long ago
	x.restart(&syncBuffer{})
	x.login()
	start := x.clock.Now()
	v := x.autoView()
	if len(v.Items) != 1 || !v.Items[0].Live || v.Items[0].ArmedBy != "upgrade" || v.Items[0].ExpiresAt != start.Add(24*time.Hour).UnixMilli() {
		t.Fatalf("at upgrade: %+v", v)
	}
	if x.audited("auto_approval_armed") < 2 {
		t.Fatal("the time limit at upgrade was not audited")
	}
	x.clock.Advance(time.Hour)
	x.restart(&syncBuffer{})
	if it := x.autoView().Items[0]; it.ExpiresAt != start.Add(24*time.Hour).UnixMilli() {
		t.Fatalf("a restart moved the time limit: %+v", it)
	}
	x.clock.Advance(24 * time.Hour)
	x.restart(&syncBuffer{})
	x.login()
	if it := x.autoView().Items[0]; it.Live {
		t.Fatalf("a restart renewed a lapsed automatic approval: %+v", it)
	}
}

// A Cloudflare scope marked automatic (cf.read on an item) lapses and renews the same way.
func TestAutoApprovalCloudflareScope(t *testing.T) {
	c := threeItems(t)
	ask := func() string {
		t.Helper()
		rc, st := c.request(c.agent, pathA, api.CFScopeRead, nil)
		mustStatus(t, "cf.read", st, 201)
		return rc.Status
	}
	// The first request opens the item (a tap re-arms its automatic scopes after the setup);
	// from then on cf.read needs none.
	c.grant(c.agent, pathA, api.CFScopeRead, nil)
	if got := ask(); got != api.StatusApproved {
		t.Fatalf("cf.read on an open item: %s", got)
	}
	var it api.AutoApproval
	for _, x := range c.autoView().Items {
		if x.Kind == api.AutoKindCloudflare && x.Key == cfItemA+"/"+api.CFScopeRead {
			it = x
		}
	}
	if !it.Live || it.What != api.CFScopeRead+" on "+pathA || it.Organisation != "client-a" {
		t.Fatalf("item A's cf.read: %+v", it)
	}
	autoHolds := func() int { return heldRefs(c.vaultEnv, "auto:", []string{cfItemA}) }
	if autoHolds() != 1 {
		t.Fatal("the tap did not re-arm item A's automatic scopes")
	}
	c.clock.Advance(24*time.Hour + time.Minute)
	c.login()
	// Lapsed: the item's bucket is no longer held open for it, and a card no longer says
	// that approving re-arms it.
	c.s.reconcileHolds(t.Context())
	if autoHolds() != 0 {
		t.Fatal("a lapsed automatic approval still holds the item's bucket open")
	}
	rc, st := c.request(c.agent, pathA, api.CFScopeRead, nil)
	mustStatus(t, "cf.read", st, 201)
	if rc.Status != api.StatusPending {
		t.Fatalf("cf.read after its time limit: %s", rc.Status)
	}
	var r tapResp
	mustStatus(t, "challenge", c.web("POST", "/api/ui/requests/"+rc.ID+"/challenge", api.ChallengeRequest{Action: "approve", TTLSeconds: 300}, &r), 200)
	if r.Open != nil && strings.Contains(r.Open.Descriptor, "re-arms Cloudflare auto-approval") {
		t.Fatalf("the card of a lapsed scope says it re-arms auto-approval: %+v", r.Open)
	}
	mustStatus(t, "renew", c.autoRenew(it, 86400), 200)
	// The lapse let the item's bucket close (nothing else held it): a renewal opens nothing, so
	// the next request is a card whose tap re-arms the scope, as after a restart.
	rc, st = c.request(c.agent, pathA, api.CFScopeRead, nil)
	mustStatus(t, "cf.read after renewing", st, 201)
	if rc.Status != api.StatusPending {
		t.Fatalf("cf.read on a closed item after renewing: %s", rc.Status)
	}
	r = tapResp{}
	mustStatus(t, "challenge", c.web("POST", "/api/ui/requests/"+rc.ID+"/challenge", api.ChallengeRequest{Action: "approve", TTLSeconds: 300}, &r), 200)
	if r.Open == nil || !strings.Contains(r.Open.Descriptor, "re-arms Cloudflare auto-approval") {
		t.Fatalf("the card of a renewed scope does not say it re-arms auto-approval: %+v", r.Open)
	}
	mustStatus(t, "approve", c.decideTap(c.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 300}), 200)
	if autoHolds() != 1 {
		t.Fatal("the tap did not re-arm the renewed scope")
	}
	if got := ask(); got != api.StatusApproved {
		t.Fatalf("cf.read after renewing and re-arming: %s", got)
	}
}

// A lapsed automatic approval no longer keeps a bucket open: the SSH CA's "auto" hold for an
// organisation's auto templates ends with the last live template's time limit, and the card of
// a request it no longer decides does not say that approving re-arms templates (it does not:
// only Renew does). Renewing while the CA is open puts the hold back.
func TestAutoApprovalLapseReleasesHold(t *testing.T) {
	logs := &syncBuffer{}
	cfg := testConfig(t.TempDir())
	cfg.Targets[0].ExecHelper = "/usr/local/bin/aqmas"
	requireNoError(t, cfg.Validate())
	e := newEnvWith(t, cfg, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	e.setupOwner()
	cert := e.enrollHost("workload")
	organise(t, e)
	fix := sealBuckets(t, e, logs)
	v := &vaultEnv{env: e, logs: logs, agent: e.agentClient(&cert), fix: fix}
	x := &execEnv{env: e, agent: v.agent}
	c := x.catalogue()
	tp := api.ExecTemplate{ID: strings.Repeat("6", 32), Name: "uptime", Targets: []string{x.setID(c, "db-1")}, Users: []string{"alice"}, Argv: []string{"uptime"},
		Params: []api.ExecParam{}, Approval: "auto", MaxPerHour: 60}
	mustStatus(t, "templates", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	autoHeld := func() bool {
		b, ok := openBuckets(t, e.s)["ssh-ca:installation"]
		return ok && slices.ContainsFunc(b.Holds, func(h bucketHold) bool { return h.Kind == "auto" })
	}
	first, _, _ := x.ask("db-1", "alice", []string{"uptime"}, nil)
	mustStatus(t, "approve exec", v.decideTap(v.auth, "/api/ui/requests/"+first.ID, api.ChallengeRequest{Action: "approve"}), 200)
	if !autoHeld() {
		t.Fatal("the exec approval did not re-arm templates")
	}
	// An hour later, an exec "don't ask again" rule keeps the CA open past the lapse (its own
	// hold, until an hour after the template's time limit).
	x.clock.Advance(time.Hour)
	again, _, _ := x.ask("db-1", "alice", []string{"uptime", "-p"}, nil)
	mustStatus(t, "approve with a rule", v.decideTap(v.auth, "/api/ui/requests/"+again.ID, api.ChallengeRequest{Action: "approve", StandingSeconds: 24 * 3600}), 200)

	x.clock.Advance(23*time.Hour - time.Minute)
	x.login()
	x.s.reconcileHolds(t.Context())
	if !autoHeld() {
		t.Fatal("the hold ended before the time limit")
	}
	x.clock.Advance(2 * time.Minute)
	x.s.reconcileHolds(t.Context())
	if autoHeld() {
		t.Fatal("a lapsed template still holds the SSH CA open")
	}
	rc, _, _ := x.ask("db-1", "alice", []string{"uptime"}, nil)
	if rc.Status != api.StatusPending {
		t.Fatalf("a lapsed template decided: %s", rc.Status)
	}
	var r tapResp
	mustStatus(t, "challenge", v.web("POST", "/api/ui/requests/"+rc.ID+"/challenge", api.ChallengeRequest{Action: "approve"}, &r), 200)
	if r.Open != nil && strings.Contains(r.Open.Descriptor, "re-arms exec templates") {
		t.Fatalf("the card of a lapsed template says it re-arms templates: %+v", r.Open)
	}
	// Renew with the CA open: the hold is back and the template decides at once.
	mustStatus(t, "renew", x.autoRenew(x.autoView().Items[0], 86400), 200)
	if !autoHeld() {
		t.Fatal("renewing did not put the hold back on the open CA")
	}
	if rc, _, _ := x.ask("db-1", "alice", []string{"uptime"}, nil); rc.Status != api.StatusApproved {
		t.Fatalf("after renewing: %s", rc.Status)
	}
}

// A setting turned on by a path that sets no time limit (here: its row removed, as after an
// activation) approves and gets its limit at first use; before that the page shows it live and
// it can be turned off.
func TestAutoApprovalOffWithoutLimit(t *testing.T) {
	x := newExecEnv(t)
	c := x.catalogue()
	tp := api.ExecTemplate{ID: strings.Repeat("7", 32), Name: "uptime", Targets: []string{x.setID(c, "db-1")}, Users: []string{"alice"}, Argv: []string{"uptime"},
		Params: []api.ExecParam{}, Approval: "auto", MaxPerHour: 60}
	mustStatus(t, "templates", x.replaceTemplates([]api.ExecTemplate{tp}), 200)
	_, err := x.s.store.DB().Exec(`DELETE FROM auto_approvals`)
	requireNoError(t, err)
	it := x.autoView().Items[0]
	if !it.Live || it.Off || it.ExpiresAt != 0 {
		t.Fatalf("without a limit: %+v", it)
	}
	mustStatus(t, "off", x.webDo("POST", "/api/ui/auto-approvals/off", api.AutoApprovalIn{ID: it.ID}, nil), 200)
	if rc, _, _ := x.ask("db-1", "alice", []string{"uptime"}, nil); rc.Status != api.StatusPending {
		t.Fatalf("turned off, still approving: %s", rc.Status)
	}
	if it = x.autoView().Items[0]; it.Live || !it.Off {
		t.Fatalf("after off: %+v", it)
	}
}

package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

// reviewEnv is a cut-over (unsealed) broker with three targets, one admitted
// host and, per target, an approved request with an auto-approval.
type reviewEnv struct {
	*env
	host    tlsCert
	granted map[string]string // target -> its approved request
}

func newReviewEnv(t *testing.T) *reviewEnv {
	t.Helper()
	cfg := testConfig(t.TempDir())
	cfg.Targets = append(cfg.Targets, config.Target{Name: "app-1", Address: "192.0.2.80", Users: []string{"alice"}})
	requireNoError(t, cfg.Validate())
	e := newEnvWith(t, cfg, nil)
	e.setupOwner()
	r := &reviewEnv{env: e, host: e.enrollHost("hosta"), granted: map[string]string{}}
	organise(t, e)
	for target, user := range map[string]string{"db-1": "alice", "forgejo": "git", "app-1": "alice"} {
		rc, _, st := e.request(r.client(), target, user, 600)
		mustStatus(t, "request "+target, st, 201)
		// A scoped (v2) canonical: the v1 UI check of e.approve does not apply.
		var cr challengeResp
		mustStatus(t, "challenge "+target, e.webDo("POST", "/api/ui/requests/"+rc.ID+"/challenge", api.ChallengeRequest{Action: "approve", TTLSeconds: 600, StandingHours: 4}, &cr), 200)
		mustStatus(t, "approve "+target, e.decide("/api/ui/requests/"+rc.ID, "decide", cr, nil), 200)
		r.granted[target] = rc.ID
	}
	return r
}

func (r *reviewEnv) client() *http.Client { return r.agentClient(&r.host) }

func (r *reviewEnv) ask(target, user string) (int, api.Error) {
	_, line := newSSHKey(r.t)
	return agentErr(r.t, r.client(), "POST", r.agent.URL+"/v1/requests", api.AccessRequest{Kind: "ssh", SSH: &api.SSHRequest{TargetHost: target, LoginUser: user, PublicKey: line}, Reason: "test", TTLSeconds: 600, Requester: api.Requester{Tool: "other", User: "alice"}})
}

func (r *reviewEnv) review() *organisations.ConfigReview {
	r.t.Helper()
	var rv *organisations.ConfigReview
	mustStatus(r.t, "get review", r.webDo("GET", "/api/ui/config/review", nil, &rv), 200)
	return rv
}

// begin asks for the challenge and checks the canonical as the page does: it
// must be exactly the reviewed difference, as one string.
func (r *reviewEnv) begin(rv *organisations.ConfigReview) (challengeResp, int) {
	r.t.Helper()
	var cr challengeResp
	st := r.webDo("POST", "/api/ui/config/review/challenge", map[string]string{"pinned_sha256": rv.Pinned, "config_sha256": rv.Config}, &cr)
	if st != 200 {
		return cr, st
	}
	var c struct {
		V                          int
		Object, Action, ID, Review string
	}
	requireNoError(r.t, json.Unmarshal([]byte(cr.Canonical), &c))
	want, _ := reviewJSON(rv)
	if c.V != 3 || c.Object != "config" || c.Action != "repin" || c.ID != rv.Config || c.Review != want {
		r.t.Fatalf("canonical is not the review:\n%s\n%s", cr.Canonical, want)
	}
	return cr, st
}

func (r *reviewEnv) finish(cr challengeResp) int {
	r.t.Helper()
	as, err := r.auth.AssertOptions(cr.PublicKey)
	requireNoError(r.t, err)
	return r.webDo("POST", "/api/ui/config/review/finish", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as}, nil)
}

func (r *reviewEnv) revoked(table, column, request string) bool {
	r.t.Helper()
	var n int
	requireNoError(r.t, r.s.store.DB().QueryRow(`SELECT count(*) FROM `+table+` WHERE `+column+`=? AND revoked_at IS NULL`, request).Scan(&n))
	return n == 0
}

func TestConfigUnchangedRestart(t *testing.T) {
	r := newReviewEnv(t)
	r.restart(&syncBuffer{})
	if rv := r.review(); rv != nil {
		t.Fatalf("review for an unchanged configuration: %+v", rv)
	}
	var state api.UIState
	r.webDo("GET", "/api/ui/state", nil, &state)
	if state.ConfigChanged {
		t.Fatal("config_changed without a change")
	}
}

func TestConfigChangeHeldAndRepinned(t *testing.T) {
	r := newReviewEnv(t)
	cfg := r.cfg
	cfg.Targets[0].Address = "192.0.2.62"                                                                            // db-1 changed
	cfg.Targets = append(cfg.Targets[:1], cfg.Targets[2])                                                            // forgejo removed
	cfg.Targets = append(cfg.Targets, config.Target{Name: "web-2", Address: "192.0.2.70", Users: []string{"alice"}}) // added
	requireNoError(t, cfg.Validate())
	logs := &syncBuffer{}
	r.restart(logs)
	if !strings.Contains(logs.String(), "held back") {
		t.Fatalf("no warning in the log: %s", logs)
	}

	rv := r.review()
	if rv == nil || len(rv.Targets) != 3 || !rv.Verified {
		t.Fatalf("review %+v", rv)
	}
	changes := map[string]string{}
	for _, c := range rv.Targets {
		changes[c.Name] = c.Change
	}
	if changes["db-1"] != "changed" || changes["forgejo"] != "removed" || changes["web-2"] != "added" {
		t.Fatalf("changes %v", changes)
	}
	var state api.UIState
	mustStatus(t, "state", r.webDo("GET", "/api/ui/state", nil, &state), 200)
	if !state.ConfigChanged || len(state.Grants) != 3 || len(state.Standing) != 3 {
		t.Fatalf("state: changed=%t grants=%d standing=%d", state.ConfigChanged, len(state.Grants), len(state.Standing))
	}

	// Held: the changed, added and removed target get the review error; the
	// unchanged one is served (its auto-approval issues).
	for target, user := range map[string]string{"db-1": "alice", "web-2": "alice", "forgejo": "git"} {
		if st, e := r.ask(target, user); st != 409 || e.Code != api.ErrConfigReview || !strings.Contains(e.Message, "owner has not reviewed") {
			t.Fatalf("%s: %d %+v", target, st, e)
		}
	}
	if st, e := agentErr(t, r.client(), "GET", r.agent.URL+"/v1/ssh-target?target=db-1&user=alice", nil); st != 409 || e.Code != api.ErrConfigReview {
		t.Fatalf("resolve db-1: %d %+v", st, e)
	}
	if rs, st := r.status(r.client(), r.granted["db-1"], ""); st != 409 || rs.Grant != nil {
		t.Fatalf("the old db-1 certificate was handed out: %d", st)
	}
	rc, _, st := r.request(r.client(), "app-1", "alice", 600)
	if st != 201 || rc.Status != api.StatusApproved {
		t.Fatalf("unchanged target: %d %+v", st, rc)
	}
	// The owner can still revoke what a held target has.
	if rs, _ := r.status(r.client(), r.granted["app-1"], ""); rs.Grant == nil {
		t.Fatal("unchanged target's certificate withheld")
	}

	// A review for other fingerprints is refused before the tap.
	if st := r.webDo("POST", "/api/ui/config/review/challenge", map[string]string{"pinned_sha256": rv.Pinned, "config_sha256": rv.Pinned}, nil); st != 409 {
		t.Fatalf("stale review: %d", st)
	}
	first, st := r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	second, st := r.begin(rv)
	mustStatus(t, "second challenge", st, 200)
	mustStatus(t, "repin", r.finish(first), 200)
	// The second tab's review is over: the pin it was made against is gone.
	mustStatus(t, "second repin", r.finish(second), 409)

	if rv := r.review(); rv != nil {
		t.Fatalf("review after the re-pin: %+v", rv)
	}
	var pin string
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT config_sha256 FROM personal_cutover`).Scan(&pin))
	if pin != rv.Config || r.s.configPin() != rv.Config {
		t.Fatal("pin not moved")
	}
	// What was approved against the old definitions ended; the unchanged
	// target's auto-approval stays.
	for _, target := range []string{"db-1", "forgejo"} {
		if !r.revoked("standing", "source_request_id", r.granted[target]) || !r.revoked("grants", "request_id", r.granted[target]) {
			t.Fatalf("%s: grant or auto-approval survived the re-pin", target)
		}
	}
	if r.revoked("standing", "source_request_id", r.granted["app-1"]) {
		t.Fatal("the unchanged target's auto-approval ended")
	}
	var archived int
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT archived FROM credential_sets WHERE slug='forgejo' AND kind='ssh-ca'`).Scan(&archived))
	if archived != 1 {
		t.Fatal("removed target's set not archived")
	}
	// Served now: the changed and the added target ask the owner; the removed one is gone.
	for _, target := range []string{"db-1", "web-2"} {
		rc, _, st := r.request(r.client(), target, "alice", 600)
		if st != 201 || rc.Status != api.StatusPending {
			t.Fatalf("%s after the re-pin: %d %+v", target, st, rc)
		}
	}
	if st, e := r.ask("forgejo", "git"); st != 404 || e.Code != api.ErrNotFound {
		t.Fatalf("removed target: %d %+v", st, e)
	}
	var audit int
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='config_repin'`).Scan(&audit))
	if audit != 1 {
		t.Fatal("re-pin not audited")
	}
	// The next start matches the new pin.
	r.restart(&syncBuffer{})
	if rv := r.review(); rv != nil {
		t.Fatal("review after restart")
	}
	// Removing a target and adding it back restores its set.
	saved := r.cfg.Targets
	r.cfg.Targets = append([]config.Target{}, saved[0], saved[1])
	requireNoError(t, r.cfg.Validate())
	r.restart(&syncBuffer{})
	cr, st := r.begin(r.review())
	mustStatus(t, "challenge", st, 200)
	mustStatus(t, "repin removal", r.finish(cr), 200)
	r.cfg.Targets = saved
	r.restart(&syncBuffer{})
	cr, st = r.begin(r.review())
	mustStatus(t, "challenge", st, 200)
	mustStatus(t, "repin re-add", r.finish(cr), 200)
	if rc, _, st := r.request(r.client(), "web-2", "alice", 600); st != 201 || rc.Status != api.StatusPending {
		t.Fatalf("restored target: %d", st)
	}
}

// The approval origin and the CA pins are not reviewable: the broker refuses
// to start, as before.
func TestConfigOriginChangeRefusesStart(t *testing.T) {
	r := newReviewEnv(t)
	r.agent.Close()
	r.web.Close()
	r.s.Close()
	cfg := *r.cfg
	cfg.PublicBaseURL = "https://elsewhere.example.com"
	_, err := New(Options{Config: &cfg, Now: r.clock.Now, Logger: slog.New(slog.DiscardHandler)})
	if err == nil || !strings.Contains(err.Error(), "differs from configuration or CA") {
		t.Fatalf("started with another origin: %v", err)
	}
}

// A configuration file edited again after the start is not what would be
// pinned: refused before and at the tap.
func TestConfigFileChangedAgain(t *testing.T) {
	r := newReviewEnv(t)
	r.cfg.Targets[2].Users = []string{"alice", "bob"}
	requireNoError(t, r.cfg.Validate())
	r.restart(&syncBuffer{})
	rv := r.review()
	cr, st := r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	path := filepath.Join(t.TempDir(), "config.toml")
	requireNoError(t, os.WriteFile(path, []byte("data_dir = \""+r.cfg.DataDir+"\"\npublic_base_url = \""+testBase+"\"\n"), 0o600))
	r.s.configPath = path
	mustStatus(t, "repin with another file", r.finish(cr), 409)
	if _, st := r.begin(rv); st != 409 {
		t.Fatalf("challenge with another file: %d", st)
	}
	r.s.configPath = ""
	cr, st = r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	mustStatus(t, "repin", r.finish(cr), 200)
}

// A sealed store's activation manifest names the pin of its activation; a
// reviewed re-pin moves on from it and the store still starts.
func TestConfigRepinSealed(t *testing.T) {
	v := newVault(t)
	v.cfg.Targets = append(v.cfg.Targets, config.Target{Name: "web-3", Address: "192.0.2.90", Users: []string{"alice"}})
	requireNoError(t, v.cfg.Validate())
	v.restart(v.logs)
	r := &reviewEnv{env: v.env}
	rv := r.review()
	if rv == nil || len(rv.Targets) != 1 || rv.Targets[0].Name != "web-3" {
		t.Fatalf("review %+v", rv)
	}
	cr, st := r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	var c map[string]any
	requireNoError(t, json.Unmarshal([]byte(cr.Canonical), &c))
	if c["installation"] == nil || c["epoch"] == nil {
		t.Fatalf("sealed review without installation and epoch: %s", cr.Canonical)
	}
	mustStatus(t, "repin", r.finish(cr), 200)
	v.restart(v.logs)
	if rv := r.review(); rv != nil {
		t.Fatal("review after restart")
	}
}

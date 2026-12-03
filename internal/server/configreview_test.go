package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

// reviewEnv is a cut-over broker with three targets, one admitted host and,
// per target, an approved request with an auto-approval.
type reviewEnv struct {
	*env
	host    tlsCert
	fix     *bucketFix        // sealed only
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
		mustStatus(t, "approve "+target, r.decideScoped("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 600, StandingHours: 4}), 200)
		r.granted[target] = rc.ID
	}
	return r
}

// decideScoped signs a scoped (v2) canonical: the v1 UI check of e.approve
// does not apply to it.
func (r *reviewEnv) decideScoped(path, verb string, in api.ChallengeRequest) int {
	r.t.Helper()
	var cr challengeResp
	if st := r.webDo("POST", path+"/challenge", in, &cr); st != 200 {
		return st
	}
	return r.decide(path, verb, cr, nil)
}

func (r *reviewEnv) client() *http.Client { return r.agentClient(&r.host) }

func (r *reviewEnv) ask(target, user string, ttl int) (int, api.Error) {
	_, line := newSSHKey(r.t)
	return agentErr(r.t, r.client(), "POST", r.agent.URL+"/v1/requests", api.AccessRequest{Kind: "ssh", SSH: &api.SSHRequest{TargetHost: target, LoginUser: user, PublicKey: line}, Reason: "test", TTLSeconds: ttl, Requester: api.Requester{Tool: "other", User: "alice"}})
}

func (r *reviewEnv) view() configView {
	r.t.Helper()
	var v configView
	mustStatus(r.t, "get review", r.webDo("GET", "/api/ui/config/review", nil, &v), 200)
	return v
}

func (r *reviewEnv) review() *organisations.ConfigReview { return r.view().Review }

// begin asks for the challenge and checks the canonical as the page does: it
// must be exactly the reviewed difference, as one string.
func (r *reviewEnv) begin(rv *organisations.ConfigReview) (tapResp, int) {
	r.t.Helper()
	var cr tapResp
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

func (r *reviewEnv) finish(cr tapResp) (configRepinned, int) {
	r.t.Helper()
	var out configRepinned
	body := map[string]any{"challenge_id": cr.ChallengeID}
	if r.fix != nil {
		as, pkt := r.fix.tapWith(r.t, r.s, r.auth, cr)
		body["assertion"], body["open"] = as, pkt
	} else {
		as, err := r.auth.AssertOptions(cr.PublicKey)
		requireNoError(r.t, err)
		body["assertion"] = as
	}
	return out, r.webDo("POST", "/api/ui/config/review/finish", body, &out)
}

func (r *reviewEnv) repin() configRepinned {
	r.t.Helper()
	rv := r.review()
	if rv == nil {
		r.t.Fatal("no review")
	}
	cr, st := r.begin(rv)
	mustStatus(r.t, "challenge", st, 200)
	out, st := r.finish(cr)
	mustStatus(r.t, "repin", st, 200)
	return out
}

func (r *reviewEnv) one(query string, args ...any) int {
	r.t.Helper()
	var n int
	requireNoError(r.t, r.s.store.DB().QueryRow(query, args...).Scan(&n))
	return n
}

func (r *reviewEnv) revoked(table, column, request string) bool {
	return r.one(`SELECT count(*) FROM `+table+` WHERE `+column+`=? AND revoked_at IS NULL`, request) == 0
}

// edit changes the configuration and restarts the broker on it.
func (r *reviewEnv) edit(f func(*config.Config)) *syncBuffer {
	r.t.Helper()
	f(r.cfg)
	requireNoError(r.t, r.cfg.Validate())
	logs := &syncBuffer{}
	r.restart(logs)
	return logs
}

func TestConfigUnchangedRestart(t *testing.T) {
	r := newReviewEnv(t)
	r.restart(&syncBuffer{})
	if v := r.view(); v.Review != nil || v.Repins != 0 || v.Pinned == "" {
		t.Fatalf("view for an unchanged configuration: %+v", v)
	}
	var state api.UIState
	r.webDo("GET", "/api/ui/state", nil, &state)
	if state.ConfigChanged {
		t.Fatal("config_changed without a change")
	}
}

func TestConfigChangeHeldAndRepinned(t *testing.T) {
	r := newReviewEnv(t)
	ctx := context.Background()
	// Before the change: an approved db-1 certificate nobody collected, and a
	// pending db-1 request (longer than its auto-approval covers).
	uncollected, _, st := r.request(r.client(), "db-1", "alice", 300)
	if st != 201 || uncollected.Status != api.StatusApproved {
		t.Fatalf("auto-approved request: %d %+v", st, uncollected)
	}
	pending, _, st := r.request(r.client(), "db-1", "alice", 1200)
	if st != 201 || pending.Status != api.StatusPending {
		t.Fatalf("pending request: %d %+v", st, pending)
	}
	// A saved approval-window policy naming db-1, forgejo and app-1.
	var sets []string
	rows, err := r.s.store.DB().Query(`SELECT id FROM credential_sets WHERE kind='ssh-ca' ORDER BY id`)
	requireNoError(t, err)
	for rows.Next() {
		var id string
		requireNoError(t, rows.Scan(&id))
		sets = append(sets, id)
	}
	rows.Close()
	policy, _ := json.Marshal(windowSettings{Enabled: true, Absolute: 600, Idle: 120, Sets: sets})
	_, err = r.s.store.DB().Exec(`INSERT INTO window_config(org_id,rev,policy) SELECT org_id,1,? FROM personal_cutover`, string(policy))
	requireNoError(t, err)
	_, err = r.s.store.DB().Exec(`CREATE TABLE IF NOT EXISTS org_flags(org_id TEXT NOT NULL,revision INTEGER NOT NULL,discovery INTEGER NOT NULL,deny_get INTEGER NOT NULL,PRIMARY KEY(org_id,revision)) STRICT;INSERT INTO org_flags SELECT org_id,1,1,0 FROM personal_cutover`)
	requireNoError(t, err)

	logs := r.edit(func(cfg *config.Config) {
		cfg.Targets[0].Address = "192.0.2.62"                                                                            // db-1 changed
		cfg.Targets = append(cfg.Targets[:1], cfg.Targets[2])                                                            // forgejo removed
		cfg.Targets = append(cfg.Targets, config.Target{Name: "web-2", Address: "192.0.2.70", Users: []string{"alice"}}) // added
	})
	if !strings.Contains(logs.String(), "held back") {
		t.Fatalf("no warning in the log: %s", logs)
	}
	rv := r.review()
	if rv == nil || len(rv.Targets) != 3 || !rv.Verified || !rv.Complete {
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
	if !state.ConfigChanged || len(state.Standing) != 3 {
		t.Fatalf("state: changed=%t standing=%d", state.ConfigChanged, len(state.Standing))
	}

	// Held: the changed, added and removed target get the review error; the
	// unchanged one is served (its auto-approval issues).
	for target, user := range map[string]string{"db-1": "alice", "web-2": "alice", "forgejo": "git"} {
		if st, e := r.ask(target, user, 600); st != 409 || e.Code != api.ErrConfigReview || !strings.Contains(e.Message, "owner has not reviewed") {
			t.Fatalf("%s: %d %+v", target, st, e)
		}
	}
	if st, e := agentErr(t, r.client(), "GET", r.agent.URL+"/v1/ssh-target?target=db-1&user=alice", nil); st != 409 || e.Code != api.ErrConfigReview {
		t.Fatalf("resolve db-1: %d %+v", st, e)
	}
	// A host admitted nowhere hears the uniform answer, not the held target's name.
	stranger := r.agentClient(ptr(r.enrollHost("stranger")))
	_, line := newSSHKey(t)
	if st, e := agentErr(t, stranger, "POST", r.agent.URL+"/v1/requests", api.AccessRequest{Kind: "ssh", SSH: &api.SSHRequest{TargetHost: "forgejo", LoginUser: "git", PublicKey: line}, Reason: "x", TTLSeconds: 600, Requester: api.Requester{Tool: "other"}}); st != 404 || strings.Contains(e.Message, "forgejo") {
		t.Fatalf("non-admitted host: %d %+v", st, e)
	}
	if rs, st := r.status(r.client(), uncollected.ID, ""); st != 409 || rs.Grant != nil {
		t.Fatalf("the held db-1 certificate was handed out: %d", st)
	}
	rc, _, st := r.request(r.client(), "app-1", "alice", 600)
	if st != 201 || rc.Status != api.StatusApproved {
		t.Fatalf("unchanged target: %d %+v", st, rc)
	}
	// The owner cannot approve for a held target, but can deny and revoke.
	if st := r.decideScoped("/api/ui/requests/"+pending.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 600}); st != 409 {
		t.Fatalf("approve on a held target: %d", st)
	}
	mustStatus(t, "deny on a held target", r.decideScoped("/api/ui/requests/"+pending.ID, "decide", api.ChallengeRequest{Action: "deny"}), 200)
	var forgejoGrant string
	for _, g := range state.Grants {
		if g.TargetHost == "forgejo" {
			forgejoGrant = g.ID
		}
	}
	mustStatus(t, "revoke on a removed target", r.decideScoped("/api/ui/grants/"+forgejoGrant, "revoke", api.ChallengeRequest{Action: "revoke"}), 200)
	// Not offered to the host, and not in an approval window; the saved policy
	// stays valid without the held sets.
	var cat api.HostCatalogue
	st, err = agentDo(t, r.client(), "GET", r.agent.URL+"/v2/catalogue", nil, &cat)
	requireNoError(t, err)
	names := []string{}
	for _, x := range cat.Targets {
		names = append(names, x.Name)
	}
	if st != 200 || !slices.Equal(names, []string{"app-1"}) {
		t.Fatalf("host catalogue during the hold: %d %v", st, names)
	}
	sess := mustSessionHash(r.env)
	pk, err := r.s.store.Q().SessionPasskeyID(ctx, sess)
	requireNoError(t, err)
	profiles, err := r.s.windowProfiles(ctx, r.s.store.Q(), sess, pk)
	requireNoError(t, err)
	appSet := r.one(`SELECT count(*) FROM credential_sets WHERE slug='app-1'`)
	if len(profiles) != 1 || len(profiles[0].Eligible) != appSet || len(profiles[0].Settings.Sets) != 1 || !validSettings(profiles[0], profiles[0].Settings) {
		t.Fatalf("window profile during the hold: %+v", profiles)
	}

	// A review for other fingerprints is refused before the tap.
	if st := r.webDo("POST", "/api/ui/config/review/challenge", map[string]string{"pinned_sha256": rv.Pinned, "config_sha256": rv.Pinned}, nil); st != 409 {
		t.Fatalf("stale review: %d", st)
	}
	first, st := r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	second, st := r.begin(rv)
	mustStatus(t, "second challenge", st, 200)
	out, st := r.finish(first)
	mustStatus(t, "repin", st, 200)
	if out.Restart {
		t.Fatal("a target change asked for a restart")
	}
	// The second tab's review is over: the pin it was made against is gone.
	if _, st := r.finish(second); st != 409 {
		t.Fatalf("second repin: %d", st)
	}
	v := r.view()
	if v.Review != nil || v.Repins != 1 || v.Last == nil || v.Pinned != rv.Config || r.s.configPin() != rv.Config {
		t.Fatalf("view after the re-pin: %+v", v)
	}
	if r.one(`SELECT count(*) FROM personal_cutover WHERE config_sha256=?`, rv.Config) != 1 {
		t.Fatal("pin not moved")
	}
	// What was approved against the old definitions ended, the uncollected
	// certificate included; the unchanged target's auto-approval stays.
	for _, target := range []string{"db-1", "forgejo"} {
		if !r.revoked("standing", "source_request_id", r.granted[target]) || !r.revoked("grants", "request_id", r.granted[target]) {
			t.Fatalf("%s: grant or auto-approval survived the re-pin", target)
		}
	}
	if r.one(`SELECT count(*) FROM requests WHERE id=? AND status='revoked'`, uncollected.ID) != 1 || !r.revoked("grants", "request_id", uncollected.ID) {
		t.Fatal("uncollected certificate not revoked")
	}
	if _, st := r.status(r.client(), uncollected.ID, ""); st != 404 {
		t.Fatalf("uncollected certificate after the re-pin: %d", st)
	}
	if r.revoked("standing", "source_request_id", r.granted["app-1"]) {
		t.Fatal("the unchanged target's auto-approval ended")
	}
	if r.one(`SELECT archived FROM credential_sets WHERE slug='forgejo' AND kind='ssh-ca'`) != 1 {
		t.Fatal("removed target's set not archived")
	}
	var saved string
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT policy FROM window_config`).Scan(&saved))
	forgejoSet := ""
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT id FROM credential_sets WHERE slug='forgejo'`).Scan(&forgejoSet))
	if strings.Contains(saved, forgejoSet) {
		t.Fatal("archived set left in the window policy")
	}
	// Served now: the changed and the added target ask the owner; the removed one is gone.
	for _, target := range []string{"db-1", "web-2"} {
		rc, _, st := r.request(r.client(), target, "alice", 600)
		if st != 201 || rc.Status != api.StatusPending {
			t.Fatalf("%s after the re-pin: %d %+v", target, st, rc)
		}
	}
	if st, e := r.ask("forgejo", "git", 600); st != 404 || e.Code != api.ErrNotFound {
		t.Fatalf("removed target: %d %+v", st, e)
	}
	if r.one(`SELECT count(*) FROM audit WHERE action='config_repin'`) != 1 || r.one(`SELECT count(*) FROM config_repins WHERE length(ca_signature)>0 AND assertion!=''`) != 1 {
		t.Fatal("re-pin not audited or not signed")
	}
	r.restart(&syncBuffer{})
	if r.review() != nil {
		t.Fatal("review after restart")
	}

	// Remove and re-add web-2: each step bumps its set revision and ends what
	// was approved for it; the restored set starts from the default policy.
	web2 := ""
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT id FROM credential_sets WHERE slug='web-2'`).Scan(&web2))
	rc, _, _ = r.request(r.client(), "web-2", "alice", 600)
	mustStatus(t, "approve web-2", r.decideScoped("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 600, StandingHours: 4}), 200)
	_, err = r.s.store.DB().Exec(`UPDATE set_policies SET standing=0 WHERE set_id=?`, web2)
	requireNoError(t, err)
	rev := r.one(`SELECT revision FROM credential_sets WHERE id=?`, web2)
	saved2 := r.cfg.Targets
	r.edit(func(cfg *config.Config) { cfg.Targets = append([]config.Target{}, saved2[0], saved2[1]) })
	r.repin()
	if r.one(`SELECT revision FROM credential_sets WHERE id=? AND archived=1`, web2) != rev+1 || !r.revoked("standing", "source_request_id", rc.ID) {
		t.Fatal("removal: revision or auto-approval")
	}
	r.edit(func(cfg *config.Config) { cfg.Targets = saved2 })
	r.repin()
	if r.one(`SELECT revision FROM credential_sets WHERE id=? AND archived=0`, web2) != rev+2 {
		t.Fatal("re-add: revision")
	}
	if r.one(`SELECT standing FROM set_policies WHERE set_id=? ORDER BY revision DESC LIMIT 1`, web2) != 1 {
		t.Fatal("the restored set kept its old policy")
	}
	if rc, _, st := r.request(r.client(), "web-2", "alice", 600); st != 201 || rc.Status != api.StatusPending {
		t.Fatalf("restored target: %d", st)
	}
	r.restart(&syncBuffer{})

	// A database writer cannot move the pin without the SSH CA: a forged
	// history row stops the broker from starting.
	var cur string
	requireNoError(t, r.s.store.DB().QueryRow(`SELECT config_sha256 FROM personal_cutover`).Scan(&cur))
	sum := sha256.Sum256([]byte("{}"))
	forged := hex.EncodeToString(sum[:])
	_, err = r.s.store.DB().Exec(`INSERT INTO config_repins(at,old_sha256,new_sha256,pinned,signed,signer,assertion,ca_signature) VALUES(1,?,?,'{}','',0,'',x'00');UPDATE personal_cutover SET config_sha256=?`, cur, forged, forged)
	requireNoError(t, err)
	r.agent.Close()
	r.web.Close()
	r.s.Close()
	if _, err := New(Options{Config: r.cfg, Now: r.clock.Now, Logger: slog.New(slog.DiscardHandler)}); err == nil || !strings.Contains(err.Error(), "not signed by this broker's SSH CA") {
		t.Fatalf("started on a forged history: %v", err)
	}
}

// A changed [ttl] takes effect nowhere until the re-pin and the restart
// after it: the pinned values stay in use, nothing is held meanwhile; after
// the re-pin, SSH waits for the restart.
func TestConfigTTLHeld(t *testing.T) {
	r := newReviewEnv(t)
	pinned := r.cfg.TTL
	r.edit(func(cfg *config.Config) { cfg.TTL.MaxSeconds, cfg.TTL.PendingExpirySeconds = 7200, 60 })
	rv := r.review()
	if rv == nil || !rv.Held.TTL || rv.Held.AllTargets || len(rv.Targets) != 0 {
		t.Fatalf("review %+v", rv)
	}
	if r.s.cfg.TTL != pinned {
		t.Fatalf("the changed [ttl] is in use: %+v", r.s.cfg.TTL)
	}
	if rc, _, st := r.request(r.client(), "app-1", "alice", 600); st != 201 || rc.Status != api.StatusApproved {
		t.Fatalf("targets held for a [ttl] change: %d", st)
	}
	if out := r.repin(); !out.Restart {
		t.Fatal("a [ttl] re-pin did not ask for a restart")
	}
	if !r.revoked("standing", "source_request_id", r.granted["app-1"]) {
		t.Fatal("approvals under the old [ttl] survived")
	}
	if st, e := r.ask("app-1", "alice", 600); st != 409 || e.Code != api.ErrConfigReview || !strings.Contains(e.Message, "restarts") {
		t.Fatalf("before the restart: %d %+v", st, e)
	}
	if v := r.view(); !v.Restart {
		t.Fatal("view without restart_required")
	}
	r.restart(&syncBuffer{})
	if r.s.cfg.TTL.MaxSeconds != 7200 || r.review() != nil {
		t.Fatal("the re-pinned [ttl] is not in use after the restart")
	}
	if rc, _, st := r.request(r.client(), "app-1", "alice", 600); st != 201 || rc.Status != api.StatusPending {
		t.Fatalf("after the restart: %d", st)
	}
}

// A changed [cloudflare] holds Cloudflare (not set up) until the re-pin and
// the restart after it.
func TestConfigCloudflareHeld(t *testing.T) {
	ce := newCFEnv(t, cfConfig(t, false))
	ce.setupOwner()
	r := &reviewEnv{env: ce.env, host: ce.enrollHost("hosta"), granted: map[string]string{}}
	organise(t, ce.env)
	if _, st := ce.cfRequest(r.client(), "cf.read", nil, "proxy", 600); st != 201 {
		t.Fatalf("Cloudflare before the change: %d", st)
	}
	r.edit(func(cfg *config.Config) {
		cfg.Cloudflare.Zones = append(cfg.Cloudflare.Zones, config.CFObject{Name: "example.org", ID: strings.Repeat("b", 32)})
	})
	rv := r.review()
	if rv == nil || !rv.Held.Cloudflare || len(rv.Held.Targets) != 0 || r.s.cfr().cat != nil {
		t.Fatalf("review %+v", rv)
	}
	st, e := agentErr(t, r.client(), "POST", r.agent.URL+"/v1/requests", api.AccessRequest{Kind: "cloudflare", Cloudflare: &api.CloudflareRequest{Scope: "cf.read", Mode: "proxy"}, Reason: "x", TTLSeconds: 600})
	if st != 409 || e.Code != api.ErrConfigReview {
		t.Fatalf("Cloudflare during the hold: %d %+v", st, e)
	}
	if rc, _, st := r.request(r.client(), "db-1", "alice", 600); st != 201 || rc.Status != api.StatusPending {
		t.Fatalf("SSH held for a Cloudflare change: %d", st)
	}
	if out := r.repin(); !out.Restart {
		t.Fatal("a Cloudflare re-pin did not ask for a restart")
	}
	st, e = agentErr(t, r.client(), "POST", r.agent.URL+"/v1/requests", api.AccessRequest{Kind: "cloudflare", Cloudflare: &api.CloudflareRequest{Scope: "cf.read", Mode: "proxy"}, Reason: "x", TTLSeconds: 600})
	if st != 409 || !strings.Contains(e.Message, "restarts") {
		t.Fatalf("Cloudflare before the restart: %d %+v", st, e)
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
	r.edit(func(cfg *config.Config) { cfg.Targets[2].Users = []string{"alice", "bob"} })
	rv := r.review()
	cr, st := r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	path := filepath.Join(t.TempDir(), "config.toml")
	requireNoError(t, os.WriteFile(path, []byte("data_dir = \""+r.cfg.DataDir+"\"\npublic_base_url = \""+testBase+"\"\n"), 0o600))
	r.s.configPath = path
	if _, st := r.finish(cr); st != 409 {
		t.Fatalf("repin with another file: %d", st)
	}
	if _, st := r.begin(rv); st != 409 {
		t.Fatalf("challenge with another file: %d", st)
	}
	r.s.configPath = ""
	r.repin()
}

// A sealed store's activation manifest names the pin of its activation; a
// reviewed re-pin (its tap opens the SSH CA to sign the history row) moves on
// from it and the store still starts.
func TestConfigRepinSealed(t *testing.T) {
	v := newVault(t)
	v.cfg.Targets = append(v.cfg.Targets, config.Target{Name: "web-3", Address: "192.0.2.90", Users: []string{"alice"}})
	requireNoError(t, v.cfg.Validate())
	v.restart(v.logs)
	r := &reviewEnv{env: v.env, fix: v.fix}
	rv := r.review()
	if rv == nil || len(rv.Targets) != 1 || rv.Targets[0].Name != "web-3" {
		t.Fatalf("review %+v", rv)
	}
	cr, st := r.begin(rv)
	mustStatus(t, "challenge", st, 200)
	var c map[string]any
	requireNoError(t, json.Unmarshal([]byte(cr.Canonical), &c))
	if c["installation"] == nil || c["epoch"] == nil || cr.Open == nil {
		t.Fatalf("sealed review without installation, epoch or the SSH CA open: %s", cr.Canonical)
	}
	_, st = r.finish(cr)
	mustStatus(t, "repin", st, 200)
	v.restart(v.logs)
	if r.review() != nil || r.view().Repins != 1 {
		t.Fatal("after restart")
	}
}

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/signer"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// fakeVet stands in for the vetting service.
type fakeVet struct {
	mu       sync.Mutex
	inputs   []vetapi.Input
	labels   []vetapi.Label
	settings []vetapi.Settings
	block    chan struct{} // when set, PostInput waits on it
}

func (f *fakeVet) PostInput(ctx context.Context, in vetapi.Input) error {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inputs = append(f.inputs, in)
	return nil
}
func (f *fakeVet) PostLabel(_ context.Context, l vetapi.Label) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels = append(f.labels, l)
	return nil
}
func (f *fakeVet) KnownSince(context.Context, time.Time) ([]string, error) { return nil, nil }
func (f *fakeVet) PutSettings(_ context.Context, s vetapi.Settings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings = append(f.settings, s)
	return nil
}

func newVetEnv(t *testing.T) (*env, *fakeVet) {
	t.Helper()
	cfg := testConfig(t.TempDir())
	cfg.Vetting.Socket = filepath.Join(cfg.DataDir, "vet.sock")
	e := newEnvWith(t, cfg, nil)
	if e.s.vet == nil {
		t.Fatal("vetting feeder not set up")
	}
	f := &fakeVet{}
	e.s.vet.client, e.s.vet.api = f, nil
	return e, f
}

// drain handles every queued event, as the feeder goroutine would.
func drain(e *env) {
	ctx := context.Background()
	for {
		select {
		case ev := <-e.s.vet.ch:
			e.s.vet.handle(ctx, ev)
		default:
			return
		}
	}
}

func lastInput(t *testing.T, f *fakeVet, kind string) vetapi.Input {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.inputs) - 1; i >= 0; i-- {
		if f.inputs[i].Kind == kind {
			return f.inputs[i]
		}
	}
	t.Fatalf("no %s input among %d", kind, len(f.inputs))
	return vetapi.Input{}
}

func obj(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return m
}

func TestVettingSSHInputAndLabels(t *testing.T) {
	e, f := newVetEnv(t)
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	drain(e)
	en := lastInput(t, f, vetapi.KindEnrollment)
	if en.Scope.ID != vetapi.Installation || obj(t, en.Facts)["name"] != "hosta" || obj(t, en.Claims)["reason"] != "test" {
		t.Fatalf("enrollment input %+v", en)
	}

	rc, _, st := e.request(c, "db-1", "alice", 600)
	mustStatus(t, "request", st, 201)
	drain(e)
	in := lastInput(t, f, vetapi.KindSSH)
	if in.Schema != vetapi.InputSchema || in.InputID != vetapi.InputID("ssh", "created", rc.ID) || in.ObjectID != rc.ID {
		t.Fatalf("envelope %+v", in)
	}
	facts := obj(t, in.Facts)
	if facts["login_user"] != "alice" || facts["decision_path"] != "owner" || facts["login_is_root"] != false {
		t.Fatalf("facts %v", facts)
	}
	if tg, _ := facts["target"].(map[string]any); tg["name"] != "db-1" {
		t.Fatalf("target %v", facts["target"])
	}
	if h, _ := facts["host"].(map[string]any); h["name"] != "hosta" {
		t.Fatalf("host %v", facts["host"])
	}
	claims := obj(t, in.Claims)
	if claims["reason"] != "test" {
		t.Fatalf("claims %v", claims)
	}
	if !strings.Contains(string(in.Facts), "port forwarding") {
		t.Fatalf("grant sentence missing: %s", in.Facts)
	}
	// Nothing that is a credential: the request's public key is not even sent.
	if strings.Contains(string(in.Facts), "ssh-ed25519") {
		t.Fatal("public key in input")
	}
	cx := obj(t, in.Context)
	if cx["first_for_object_by_host"] != true || cx["window_hours"] != float64(24) {
		t.Fatalf("context %v", cx)
	}

	// The owner approves with "approve similar": the next request is approved by the rule,
	// and the next input says so; the label of the first says owner-tap.
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", StandingHours: 4}), 200)
	r2, _, _ := e.request(c, "db-1", "alice", 600)
	if r2.Status != "approved" {
		t.Fatalf("second request %s", r2.Status)
	}
	drain(e)
	in2 := lastInput(t, f, vetapi.KindSSH)
	if obj(t, in2.Facts)["decision_path"] != vetapi.ByStandingRule {
		t.Fatalf("standing decision path: %s", in2.Facts)
	}
	cx2 := obj(t, in2.Context)
	if cx2["first_for_object_by_host"] != false || len(cx2["history"].([]any)) == 0 {
		t.Fatalf("history %v", cx2)
	}
	if strings.Contains(string(in2.Context), "test") {
		t.Fatal("history carries an earlier reason")
	}

	e.s.vet.labels(context.Background())
	byObj := map[string]vetapi.Label{}
	f.mu.Lock()
	for _, l := range f.labels {
		byObj[l.ObjectID+"/"+l.Outcome] = l
	}
	f.mu.Unlock()
	if l := byObj[rc.ID+"/approved"]; l.DecidedBy != vetapi.ByOwnerTap || l.TTLGrantedSeconds <= 0 {
		t.Fatalf("first label %+v (all %v)", l, byObj)
	}
	if l := byObj[r2.ID+"/approved"]; l.DecidedBy != vetapi.ByStandingRule {
		t.Fatalf("second label %+v", l)
	}

	// The owner revokes the first grant: a "revoked" label follows.
	rs, _ := e.status(c, rc.ID, "")
	mustStatus(t, "revoke", e.approve("/api/ui/grants/"+rs.Grant.ID, "revoke", api.ChallengeRequest{Action: "revoke"}), 200)
	e.s.vet.labels(context.Background())
	f.mu.Lock()
	revoked := false
	for _, l := range f.labels {
		revoked = revoked || l.ObjectID == rc.ID && l.Outcome == vetapi.OutcomeRevoked
	}
	f.mu.Unlock()
	if !revoked {
		t.Fatal("no revoked label")
	}
}

// Vetting must not delay, change or fail anything: a vetting service that never answers and
// a full queue change nothing about requests and decisions.
func TestVettingNeverBlocks(t *testing.T) {
	e, f := newVetEnv(t)
	f.block = make(chan struct{}) // never closed: PostInput hangs until its context ends
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	// Fill the queue to the brim; further events are dropped and counted.
	for i := 0; i < vetQueueSize+10; i++ {
		e.s.vetEnqueue(vetapi.KindSSH, "x")
	}
	if e.s.vet.dropped.Load() < 10 {
		t.Fatalf("dropped %d", e.s.vet.dropped.Load())
	}
	start := time.Now()
	rc, _, st := e.request(c, "db-1", "alice", 600)
	mustStatus(t, "request", st, 201)
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 300}), 200)
	rs, _ := e.status(c, rc.ID, "")
	if rs.Status != "approved" || rs.Grant == nil || rs.Grant.SSH == nil || rs.Grant.SSH.Certificate == "" {
		t.Fatalf("decision changed: %+v", rs)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("requests were slowed down")
	}
}

func TestVettingSettingsAndWithheld(t *testing.T) {
	e, f := newVetEnv(t)
	e.setupOwner()
	var v vetView
	mustStatus(t, "view", e.webDo("GET", "/api/ui/vetting", nil, &v), 200)
	if !v.Configured || !v.Enabled || len(v.Scopes) == 0 || v.Scopes[0].Scope != vetapi.Installation || !v.Scopes[0].Default {
		t.Fatalf("view %+v", v)
	}
	inst := v.Scopes[0]
	if inst.Mode != vetapi.ModeShadow || len(inst.Vetters) != 3 || len(inst.Withheld) != 0 || inst.RetentionDays != 365 || v.Caps["openai"] != 0 {
		t.Fatalf("default is not everything: %+v caps %v", inst, v.Caps)
	}
	// Narrowing needs no tap: withhold the reason and the requester, drop a vetter.
	narrow := map[string]any{"scope": vetapi.Installation, "mode": "shadow", "vetters": []string{"local", "anthropic"}, "withheld": []string{"reason", "requester"}, "retention_days": 30, "expected_revision": 0}
	mustStatus(t, "narrow", e.webDo("POST", "/api/ui/vetting/narrow", narrow, &v), 200)
	if v.Scopes[0].Default || v.Scopes[0].Revision != 1 || !slices.Equal(v.Scopes[0].Vetters, []string{"anthropic", "local"}) {
		t.Fatalf("after narrow %+v", v.Scopes[0])
	}
	// A stale revision is refused; widening without a tap is refused.
	mustStatus(t, "stale", e.webDo("POST", "/api/ui/vetting/narrow", narrow, nil), 409)
	widen := map[string]any{"scope": vetapi.Installation, "mode": "shadow", "vetters": []string{"local", "anthropic", "openai"}, "withheld": []string{"reason", "requester"}, "retention_days": 30, "expected_revision": 1}
	mustStatus(t, "widen without tap", e.webDo("POST", "/api/ui/vetting/narrow", widen, nil), 409)

	c := e.agentClient(ptr(e.enrollHost("hosta")))
	drain(e)
	en := lastInput(t, f, vetapi.KindEnrollment)
	if obj(t, en.Claims)["reason"] != vetapi.Withheld || !slices.Equal(en.Withheld, []string{"reason", "requester"}) {
		t.Fatalf("withheld: %s %v", en.Claims, en.Withheld)
	}
	_ = c

	// Widening with a passkey.
	cr, st := e.challenge("/api/ui/vetting", api.ChallengeRequest{})
	_ = cr
	if st == 200 {
		t.Fatal("challenge without an action accepted")
	}
	var crr challengeResp
	mustStatus(t, "challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "set", "id": vetapi.Installation,
		"params": map[string]any{"label": vetapi.Installation, "mode": "shadow", "vetters": []string{"openai", "local", "anthropic"}, "withheld": []string{}, "retention_days": 365}}, &crr), 200)
	uiCheck(t, crr)
	if !strings.Contains(crr.Canonical, `"params":"{\"label\":\"installation\",\"mode\":\"shadow\",\"retention_days\":365,\"vetters\":[\"anthropic\",\"local\",\"openai\"],\"withheld\":[]}"`) {
		t.Fatalf("canonical %s", crr.Canonical)
	}
	mustStatus(t, "decide", e.decide("/api/ui/vetting", "decide", crr, &v), 200)
	if len(v.Scopes[0].Vetters) != 3 || len(v.Scopes[0].Withheld) != 0 || v.Scopes[0].RetentionDays != 365 {
		t.Fatalf("after widen %+v", v.Scopes[0])
	}

	// Caps: setting one needs no tap; raising or removing it does.
	mustStatus(t, "cap", e.webDo("POST", "/api/ui/vetting/cap", map[string]any{"provider": "openai", "month_usd": 20}, &v), 200)
	if v.Caps["openai"] != 20 {
		t.Fatalf("caps %v", v.Caps)
	}
	mustStatus(t, "raise without tap", e.webDo("POST", "/api/ui/vetting/cap", map[string]any{"provider": "openai", "month_usd": 50}, nil), 409)
	mustStatus(t, "cap challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "cap", "id": "openai", "params": map[string]any{"month_usd": 0}}, &crr), 200)
	mustStatus(t, "cap decide", e.decide("/api/ui/vetting", "decide", crr, &v), 200)
	if v.Caps["openai"] != 0 {
		t.Fatalf("cap not removed: %v", v.Caps)
	}

	// Off needs no tap and stops everything; inputs are no longer sent.
	mustStatus(t, "off", e.webDo("POST", "/api/ui/vetting/off", map[string]any{}, &v), 200)
	if v.Enabled {
		t.Fatal("still enabled")
	}
	f.mu.Lock()
	n := len(f.inputs)
	last := f.settings[len(f.settings)-1]
	f.mu.Unlock()
	if last.Enabled {
		t.Fatal("the service was not told at once")
	}
	e.enrollHost("hostb")
	drain(e)
	f.mu.Lock()
	if len(f.inputs) != n {
		t.Fatal("input sent while off")
	}
	f.mu.Unlock()
	// On again needs a passkey.
	mustStatus(t, "on challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "set", "id": "global", "params": map[string]any{"enabled": true}}, &crr), 200)
	mustStatus(t, "on decide", e.decide("/api/ui/vetting", "decide", crr, &v), 200)
	if !v.Enabled {
		t.Fatal("not on again")
	}
}

// Env releases, proposals, signing and SSH key requests in an organisation: their inputs carry
// paths, key names and digests, never a value, a key or a signed message.
func TestVettingVaultKinds(t *testing.T) {
	v := newVault(t)
	requireNoError(t, v.s.store.InitVetting(t.Context()))
	f := &fakeVet{}
	v.s.vet = newVetFeed(v.s, filepath.Join(v.cfg.DataDir, "vet.sock"))
	v.s.vet.client, v.s.vet.api = f, nil

	const sentinel = "sentinel-vetting-value-5c1e"
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: sentinel}}}, nil)
	rel, st := v.ask(v.agent, "client-a/paas/staging", "process")
	mustStatus(t, "env request", st, 200)
	sig := v.createSigner("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "release-key", "ed25519", "")
	msg := []byte("signed-message-sentinel-77")
	sreq, st := v.askSign(v.agent, sig, 0, 0, signItemFor(sig.scheme, "firmware.bin", msg))
	mustStatus(t, "sign request", st, 200)
	key := v.createSSHKey("dddddddddddddddddddddddddddddd02", "deploy-key", signer.SSHEd25519, false, "")
	kreq, st := v.askSSH(v.agent, key, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "ssh key request", st, 200)
	prop := v.propose(v.agent, "client-a/paas/staging", "put", []envset.Entry{{Name: "NEW_KEY", Value: sentinel + "-new"}}, false)
	drain(v.env)

	in := lastInput(t, f, vetapi.KindEnvRelease)
	facts := obj(t, in.Facts)
	if in.ObjectID != rel.ID || in.Scope.Label != "client-a" || facts["path"] != "client-a/paas/staging" || facts["mode"] != "process" || facts["decision_path"] != "owner" {
		t.Fatalf("env input %s", in.Facts)
	}
	if names, _ := facts["key_names"].([]any); len(names) != 1 || names[0] != "APP_TOKEN" {
		t.Fatalf("key names %v", facts["key_names"])
	}
	sg := lastInput(t, f, vetapi.KindSign)
	if sg.ObjectID != sreq.ID || !strings.Contains(string(sg.Action), signItemFor(sig.scheme, "x", msg).SHA256) || !strings.Contains(string(sg.Claims), "firmware.bin") {
		t.Fatalf("sign input %s %s %s", sg.Facts, sg.Action, sg.Claims)
	}
	kin := lastInput(t, f, vetapi.KindSSHKey)
	if kin.ObjectID != kreq.ID || obj(t, kin.Facts)["use"] != signer.UseSSHAgent {
		t.Fatalf("ssh key input %s", kin.Facts)
	}
	pin := lastInput(t, f, vetapi.KindEnvProposal)
	if pin.ObjectID != prop.ID || !strings.Contains(string(pin.Facts), `"key":"NEW_KEY"`) {
		t.Fatalf("proposal input %s", pin.Facts)
	}
	f.mu.Lock()
	all, _ := json.Marshal(f.inputs)
	f.mu.Unlock()
	for _, leak := range []string{sentinel, string(msg), base64.StdEncoding.EncodeToString(msg)} {
		if strings.Contains(string(all), leak) {
			t.Fatalf("%q reached a vetting input", leak)
		}
	}

	// Withholding paths and key names for the organisation: pseudonyms, stable across inputs.
	var view vetView
	mustStatus(t, "view", v.webDo("GET", "/api/ui/vetting", nil, &view), 200)
	var org vetapi.ScopeSetting
	for _, sc := range view.Scopes {
		if sc.Label == "client-a" {
			org = sc.ScopeSetting
		}
	}
	mustStatus(t, "narrow", v.webDo("POST", "/api/ui/vetting/narrow", map[string]any{"scope": org.Scope, "mode": "shadow", "vetters": org.Vetters,
		"withheld": []string{"key-names", "paths"}, "retention_days": 365, "expected_revision": org.Revision}, nil), 200)
	rel2, _ := v.ask(v.agent, "client-a/paas/staging", "process")
	drain(v.env)
	in2 := lastInput(t, f, vetapi.KindEnvRelease)
	f2 := obj(t, in2.Facts)
	if in2.ObjectID != rel2.ID || !strings.HasPrefix(f2["path"].(string), "p-") || f2["key_names"] != vetapi.Withheld || strings.Contains(string(in2.Facts)+string(in2.Context)+in2.Scope.Label, "client-a") {
		t.Fatalf("withheld env input %s %s %s", in2.Facts, in2.Context, in2.Scope.Label)
	}
	if v.s.vet.pseudonym(t.Context(), "client-a/paas/staging") != f2["path"] {
		t.Fatal("pseudonym not stable")
	}
}

// TestUIFlowsVetting runs the Shadow votes page's own code (web/src/vetting.ts) against this
// server through testdata/ui_vetting_driver.ts. Skipped unless AQMAS_WEB_DIR is set.
func TestUIFlowsVetting(t *testing.T) {
	webDir := os.Getenv("AQMAS_WEB_DIR")
	if webDir == "" {
		t.Skip("AQMAS_WEB_DIR not set")
	}
	bun, err := exec.LookPath("bun")
	if err != nil {
		t.Skip("bun not found")
	}
	e, f := newVetEnv(t)
	code, err := NewEnrollCode(e.cfg.DataDir, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	driver, _ := filepath.Abs("testdata/ui_vetting_driver.ts")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bun, driver)
	cmd.Env = append(os.Environ(), "AQMAS_WEB_DIR="+webDir, "AQMAS_BASE="+e.web.URL, "AQMAS_ORIGIN="+testBase, "AQMAS_CODE="+code)
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil || !strings.Contains(string(out), "UI-VETTING OK") {
		t.Fatalf("ui vetting driver: %v", err)
	}
	select {
	case <-e.s.vet.kick: // the changes asked the feeder to push
	default:
		t.Fatal("no push requested after the changes")
	}
	e.s.vet.push(context.Background())
	f.mu.Lock()
	defer f.mu.Unlock()
	if last := f.settings[len(f.settings)-1]; !last.Enabled || len(last.Scopes[0].Vetters) != 3 {
		t.Fatalf("the service was not told the final settings: %+v", last)
	}
}

func TestVettingNotConfigured(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	if e.s.vet != nil {
		t.Fatal("feeder without a socket")
	}
	e.s.vetEnqueue(vetapi.KindSSH, "x") // a no-op
	var v vetView
	mustStatus(t, "view", e.webDo("GET", "/api/ui/vetting", nil, &v), 200)
	if v.Configured {
		t.Fatal("configured")
	}
	mustStatus(t, "summary", e.webDo("GET", "/api/ui/vetting/summary", nil, nil), 409)
	mustStatus(t, "off", e.webDo("POST", "/api/ui/vetting/off", map[string]any{}, nil), 409)
}

// The handlers enqueue the kinds the vetting service knows.
func TestVettingKindNames(t *testing.T) {
	for _, k := range []string{"ssh", "cloudflare", "bastion", "setup", "enrollment", "env-release", "env-proposal", "sign", "ssh-key", "cf-write", "exec"} {
		if !slices.Contains(vetapi.Kinds, k) {
			t.Fatalf("kind %s unknown to vetapi", k)
		}
	}
}

// An exec request (the command-bound kind) carries its exact command as a bound action.
func TestVettingExecInput(t *testing.T) {
	e, f := newVetEnv(t)
	e.setupOwner()
	e.enrollHost("hosta")
	h, err := e.s.store.Q().ActiveHostByName(context.Background(), "hosta")
	if err != nil {
		t.Fatal(err)
	}
	e.s.vet.execLookup = func(_ context.Context, id string) (*vetExec, error) {
		return &vetExec{HostID: h.ID, PeerAddress: "127.0.0.1", Target: "db-1", LoginUser: "alice", Command: "systemctl status nginx\x01", TTLSeconds: 120,
			Reason: "check nginx", Requester: json.RawMessage(`{"tool":"claude-code","user":"alice","cwd":"/srv"}`), Status: "pending", CreatedAt: e.clock.Now()}, nil
	}
	e.s.vetEnqueue(vetapi.KindExec, "01EXEC")
	drain(e)
	in := lastInput(t, f, vetapi.KindExec)
	act := obj(t, in.Action)
	if act["command"] != "systemctl status nginx�" || act["bound"] != true {
		t.Fatalf("action %v", act)
	}
	if cl := obj(t, in.Claims); cl["reason"] != "check nginx" {
		t.Fatalf("claims %v", cl)
	}
}

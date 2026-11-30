package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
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
	hangAll  chan struct{} // when set, settings pushes and catch-up queries wait on it too
	refuse   bool          // PostInput answers "disabled" (a service that lost its settings)
}

func (f *fakeVet) PostInput(ctx context.Context, in vetapi.Input) error {
	f.mu.Lock()
	refuse := f.refuse
	f.mu.Unlock()
	if refuse {
		return vetapi.ErrDisabled
	}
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
func (f *fakeVet) KnownSince(ctx context.Context, _ time.Time) ([]string, error) {
	if err := f.hang(ctx); err != nil {
		return nil, err
	}
	return nil, nil
}
func (f *fakeVet) PutSettings(ctx context.Context, s vetapi.Settings) error {
	if err := f.hang(ctx); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings = append(f.settings, s)
	return nil
}

// hang waits on hangAll when it is set (a vetting service that never answers anything).
func (f *fakeVet) hang(ctx context.Context) error {
	if f.hangAll == nil {
		return nil
	}
	select {
	case <-f.hangAll:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
	// Each history item names its scope and that scope's vetters, for the service's per-vetter
	// filter (the service strips both before sending).
	var cxs vetapi.Context
	requireNoError(t, json.Unmarshal(in2.Context, &cxs))
	if h := cxs.History[0]; h.Scope != vetapi.Installation || !slices.Equal(h.Vetters, []string{"anthropic", "local", "openai"}) {
		t.Fatalf("history item %+v", h)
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

// Vetting must not delay, change or fail anything: with the feeder goroutine running against a
// vetting service that never answers anything, a full queue and the feeder's own database work
// (a large ledger, labels and catch-up passes) going on, requests and decisions are what they
// would be without vetting, and as fast.
func TestVettingNeverBlocks(t *testing.T) {
	e, f := newVetEnv(t)
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A large open ledger: every labeling pass has work to do.
	q := e.s.store.Q()
	h, err := q.ActiveHostByName(ctx, "hosta")
	requireNoError(t, err)
	for i := 0; i < 3000; i++ {
		requireNoError(t, q.AddVetObject(ctx, store.VetObject{Kind: vetapi.KindSSH, ObjectID: fmt.Sprintf("old-%d", i), HostID: h.ID, Scope: vetapi.Installation, Object: "db-1", TTL: 60, CreatedAt: e.clock.Now()}))
	}
	// The service hangs on everything; the feeder runs for real.
	f.block, f.hangAll = make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() { e.s.vet.run(ctx); close(done) }()
	// Database contention from the feeder's side, concurrently with the requests below.
	go func() {
		for ctx.Err() == nil {
			e.s.vet.labels(ctx)
			_ = q.AddVetObject(ctx, store.VetObject{Kind: vetapi.KindSSH, ObjectID: "busy-" + fmt.Sprint(time.Now().UnixNano()), HostID: h.ID, Scope: vetapi.Installation, Object: "db-1", TTL: 60, CreatedAt: e.clock.Now()})
		}
	}()
	// Fill the queue to the brim; further events are dropped and counted.
	for i := 0; i < vetQueueSize+10; i++ {
		e.s.vetEnqueue(vetapi.KindSSH, "x")
	}
	if e.s.vet.dropped.Load() < 10 {
		t.Fatalf("dropped %d", e.s.vet.dropped.Load())
	}
	start := time.Now()
	for i := 0; i < 3; i++ {
		rc, _, st := e.request(c, "db-1", "alice", 600)
		mustStatus(t, "request", st, 201)
		mustStatus(t, "approve", e.approve("/api/ui/requests/"+rc.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 300}), 200)
		rs, _ := e.status(c, rc.ID, "")
		if rs.Status != "approved" || rs.Grant == nil || rs.Grant.SSH == nil || rs.Grant.SSH.Certificate == "" {
			t.Fatalf("decision changed: %+v", rs)
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("requests were slowed down: %v", d)
	}
	f.mu.Lock()
	n := len(f.inputs)
	f.mu.Unlock()
	if n != 0 {
		t.Fatal("a hung service accepted inputs")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the feeder did not stop with its context")
	}
}

// An input refused as "disabled" while vetting is on (the service restarted and has no settings
// yet) is not counted as delivered: the next successful push brings it over.
func TestVettingCatchUpAfterRefusal(t *testing.T) {
	e, f := newVetEnv(t)
	e.setupOwner()
	f.refuse = true
	e.enrollHost("hosta")
	drain(e)
	if !e.s.vet.needCatchUp.Load() || e.s.vet.failed.Load() == 0 {
		t.Fatal("a refused input counted as delivered")
	}
	f.mu.Lock()
	f.refuse = false
	f.mu.Unlock()
	e.s.vet.pushAndCatchUp(context.Background())
	lastInput(t, f, vetapi.KindEnrollment)
	if e.s.vet.needCatchUp.Load() {
		t.Fatal("catch-up still pending after it ran")
	}
}

// An archived organisation stays in the pushed settings (its data keeps its retention and can
// be purged), marked archived.
func TestVettingArchivedOrganisation(t *testing.T) {
	v := newVault(t)
	requireNoError(t, v.s.store.InitVetting(t.Context()))
	f := &fakeVet{}
	v.s.vet = newVetFeed(v.s, filepath.Join(v.cfg.DataDir, "vet.sock"))
	v.s.vet.client, v.s.vet.api = f, nil
	_, err := v.s.store.DB().Exec(`UPDATE organisations SET archived=1 WHERE id=?`, vOrg)
	requireNoError(t, err)
	st, _, err := v.s.vetSettings(t.Context())
	requireNoError(t, err)
	sc, ok := scopeOf(st, vOrg)
	if !ok || !sc.Archived || sc.Label != "client-a" {
		t.Fatalf("archived organisation not pushed: %+v", st.Scopes)
	}
	var cr challengeResp
	mustStatus(t, "purge challenge", v.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "purge", "id": vOrg, "params": map[string]any{"before": ""}}, &cr), 200)
	if !strings.Contains(cr.Canonical, `\"label\":\"client-a\"`) {
		t.Fatalf("purge canonical %s", cr.Canonical)
	}
}

// A panic while handling an event is logged and the feeder goes on.
func TestVettingRecoversFromPanic(t *testing.T) {
	e, f := newVetEnv(t)
	e.setupOwner()
	e.s.vet.execLookup = func(context.Context, string) (*vetExec, error) { panic("boom") }
	e.s.vetEnqueue(vetapi.KindExec, "01PANIC")
	e.enrollHost("hosta")
	drain(e) // must not panic
	lastInput(t, f, vetapi.KindEnrollment)
}

// Every handler hands its kind to vetting after its commit: SSH, enrollment, bastion, setup and
// Cloudflare here; env, signing, SSH keys and proposals in TestVettingVaultKinds.
func TestVettingHandlersEnqueue(t *testing.T) {
	queued := func(e *env) []string {
		var out []string
		for {
			select {
			case ev := <-e.s.vet.ch:
				out = append(out, ev.kind+":"+ev.id)
			default:
				return out
			}
		}
	}
	b := newBastion(t, func(c *config.Config) { c.Vetting.Socket = filepath.Join(c.DataDir, "vet.sock") })
	b.s.vet.client, b.s.vet.api = &fakeVet{}, nil
	queued(b.env)
	rc, _, st := b.ask(b.host, "inspect", 0)
	mustStatus(t, "bastion", st, 201)
	if got := queued(b.env); !slices.Equal(got, []string{"bastion:" + rc.ID}) {
		t.Fatalf("bastion: %v", got)
	}
	b.installRunner()
	var sr api.RequestCreated
	st, err := agentDo(t, b.host, "POST", b.agent.URL+"/v1/setup-requests", map[string]any{"task": maint.TaskDiskUsage, "reason": "disk", "requester": map[string]any{"tool": "other", "user": "a"}}, &sr)
	requireNoError(t, err)
	mustStatus(t, "setup", st, 201)
	if got := queued(b.env); !slices.Equal(got, []string{"setup:" + sr.ID}) {
		t.Fatalf("setup: %v", got)
	}
	r2, _, _ := b.request(b.host, "db-1", "alice", 600)
	if got := queued(b.env); !slices.Equal(got, []string{"ssh:" + r2.ID}) {
		t.Fatalf("ssh: %v", got)
	}

	cfg := cfConfig(t, false)
	cfg.Vetting.Socket = filepath.Join(cfg.DataDir, "vet.sock")
	ce := newCFEnv(t, cfg)
	if ce.proxy.opts.OnWrite == nil {
		t.Fatal("the proxy's write hook is not installed with vetting configured")
	}
	ce.s.vet.client, ce.s.vet.api = &fakeVet{}, nil
	ce.setupOwner()
	cc := ce.agentClient(ptr(ce.enrollHost("hosta")))
	if got := queued(ce.env); len(got) != 1 || !strings.HasPrefix(got[0], "enrollment:") {
		t.Fatalf("enrollment: %v", got)
	}
	crc, st := ce.cfRequest(cc, "cf.read", nil, "", 0)
	mustStatus(t, "cf.read", st, 201)
	if got := queued(ce.env); !slices.Equal(got, []string{"cloudflare:" + crc.ID}) {
		t.Fatalf("cloudflare: %v", got)
	}
	// Without vetting the proxy gets no hook at all.
	plain := newCFEnv(t, cfConfig(t, false))
	if plain.proxy.opts.OnWrite != nil {
		t.Fatal("write hook installed without vetting")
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

	// The owner approves the second release and revokes it: approved, then revoked.
	v.envApprove(rel2)
	v.s.vet.labels(t.Context())
	_, st = v.envDecide(map[string]any{"id": rel2.ID, "action": "revoke"})
	mustStatus(t, "env revoke", st, 200)
	v.s.vet.labels(t.Context())
	f.mu.Lock()
	var outcomes []string
	for _, l := range f.labels {
		if l.ObjectID == rel2.ID {
			outcomes = append(outcomes, l.Outcome)
		}
	}
	f.mu.Unlock()
	if !slices.Equal(outcomes, []string{vetapi.OutcomeApproved, vetapi.OutcomeRevoked}) {
		t.Fatalf("env release labels %v", outcomes)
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

// A target with source_address = false (ws/target-source-address): the SSH input says the
// certificate is not bound to the requesting host's address; a bound target's input is as before.
func TestVettingSSHUnboundInput(t *testing.T) {
	cfg := unboundConfig(t)
	cfg.Vetting.Socket = filepath.Join(cfg.DataDir, "vet.sock")
	e := newEnvWith(t, cfg, nil)
	f := &fakeVet{}
	e.s.vet.client, e.s.vet.api = f, nil
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	organise(t, e)
	for target, user := range map[string]string{"forgejo": "git", "db-1": "alice"} {
		_, _, st := e.request(c, target, user, 600)
		mustStatus(t, "request "+target, st, 201)
		drain(e)
		facts := obj(t, lastInput(t, f, vetapi.KindSSH).Facts)
		tg, _ := facts["target"].(map[string]any)
		grant, _ := facts["grant"].(string)
		if target == "forgejo" {
			if tg["not_address_bound"] != true || tg["high_risk"] != true || facts["cert_profile"] != "no-source-address;permit-pty;permit-port-forwarding" || !strings.Contains(grant, "NOT bound") {
				t.Fatalf("unbound input %v", facts)
			}
		} else if _, ok := tg["not_address_bound"]; ok || facts["cert_profile"] != "permit-pty;permit-port-forwarding" || strings.Contains(grant, "NOT bound") {
			t.Fatalf("bound input %v", facts)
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

//go:build linux

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/testutil/fakecf"
)

// Cloudflare set up and configured on the approval page (decision 261203-141315-01): a
// sealed broker sealed without Cloudflare gets a token, a configuration, a Replace, a Look
// up and a removal, each over a v3 text the owner taps; the web configuration lives in the
// configuration pin and survives a restart; the token value goes nowhere but the bucket.

const (
	cfWebTokenA = "cfweb-sentinel-token-AAAA-0123456789abcdef"
	cfWebTokenB = "cfweb-sentinel-token-BBBB-0123456789abcdef"
	cfWebAcct   = "0123456789abcdef0123456789abcdef"
	cfWebZone   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfWebZone2  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	cfWebTunnel = "11111111-2222-3333-4444-555555555555"
	cfWebD1     = "99999999-8888-7777-6666-555555555555"
)

type cfWeb struct {
	*vaultEnv
	fake *httptest.Server
}

func newCFWeb(t *testing.T) *cfWeb {
	t.Helper()
	f, err := fakecf.New(fakecf.Options{Tokens: []string{cfWebTokenA, cfWebTokenB}, AccountID: cfWebAcct, AccountName: "Example account",
		Zones: []fakecf.Named{{Name: "example.com", ID: cfWebZone}, {Name: "example.org", ID: cfWebZone2}}, Tunnels: []fakecf.Named{{Name: "Home_Tunnel", ID: cfWebTunnel}},
		D1: []fakecf.Named{{Name: "app-db", ID: cfWebD1}}})
	requireNoError(t, err)
	srv := httptest.NewServer(f)
	t.Cleanup(func() { srv.Close(); f.Close() })
	v := newVaultWith(t, func(o *Options) { o.CloudflareBase = srv.URL + "/client/v4" })
	return &cfWeb{vaultEnv: v, fake: srv}
}

func (c *cfWeb) view() api.CFWebView {
	c.t.Helper()
	var v api.CFWebView
	mustStatus(c.t, "cloudflare view", c.web("GET", "/api/ui/cloudflare", nil, &v), 200)
	return v
}

// check pastes a token: one attempt, sealed to it as the page does.
func (c *cfWeb) check(tok string) (string, api.CFTokenCheck, int) {
	c.t.Helper()
	plain, _ := json.Marshal(map[string]string{"token": tok})
	attempt, enc, ct := c.sealUpload("cf-proxy", c.s.cfSetID(), plain)
	var chk api.CFTokenCheck
	st := c.web("POST", "/api/ui/cloudflare/token/check", map[string]any{"attempt_id": attempt, "enc": enc, "ciphertext": ct}, &chk)
	return attempt, chk, st
}

func (c *cfWeb) preview(ch api.CFChange) (api.CFPreview, int) {
	c.t.Helper()
	var p api.CFPreview
	st := c.web("POST", "/api/ui/cloudflare/preview", ch, &p)
	return p, st
}

// change runs preview, challenge and the tap; it returns the signed text and the finish.
func (c *cfWeb) change(ch api.CFChange) (map[string]any, api.CFApplied, int) {
	c.t.Helper()
	p, st := c.preview(ch)
	if st != 200 {
		return nil, api.CFApplied{}, st
	}
	ch.Config = p.New
	if ch.Action == "remove" || ch.Action == "lookup" || ch.Action == "token-replace" && !p.Repin {
		ch.Config = nil
	}
	var r tapResp
	if st := c.web("POST", "/api/ui/cloudflare/challenge", ch, &r); st != 200 {
		return nil, api.CFApplied{}, st
	}
	var signed map[string]any
	requireNoError(c.t, json.Unmarshal([]byte(r.Canonical), &signed))
	if p.Repin && (signed["review"] != p.Review || signed["config_sha256"] != p.ConfigSHA || signed["ends"] != p.Ends) {
		c.t.Fatalf("signed text is not the preview: %s", r.Canonical)
	}
	as, pkt := c.fix.tapWith(c.t, c.s, c.auth, r)
	var out api.CFApplied
	st = c.web("POST", "/api/ui/cloudflare/finish", api.DecideRequest{ChallengeID: r.ChallengeID, Assertion: as, Open: pkt}, &out)
	return signed, out, st
}

func (c *cfWeb) baseConfig() *api.CFWebConfig {
	return &api.CFWebConfig{AccountID: cfWebAcct, Zones: []api.CFNamed{{Name: "example.com", ID: cfWebZone}}, Tunnels: []api.CFNamed{{Name: "home", ID: cfWebTunnel}},
		D1Databases: []api.CFNamed{{Name: "app-db", ID: cfWebD1}}, WorkerBindings: []api.CFWebBindings{{Script: "hello", Allow: []string{"d1:app-db"}}},
		ProtectedAccessHostnames: []string{"ID.Example.com."}, Scopes: map[string]api.CFWebScope{"cf.email": {Disabled: true}, "cf.read": {}}}
}

// proxied makes one call through the proxy with a grant.
func (c *cfWeb) proxied(grant, path string) (int, string) {
	c.t.Helper()
	req, _ := http.NewRequest("GET", c.env.agent.URL+"/cf/client/v4"+path, nil)
	req.Header.Set(api.CFGrantHeader, grant)
	resp, err := c.vaultEnv.agent.Do(req)
	requireNoError(c.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	c.seen.Write(b)
	return resp.StatusCode, string(b)
}

// grantRead asks for cf.read as the workload host, approves it with a tap (the bucket is
// closed until then) and returns the grant.
func (c *cfWeb) grantRead() string {
	c.t.Helper()
	rc, st := c.env.cfRequest(c.vaultEnv.agent, "cf.read", nil, "", 0)
	mustStatus(c.t, "cf.read request", st, 201)
	if rc.Status == api.StatusPending {
		mustStatus(c.t, "approve cf.read", c.decideTap(c.auth, "/api/ui/requests/"+rc.ID, api.ChallengeRequest{Action: "approve", TTLSeconds: 3600}), 200)
	}
	rs, _ := c.env.status(c.vaultEnv.agent, rc.ID, "")
	if rs.Grant == nil {
		c.t.Fatalf("no grant: %+v", rs)
	}
	return rs.Grant.ID
}

func TestCFWebLifecycle(t *testing.T) {
	c := newCFWeb(t)
	ctx := t.Context()
	v := c.view()
	if !v.Available || v.Mode != "off" || v.Token != nil || v.SetID != c.s.cfSetID() || v.Path != "personal/dns-cdn/proxy" || len(v.Scopes) == 0 {
		t.Fatalf("initial view %+v", v)
	}
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 404 {
		t.Fatalf("catalogue before setup: %d", st)
	}

	// The check: what Cloudflare says, never the token.
	if _, _, st := c.check("not-a-token-0000000000"); st != 400 {
		t.Fatalf("unknown token: %d", st)
	}
	attempt, chk, st := c.check(cfWebTokenA)
	mustStatus(t, "check", st, 200)
	if chk.Kind != "user" || chk.Status != "active" || chk.Digest != ghDigest(cfWebTokenA) || len(chk.Accounts) != 1 || chk.Accounts[0].ID != cfWebAcct ||
		!slices.Equal(chk.Dangerous, []string{"api-tokens", "memberships"}) {
		t.Fatalf("check %+v", chk)
	}
	var d api.CFDiscovery
	mustStatus(t, "discover", c.web("POST", "/api/ui/cloudflare/discover", map[string]any{"attempt_id": attempt, "account_id": cfWebAcct}, &d), 200)
	if len(d.Zones) != 2 || d.Zones[0].Name != "example.com" || len(d.Tunnels) != 1 || d.Tunnels[0].Name != "Home_Tunnel" || len(d.D1Databases) != 1 || len(d.Probes) == 0 {
		t.Fatalf("discovery %+v", d)
	}
	if st := c.web("POST", "/api/ui/cloudflare/discover", map[string]any{"attempt_id": attempt, "account_id": strings.Repeat("f", 32)}, nil); st != 400 {
		t.Fatalf("another account: %d", st)
	}

	setup := api.CFChange{Action: "setup", PinnedSHA: v.PinnedSHA, AttemptID: attempt, AccountID: cfWebAcct, Config: c.baseConfig(), Acknowledged: []string{"api-tokens", "memberships"}}
	// Refusals before anything is signed.
	bad := setup
	bad.Acknowledged = nil
	if _, st := c.preview(bad); st != 400 {
		t.Fatalf("unacknowledged: %d", st)
	}
	bad = setup
	bad.PinnedSHA = strings.Repeat("0", 64)
	if _, st := c.preview(bad); st != 409 {
		t.Fatalf("stale pin: %d", st)
	}
	for _, mut := range []func(*api.CFWebConfig){
		func(w *api.CFWebConfig) { w.Scopes = map[string]api.CFWebScope{"cf.nope": {Disabled: true}} },
		func(w *api.CFWebConfig) { w.Scopes = map[string]api.CFWebScope{"cf.admin": {MaxTTLSeconds: 7200}} },
		func(w *api.CFWebConfig) {
			w.WorkerBindings = []api.CFWebBindings{{Script: "x", Allow: []string{"d1:other"}}}
		},
		func(w *api.CFWebConfig) { w.Zones = []api.CFNamed{{Name: "example.com", ID: "nothex"}} },
		func(w *api.CFWebConfig) { w.TraefikOrigin = "ftp://192.0.2.10" },
		func(w *api.CFWebConfig) { w.AccountID = strings.Repeat("e", 32) },
	} {
		b := setup
		cfgCopy := *c.baseConfig()
		mut(&cfgCopy)
		b.Config = &cfgCopy
		if _, st := c.preview(b); st != 400 {
			t.Fatalf("bad configuration %+v accepted: %d", cfgCopy, st)
		}
	}
	// A challenge must carry the configuration in the preview's form.
	if st := c.web("POST", "/api/ui/cloudflare/challenge", setup, nil); st != 400 {
		t.Fatalf("unnormalised configuration: %d", st)
	}

	p, st := c.preview(setup)
	mustStatus(t, "preview", st, 200)
	if !p.Repin || p.Old != nil || p.New.ProtectedAccessHostnames[0] != "id.example.com" || p.Ends != cfEndsNothing || !strings.Contains(p.Review, `"personal/dns-cdn/proxy"`) {
		t.Fatalf("preview %+v", p)
	}
	signed, out, st := c.change(setup)
	mustStatus(t, "setup", st, 200)
	var tok map[string]any
	requireNoError(t, json.Unmarshal([]byte(signed["token"].(string)), &tok))
	if signed["object"] != "cloudflare" || signed["action"] != "setup" || tok["digest"] != ghDigest(cfWebTokenA) || signed["token_revision"] != float64(1) || signed["old"] != "" || strings.Contains(signed["token"].(string), " ") {
		t.Fatalf("signed setup %v", signed)
	}
	if !out.OK || out.Restart || out.PinnedSHA == v.PinnedSHA {
		t.Fatalf("setup result %+v", out)
	}
	v = c.view()
	if v.Mode != "web" || v.Token == nil || !v.Token.Known || v.Token.Digest != ghDigest(cfWebTokenA) || v.TokenRevision != 1 || v.Config.Zones[0].Name != "example.com" || v.PinnedSHA != out.PinnedSHA {
		t.Fatalf("after setup %+v", v)
	}
	if len(auditDetails(t, c.s.store.DB(), "cf_setup")) != 1 || len(auditDetails(t, c.s.store.DB(), "config_repin")) != 0 {
		// The re-pin row is the history; the audit row is cf_setup.
		t.Fatalf("audit after setup")
	}

	// Served without a restart: the catalogue, a grant (the tap opens the new bucket), a
	// proxied call with the sealed token.
	var cat api.CFCatalogue
	mustStatus(t, "catalogue", c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, &cat), 200)
	if slices.ContainsFunc(cat.Scopes, func(s api.CFScopeInfo) bool { return s.Name == "cf.email" }) {
		t.Fatalf("a disabled scope is offered")
	}
	g := c.grantRead()
	if st, body := c.proxied(g, "/zones/"+cfWebZone); st != 200 || !strings.Contains(body, "example.com") {
		t.Fatalf("proxied call: %d %s", st, body)
	}

	// Configure: add a zone. The text says what ends; the grant ends.
	cfg2 := *v.Config
	cfg2.Zones = append(slices.Clone(cfg2.Zones), api.CFNamed{Name: "example.org", ID: cfWebZone2})
	conf := api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, Config: &cfg2}
	// An open approval window that includes Cloudflare ends with the change.
	c.s.seal.windows.Lock()
	if c.s.seal.windows.active == nil {
		c.s.seal.windows.active = map[string]*window{}
	}
	c.s.seal.windows.active["w-cf"] = &window{terms: windowTerms{Rules: []windowRule{{Set: c.s.cfSetID(), Kind: "cloudflare-proxy", Scope: "cf.read"}}}}
	c.s.seal.windows.active["w-ssh"] = &window{terms: windowTerms{Rules: []windowRule{{Set: "other", Kind: "ssh-ca"}}}}
	c.s.seal.windows.Unlock()
	p, st = c.preview(conf)
	mustStatus(t, "configure preview", st, 200)
	if p.Ends != cfEndsAll || p.Counts.Grants != 1 || p.Counts.Windows != 1 || p.Old == nil || len(p.New.Zones) != 2 {
		t.Fatalf("configure preview %+v", p)
	}
	same := conf
	same.Config = v.Config
	if _, st := c.preview(same); st != 400 {
		t.Fatalf("no change: %d", st)
	}
	signed, _, st = c.change(conf)
	mustStatus(t, "configure", st, 200)
	if signed["ends"] != cfEndsAll || signed["old"] == "" || signed["token_revision"] != nil {
		t.Fatalf("signed configure %v", signed)
	}
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st == 200 {
		t.Fatalf("the grant outlived the configuration change")
	}
	c.s.seal.windows.Lock()
	_, cfw := c.s.seal.windows.active["w-cf"]
	_, sshw := c.s.seal.windows.active["w-ssh"]
	c.s.seal.windows.Unlock()
	if cfw || !sshw {
		t.Fatalf("windows after the change: cloudflare %v, ssh %v", cfw, sshw)
	}
	v = c.view()
	if len(v.Config.Zones) != 2 {
		t.Fatalf("after configure %+v", v.Config)
	}
	// A stale text: the pin moved.
	conf.PinnedSHA = p.PinnedSHA
	if _, st := c.preview(conf); st != 409 {
		t.Fatalf("stale configure: %d", st)
	}

	// Replace with the same account: nothing ends, the new token is used.
	g = c.grantRead()
	attempt, _, st = c.check(cfWebTokenB)
	mustStatus(t, "check B", st, 200)
	rep := api.CFChange{Action: "token-replace", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, AttemptID: attempt, AccountID: cfWebAcct, Acknowledged: []string{"api-tokens", "memberships"}}
	p, st = c.preview(rep)
	mustStatus(t, "replace preview", st, 200)
	if p.Repin || p.Ends != cfEndsNoChange {
		t.Fatalf("replace preview %+v", p)
	}
	signed, _, st = c.change(rep)
	mustStatus(t, "replace", st, 200)
	if signed["token_revision"] != float64(2) || !strings.Contains(signed["old_token"].(string), ghDigest(cfWebTokenA)) {
		t.Fatalf("signed replace %v", signed)
	}
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st != 200 {
		t.Fatalf("the grant ended with a same-account Replace: %d", st)
	}
	if tk, err := c.s.cfParentToken(ctx); err != nil || tk != cfWebTokenB {
		t.Fatalf("the bucket does not hold the new token (%v)", err)
	}
	// The same token again is refused.
	attempt, _, _ = c.check(cfWebTokenB)
	again := rep
	again.AttemptID, again.TokenRevision = attempt, 2
	if _, st := c.preview(again); st != 400 {
		t.Fatalf("the same token again: %d", st)
	}

	// Look up: one tap opens the bucket; the stored token is checked.
	v = c.view()
	_, out, st = c.change(api.CFChange{Action: "lookup", TokenRevision: v.TokenRevision, AccountID: cfWebAcct})
	mustStatus(t, "lookup", st, 200)
	if out.Lookup == nil || len(out.Lookup.Zones) != 2 || out.Token == nil || out.Token.Digest != ghDigest(cfWebTokenB) {
		t.Fatalf("lookup %+v", out)
	}

	// The web configuration lives in the pin: a restart serves it.
	c.restart(c.logs)
	v = c.view()
	if v.Mode != "web" || len(v.Config.Zones) != 2 || v.ReviewWaiting {
		t.Fatalf("after restart %+v", v)
	}
	mustStatus(t, "catalogue after restart", c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil), 200)

	// Remove: Cloudflare is off, the bucket and the facts are gone.
	signed, out, st = c.change(api.CFChange{Action: "remove", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	mustStatus(t, "remove", st, 200)
	if signed["new"] != "" || signed["ends"] != cfEndsAll {
		t.Fatalf("signed remove %v", signed)
	}
	v = c.view()
	if v.Mode != "off" || v.Token != nil || v.Config != nil {
		t.Fatalf("after remove %+v", v)
	}
	if _, err := c.s.store.Q().BucketByRef(ctx, seal.RoleCFProxy, c.s.cfSetID()); err == nil {
		t.Fatal("the bucket survived the removal")
	}
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 404 {
		t.Fatalf("catalogue after remove: %d", st)
	}
	c.restart(c.logs)
	if v := c.view(); v.Mode != "off" || v.ReviewWaiting {
		t.Fatalf("after remove and restart %+v", v)
	}

	// A file-configured broker: the page shows it read-only; only Replace and Look up apply.
	c.s.cf.rt.Store(&cfRuntime{conf: &config.Cloudflare{Enabled: true, AccountID: cfWebAcct, APIBase: c.fake.URL + "/client/v4"}})
	v = c.view()
	if v.Mode != "file" || v.Config == nil {
		t.Fatalf("file view %+v", v)
	}
	if _, st := c.preview(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, Config: v.Config}); st != 409 {
		t.Fatalf("configure a file configuration: %d", st)
	}
	if _, st := c.preview(api.CFChange{Action: "remove", PinnedSHA: v.PinnedSHA}); st != 409 {
		t.Fatalf("remove a file configuration: %d", st)
	}

	// The token values went nowhere but the bucket (sealed).
	requireNoError(t, c.s.store.CheckpointWAL(ctx))
	for _, tk := range []string{cfWebTokenA, cfWebTokenB} {
		if dbContains(t, c.s.store.DB(), tk) || strings.Contains(c.logs.String(), tk) || strings.Contains(c.seen.String(), tk) {
			t.Fatalf("a token value leaked")
		}
	}
}

// A file-configured broker shows its configuration read-only; an unsealed broker has no web
// path at all.
func TestCFWebUnsealed(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	var v api.CFWebView
	mustStatus(t, "view", e.webDo("GET", "/api/ui/cloudflare", nil, &v), 200)
	if v.Available || v.Reason == "" {
		t.Fatalf("unsealed view %+v", v)
	}
	if st := e.webDo("POST", "/api/ui/cloudflare/preview", api.CFChange{Action: "configure"}, nil); st != 404 {
		t.Fatalf("unsealed preview: %d", st)
	}
}

func TestCFWebNormalAndValidate(t *testing.T) {
	in := api.CFWebConfig{AccountID: cfWebAcct, Zones: []api.CFNamed{{Name: "b.example", ID: cfWebZone2}, {Name: " a.example ", ID: cfWebZone}},
		ProtectedAccessHostnames: []string{"B.example.", "a.example", "a.example"}, EmailForwardAllow: []string{"Owner@Example.net"},
		WorkerBindings: []api.CFWebBindings{{Script: "z", Allow: []string{"r2:b", "r2:a"}}, {PagesProject: "site"}, {Script: "a"}},
		Scopes:         map[string]api.CFWebScope{"cf.read": {}, "cf.email": {ExtraDeny: []string{"POST /zones/{x}", "POST /zones/{x}"}}}}
	n := normalCFWeb(in)
	if n.Zones[0].Name != "a.example" || !slices.Equal(n.ProtectedAccessHostnames, []string{"a.example", "b.example"}) || n.EmailForwardAllow[0] != "owner@example.net" ||
		n.WorkerBindings[0].PagesProject != "site" || n.WorkerBindings[1].Script != "a" || !slices.Equal(n.WorkerBindings[2].Allow, []string{"r2:a", "r2:b"}) ||
		len(n.Scopes) != 1 || len(n.Scopes["cf.email"].ExtraDeny) != 1 || n.Tunnels == nil {
		t.Fatalf("normal %+v", n)
	}
	if !cfWebEqual(normalCFWeb(n), n) {
		t.Fatal("normalising is not idempotent")
	}
	s := &Server{cfg: &config.Config{}, cfBaseOpt: "https://api.cloudflare.com/client/v4"}
	c, err := s.cfConfFromWeb(n)
	if err != nil || c.Source != config.SourceWeb || c.ProxyTokenCredential != "" || len(c.Zones) != 2 {
		t.Fatalf("conf %+v %v", c, err)
	}
	// Round trip: the web form of the section is the input.
	if !cfWebEqual(*cfWebFrom(c), n) {
		t.Fatalf("round trip %+v", cfWebFrom(c))
	}
	// The file cannot carry a token-less section, and a web one cannot carry a token source.
	c.ProxyTokenFile = "/etc/aqmas/x"
	if c.Validate() == nil {
		t.Fatal("a web section with a token file")
	}
	f := config.Cloudflare{Enabled: true, AccountID: cfWebAcct}
	if f.Validate() == nil {
		t.Fatal("a file section without a token source")
	}
}

func TestCFExpiryNotice(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for exp, want := range map[string]string{
		"":                     "",
		"2027-01-01T00:00:00Z": "",
		"2026-12-07T00:00:00Z": "expires in 4 days (7 Dec 2026)",
		"2026-12-04T00:00:00Z": "expires in 1 day (",
		"2026-12-02T00:00:00Z": "has expired",
		"2026-11-20T00:00:00Z": "",
	} {
		got := cfExpiryNotice(cfProxyPath, exp, now)
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", exp, got, want)
		}
	}
}

// The web configuration is in the CA-signed pin: a database writer who edits it stops the
// broker at its next start instead of changing what it serves.
func TestCFWebPinTamper(t *testing.T) {
	c := newCFWeb(t)
	v := c.view()
	attempt, _, st := c.check(cfWebTokenA)
	mustStatus(t, "check", st, 200)
	cfg := normalCFWeb(*c.baseConfig())
	_, _, st = c.change(api.CFChange{Action: "setup", PinnedSHA: v.PinnedSHA, AttemptID: attempt, AccountID: cfWebAcct, Config: &cfg, Acknowledged: []string{"api-tokens", "memberships"}})
	mustStatus(t, "setup", st, 200)
	_, err := c.s.store.DB().Exec(`DROP TRIGGER config_repins_no_update; UPDATE config_repins SET pinned=replace(pinned,'id.example.com','id.example.net')`)
	requireNoError(t, err)
	c.env.agent.Close()
	c.env.web.Close()
	c.s.Close()
	o := Options{Config: c.cfg, Now: c.clock.Now, CloudflareBase: c.fake.URL + "/client/v4"}
	if s, err := New(o); err == nil {
		s.Close()
		t.Fatal("the broker started on a tampered pin")
	}
}

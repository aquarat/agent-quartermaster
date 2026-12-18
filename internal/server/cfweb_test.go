//go:build linux

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfproxy"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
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
	nt   *fakeNtfy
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
	c := &cfWeb{vaultEnv: v, fake: srv, nt: &fakeNtfy{}}
	topic := c.nt.start(t)
	requireNoError(t, v.s.store.Q().SetNoticeTopic(t.Context(), topic))
	v.s.notify.SetTopic(topic)
	return c
}

// scanRaw fails when a value is in the database or WAL files (raw bytes, no checkpoint), the
// logs, a response or an ntfy notice.
func (c *cfWeb) scanRaw(values ...string) {
	c.t.Helper()
	raw := map[string][]byte{}
	for _, ext := range []string{"", "-wal", "-journal"} {
		if b, err := os.ReadFile(DBPath(c.cfg.DataDir) + ext); err == nil {
			raw[ext] = b
		}
	}
	if len(raw[""]) == 0 {
		c.t.Fatal("no database file to scan")
	}
	c.nt.mu.Lock()
	notices := strings.Join(c.nt.bodies, "\n")
	c.nt.mu.Unlock()
	for _, v := range values {
		for ext, b := range raw {
			if bytes.Contains(b, []byte(v)) {
				c.t.Fatalf("a token value is in the database file%s", ext)
			}
		}
		if strings.Contains(c.logs.String(), v) || strings.Contains(c.seen.String(), v) || strings.Contains(notices, v) {
			c.t.Fatal("a token value leaked")
		}
	}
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

	// The token values went nowhere but the bucket (sealed): the raw database and WAL bytes
	// before any checkpoint, the logs, every response, every ntfy notice.
	c.scanRaw(cfWebTokenA, cfWebTokenB)
}

// The token check probes the account reads cf.read and cf.read.private gained in #27 (account
// rulesets, lists, members, notifications) like the others: OK on 200, the status otherwise,
// and no scope named as failing (each is only part of its scope). The fake has no notification
// policies, so that probe shows Cloudflare's refusal.
func TestCFDiscoverAccountProbes(t *testing.T) {
	c := newCFWeb(t)
	attempt, _, st := c.check(cfWebTokenA)
	mustStatus(t, "check", st, 200)
	var d api.CFDiscovery
	mustStatus(t, "discover", c.web("POST", "/api/ui/cloudflare/discover", map[string]any{"attempt_id": attempt, "account_id": cfWebAcct}, &d), 200)
	got := map[string]api.CFProbe{}
	for _, p := range d.Probes {
		got[p.Key] = p
	}
	for key, ok := range map[string]bool{"account-rulesets": true, "lists": true, "members": true, "notifications": false} {
		p, found := got[key]
		if !found || p.OK != ok || len(p.Scopes) != 0 || p.Title == "" || ok && p.Status != 200 || !ok && p.Status != 404 {
			t.Errorf("probe %s: %+v (found %v)", key, p, found)
		}
	}
	// The earlier probes are unchanged.
	if p := got["zones"]; !p.OK || !slices.Contains(p.Scopes, "cf.read") {
		t.Fatalf("zones probe %+v", p)
	}
	resp, err := c.fake.Client().Get(c.fake.URL + "/__fake/requests")
	requireNoError(t, err)
	defer resp.Body.Close()
	var reqs []fakecf.Request
	requireNoError(t, json.NewDecoder(resp.Body).Decode(&reqs))
	var paths []string
	for _, r := range reqs {
		p := r.Method + " " + r.Path
		if r.Query != "" {
			p += "?" + r.Query
		}
		paths = append(paths, p)
	}
	a := "/accounts/" + cfWebAcct
	for _, want := range []string{a + "/rulesets", a + "/rules/lists", a + "/members?per_page=1", a + "/alerting/v3/policies"} {
		if !slices.Contains(paths, "GET /client/v4"+want) {
			t.Errorf("not probed: %s (%v)", want, paths)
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

// setupWeb runs the web setup with token tok and the base configuration.
func (c *cfWeb) setupWeb(tok string) api.CFWebView {
	c.t.Helper()
	v := c.view()
	attempt, _, st := c.check(tok)
	mustStatus(c.t, "check", st, 200)
	cfg := normalCFWeb(*c.baseConfig())
	_, _, st = c.change(api.CFChange{Action: "setup", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, AttemptID: attempt, AccountID: cfWebAcct, Config: &cfg, Acknowledged: []string{"api-tokens", "memberships"}})
	mustStatus(c.t, "setup", st, 200)
	// The attempt is spent: the session cannot list the account with it any more.
	if st := c.web("POST", "/api/ui/cloudflare/discover", map[string]any{"attempt_id": attempt, "account_id": cfWebAcct}, nil); st != 409 {
		c.t.Fatalf("discovery with a spent attempt: %d", st)
	}
	return c.view()
}

// approveReview approves the configuration change waiting in Settings (one tap) and says
// whether it waits for a restart.
func (c *cfWeb) approveReview() bool {
	c.t.Helper()
	var v struct {
		Review *struct {
			Pinned string `json:"pinned_sha256"`
			Config string `json:"config_sha256"`
		} `json:"review"`
	}
	mustStatus(c.t, "review", c.web("GET", "/api/ui/config/review", nil, &v), 200)
	if v.Review == nil {
		c.t.Fatal("no review waits")
	}
	var r tapResp
	mustStatus(c.t, "review challenge", c.web("POST", "/api/ui/config/review/challenge", map[string]string{"pinned_sha256": v.Review.Pinned, "config_sha256": v.Review.Config}, &r), 200)
	as, pkt := c.fix.tapWith(c.t, c.s, c.auth, r)
	var out struct {
		Restart bool `json:"restart_required"`
	}
	mustStatus(c.t, "review finish", c.web("POST", "/api/ui/config/review/finish", api.DecideRequest{ChallengeID: r.ChallengeID, Assertion: as, Open: pkt}, &out), 200)
	return out.Restart
}

// A real broker with a web pin and then a [cloudflare] in its file: the file wins (the web
// section is not served, the change waits for review), approving it moves to the file; removing
// it from the file and approving that lets the page set Cloudflare up again on the same bucket.
func TestCFWebFileWinsAndSwitch(t *testing.T) {
	c := newCFWeb(t)
	c.setupWeb(cfWebTokenA)
	file := config.Cloudflare{Enabled: true, AccountID: cfWebAcct, APIBase: c.fake.URL + "/client/v4", AllowInsecureAPIBase: true,
		ProxyTokenFile: filepath.Join(t.TempDir(), "unused-token"), Zones: []config.CFObject{{Name: "example.com", ID: cfWebZone}}}
	requireNoError(t, file.Validate())
	c.cfg.Cloudflare = file
	c.restart(c.logs)
	v := c.view()
	if v.Mode != "file" || !v.ReviewWaiting || v.Config == nil || len(v.Config.Zones) != 1 || len(v.Config.Tunnels) != 0 {
		t.Fatalf("file wins: %+v", v)
	}
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 409 {
		t.Fatalf("catalogue while the file's change waits: %d", st)
	}
	if _, st := c.preview(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, Config: v.Config}); st != 409 {
		t.Fatalf("configure a file configuration: %d", st)
	}
	if !c.approveReview() {
		t.Fatal("moving to the file should wait for a restart")
	}
	c.restart(c.logs)
	v = c.view()
	if v.Mode != "file" || v.ReviewWaiting || v.Token == nil {
		t.Fatalf("after the switch to the file %+v", v)
	}
	g := c.grantRead()
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st != 200 {
		t.Fatalf("the sealed token after the switch to the file: %d", st)
	}
	if _, st := c.preview(api.CFChange{Action: "remove", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision}); st != 409 {
		t.Fatalf("remove a file configuration: %d", st)
	}

	// Back to the web: remove [cloudflare] from the file, approve the removal, set up again.
	c.cfg.Cloudflare = config.Cloudflare{}
	c.restart(c.logs)
	if c.approveReview() {
		t.Fatal("removing Cloudflare should not wait for a restart")
	}
	if v = c.view(); v.Mode != "off" {
		t.Fatalf("after the removal %+v", v)
	}
	bucket, err := c.s.store.Q().BucketByRef(t.Context(), seal.RoleCFProxy, c.s.cfSetID())
	requireNoError(t, err)
	attempt, _, st := c.check(cfWebTokenB)
	mustStatus(t, "check", st, 200)
	cfg := normalCFWeb(*c.baseConfig())
	_, _, st = c.change(api.CFChange{Action: "setup", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, AttemptID: attempt, AccountID: cfWebAcct, Config: &cfg, Acknowledged: []string{"api-tokens", "memberships"}})
	mustStatus(t, "setup again", st, 200)
	again, err := c.s.store.Q().BucketByRef(t.Context(), seal.RoleCFProxy, c.s.cfSetID())
	requireNoError(t, err)
	if !bytes.Equal(again.ID, bucket.ID) {
		t.Fatal("the set's bucket was not reused")
	}
	g = c.grantRead()
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st != 200 {
		t.Fatalf("proxied after setting up again: %d", st)
	}
	if tk, err := c.s.cfParentToken(t.Context()); err != nil || tk != cfWebTokenB {
		t.Fatalf("the bucket does not hold the new token (%v)", err)
	}
	c.scanRaw(cfWebTokenA, cfWebTokenB)
}

// The offline drill reads the web section from the backup's pin: the Cloudflare record is
// checked, not reported unchecked.
func TestCFWebPinnedForDrill(t *testing.T) {
	c := newCFWeb(t)
	if pinnedWebCloudflare(t.Context(), c.s.store) != nil {
		t.Fatal("a web section before any setup")
	}
	c.setupWeb(cfWebTokenA)
	got := pinnedWebCloudflare(t.Context(), c.s.store)
	if got == nil || got.Source != config.SourceWeb || got.AccountID != cfWebAcct || got.APIBase != c.fake.URL+"/client/v4" {
		t.Fatalf("pinned web section %+v", got)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	_, err := c.s.store.DB().Exec(`VACUUM INTO ?`, backup)
	requireNoError(t, err)
	out, err := DrillBackup(backup, c.fix.recipient, []byte(c.fix.identity.String()), nil)
	if err != nil || strings.Contains(out, "unchecked") {
		t.Fatalf("drill: %s %v", out, err)
	}
}

// A database writer rolls the pin back (drops the append-only triggers, deletes the newest
// re-pin, moves personal_cutover back): the anchor beside the database catches it at start,
// Cloudflare is held and announced, and the owner's confirmation (one tap) serves it again,
// ending every Cloudflare grant.
func TestCFWebPinRollback(t *testing.T) {
	c := newCFWeb(t)
	v := c.setupWeb(cfWebTokenA)
	first := v.PinnedSHA
	wider := *v.Config
	narrower := wider
	narrower.Scopes = map[string]api.CFWebScope{"cf.email": {Disabled: true}, "cf.dns.edit": {Disabled: true}}
	_, _, st := c.change(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, Config: &narrower})
	mustStatus(t, "configure", st, 200)
	if a, err := c.s.readPinAnchor(); err != nil || a == nil || a.Seq != 2 || a.SHA != c.s.configPin() {
		t.Fatalf("anchor after two re-pins: %+v %v", a, err)
	}
	g := c.grantRead()
	_, err := c.s.store.DB().Exec(`DROP TRIGGER config_repins_no_delete; DELETE FROM config_repins WHERE seq=(SELECT max(seq) FROM config_repins); UPDATE personal_cutover SET config_sha256=?`, first)
	requireNoError(t, err)
	c.restart(c.logs)
	c.s.announceConfigChange(t.Context()) // what Serve does at start
	v = c.view()
	if v.Rollback == nil || v.Rollback.AnchorRepins != 2 || v.Rollback.Repins != 1 || v.Rollback.PinnedSHA != first || v.Config.Scopes["cf.dns.edit"].Disabled {
		t.Fatalf("rollback not caught: %+v", v.Rollback)
	}
	// Nothing of Cloudflare is served: not the catalogue, not a request, not the proxy.
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 409 {
		t.Fatalf("catalogue while held: %d", st)
	}
	if _, st := c.env.cfRequest(c.vaultEnv.agent, "cf.dns.edit", map[string]string{"zone": "example.com"}, "", 0); st != 409 {
		t.Fatalf("request while held: %d", st)
	}
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st == 200 {
		t.Fatal("proxied while held")
	}
	if len(auditDetails(t, c.s.store.DB(), "config_rollback")) != 1 {
		t.Fatal("the rollback is not audited")
	}
	c.nt.waitFor(t, "older than the one it applied last")
	// While held, only the confirmation (and a Look up) are offered.
	if _, st := c.preview(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, Config: &wider}); st != 409 {
		t.Fatalf("configure while held: %d", st)
	}
	// A restart keeps holding (the anchor is not overwritten by the older pin).
	c.restart(c.logs)
	if v = c.view(); v.Rollback == nil {
		t.Fatal("the hold did not survive a restart")
	}
	signed, _, st := c.change(api.CFChange{Action: "confirm", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	mustStatus(t, "confirm", st, 200)
	if signed["anchor_repins"] != float64(2) || signed["repins"] != float64(1) || signed["ends"] != cfEndsAll || signed["config"] == "" {
		t.Fatalf("signed confirmation %v", signed)
	}
	if v = c.view(); v.Rollback != nil {
		t.Fatal("still held after the confirmation")
	}
	if a, _ := c.s.readPinAnchor(); a == nil || a.Seq != 1 || a.SHA != first {
		t.Fatalf("anchor after the confirmation %+v", a)
	}
	mustStatus(t, "catalogue after the confirmation", c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil), 200)
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st == 200 {
		t.Fatal("a grant from before the rollback outlived the confirmation")
	}
	c.restart(c.logs)
	if v = c.view(); v.Rollback != nil || v.Mode != "web" {
		t.Fatalf("after the confirmation and a restart %+v", v)
	}
	// Nothing to confirm any more.
	if _, st := c.preview(api.CFChange{Action: "confirm", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision}); st != 409 {
		t.Fatalf("confirm without a rollback: %d", st)
	}
}

// The expiry reminder: only when Cloudflare reported an expiry, once a local day, not while
// Cloudflare is off.
func TestCFExpirySweep(t *testing.T) {
	c := newCFWeb(t)
	c.setupWeb(cfWebTokenA)
	ctx := t.Context()
	now := c.clock.Now().In(time.Local)
	noon := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, time.Local)
	if !noon.After(now) {
		noon = noon.Add(24 * time.Hour)
	}
	c.clock.Advance(noon.Sub(now))
	count := func() int {
		c.nt.mu.Lock()
		defer c.nt.mu.Unlock()
		n := 0
		for _, b := range c.nt.bodies {
			if strings.Contains(b, "Cloudflare token of") {
				n++
			}
		}
		return n
	}
	// No expiry reported: nothing.
	c.s.cfExpirySweep(ctx)
	if count() != 0 {
		t.Fatal("a reminder without an expiry")
	}
	_, err := c.s.store.DB().Exec(`UPDATE cf_token SET expires_on=?`, c.clock.Now().Add(72*time.Hour).UTC().Format(time.RFC3339))
	requireNoError(t, err)
	c.s.cf.lastExpiryLook = time.Time{}
	c.s.cfExpirySweep(ctx)
	c.nt.waitFor(t, "expires in 3 days")
	c.clock.Advance(2 * time.Hour)
	c.s.cfExpirySweep(ctx)
	if count() != 1 {
		t.Fatalf("reminders the same day: %d", count())
	}
	// Cloudflare off (a removal leaves no row; a row left behind must not remind either).
	c.clock.Advance(24 * time.Hour)
	c.s.cf.rt.Store(&cfRuntime{conf: &config.Cloudflare{}})
	c.s.cfExpirySweep(ctx)
	time.Sleep(100 * time.Millisecond)
	if count() != 1 {
		t.Fatal("a reminder while Cloudflare is off")
	}
}

// A Remove while proxied calls, catalogue reads, snapshot reads and the sweeper run: nothing
// panics (each loads the runtime once) and every call ends with an answer.
func TestCFWebConcurrentRemove(t *testing.T) {
	c := newCFWeb(t)
	v := c.setupWeb(cfWebTokenA)
	g := c.grantRead()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var mu sync.Mutex
	var problems []string
	note := func(s string) { mu.Lock(); problems = append(problems, s); mu.Unlock() }
	for _, path := range []string{"/cf/client/v4/zones/" + cfWebZone, "/v1/cf/catalogue", "/v1/cf/snapshots"} {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			for ctx.Err() == nil {
				req, _ := http.NewRequest("GET", c.env.agent.URL+path, nil)
				req.Header.Set(api.CFGrantHeader, g)
				resp, err := c.vaultEnv.agent.Do(req)
				if err != nil {
					note(path + ": " + err.Error())
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode >= 500 && resp.StatusCode != 502 {
					note(path + ": " + resp.Status)
				}
			}
		}(path)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				note("sweeper panicked")
			}
		}()
		for ctx.Err() == nil {
			c.s.cf.lastPrune = time.Time{}
			c.s.cfSweep(ctx)
		}
	}()
	time.Sleep(50 * time.Millisecond)
	_, _, st := c.change(api.CFChange{Action: "remove", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	time.Sleep(50 * time.Millisecond)
	cancel()
	wg.Wait()
	mustStatus(t, "remove", st, 200)
	if len(problems) > 0 {
		t.Fatalf("during the removal: %v", problems)
	}
	if strings.Contains(c.logs.String(), "panic") {
		t.Fatal("a handler panicked")
	}
}

// The rollback crosses a re-pin that changed the file: at start Cloudflare is held and the
// file's change waits for review. Approving the review does not clear the hold or move the
// anchor (a restart still holds), the confirmation does not wait for the review, and only the
// confirmation clears the hold, ending every Cloudflare grant.
func TestCFWebRollbackPastFileChange(t *testing.T) {
	c := newCFWeb(t)
	ctx := t.Context()
	v := c.setupWeb(cfWebTokenA) // re-pin 1
	first := v.PinnedSHA
	// Re-pin 2: a target's address changes in the file, reviewed in Settings.
	c.cfg.Targets[0].Address = "192.0.2.62"
	c.restart(c.logs)
	c.approveReview()
	// Re-pin 3: a narrower Cloudflare configuration.
	v = c.view()
	narrower := *v.Config
	narrower.Scopes = map[string]api.CFWebScope{"cf.email": {Disabled: true}, "cf.dns.edit": {Disabled: true}}
	_, _, st := c.change(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, Config: &narrower})
	mustStatus(t, "configure", st, 200)
	g := c.grantRead()
	// The writer goes back to re-pin 1: the file's address no longer matches the pin.
	_, err := c.s.store.DB().Exec(`DROP TRIGGER config_repins_no_delete; DELETE FROM config_repins WHERE seq>1; UPDATE personal_cutover SET config_sha256=?`, first)
	requireNoError(t, err)
	c.restart(c.logs)
	v = c.view()
	if v.Rollback == nil || !v.ReviewWaiting || v.Rollback.AnchorRepins != 3 {
		t.Fatalf("held and a review waiting: %+v", v)
	}
	// While held, only the confirmation (and a Look up) are offered.
	if _, st := c.preview(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, Config: &narrower}); st != 409 {
		t.Fatalf("configure while held: %d", st)
	}
	// Approving the file's change keeps the hold, and the anchor stays ahead.
	c.approveReview()
	v = c.view()
	if v.Rollback == nil || v.ReviewWaiting {
		t.Fatalf("after the review: %+v", v)
	}
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 409 {
		t.Fatalf("catalogue after the review, still held: %d", st)
	}
	if a, _ := c.s.readPinAnchor(); a == nil || a.Seq != 3 {
		t.Fatalf("the review moved the anchor: %+v", a)
	}
	c.restart(c.logs)
	v = c.view()
	if v.Rollback == nil || v.Rollback.Repins != 2 {
		t.Fatalf("a restart after the review: %+v", v.Rollback)
	}
	// The way out: confirm the configuration as it is now (re-pin 2's), one tap.
	signed, _, st := c.change(api.CFChange{Action: "confirm", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	mustStatus(t, "confirm", st, 200)
	if signed["repins"] != float64(2) || signed["pinned_sha256"] != v.PinnedSHA || signed["anchor_repins"] != float64(3) {
		t.Fatalf("signed confirmation %v", signed)
	}
	if v = c.view(); v.Rollback != nil || v.RestartRequired {
		t.Fatalf("after the confirmation %+v", v)
	}
	mustStatus(t, "catalogue after the confirmation", c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil), 200)
	if st, _ := c.proxied(g, "/zones/"+cfWebZone); st == 200 {
		t.Fatal("a grant from before the rollback outlived the confirmation")
	}
	c.restart(c.logs)
	if v = c.view(); v.Rollback != nil {
		t.Fatal("held again after the confirmation")
	}
	// The token revision only grows: a removal keeps it.
	before := v.TokenRevision
	_, _, st = c.change(api.CFChange{Action: "remove", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	mustStatus(t, "remove", st, 200)
	if v = c.view(); v.TokenRevision != before {
		t.Fatalf("token revision after a removal: %d, was %d", v.TokenRevision, before)
	}
	if err := c.s.store.Q().CheckedCFToken(ctx, store.CFToken{Revision: before - 1}); err == nil {
		t.Fatal("a stale Look up recorded its answer")
	}
}

// rollbackToFile builds: re-pin 1 a web setup, re-pin 2 a [cloudflare] in the file (zones:
// example.com only), re-pin 3 its removal, then a writer's rollback to re-pin 2. It returns
// re-pin 2's fingerprint; the broker is stopped at the rollback (the caller sets the file
// and restarts).
func (c *cfWeb) rollbackToFile() string {
	c.t.Helper()
	c.setupWeb(cfWebTokenA)
	c.cfg.Cloudflare = c.fileSection("example.com", cfWebZone)
	c.restart(c.logs)
	c.approveReview()
	c.restart(c.logs)
	second := c.view().PinnedSHA
	c.cfg.Cloudflare = config.Cloudflare{}
	c.restart(c.logs)
	c.approveReview()
	// The writer rolls the catalogue back with the pin (re-pin 3 archived the set).
	_, err := c.s.store.DB().Exec(`DROP TRIGGER config_repins_no_delete; DELETE FROM config_repins WHERE seq>2; UPDATE personal_cutover SET config_sha256=?;
		UPDATE services SET archived=0 WHERE slug='dns-cdn'; UPDATE credential_sets SET archived=0 WHERE kind='cloudflare-proxy'`, second)
	requireNoError(c.t, err)
	return second
}

func (c *cfWeb) fileSection(zone, id string) config.Cloudflare {
	f := config.Cloudflare{Enabled: true, AccountID: cfWebAcct, APIBase: c.fake.URL + "/client/v4", AllowInsecureAPIBase: true,
		ProxyTokenFile: filepath.Join(c.t.TempDir(), "unused-token"), Zones: []config.CFObject{{Name: zone, ID: id}}}
	requireNoError(c.t, f.Validate())
	return f
}

// The confirmation signs and serves the pin's own configuration, not the one this process
// loaded, and it does not wait for a review: here the file names another zone than the
// rolled-back pin, the review of that waits, and the confirmation shows (and signs) the pin's.
func TestCFWebConfirmShowsThePin(t *testing.T) {
	c := newCFWeb(t)
	second := c.rollbackToFile()
	c.cfg.Cloudflare = c.fileSection("example.org", cfWebZone2)
	c.restart(c.logs)
	v := c.view()
	if v.Rollback == nil || !v.ReviewWaiting || v.PinnedSHA != second || v.Config == nil || len(v.Config.Zones) != 1 || v.Config.Zones[0].Name != "example.com" {
		t.Fatalf("held with a review waiting, showing the pin: %+v %+v", v.Rollback, v.Config)
	}
	signed, out, st := c.change(api.CFChange{Action: "confirm", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	mustStatus(t, "confirm while the review waits", st, 200)
	var cfg api.CFWebConfig
	requireNoError(t, json.Unmarshal([]byte(signed["config"].(string)), &cfg))
	if len(cfg.Zones) != 1 || cfg.Zones[0].Name != "example.com" || signed["pinned_sha256"] != second || out.Restart {
		t.Fatalf("signed confirmation %v", signed)
	}
	v = c.view()
	if v.Rollback != nil || !v.ReviewWaiting {
		t.Fatalf("after the confirmation: %+v", v)
	}
	// The review still decides what is served: nothing until it is approved and applied.
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 409 {
		t.Fatalf("catalogue while the review waits: %d", st)
	}
	if !c.approveReview() {
		t.Fatal("the file's change should wait for a restart")
	}
	if v = c.view(); !v.RestartRequired {
		t.Fatal("no restart prompt")
	}
	c.restart(c.logs)
	v = c.view()
	if v.Rollback != nil || v.RestartRequired || v.Mode != "file" || v.Config.Zones[0].Name != "example.org" {
		t.Fatalf("after the restart: %+v", v)
	}
	mustStatus(t, "catalogue", c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil), 200)
}

// A confirmation whose configuration cannot be built now is committed anyway and asks for a
// restart (a refusal would be a dead end: the hold survives every restart).
func TestCFWebConfirmBuildFailure(t *testing.T) {
	c := newCFWeb(t)
	v := c.setupWeb(cfWebTokenA)
	first := v.PinnedSHA
	narrower := *v.Config
	narrower.Scopes = map[string]api.CFWebScope{"cf.email": {Disabled: true}, "cf.dns.edit": {Disabled: true}}
	_, _, st := c.change(api.CFChange{Action: "configure", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision, Config: &narrower})
	mustStatus(t, "configure", st, 200)
	_, err := c.s.store.DB().Exec(`DROP TRIGGER config_repins_no_delete; DELETE FROM config_repins WHERE seq>1; UPDATE personal_cutover SET config_sha256=?`, first)
	requireNoError(t, err)
	c.restart(c.logs)
	v = c.view()
	if v.Rollback == nil {
		t.Fatal("not held")
	}
	c.s.cf.opts.newCFProxy = func(cfproxyOpts cfproxy.Options) (cfProxy, error) { return nil, errors.New("injected build failure") }
	_, out, st := c.change(api.CFChange{Action: "confirm", PinnedSHA: v.PinnedSHA, TokenRevision: v.TokenRevision})
	mustStatus(t, "confirm", st, 200)
	if !out.Restart {
		t.Fatal("no restart asked for")
	}
	v = c.view()
	if v.Rollback != nil || !v.RestartRequired {
		t.Fatalf("after the confirmation %+v", v)
	}
	if st := c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil); st != 409 {
		t.Fatalf("catalogue before the restart: %d", st)
	}
	c.restart(c.logs)
	v = c.view()
	if v.Rollback != nil || v.RestartRequired || v.Mode != "web" {
		t.Fatalf("after the restart %+v", v)
	}
	mustStatus(t, "catalogue after the restart", c.host(c.vaultEnv.agent, "GET", "/v1/cf/catalogue", nil, nil), 200)
}

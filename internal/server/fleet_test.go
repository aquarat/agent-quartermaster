package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/release"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
)

// fleetDo is an agent request with the CLI's own headers (ua "" leaves Go's default).
func fleetDo(t *testing.T, c *http.Client, method, url, ua, client string, body, out any) int {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Content-Type", "application/json")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if client != "" {
		req.Header.Set(api.ClientHeader, client)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("decode %q: %v", b, err)
		}
	}
	return resp.StatusCode
}

func (e *env) fleetView() api.FleetView {
	e.t.Helper()
	var v api.FleetView
	mustStatus(e.t, "fleet view", e.webDo("GET", "/api/ui/fleet", nil, &v), 200)
	return v
}

func fleetHost(t *testing.T, v api.FleetView, name string) api.FleetHost {
	t.Helper()
	for _, h := range v.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %s in %+v", name, v.Hosts)
	return api.FleetHost{}
}

// writeRelease makes the bastion's verified release record (what /v1/releases/latest serves).
func writeRelease(t *testing.T, e *env, version string) release.Sums {
	t.Helper()
	sums := release.Sums{}
	for i, a := range release.Assets {
		sums[a] = strings.Repeat(string(rune('1'+i)), 64)
	}
	text, _ := json.Marshal(sums)
	record := `{"version":"` + version + `","commit":"` + strings.Repeat("c", 40) + `","github":` + string(text) + `,"sources":1}`
	if err := os.WriteFile(filepath.Join(e.cfg.Updates.CacheDir, "latest.json"), []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	return sums
}

// Every CLI says its version on every request; from 0.13.0 also its platform, install kind
// and whether it upgrades itself. Only an aqmas User-Agent counts.
func TestFleetClientReports(t *testing.T) {
	e := newEnv(t)
	e.cfg.Updates.CacheDir = t.TempDir()
	e.setupOwner()
	cert := e.enrollHost("web-1")
	c := e.agentClient(&cert)
	latest := e.agent.URL + "/v1/releases/latest"

	if h := fleetHost(t, e.fleetView(), "web-1"); h.Version != "" || h.SeenAt != nil {
		t.Fatalf("before any CLI request: %+v", h)
	}
	// An old CLI: User-Agent only.
	fleetDo(t, c, "GET", latest, "aqmas/0.12.0", "", nil, nil)
	h := fleetHost(t, e.fleetView(), "web-1")
	if h.Version != "0.12.0" || h.OS != "" || h.SeenAt == nil || h.CheckinAt != nil {
		t.Fatalf("old CLI: %+v", h)
	}
	// A new one: the header too.
	fleetDo(t, c, "GET", latest, "aqmas/0.13.0", "os=linux; arch=arm64; install=user; autoupgrade=off", nil, nil)
	h = fleetHost(t, e.fleetView(), "web-1")
	if h.Version != "0.13.0" || h.OS != "linux" || h.Arch != "arm64" || h.Install != "user" || h.AutoUpgrade != "" {
		t.Fatalf("new CLI: %+v", h)
	}
	// The same version without the header (a request through the Cloudflare proxy, say)
	// keeps what the CLI said.
	e.clock.Advance(2 * time.Minute)
	fleetDo(t, c, "GET", latest, "aqmas/0.13.0", "", nil, nil)
	if h = fleetHost(t, e.fleetView(), "web-1"); h.OS != "linux" {
		t.Fatalf("same version without header: %+v", h)
	}
	// Another program's requests say nothing about the CLI; a malformed header is ignored.
	fleetDo(t, c, "GET", latest, "curl/8.9.1", "os=darwin; arch=amd64; install=system; autoupgrade=system", nil, nil)
	fleetDo(t, c, "GET", latest, "aqmas/0.13.0", "os=Linux; arch=arm64", nil, nil)
	if h = fleetHost(t, e.fleetView(), "web-1"); h.OS != "linux" || h.Version != "0.13.0" {
		t.Fatalf("foreign agent or bad header: %+v", h)
	}
	// A CLI replaced by an older one no longer reports its platform.
	fleetDo(t, c, "GET", latest, "aqmas/0.12.0", "", nil, nil)
	if h = fleetHost(t, e.fleetView(), "web-1"); h.Version != "0.12.0" || h.OS != "" || h.Install != "" {
		t.Fatalf("downgraded CLI: %+v", h)
	}
	// Revoked hosts are not listed.
	e.enrollHost("db-1")
	if err := RevokeHost(e.cfg.DataDir, "db-1", e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	for _, x := range e.fleetView().Hosts {
		if x.Name == "db-1" {
			t.Fatal("revoked host listed")
		}
	}
}

func TestFleetOrderAndCheckin(t *testing.T) {
	e := newEnv(t)
	e.cfg.Updates.CacheDir = t.TempDir()
	e.setupOwner()
	cert := e.enrollHost("web-1")
	c := e.agentClient(&cert)
	checkin := e.agent.URL + "/v1/fleet/checkin"
	in := api.FleetCheckin{Version: "1.2.2", ClientInfo: api.ClientInfo{OS: "linux", Arch: "arm64", Install: "user", AutoUpgrade: "user"}}

	var o api.FleetOrder
	mustStatus(t, "checkin", fleetDo(t, c, "POST", checkin, "aqmas/1.2.2", "", in, &o), 200)
	if o.Mode != api.FleetOff || o.Version != "" || o.IntervalSeconds != 300 {
		t.Fatalf("no order yet: %+v", o)
	}
	for name, bad := range map[string]api.FleetCheckin{
		"version":   {Version: "1.2.2; drop", ClientInfo: in.ClientInfo},
		"install":   {Version: "1.2.2", ClientInfo: api.ClientInfo{OS: "linux", Install: "root"}},
		"outcome":   {Version: "1.2.2", ClientInfo: in.ClientInfo, Result: &api.FleetResult{Outcome: "maybe"}},
		"result to": {Version: "1.2.2", ClientInfo: in.ClientInfo, Result: &api.FleetResult{Outcome: api.FleetFailed, To: "x y"}},
	} {
		mustStatus(t, "bad checkin "+name, fleetDo(t, c, "POST", checkin, "", "", bad, nil), 400)
	}
	mustStatus(t, "checkin without a certificate", fleetDo(t, e.agentClient(nil), "POST", checkin, "", "", in, nil), 401)

	// Turning automatic upgrades on needs a verified release record to follow.
	set := map[string]any{"action": "set", "id": "cli", "params": map[string]string{"mode": "follow", "version": "1.2.3"}}
	var cr challengeResp
	mustStatus(t, "challenge without a record", e.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 409)
	sums := writeRelease(t, e, "1.2.3")
	stale := map[string]any{"action": "set", "id": "cli", "params": map[string]string{"mode": "follow", "version": "1.2.1"}}
	mustStatus(t, "challenge for another release", e.webDo("POST", "/api/ui/fleet/challenge", stale, &cr), 409)
	off := map[string]any{"action": "set", "id": "cli", "params": map[string]string{"mode": "off", "version": "1.2.3"}}
	mustStatus(t, "a signed off", e.webDo("POST", "/api/ui/fleet/challenge", off, &cr), 400)
	extra := map[string]any{"action": "set", "id": "cli", "params": map[string]string{"mode": "follow", "version": "1.2.3", "hosts": "all"}}
	mustStatus(t, "unknown params", e.webDo("POST", "/api/ui/fleet/challenge", extra, &cr), 400)

	// The record moves on between challenge and decide: refused.
	mustStatus(t, "challenge", e.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 200)
	writeRelease(t, e, "1.2.4")
	mustStatus(t, "decide after the record changed", e.decide("/api/ui/fleet", "decide", cr, nil), 409)
	writeRelease(t, e, "1.2.3")

	mustStatus(t, "challenge", e.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 200)
	sg := uiCheck(t, cr)
	if sg["object"] != "fleet" || sg["id"] != "cli" || sg["params"] != `{"mode":"follow","version":"1.2.3"}` {
		t.Fatalf("canonical: %s", cr.Canonical)
	}
	var v api.FleetView
	mustStatus(t, "decide", e.decide("/api/ui/fleet", "decide", cr, &v), 200)
	if v.Mode != api.FleetFollow || v.OrderVersion != "1.2.3" || v.Target != "1.2.3" || v.Revision != 1 || v.TargetSHA256["aqmas-linux-arm64"] != sums["aqmas-linux-arm64"] {
		t.Fatalf("after decide: %+v", v)
	}
	mustStatus(t, "the same challenge twice", e.decide("/api/ui/fleet", "decide", cr, nil), 409)

	// The host now learns its target and the digest of its own build.
	mustStatus(t, "checkin", fleetDo(t, c, "POST", checkin, "aqmas/1.2.2", "", in, &o), 200)
	if o.Mode != api.FleetFollow || o.Version != "1.2.3" || o.Asset != "aqmas-linux-arm64" || o.SHA256 != sums["aqmas-linux-arm64"] {
		t.Fatalf("order: %+v", o)
	}
	mac := in
	mac.OS, mac.Arch = "darwin", "amd64" // not in this record (no SHA256SUMS.extra)
	o = api.FleetOrder{}
	mustStatus(t, "checkin", fleetDo(t, c, "POST", checkin, "", "", mac, &o), 200)
	if o.Version != "1.2.3" || o.Asset != "aqmas-darwin-amd64" || o.SHA256 != "" {
		t.Fatalf("order without a digest: %+v", o)
	}
	arm := in
	arm.Arch = "arm" // a 32-bit ARM CLI: not in this record (no SHA256SUMS.more)
	o = api.FleetOrder{}
	mustStatus(t, "checkin", fleetDo(t, c, "POST", checkin, "", "", arm, &o), 200)
	if o.Version != "1.2.3" || o.Asset != release.LinuxARM || o.SHA256 != "" {
		t.Fatalf("order without a digest: %+v", o)
	}
	mustStatus(t, "checkin", fleetDo(t, c, "POST", checkin, "", "", in, nil), 200)
	h := fleetHost(t, e.fleetView(), "web-1")
	if !h.Behind || h.CheckinAt == nil || h.AutoUpgrade != "user" {
		t.Fatalf("host: %+v", h)
	}

	// A failed attempt is shown, its text made safe.
	failed := in
	failed.Result = &api.FleetResult{Outcome: api.FleetFailed, From: "1.2.2", To: "1.2.3", Error: "GitHub verification:\x1b[31m offline‮" + strings.Repeat("x", 600)}
	mustStatus(t, "report", fleetDo(t, c, "POST", checkin, "", "", failed, nil), 200)
	h = fleetHost(t, e.fleetView(), "web-1")
	if h.Result != api.FleetFailed || h.ResultTo != "1.2.3" || len(h.ResultError) > api.MaxFleetError || strings.ContainsAny(h.ResultError, "\x1b‮") || !strings.HasPrefix(h.ResultError, "GitHub verification:") || h.ResultAt == nil {
		t.Fatalf("failed report: %+v", h)
	}
	// The same failure again within the hour: recorded once, audited once.
	e.clock.Advance(10 * time.Minute)
	mustStatus(t, "report again", fleetDo(t, c, "POST", checkin, "", "", failed, nil), 200)
	audits := func(action string) int {
		var n int
		if err := e.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action=?`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := audits("fleet_upgrade_failed"); n != 1 {
		t.Fatalf("the same failure audited %d times", n)
	}
	e.clock.Advance(time.Hour)
	mustStatus(t, "report an hour later", fleetDo(t, c, "POST", checkin, "", "", failed, nil), 200)
	if n := audits("fleet_upgrade_failed"); n != 2 {
		t.Fatalf("an hour later: audited %d times", n)
	}
	// The report of a successful upgrade comes from the old process (an older CLI names its
	// own version): the host runs what it installed.
	done := in
	done.Result = &api.FleetResult{Outcome: api.FleetUpgraded, From: "1.2.2", To: "1.2.3"}
	mustStatus(t, "report", fleetDo(t, c, "POST", checkin, "", "", done, nil), 200)
	if h = fleetHost(t, e.fleetView(), "web-1"); h.Behind || h.Result != api.FleetUpgraded || h.ResultError != "" || h.Version != "1.2.3" {
		t.Fatalf("upgraded report: %+v", h)
	}

	// Off needs no passkey, and the revision the page saw.
	mustStatus(t, "off, stale", e.webDo("POST", "/api/ui/fleet/off", map[string]int{"expected_revision": 0}, nil), 409)
	v = api.FleetView{}
	mustStatus(t, "off", e.webDo("POST", "/api/ui/fleet/off", map[string]int{"expected_revision": 1}, &v), 200)
	if v.Mode != api.FleetOff || v.Revision != 2 || v.OrderVersion != "" {
		t.Fatalf("after off: %+v", v)
	}
	o = api.FleetOrder{}
	mustStatus(t, "checkin", fleetDo(t, c, "POST", checkin, "", "", in, &o), 200)
	if o.Mode != api.FleetOff || o.Version != "" {
		t.Fatalf("order after off: %+v", o)
	}
	// And on again.
	mustStatus(t, "challenge", e.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 200)
	mustStatus(t, "decide", e.decide("/api/ui/fleet", "decide", cr, &v), 200)
	if v.Mode != api.FleetFollow || v.Revision != 3 {
		t.Fatalf("on again: %+v", v)
	}
	// Signed in only.
	e.sess = ""
	mustStatus(t, "view without a session", e.webDo("GET", "/api/ui/fleet", nil, nil), 401)

	// Outside normal serving the check-in says "later" (503), never "no such feature" (404).
	e.s.fleetOn = false
	mustStatus(t, "checkin while paused", fleetDo(t, c, "POST", checkin, "", "", in, nil), 503)
}

// On a sealed store the order is an owner action like any other (the signing passkey and
// session must still be the owner's), and agents of the sealed broker report as well.
func TestFleetSealed(t *testing.T) {
	v := newVault(t)
	v.cfg.Updates.CacheDir = t.TempDir()
	writeRelease(t, v.env, "2.0.0")
	set := map[string]any{"action": "set", "id": "cli", "params": map[string]string{"mode": "follow", "version": "2.0.0"}}
	var cr challengeResp
	// A passkey that is not the owner's is refused.
	mustStatus(t, "challenge", v.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 200)
	stranger := vauth.New(testBase)
	as, err := stranger.AssertOptions(cr.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if st := v.webDo("POST", "/api/ui/fleet/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as}, nil); st == 200 {
		t.Fatal("decided with a passkey that is not the owner's")
	}
	// A challenge issued to another session is refused.
	mustStatus(t, "challenge", v.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 200)
	v.login()
	if st := v.decide("/api/ui/fleet", "decide", cr, nil); st == 200 {
		t.Fatal("decided a challenge of another session")
	}
	if fv := v.fleetView(); fv.Mode != api.FleetOff {
		t.Fatalf("the order changed: %+v", fv)
	}
	mustStatus(t, "challenge", v.webDo("POST", "/api/ui/fleet/challenge", set, &cr), 200)
	var fv api.FleetView
	mustStatus(t, "decide", v.decide("/api/ui/fleet", "decide", cr, &fv), 200)
	if fv.Mode != api.FleetFollow || fv.OrderVersion != "2.0.0" {
		t.Fatalf("sealed: %+v", fv)
	}
	var o api.FleetOrder
	in := api.FleetCheckin{Version: "1.9.0", ClientInfo: api.ClientInfo{OS: "linux", Arch: "amd64", Install: "system", AutoUpgrade: "system"}}
	mustStatus(t, "checkin", fleetDo(t, v.agent, "POST", v.env.agent.URL+"/v1/fleet/checkin", "aqmas/1.9.0", "", in, &o), 200)
	if o.Version != "2.0.0" || o.Asset != "aqmas-linux-amd64" || o.SHA256 == "" {
		t.Fatalf("sealed order: %+v", o)
	}
}

func TestFleetCanonical(t *testing.T) {
	a := canon.Action{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: canon.FleetID, Params: canon.FleetParams("0.13.0")}
	text, err := canon.Build(a, canon.NewNonce(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if sg, err := canon.Parse(text); err != nil || sg.Params != `{"mode":"follow","version":"0.13.0"}` {
		t.Fatalf("parse: %v %+v", err, sg)
	}
	for _, bad := range []canon.Action{
		{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: "all", Params: canon.FleetParams("0.13.0")},
		{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: canon.FleetID, Params: `{"mode":"follow","version":"0.13"}`},
		{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: canon.FleetID, Params: `{"version":"0.13.0","mode":"follow"}`},
		{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: canon.FleetID, Params: `{"mode":"off","version":"0.13.0"}`},
		{Object: canon.ObjectFleet, Action: canon.ActionRevoke, ID: canon.FleetID, Params: canon.FleetParams("0.13.0")},
		{Object: canon.ObjectFleet, Action: canon.ActionSet, ID: canon.FleetID, Params: canon.FleetParams("0.13.0"), TTLSeconds: 5},
	} {
		if _, err := canon.Build(bad, canon.NewNonce(), time.Now()); err == nil {
			t.Errorf("built %+v", bad)
		}
	}
}

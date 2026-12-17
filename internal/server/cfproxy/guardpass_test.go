package cfproxy

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// The owner's answers on #25 (comment 441), through the proxy.

// cfscope.Guards names exactly the guard rails cfproxy runs, with the same "never" marks.
func TestGuardNamesMatch(t *testing.T) {
	ours := map[string]bool{GRulesetCreateKind: true, GRulesetCreateFirst: true}
	for n := range overridable {
		ours[n] = true
	}
	for n := range neverOverridable {
		if n != GRulesetPhase { // a scope limit, never refused under this name
			ours[n] = true
		}
	}
	for _, g := range cfscope.Guards {
		if !ours[g.Name] {
			t.Errorf("cfscope guard %s unknown to cfproxy", g.Name)
		}
		if g.Never != neverOverridable[g.Name] {
			t.Errorf("%s: never=%v", g.Name, g.Never)
		}
		delete(ours, g.Name)
	}
	for n := range ours {
		t.Errorf("cfproxy guard %s missing from cfscope.Guards", n)
	}
}

const protectedApp = `{"name":"x","type":"self_hosted","domain":"id.example.com"}`

// By default cf.admin runs without guard rails; each one passed is audited and pushed.
func TestAdminWithoutGuardRails(t *testing.T) {
	h := newHarness(t)
	h.grant("A", api.CFScopeAdmin, nil)
	apps := "/accounts/" + acct + "/access/apps"
	before := h.pushCount()
	expect(t, h.call("POST", apps, protectedApp, g("A")), 200, "")
	if a := h.grants.last("cf_write"); a == nil || !strings.Contains(a.Detail, "overrides=all-guard-rails") {
		t.Fatalf("audit %+v", a)
	}
	if h.pushCount() == before || !strings.Contains(h.pushes[len(h.pushes)-1], "OVERRIDE all-guard-rails") {
		t.Fatalf("push %v", h.pushes)
	}
	// The redaction marker and a ruleset of another kind too.
	expect(t, h.call("PUT", apps+"/app1", `{"domain":"ok.example.com","secret":"[redacted by aqmas]"}`, g("A")), 200, "")
	// X-Aqmas-Override changes nothing then: a known guard, the "never" ones included, is not
	// refused (and the agent is not sent to ask for a card it does not need); an unknown one is.
	r0 := h.call("POST", apps, protectedApp, gh("A", api.CFOverrideHeader, GAccessProtected+","+GDNSProtected))
	expect(t, r0, 200, "")
	if got := r0.Header().Get(api.CFNeedsScopeHeader); got != "" {
		t.Fatalf("hint %q", got)
	}
	expect(t, h.call("POST", apps, protectedApp, gh("A", api.CFOverrideHeader, "no-such-guard")), 400, api.CFErrBadRequest)
	// A named scope keeps its guard rails, and is told what to ask for.
	h.grant("AP", api.CFScopeAccessApps, nil)
	r := h.call("POST", apps, protectedApp, g("AP"))
	expectGuard(t, r, GAccessProtected)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.call method=POST;override=access-protected-hostname;path="+apps {
		t.Fatalf("hint %q", got)
	}
	// admin_guard_rails keeps them (and the never-overridable ones are refused for the header,
	// with the card to ask for).
	hr := newHarness(t, adminRails)
	hr.grant("A", api.CFScopeAdmin, nil)
	expectGuard(t, hr.call("POST", apps, protectedApp, g("A")), GAccessProtected)
	r = hr.call("POST", apps, protectedApp, gh("A", api.CFOverrideHeader, GAccessProtected))
	expect(t, r, 400, api.CFErrBadRequest)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.call method=POST;override=access-protected-hostname;path="+apps {
		t.Fatalf("hint %q", got)
	}
	// A name no card can pass (the scope limit ruleset-phase; a guard the operator made
	// non-requestable) gets the earlier wording, with no card to ask for: one would be refused.
	r = hr.call("POST", apps, protectedApp, gh("A", api.CFOverrideHeader, GRulesetPhase))
	expect(t, r, 400, api.CFErrBadRequest)
	if got, msg := r.Header().Get(api.CFNeedsScopeHeader), errMessage(r); got != "" || !strings.Contains(msg, "guard ruleset-phase can never be overridden") || strings.Contains(msg, "cf.call") {
		t.Fatalf("hint %q, message %q", got, msg)
	}
	hl := newHarness(t, adminRails, func(c *config.Cloudflare) { c.GuardsNotRequestable = []string{GAccessProtected} })
	hl.grant("A", api.CFScopeAdmin, nil)
	r = hl.call("POST", apps, protectedApp, gh("A", api.CFOverrideHeader, GAccessProtected))
	expect(t, r, 400, api.CFErrBadRequest)
	if got, msg := r.Header().Get(api.CFNeedsScopeHeader), errMessage(r); got != "" || !strings.Contains(msg, "guard access-protected-hostname can never be overridden") || strings.Contains(msg, "cf.call") {
		t.Fatalf("locked guard: hint %q, message %q", got, msg)
	}
}

// A cf.call grant whose card named a guard rail passes it for that call, and only it.
func TestCallPassesNamedGuard(t *testing.T) {
	h := newHarness(t, adminRails)
	apps := "/accounts/" + acct + "/access/apps"
	h.grant("C", api.CFScopeCall, map[string]string{"method": "POST", "path": apps})
	h.grant("CO", api.CFScopeCall, map[string]string{"method": "POST", "path": apps, "override": GAccessProtected})
	expectGuard(t, h.call("POST", apps, protectedApp, g("C")), GAccessProtected)
	expect(t, h.call("POST", apps, protectedApp, g("CO")), 200, "")
	if a := h.grants.last("cf_write"); a == nil || !strings.Contains(a.Detail, "overrides="+GAccessProtected) {
		t.Fatalf("audit %+v", a)
	}
	// Another guard still applies: the redaction marker.
	r := h.call("POST", apps, `{"domain":"ok.example.com","secret":"[redacted by aqmas]"}`, g("CO"))
	expectGuard(t, r, GRedactedWrite)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.call method=POST;override=access-protected-hostname+redacted-write;path="+apps {
		t.Fatalf("hint %q", got)
	}
	h.grant("CR", api.CFScopeCall, map[string]string{"method": "POST", "path": apps, "override": GAccessProtected + "+" + GRedactedWrite})
	expect(t, h.call("POST", apps, `{"domain":"ok.example.com","secret":"[redacted by aqmas]"}`, g("CR")), 200, "")
	// The header: only what the grant passes.
	expect(t, h.call("POST", apps, protectedApp, gh("CO", api.CFOverrideHeader, GAccessProtected)), 200, "")
	expect(t, h.call("POST", apps, protectedApp, gh("CO", api.CFOverrideHeader, GDNSProtected)), 400, api.CFErrBadRequest)
	expect(t, h.call("POST", apps, protectedApp, gh("C", api.CFOverrideHeader, GAccessProtected)), 400, api.CFErrBadRequest)
}

// A streamed upload that passes redacted-write on its card is audited and pushed as an
// override, as a buffered body is.
func TestCallPassesRedactedWriteStreamed(t *testing.T) {
	h := newHarness(t)
	obj := "/accounts/" + acct + "/r2/buckets/photos/objects/k"
	h.grant("C", api.CFScopeCall, map[string]string{"method": "PUT", "path": obj})
	h.grant("CR", api.CFScopeCall, map[string]string{"method": "PUT", "path": obj, "override": GRedactedWrite})
	r := h.call("PUT", obj, "abc"+RedactedMarker+"def", g("C"))
	expectGuard(t, r, GRedactedWrite)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.call method=PUT;override=redacted-write;path="+obj {
		t.Fatalf("hint %q", got)
	}
	before := h.pushCount()
	expect(t, h.call("PUT", obj, "abc"+RedactedMarker+"def", g("CR")), 200, "")
	if a := h.grants.last("cf_write"); a == nil || !strings.Contains(a.Detail, "overrides="+GRedactedWrite) {
		t.Fatalf("audit %+v", a)
	}
	if h.pushCount() == before || !strings.Contains(h.pushes[len(h.pushes)-1], "OVERRIDE "+GRedactedWrite) {
		t.Fatalf("push %v", h.pushes)
	}
	// Without the marker nothing was passed.
	expect(t, h.call("PUT", obj, "plain", g("CR")), 200, "")
	if a := h.grants.last("cf_write"); a == nil || strings.Contains(a.Detail, "overrides=") {
		t.Fatalf("audit %+v", a)
	}
}

// The two ruleset-creation checks are guard rails a card can pass.
func TestCallPassesRulesetCreation(t *testing.T) {
	h := newHarness(t, adminRails)
	base := "/zones/" + zoneA + "/rulesets"
	custom := `{"kind":"custom","phase":"http_request_firewall_custom","name":"x","rules":[]}`
	h.grant("C", api.CFScopeCall, map[string]string{"method": "POST", "path": base})
	r := h.call("POST", base, custom, g("C"))
	expectGuard(t, r, GRulesetCreateKind)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.call method=POST;override=ruleset-create-kind;path="+base {
		t.Fatalf("hint %q", got)
	}
	h.grant("CK", api.CFScopeCall, map[string]string{"method": "POST", "path": base, "override": GRulesetCreateKind})
	expect(t, h.call("POST", base, custom, g("CK")), 200, "")
	// A ruleset of another kind is a new object, not the phase's entrypoint: the entrypoint's
	// rules are not "dropped" by it (no ruleset-keep-rules or ruleset-protected-removal), and
	// its before-snapshot is not the entrypoint.
	h.cf.result("GET "+base+"/phases/http_request_firewall_custom/entrypoint", map[string]any{"id": "ep1", "rules": []any{
		map[string]any{"id": "r1", "expression": "true", "action": "block", "enabled": true}}})
	expect(t, h.call("POST", base, custom, g("CK")), 200, "")
	if a := h.grants.last("cf_write"); a == nil || !strings.HasSuffix(a.Detail, " overrides="+GRulesetCreateKind) {
		t.Fatalf("audit %+v", a)
	}
	// A phase that has its first ruleset already.
	zone := `{"kind":"zone","phase":"http_request_dynamic_redirect","name":"x","rules":[]}`
	h.cf.result("GET "+base+"/phases/http_request_dynamic_redirect/entrypoint", map[string]any{"id": "rs1", "rules": []any{}})
	expectGuard(t, h.call("POST", base, zone, g("C")), GRulesetCreateFirst)
	h.grant("CF", api.CFScopeCall, map[string]string{"method": "POST", "path": base, "override": GRulesetCreateFirst})
	expect(t, h.call("POST", base, zone, g("CF")), 200, "")
}

// An operator who makes a guard non-requestable gets no hint, and no card can be asked for.
func TestGuardNotRequestable(t *testing.T) {
	for _, list := range [][]string{{GAccessProtected}, {cfscope.AllGuards}} {
		h := newHarness(t, func(c *config.Cloudflare) { c.GuardsNotRequestable = list })
		apps := "/accounts/" + acct + "/access/apps"
		h.grant("AP", api.CFScopeAccessApps, nil)
		r := h.call("POST", apps, protectedApp, g("AP"))
		expectGuard(t, r, GAccessProtected)
		if got := r.Header().Get(api.CFNeedsScopeHeader); got != "" {
			t.Fatalf("%v: hint %q", list, got)
		}
		if _, err := h.cat.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{"method": "POST", "path": apps, "override": GAccessProtected}}); err == nil {
			t.Fatalf("%v: a card for a non-requestable guard", list)
		}
	}
}

// Credentials never listed before: cf.admin cannot make them; a card for the call can.
func TestNewCredentialCalls(t *testing.T) {
	h := newHarness(t)
	h.grant("A", api.CFScopeAdmin, nil)
	keys := "/accounts/" + acct + "/stream/keys"
	r := h.call("POST", keys, `{}`, g("A"))
	expect(t, r, 403, api.CFErrNoGrant)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.call method=POST;path="+keys || !strings.Contains(errMessage(r), "credential usable outside aqmas") {
		t.Fatalf("hint %q, %q", got, errMessage(r))
	}
	h.grant("C", api.CFScopeCall, map[string]string{"method": "POST", "path": keys})
	expect(t, h.call("POST", keys, `{}`, g("C")), 200, "")
	// Logpush is cf.admin's (the owner's answer).
	expect(t, h.call("POST", "/zones/"+zoneA+"/logpush/jobs", `{}`, g("A")), 200, "")
}

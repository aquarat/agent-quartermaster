package cfproxy

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// Forgejo #25 through the proxy: a new installation refuses nothing outright; a call the
// former deny-list refused is asked for, granted and made; without a grant it stays refused;
// an owner's entry beats every grant and names itself; the two refusals say which they are.

func callParams(method, path string) map[string]string {
	return map[string]string{api.CFParamMethod: method, api.CFParamPath: path}
}

func errMessage(r res) string {
	errs, _ := r.doc["errors"].([]any)
	if len(errs) != 1 {
		return ""
	}
	m, _ := errs[0].(map[string]any)["message"].(string)
	return m
}

func TestFormerlyDeniedCallRequestedAndMade(t *testing.T) {
	h := newHarness(t)
	h.grant("A", api.CFScopeAdmin, nil)
	temp := "/accounts/" + acct + "/r2/temp-access-credentials"
	// No grant: "no grant covers this, ask with" the call itself.
	r := h.call("POST", temp, map[string]any{}, nil)
	expect(t, r, 403, api.CFErrNoGrant)
	want := "cf.call method=POST;path=" + temp
	if r.Header().Get(api.CFNeedsScopeHeader) != want {
		t.Fatalf("hint %q", r.Header().Get(api.CFNeedsScopeHeader))
	}
	if m := errMessage(r); !strings.Contains(m, "no grant covers it: ask with "+want) || !strings.Contains(m, "credential usable outside aqmas") {
		t.Fatalf("message %q", m)
	}
	// cf.admin cannot make a call that creates a credential.
	expect(t, h.call("POST", temp, map[string]any{}, g("A")), 403, api.CFErrNoGrant)
	if n := len(h.cf.requests()); n != 0 {
		t.Fatalf("%d upstream calls", n)
	}
	// The grant for exactly that call makes it (cf.admin first in the header changes nothing).
	h.grant("C", api.CFScopeCall, callParams("POST", temp))
	r = h.call("POST", temp+"?x=1", map[string]any{"bucket": "b1"}, g("A,C"))
	expect(t, r, 200, "")
	if r.Header().Get(api.CFGrantUsedHeader) != "C" || h.cf.count("POST", temp) != 1 {
		t.Fatalf("grant used %q, upstream %d", r.Header().Get(api.CFGrantUsedHeader), h.cf.count("POST", temp))
	}
	// Only that call: not another method, path or spelling, and no override.
	expect(t, h.call("PUT", temp, map[string]any{}, g("C")), 403, api.CFErrNoGrant)
	expect(t, h.call("GET", "/accounts/"+acct+"/r2/buckets", nil, g("C")), 403, api.CFErrNoGrant)
	expect(t, h.call("POST", temp, map[string]any{}, gh("C", api.CFOverrideHeader, GDNSProtected)), 400, api.CFErrBadRequest)

	// A call the former list refused that cf.admin may make now, and the user's token list
	// (the owner's first case in #25).
	for _, p := range []string{"/user/tokens", "/user/tokens/permission_groups", "/accounts/" + acct + "/workers/scripts/hello"} {
		r := h.call("GET", p, nil, nil)
		expect(t, r, 403, api.CFErrNoGrant)
		if r.Header().Get(api.CFNeedsScopeHeader) != api.CFScopeAdmin || !strings.Contains(errMessage(r), "or for this call alone with cf.call method=GET;path="+p) {
			t.Fatalf("%s: hint %q, %q", p, r.Header().Get(api.CFNeedsScopeHeader), errMessage(r))
		}
		expect(t, h.call("GET", p, nil, g("A")), 200, "")
	}
}

// The response redaction applies to a cf.call grant as to every grant (docs/CLOUDFLARE.md 2.2,
// 3.3): a credential call is made, and a secret answered in a field of the global set comes
// back redacted, so nobody holds it; one answered under another name, or as a bare value,
// comes through.
func TestCallGrantAnswerKeepsRedaction(t *testing.T) {
	h := newHarness(t)
	st := "/accounts/" + acct + "/access/service_tokens"
	h.grant("S", api.CFScopeCall, callParams("POST", st))
	h.cf.result("POST "+st, map[string]any{"id": "st1", "client_id": "cid.access", "client_secret": "SERVICE-SECRET"})
	r := h.call("POST", st, map[string]any{"name": "ci"}, g("S"))
	expect(t, r, 200, "")
	if b := r.Body.String(); h.cf.count("POST", st) != 1 || strings.Contains(b, "SERVICE-SECRET") || !strings.Contains(b, RedactedMarker) || !strings.Contains(b, "cid.access") {
		t.Fatalf("service token (upstream %d): %s", h.cf.count("POST", st), b)
	}
	tok := "/user/tokens"
	h.grant("T", api.CFScopeCall, callParams("POST", tok))
	h.cf.result("POST "+tok, map[string]any{"id": "t1", "value": "TOKEN-VALUE"})
	r = h.call("POST", tok, map[string]any{"name": "ci"}, g("T"))
	expect(t, r, 200, "")
	if b := r.Body.String(); !strings.Contains(b, "TOKEN-VALUE") {
		t.Fatalf("API token: %s", b)
	}
	run := "/accounts/" + acct + "/cfd_tunnel/" + tunHome + "/token"
	h.grant("R", api.CFScopeCall, callParams("GET", run))
	h.cf.result("GET "+run, "RUN-TOKEN-VALUE")
	r = h.call("GET", run, nil, g("R"))
	expect(t, r, 200, "")
	if b := r.Body.String(); !strings.Contains(b, "RUN-TOKEN-VALUE") {
		t.Fatalf("tunnel run token: %s", b)
	}
}

func TestCallGrantKeepsGuardRails(t *testing.T) {
	h := newHarness(t)
	apps := "/accounts/" + acct + "/access/apps"
	h.grant("C", api.CFScopeCall, callParams("POST", apps))
	r := h.call("POST", apps, map[string]any{"domain": "id.example.com"}, g("C"))
	expect(t, r, 403, api.CFErrGuardRail)
	if !strings.Contains(r.Body.String(), GAccessProtected) {
		t.Fatalf("%s", r.Body)
	}
	// Overridable ones too: only cf.admin may override.
	expect(t, h.call("POST", apps, map[string]any{"domain": "id.example.com"}, gh("C", api.CFOverrideHeader, GDNSProtected)), 400, api.CFErrBadRequest)
}

func TestOwnerDenyEntryBeatsCFAdmin(t *testing.T) {
	h := newHarness(t, func(c *config.Cloudflare) {
		c.Deny = []string{"GET /user/tokens", "POST /zones/{zone}/purge_cache"}
	})
	h.grant("A", api.CFScopeAdmin, nil)
	h.grant("P", api.CFScopeCachePurge, map[string]string{"zone": "example.com"})
	for _, c := range []struct{ m, p, grant, entry string }{
		{"GET", "/user/tokens", "A", "GET /user/tokens"},
		{"GET", "/user/tokens/permission_groups", "A", "GET /user/tokens"},
		{"POST", "/zones/" + zoneA + "/purge_cache", "A", "POST /zones/{zone}/purge_cache"},
		{"POST", "/zones/" + zoneA + "/purge_cache", "P", "POST /zones/{zone}/purge_cache"},
	} {
		r := h.call(c.m, c.p, map[string]any{"files": []any{"https://example.com/a"}}, g(c.grant))
		expect(t, r, 403, api.CFErrDenied)
		if m := errMessage(r); !strings.Contains(m, `the owner's deny-list has this: entry "`+c.entry+`"`) {
			t.Fatalf("%s %s: %q", c.m, c.p, m)
		}
		if r.Header().Get(api.CFNeedsScopeHeader) != "" {
			t.Fatalf("hint on a denied call")
		}
		if a := h.grants.last("cf_refused"); a == nil || !strings.Contains(a.Detail, "code=denied") {
			t.Fatalf("not audited: %+v", a)
		}
	}
	// Not even a grant for that exact call can be made.
	if _, err := h.cat.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: callParams("GET", "/user/tokens")}); err == nil || !strings.Contains(err.Error(), `entry "GET /user/tokens"`) {
		t.Fatalf("cf.call for a denied call: %v", err)
	}
	if n := len(h.cf.requests()); n != 0 {
		t.Fatalf("%d upstream calls", n)
	}
	// A preset entry names itself as one.
	hp := newHarness(t, func(c *config.Cloudflare) { c.DenyPreset = config.DenyPresetOn })
	hp.grant("A", api.CFScopeAdmin, nil)
	r := hp.call("GET", "/user/tokens", nil, g("A"))
	expect(t, r, 403, api.CFErrDenied)
	if m := errMessage(r); !strings.Contains(m, `the owner's deny-list has this: preset entry "* /user/tokens (and below)" (API tokens)`) {
		t.Fatalf("%q", m)
	}
}

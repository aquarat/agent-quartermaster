package cfproxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

const testSitekey = "0x4AAF00AAAABn0R22HWm-YUc"

// cf.read reads a Turnstile widget with its secret key redacted, whatever shape the key comes
// in; an answer that is not JSON is refused (Forgejo #27).
func TestReadTurnstileRedaction(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRead, nil)
	w := "/accounts/" + acct + "/challenges/widgets"
	h.cf.result("GET "+w+"/"+testSitekey, map[string]any{
		"sitekey": testSitekey, "secret": "0x4AAF00AAAABn0R22HWm098HVBjhdsYUc-LEAK1", "name": "contact form",
		"domains": []any{"example.com"}, "mode": "managed", "clearance_level": "no_clearance",
	})
	h.cf.result("GET "+w, []any{map[string]any{"sitekey": testSitekey, "name": "contact form", "Secret": []any{"LEAK2"}}})

	r := h.call("GET", w+"/"+testSitekey, nil, g("R"))
	expect(t, r, 200, "")
	b := r.Body.String()
	if strings.Contains(b, "LEAK") || !strings.Contains(b, RedactedMarker) || !strings.Contains(b, testSitekey) || !strings.Contains(b, "contact form") {
		t.Fatalf("widget %s", b)
	}
	if wn := r.Header().Values(api.CFWarningHeader); len(wn) != 1 || wn[0] != "redacted 1 fields" {
		t.Fatalf("warning %v", wn)
	}
	// Not a string (the global set leaves those): the route's redaction replaces it.
	r = h.call("GET", w, nil, g("R"))
	expect(t, r, 200, "")
	if b := r.Body.String(); strings.Contains(b, "LEAK") || !strings.Contains(b, RedactedMarker) {
		t.Fatalf("list %s", b)
	}
	// Not JSON: refused rather than passed on unchecked.
	h.cf.on("GET "+w+"/"+testSitekey, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = rw.Write([]byte(`{"result":{"secret":"LEAK3"}}`))
	})
	r = h.call("GET", w+"/"+testSitekey, nil, g("R"))
	expect(t, r, 502, api.CFErrUpstream)
	if strings.Contains(r.Body.String(), "LEAK") {
		t.Fatalf("not JSON: %s", r.Body)
	}
	// Writes on widgets stay out of cf.read.
	n := len(h.cf.requests())
	expect(t, h.call("PUT", w+"/"+testSitekey, map[string]any{"name": "x"}, g("R")), 403, api.CFErrNoGrant)
	expect(t, h.call("POST", w+"/"+testSitekey+"/rotate_secret", map[string]any{}, g("R")), 403, api.CFErrNoGrant)
	if len(h.cf.requests()) != n {
		t.Fatal("refused write forwarded")
	}
}

// A refusal names the scope that has the path: cf.read.private for members, notification
// policies and webhooks; cf.read for a widget (not "only a grant for this exact call", which
// was true before #27). With the preset on, members and the widget are denied instead.
func TestReadAccountRefusalNamesScope(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRead, nil)
	h.grant("P", api.CFScopeReadPrivate, nil)
	a := "/accounts/" + acct
	for _, p := range []string{"/members", "/members/2c0fc9fa937b11eaa1b71c4d701ab86e", "/alerting/v3/policies",
		"/alerting/v3/destinations/webhooks/0da2b59e-f118-439d-8097-bdfb215203c9"} {
		r := h.call("GET", a+p, nil, g("R"))
		expect(t, r, 403, api.CFErrNoGrant)
		if hint := r.Header().Get(api.CFNeedsScopeHeader); hint != api.CFScopeReadPrivate {
			t.Errorf("%s: hint %q", p, hint)
		}
		if b := r.Body.String(); !strings.Contains(b, "ask with "+api.CFScopeReadPrivate) || strings.Contains(b, "cf.admin") {
			t.Errorf("%s: %s", p, b)
		}
		h.cf.result("GET "+a+p, []any{})
		expect(t, h.call("GET", a+p, nil, g("P")), 200, "")
	}
	r := h.call("GET", a+"/challenges/widgets/"+testSitekey, nil, g("P"))
	expect(t, r, 403, api.CFErrNoGrant)
	if hint := r.Header().Get(api.CFNeedsScopeHeader); hint != api.CFScopeRead {
		t.Fatalf("widget hint %q", hint)
	}
	if b := r.Body.String(); !strings.Contains(b, "ask with "+api.CFScopeRead) || strings.Contains(b, "credential") {
		t.Fatalf("widget %s", b)
	}
	// Account rulesets and lists: cf.read, GET only.
	h.cf.result("GET "+a+"/rulesets/abc", map[string]any{"id": "abc", "kind": "root", "phase": "http_request_firewall_custom", "rules": []any{}})
	expect(t, h.call("GET", a+"/rulesets/abc", nil, g("R")), 200, "")
	for _, m := range []string{"PUT", "PATCH", "DELETE"} {
		expect(t, h.call(m, a+"/rulesets/abc", map[string]any{"rules": []any{}}, g("R")), 403, api.CFErrNoGrant)
	}
	expect(t, h.call("POST", a+"/rules/lists/abc/items", []any{map[string]any{"ip": "192.0.2.1"}}, g("R")), 403, api.CFErrNoGrant)

	hp := newHarness(t, func(c *config.Cloudflare) { c.DenyPreset = config.DenyPresetOn })
	hp.grant("R", api.CFScopeRead, nil)
	hp.grant("P", api.CFScopeReadPrivate, nil)
	n := len(hp.cf.requests())
	expect(t, hp.call("GET", a+"/members", nil, g("P")), 403, api.CFErrDenied)
	expect(t, hp.call("GET", a+"/challenges/widgets/"+testSitekey, nil, g("R")), 403, api.CFErrDenied)
	if len(hp.cf.requests()) != n {
		t.Fatal("denied call forwarded")
	}
}

// The Turnstile redaction on its own: every "secret" at any depth, any type, case-insensitive;
// null and "" stay.
func TestRedactTurnstileShapes(t *testing.T) {
	in := `{"result":{"Secret":{"v":"LEAK1"},"x":[{"secret":7}],"sitekey":"KEEP","empty":{"secret":""},"none":{"secret":null}}}`
	out, n, err := redactJSON([]byte(in), []string{cfscope.RedactTurnstile})
	if err != nil || n != 2 || strings.Contains(string(out), "LEAK") || strings.Contains(string(out), ":7") || !strings.Contains(string(out), "KEEP") ||
		!strings.Contains(string(out), `"secret":""`) || !strings.Contains(string(out), `"secret":null`) {
		t.Fatalf("%d %v %s", n, err, out)
	}
}

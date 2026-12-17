package cfproxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
)

// cf.read passes certificate packs and custom hostnames on with their domain-validation
// values redacted (Forgejo #19); cf.admin passes them on as they are.
func TestReadDCVRedaction(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRead, nil)
	h.grant("A", api.CFScopeAdmin, nil)
	z := "/zones/" + zoneA
	rec := func(txt, body, url string) map[string]any {
		return map[string]any{"status": "pending", "txt_name": "_acme-challenge.www.example.com", "txt_value": txt,
			"http_url": url, "http_body": body, "cname": "", "cname_target": "", "emails": []any{"admin@example.com"}}
	}
	h.cf.result("GET "+z+"/ssl/certificate_packs", []any{map[string]any{
		"id": "pack1", "type": "universal", "status": "pending_validation", "hosts": []any{"example.com", "*.example.com"},
		"validation_method": "txt", "certificate_authority": "google",
		"validation_records":     []any{rec("dcvtxt1", "", ""), rec("dcvtxt2", "", "")},
		"dcv_delegation_records": []any{map[string]any{"cname": "_acme-challenge.example.com", "cname_target": "example.com.dcv.example.net", "txt_value": "dcvtxt3"}},
	}})
	h.cf.result("GET "+z+"/custom_hostnames/ch1", map[string]any{
		"id": "ch1", "hostname": "app.example.net", "status": "pending",
		"ownership_verification":      map[string]any{"type": "txt", "name": "_cf-custom-hostname.app.example.net", "value": "ownval"},
		"ownership_verification_http": map[string]any{"http_url": "http://app.example.net/.well-known/cf-custom-hostname-challenge/ownurl", "http_body": "ownbody"},
		"ssl": map[string]any{"id": "c1", "method": "http", "status": "pending_validation",
			"validation_records": []any{rec("", "sslbody", "http://app.example.net/.well-known/pki-validation/sslurl.txt")}},
	})
	h.cf.result("GET "+z+"/dnssec", map[string]any{"status": "active", "ds": "example.com. 3600 IN DS 2371 13 2 abc"})

	secrets := []string{"dcvtxt1", "dcvtxt2", "dcvtxt3", "ownval", "ownurl", "ownbody", "sslbody", "sslurl"}
	r := h.call("GET", z+"/ssl/certificate_packs?status=all", nil, g("R"))
	expect(t, r, 200, "")
	b := r.Body.String()
	if strings.Contains(b, "dcvtxt") || !strings.Contains(b, "_acme-challenge.www.example.com") || !strings.Contains(b, "dcv.example.net") ||
		!strings.Contains(b, "pending_validation") || !strings.Contains(b, RedactedMarker) {
		t.Fatalf("certificate packs %s", b)
	}
	if w := r.Header().Values(api.CFWarningHeader); len(w) != 1 || w[0] != "redacted 3 fields" {
		t.Fatalf("warning %v", w)
	}
	reqs := h.cf.requests()
	if u := reqs[len(reqs)-1].URI; u != "/client/v4"+z+"/ssl/certificate_packs?status=all" {
		t.Fatalf("uri %s", u)
	}
	r = h.call("GET", z+"/custom_hostnames/ch1", nil, g("R"))
	expect(t, r, 200, "")
	b = r.Body.String()
	for _, s := range secrets {
		if strings.Contains(b, s) {
			t.Fatalf("custom hostname leaked %s: %s", s, b)
		}
	}
	if !strings.Contains(b, "_cf-custom-hostname.app.example.net") || !strings.Contains(b, "app.example.net") {
		t.Fatalf("custom hostname %s", b)
	}
	if w := r.Header().Values(api.CFWarningHeader); len(w) != 1 || w[0] != "redacted 5 fields" {
		t.Fatalf("warning %v", w)
	}
	// Other zone reads are not touched.
	r = h.call("GET", z+"/dnssec", nil, g("R"))
	expect(t, r, 200, "")
	if !strings.Contains(r.Body.String(), "DS 2371") || len(r.Header().Values(api.CFWarningHeader)) != 0 {
		t.Fatalf("dnssec %s %v", r.Body, r.Header())
	}
	// cf.admin: the values as Cloudflare sent them.
	r = h.call("GET", z+"/custom_hostnames/ch1", nil, g("A"))
	expect(t, r, 200, "")
	for _, s := range []string{"ownval", "ownbody", "sslbody"} {
		if !strings.Contains(r.Body.String(), s) {
			t.Fatalf("admin missing %s: %s", s, r.Body)
		}
	}
	// Writes stay refused: no route under cf.read, and custom hostnames only for a grant of
	// that exact call (the guard rails do not read them), not cf.admin.
	n := len(h.cf.requests())
	expect(t, h.call("PATCH", z+"/dnssec", map[string]any{"status": "disabled"}, g("R")), 403, api.CFErrNoGrant)
	expect(t, h.call("POST", z+"/custom_hostnames", map[string]any{"hostname": "x.example.net"}, g("A")), 403, api.CFErrNoGrant)
	expect(t, h.call("PATCH", z+"/ssl/certificate_packs/pack1", map[string]any{}, g("R")), 403, api.CFErrNoGrant)
	// An unconfigured zone is not cf.read's.
	expect(t, h.call("GET", "/zones/cccccccccccccccccccccccccccccccc/dnssec", nil, g("R")), 403, api.CFErrNoGrant)
	if len(h.cf.requests()) != n {
		t.Fatal("refused call forwarded")
	}
}

// Every redaction a route may name is one redactRoute knows.
func TestRedactRouteNames(t *testing.T) {
	for _, n := range cfscope.Redactions {
		if _, err := redactRoute(map[string]any{}, []string{n}); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	if _, err := redactRoute(map[string]any{}, []string{"nope"}); err == nil {
		t.Fatal("unknown redaction accepted")
	}
}

// The DCV redaction covers every shape Cloudflare has used: the values directly on a custom
// hostname's ssl object (older answers), keys in another case (JSON decoders match struct
// fields case-insensitively), a key given twice, a list of custom hostnames, and values that
// are not strings.
func TestRedactDCVShapes(t *testing.T) {
	cases := []struct{ name, in string }{
		{"flat ssl", `{"result":{"id":"ch1","ssl":{"method":"http","status":"pending_validation","http_url":"http://a.example.net/.well-known/pki-validation/LEAK1.txt","http_body":"LEAK2","txt_name":"_acme-challenge.a.example.net","txt_value":"LEAK3"}}}`},
		{"case", `{"result":[{"ssl":{"Validation_Records":[{"TXT_VALUE":"LEAK1","Http_Body":"LEAK2"}]},"Ownership_Verification":{"Value":"LEAK3"}}]}`},
		{"duplicate key", `{"result":{"validation_records":[{"txt_value":"LEAK1","txt_value":""}]}}`},
		{"list", `{"result":[{"ownership_verification":{"value":"LEAK1"}},{"ownership_verification_http":{"http_body":"LEAK2","http_url":"http://b.example.net/LEAK3"}}]}`},
		{"not a string", `{"result":{"validation_records":[{"txt_value":["LEAK1"],"http_body":{"v":"LEAK2"}}],"ownership_verification":[{"value":["LEAK3"]}]}}`},
	}
	for _, tc := range cases {
		out, n, err := redactJSON([]byte(tc.in), []string{cfscope.RedactDCV})
		// (A key given twice keeps its last, empty, value: nothing to count, but the first
		// value must not go out with the original bytes.)
		if err != nil || strings.Contains(string(out), "LEAK") || (n == 0) != (tc.name == "duplicate key") {
			t.Errorf("%s: %d %v %s", tc.name, n, err, out)
		}
		if !strings.Contains(string(out), "_acme-challenge") && tc.name == "flat ssl" {
			t.Errorf("%s: txt_name lost: %s", tc.name, out)
		}
	}
	// cf.admin (no route redaction): passed on byte for byte.
	in := []byte(`{"result":{"validation_records":[{"txt_value":"KEEP"}]}}`)
	if out, n, err := redactJSON(in, nil); err != nil || n != 0 || string(out) != string(in) {
		t.Fatalf("admin: %d %v %s", n, err, out)
	}
}

// A route with its own redaction refuses an answer it cannot check (not JSON) rather than
// stream it; cf.admin still gets it.
func TestReadDCVNotJSON(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRead, nil)
	h.grant("A", api.CFScopeAdmin, nil)
	z := "/zones/" + zoneA
	for _, ct := range []string{"text/plain", ""} {
		h.cf.on("GET "+z+"/custom_hostnames", func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Content-Type"] = []string{ct}
			_, _ = w.Write([]byte(`{"result":[{"ownership_verification":{"value":"LEAK1"}}]}`))
		})
		r := h.call("GET", z+"/custom_hostnames", nil, g("R"))
		expect(t, r, 502, api.CFErrUpstream)
		if strings.Contains(r.Body.String(), "LEAK") {
			t.Fatalf("%q: leaked %s", ct, r.Body)
		}
		r = h.call("GET", z+"/custom_hostnames", nil, g("A"))
		expect(t, r, 200, "")
		if !strings.Contains(r.Body.String(), "LEAK1") {
			t.Fatalf("%q: admin %s", ct, r.Body)
		}
	}
}

// A custom hostname's ssl.custom_key (its own certificate's key) is redacted for every scope,
// cf.admin included; the empty value Cloudflare normally sends stays as it is.
func TestRedactCustomKey(t *testing.T) {
	out, n, err := redactJSON([]byte(`{"result":{"ssl":{"custom_certificate":"CERT","custom_key":"LEAK1"}}}`), nil)
	if err != nil || n != 1 || strings.Contains(string(out), "LEAK") || !strings.Contains(string(out), "CERT") {
		t.Fatalf("%d %v %s", n, err, out)
	}
	in := []byte(`{"result":{"ssl":{"custom_key":""}}}`)
	if out, n, err := redactJSON(in, nil); err != nil || n != 0 || string(out) != string(in) {
		t.Fatalf("empty: %d %v %s", n, err, out)
	}
}

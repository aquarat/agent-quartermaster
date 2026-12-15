package cfproxy

import (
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
	// Writes stay refused: no route under cf.read, and the deny-list for everyone.
	n := len(h.cf.requests())
	expect(t, h.call("PATCH", z+"/dnssec", map[string]any{"status": "disabled"}, g("R")), 403, api.CFErrNoGrant)
	expect(t, h.call("POST", z+"/custom_hostnames", map[string]any{"hostname": "x.example.net"}, g("R")), 403, api.CFErrDenied)
	expect(t, h.call("PATCH", z+"/ssl/certificate_packs/pack1", map[string]any{}, g("A")), 403, api.CFErrDenied)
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

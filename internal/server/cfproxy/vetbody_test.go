package cfproxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The write hook sees forwarded and refused writes, never reads, and does not change answers.
func TestOnWriteHook(t *testing.T) {
	h := newHarness(t)
	var got []WriteEvent
	h.p.o.OnWrite = func(e WriteEvent) { got = append(got, e) }
	h.grant("D", api.CFScopeDNSEdit, map[string]string{"zone": "example.com"})
	recs := "/zones/" + zoneA + "/dns_records"
	h.cf.result("POST "+recs, map[string]any{"id": "new1"})
	h.cf.result("GET "+recs+"/new1", map[string]any{"id": "new1", "name": "app.example.com"})
	g := map[string]string{api.CFGrantHeader: "D"}
	expect(t, h.call("POST", recs, map[string]any{"name": "app", "type": "A", "content": "203.0.113.9", "comment": "free text"}, g), 200, "")
	expect(t, h.call("POST", recs, map[string]any{"name": "@", "type": "A", "content": "203.0.113.9"}, g), 403, api.CFErrGuardRail)
	h.call("GET", recs, nil, g)
	if len(got) != 2 {
		t.Fatalf("events %+v", got)
	}
	w := got[0]
	if w.Refused || w.GrantID != "D" || w.Scope != api.CFScopeDNSEdit || w.Method != "POST" || w.Route != "POST /zones/{zone}/dns_records" || w.Status != 200 ||
		len(w.BodySHA256) != 64 || w.BodySize == 0 || !strings.Contains(string(w.Fields), "203.0.113.9") || strings.Contains(string(w.Fields), "free text") {
		t.Fatalf("forwarded %+v %s", w, w.Fields)
	}
	if !got[1].Refused || !strings.Contains(got[1].Refusal, GDNSProtected) || got[1].Fields != nil {
		t.Fatalf("refused %+v", got[1])
	}
}

// vetAllow is keyed by the route templates the catalogue reports: each ruleset write carries
// its listed fields to the write hook.
func TestOnWriteHookRulesetFields(t *testing.T) {
	h := newHarness(t)
	var got []WriteEvent
	h.p.o.OnWrite = func(e WriteEvent) { got = append(got, e) }
	h.grant("R", api.CFScopeRulesets, map[string]string{"zone": "example.com"})
	fakeEntrypoints(h, zoneA)
	base := "/zones/" + zoneA + "/rulesets"
	h.cf.result("GET "+base+"/rs1", map[string]any{"id": "rs1", "phase": "http_request_late_transform", "rules": []any{}})
	rule := map[string]any{"expression": `http.host eq "app.example.com"`, "action": "rewrite"}
	calls := []struct {
		method, path, route string
		body                any
	}{
		{"PUT", base + "/phases/http_request_transform/entrypoint", "PUT /zones/{zone}/rulesets/phases/{phase}/entrypoint", map[string]any{"rules": []any{rule}}},
		{"POST", base, "POST /zones/{zone}/rulesets", map[string]any{"kind": "zone", "phase": "http_request_late_transform", "rules": []any{rule}}},
		{"PUT", base + "/rs1", "PUT /zones/{zone}/rulesets/{id}", map[string]any{"rules": []any{rule}}},
		{"POST", base + "/rs1/rules", "POST /zones/{zone}/rulesets/{id}/rules", rule},
	}
	for _, c := range calls {
		got = nil
		expect(t, h.call(c.method, c.path, c.body, g("R")), 200, "")
		if len(got) != 1 || got[0].Route != c.route || !strings.Contains(string(got[0].Fields), "app.example.com") {
			t.Errorf("%s %s: %+v", c.method, c.path, got)
		}
	}
}

// Only allow-listed fields of known routes ever leave the proxy for vetting.
func TestVetFieldsAllowList(t *testing.T) {
	fields := func(tmpl, body string) map[string]any {
		t.Helper()
		b := vetFields(tmpl, []byte(body))
		if b == nil {
			return nil
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	never := []struct{ tmpl, body string }{
		// D1: SQL and parameters.
		{"POST /accounts/{acct}/d1/database/{db}/query", `{"sql":"SELECT * FROM users WHERE token=?","params":["s3cret"]}`},
		// Email routing: addresses and rules.
		{"POST /zones/{zone}/email/routing/rules", `{"actions":[{"type":"forward","value":["owner@example.net"]}],"matchers":[{"type":"literal","field":"to","value":"a@example.com"}]}`},
		// Workers settings with secret bindings.
		{"PATCH /accounts/{acct}/workers/scripts/{script*}/settings", `{"bindings":[{"type":"secret_text","name":"API_KEY","text":"s3cret"}]}`},
		// Key material.
		{"POST /accounts/{acct}/access/keys", `{"key_rotation_interval_days":30,"keys":[{"kty":"RSA","d":"s3cret","n":"x"}]}`},
		// An admin call: the template is the literal path, never on the list.
		{"PUT /zones/0123456789abcdef0123456789abcdef/dns_records/x", `{"name":"a","type":"A","content":"192.0.2.1"}`},
	}
	for _, c := range never {
		if f := fields(c.tmpl, c.body); f != nil {
			t.Errorf("%s: fields passed on: %v", c.tmpl, f)
		}
	}
	// Header rule values: action_parameters never pass; an expression that compares a header
	// loses its string literals.
	rs := fields("PUT /zones/{zone}/rulesets/phases/{phase}/entrypoint", `{"rules":[{"action":"rewrite","expression":"http.request.headers[\"x-auth\"][0] eq \"s3cret-header\"","enabled":true,
		"action_parameters":{"headers":{"X-Api-Key":{"operation":"set","value":"s3cret-value"}}}},{"action":"block","expression":"ip.src eq 192.0.2.7","description":"block one"}]}`)
	all, _ := json.Marshal(rs)
	if strings.Contains(string(all), "s3cret") || strings.Contains(string(all), "action_parameters") || !strings.Contains(string(all), "ip.src eq 192.0.2.7") || !strings.Contains(string(all), "rewrite") {
		t.Fatalf("ruleset fields %s", all)
	}
	create := fields("POST /zones/{zone}/rulesets", `{"kind":"zone","phase":"http_request_dynamic_redirect","name":"default","rules":[{"action":"redirect","expression":"true",
		"action_parameters":{"from_value":{"target_url":{"value":"https://s3cret.example.net/"}}}}]}`)
	cb, _ := json.Marshal(create)
	if strings.Contains(string(cb), "s3cret") || create["kind"] != "zone" || create["phase"] != "http_request_dynamic_redirect" || !strings.Contains(string(cb), "redirect") {
		t.Fatalf("ruleset creation fields %s", cb)
	}
	// DNS: the content of an address record passes, a TXT record's does not.
	if f := fields("POST /zones/{zone}/dns_records", `{"name":"_verify","type":"TXT","content":"s3cret-token","ttl":60}`); f["content"] != nil || f["type"] != "TXT" {
		t.Fatalf("TXT %v", f)
	}
	if f := fields("POST /zones/{zone}/dns_records", `{"name":"www","type":"CNAME","content":"app.example.com"}`); f["content"] != "app.example.com" {
		t.Fatalf("CNAME %v", f)
	}
	// Tunnel: hostnames and services only, not the origin settings.
	tun := fields("PUT /accounts/{acct}/cfd_tunnel/{tunnel}/configurations", `{"config":{"ingress":[{"hostname":"app.example.com","service":"https://192.0.2.10","originRequest":{"access":{"audTag":["s3cret-aud"]}}},{"service":"http_status:404"}]}}`)
	tb, _ := json.Marshal(tun)
	if strings.Contains(string(tb), "s3cret") || !strings.Contains(string(tb), "app.example.com") || !strings.Contains(string(tb), "http_status:404") {
		t.Fatalf("tunnel fields %s", tb)
	}
	// Objects are never copied wholesale, even under a listed name.
	if f := fields("PATCH /zones/{zone}/settings/{name}", `{"value":{"nested":"s3cret"}}`); f != nil {
		t.Fatalf("object value passed on: %v", f)
	}
	if f := fields("PATCH /zones/{zone}/settings/{name}", `{"value":"strict"}`); f["value"] != "strict" {
		t.Fatalf("scalar value lost: %v", f)
	}
	if sum, size := bodyDigest([]byte("abc")); size != 3 || sum != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("digest %s %d", sum, size)
	}
}

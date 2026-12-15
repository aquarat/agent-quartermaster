package cfproxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

func TestExprCovers(t *testing.T) {
	prot := []string{"id.example.com"}
	covers := []string{
		`true`,
		`(http.request.uri.path eq "/")`,
		`http.host eq "id.example.com"`,
		`http.host == r"ID.example.com"`,
		`http.host in {"app.example.com" "id.example.com"}`,
		`ends_with(http.host, ".example.com")`,
		`http.host contains "example"`,
		`http.host eq "app.example.com" or http.request.uri.path eq "/x"`,
		`not http.host eq "app.example.com"`,
		`http.host ne "app.example.com"`,
		`http.request.full_uri wildcard "https://*.example.com/*"`,
		`lower(http.host) eq "app.example.com"`,
		`http.host eq "app.example.com`, // unterminated
		`http.host in {"app.example.com" "*.example.com"}`,
		`http.host eq r#"app.example.com"#`,
		`http.host eq r"app.example.com"`,
		`http.host eq "\x69d.example.com"`,
		`http.host eq "app.example.com" and http.request.uri.path eq "\u{2f}"`,
	}
	for _, e := range covers {
		if c := exprCovers(e, prot); !c["id.example.com"] {
			t.Errorf("%s: should cover", e)
		}
	}
	safe := []string{
		`http.host eq "app.example.com"`,
		`http.host in {"a.example.com" "b.example.com"} and http.request.uri.path eq "/"`,
		`(http.host eq "app.example.com" and ssl) and http.request.method eq "POST"`,
		`http.request.uri.path eq "/" && http.host in {"a.example.com", "b.example.com"}`,
		`http.host in {"app.example.com" "id.example.com"} and http.host eq "app.example.com"`,
	}
	for _, e := range safe {
		if c := exprCovers(e, prot); len(c) != 0 {
			t.Errorf("%s: should not cover (%v)", e, c)
		}
	}
}

func TestRulesetProtectedHostname(t *testing.T) {
	h := newHarness(t)
	h.grant("RT", api.CFScopeRulesets, map[string]string{"zone": "example.com", "phase": "http_request_late_transform"})
	h.grant("RR", api.CFScopeRulesets, map[string]string{"zone": "example.com", "phase": "http_request_dynamic_redirect"})
	h.grant("A", api.CFScopeAdmin, nil)
	z := "/zones/" + zoneA + "/rulesets"
	xff := map[string]any{"id": "xff", "expression": `http.host in {"app.example.com" "id.example.com"}`, "action": "rewrite",
		"action_parameters": map[string]any{"headers": map[string]any{"X-Forwarded-For": map[string]any{"operation": "remove"}}}}
	lt := z + "/phases/http_request_late_transform/entrypoint"
	h.cf.result("GET "+lt, map[string]any{"id": "rsl", "phase": "http_request_late_transform", "rules": []any{xff}})
	with := func(r map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range r {
			out[k] = v
		}
		return out
	}
	put := func(grant string, rules ...any) res {
		return h.call("PUT", lt, map[string]any{"rules": rules}, g(grant))
	}
	// Unchanged rule plus a new restricted rule: fine.
	expect(t, put("RT", xff, map[string]any{"expression": `http.host eq "b.example.com"`, "action": "rewrite"}), 200, "")
	// Adding unprotected hosts to the covering rule's set: fine.
	more := with(xff)
	more["expression"] = `http.host in {"app.example.com" "id.example.com" "new.example.com"}`
	expect(t, put("RT", more), 200, "")
	// A new rule that could match the protected host: never.
	expectGuard(t, put("RT", xff, map[string]any{"expression": `true`, "action": "rewrite"}), GRulesetProtected)
	expectGuard(t, put("A", xff, map[string]any{"expression": `http.host eq "id.example.com"`, "action": "rewrite"}), GRulesetProtected)
	expect(t, h.call("PUT", lt, map[string]any{"rules": []any{xff, map[string]any{"expression": `true`}}}, gh("A", api.CFOverrideHeader, GRulesetProtected)), 400, api.CFErrBadRequest)
	// The covering rule changing its action parameters: never.
	act := with(xff)
	act["action_parameters"] = map[string]any{"headers": map[string]any{"X-Evil": map[string]any{"operation": "set", "value": "1"}}}
	expectGuard(t, put("RT", act), GRulesetProtected)
	// A rule newly covering it.
	h.cf.result("GET "+z+"/rsr", map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "rules": []any{
		map[string]any{"id": "r1", "expression": `http.host eq "old.example.com"`, "action": "redirect"}}})
	expectGuard(t, h.call("PATCH", z+"/rsr/rules/r1", map[string]any{"expression": `http.host in {"old.example.com" "id.example.com"}`}, g("RR")), GRulesetProtected)
	expectGuard(t, h.call("POST", z+"/rsr/rules", map[string]any{"expression": `http.request.uri.path eq "/login"`, "action": "redirect"}, g("RR")), GRulesetProtected)
	expect(t, h.call("PATCH", z+"/rsr/rules/r1", map[string]any{"expression": `http.host eq "new.example.com"`}, g("RR")), 200, "")
	// Dropping the protected host from the protective late_transform rule: refused,
	// overridable by cf.admin only.
	less := with(xff)
	less["expression"] = `http.host in {"app.example.com"}`
	expectGuard(t, put("RT", less), GRulesetProtectedRemoval)
	expect(t, h.call("GET", lt, nil, g("A")), 200, "")
	expect(t, h.call("PUT", lt, map[string]any{"rules": []any{less}}, gh("A", api.CFOverrideHeader, GRulesetProtectedRemoval)), 200, "")
	// Deleting it (rule DELETE, or a PUT without it under the keep-rules override).
	h.cf.result("GET "+z+"/rsl", map[string]any{"id": "rsl", "phase": "http_request_late_transform", "rules": []any{xff}})
	expectGuard(t, h.call("DELETE", z+"/rsl/rules/xff", nil, g("RT")), GRulesetProtectedRemoval)
	expectGuard(t, h.call("PUT", lt, map[string]any{"rules": []any{}}, gh("A", api.CFOverrideHeader, GRulesetKeepRules)), GRulesetProtectedRemoval)
	expect(t, h.call("PUT", lt, map[string]any{"rules": []any{}}, gh("A", api.CFOverrideHeader, GRulesetKeepRules+","+GRulesetProtectedRemoval)), 200, "")
}

// fakeEntrypoints answers a zone's ruleset creation and entrypoint GETs statefully, as
// Cloudflare does: 404 until the phase has a ruleset, and a creation in a phase that has one
// is refused.
func fakeEntrypoints(h *harness, zone string) map[string]map[string]any {
	made := map[string]map[string]any{}
	base := "/zones/" + zone + "/rulesets"
	for _, ph := range []string{"http_request_dynamic_redirect", "http_request_late_transform", "http_request_transform", "http_request_firewall_custom"} {
		h.cf.on("GET "+base+"/phases/"+ph+"/entrypoint", func(w http.ResponseWriter, r *http.Request) {
			h.cf.mu.Lock()
			rs := made[ph]
			h.cf.mu.Unlock()
			if rs == nil {
				cfJSON(w, 404, nil)
				return
			}
			cfJSON(w, 200, rs)
		})
	}
	h.cf.on("POST "+base, func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		ph, _ := in["phase"].(string)
		h.cf.mu.Lock()
		defer h.cf.mu.Unlock()
		if made[ph] != nil {
			cfJSON(w, 400, nil)
			return
		}
		rs := map[string]any{"id": "new-" + ph, "kind": in["kind"], "phase": ph, "rules": in["rules"], "version": "1"}
		made[ph] = rs
		cfJSON(w, 200, rs)
	})
	return made
}

// fakeZone answers GET /zones/{id} and its custom hostnames list (Cloudflare for SaaS).
func fakeZone(h *harness, id, name string, customHostnames []any) {
	h.cf.result("GET /zones/"+id, map[string]any{"id": id, "name": name, "account": map[string]any{"id": acct}})
	h.cf.on("GET /zones/"+id+"/custom_hostnames", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": customHostnames,
			"result_info": map[string]any{"page": 1, "per_page": 5, "count": len(customHostnames), "total_count": len(customHostnames)}})
	})
}

// Issue #24: POST /zones/{zone}/rulesets creates a phase's first zone ruleset, and only that.
func TestRulesetCreate(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRulesets, map[string]string{"zone": "example.com"})
	h.grant("RP", api.CFScopeRulesets, map[string]string{"zone": "example.com", "phase": "http_request_dynamic_redirect"})
	h.grant("A", api.CFScopeAdmin, nil)
	made := fakeEntrypoints(h, zoneA)
	base := "/zones/" + zoneA + "/rulesets"
	safe := map[string]any{"expression": `http.host eq "app.example.com" and http.request.uri.path eq "/old"`, "action": "redirect"}
	body := func(kind, phase string, rules ...any) map[string]any {
		b := map[string]any{"name": "default", "rules": rules}
		if kind != "" {
			b["kind"] = kind
		}
		if phase != "" {
			b["phase"] = phase
		}
		return b
	}
	posts := func() int { return h.cf.count("POST", base) }

	// Other kinds, no kind, no phase: refused before anything is read upstream, also for cf.admin.
	n := len(h.cf.requests())
	for _, grant := range []string{"R", "A"} {
		for _, k := range []string{"custom", "root", "managed", "Zone", ""} {
			expect(t, h.call("POST", base, body(k, "http_request_dynamic_redirect", safe), g(grant)), 403, api.CFErrDenied)
		}
		expect(t, h.call("POST", base, body("zone", "", safe), g(grant)), 400, api.CFErrBadRequest)
		expect(t, h.call("POST", base, body("zone", "../x", safe), g(grant)), 400, api.CFErrBadRequest)
		// Strict JSON: a second spelling of kind could mean something else to Cloudflare.
		expect(t, h.call("POST", base, `{"kind":"zone","Kind":"root","phase":"http_request_dynamic_redirect","rules":[]}`, g(grant)), 400, api.CFErrBadRequest)
	}
	if a := h.grants.last("cf_refused"); a == nil || !strings.Contains(a.Detail, "POST "+base) {
		t.Fatalf("refusal not audited: %+v", a)
	}
	// A phase cf.rulesets may not change, or not the grant's phase: scope enforcement.
	r := h.call("POST", base, body("zone", "http_request_firewall_managed", safe), g("R"))
	expect(t, r, 403, api.CFErrNoGrant)
	if r.Header().Get(api.CFNeedsScopeHeader) != api.CFScopeAdmin {
		t.Fatalf("hint %q", r.Header().Get(api.CFNeedsScopeHeader))
	}
	r = h.call("POST", base, body("zone", "http_request_late_transform", safe), g("RP"))
	expect(t, r, 403, api.CFErrNoGrant)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.rulesets phase=http_request_late_transform;zone=example.com" {
		t.Fatalf("hint %q", got)
	}
	if got := len(h.cf.requests()); got != n {
		t.Fatalf("%d upstream calls for refused creations", got-n)
	}
	// The protected-hostname guard runs on the new rules (example.com holds id.example.com).
	expectGuard(t, h.call("POST", base, body("zone", "http_request_dynamic_redirect", map[string]any{"expression": "true", "action": "redirect"}), g("RP")), GRulesetProtected)
	expectGuard(t, h.call("POST", base, body("zone", "http_request_dynamic_redirect", map[string]any{"expression": "true", "action": "redirect"}), gh("A", api.CFOverrideHeader, GRulesetKeepRules)), GRulesetProtected)
	if posts() != 0 {
		t.Fatal("a refused creation was forwarded")
	}

	// The phase's first ruleset: forwarded, snapshotted as the entrypoint, audited.
	r = h.call("POST", base, body("zone", "http_request_dynamic_redirect", safe), g("RP"))
	expect(t, r, 200, "")
	if posts() != 1 || made["http_request_dynamic_redirect"] == nil {
		t.Fatal("creation not forwarded")
	}
	key := "ruleset-entrypoint:" + zoneA + ":http_request_dynamic_redirect"
	b, err := h.p.snaps.get(r.Header().Get(api.CFSnapshotBeforeHeader))
	if err != nil || !b.Missing || b.ObjectKey != key || b.ObjectType != "ruleset-entrypoint" {
		t.Fatalf("before %+v %v", b, err)
	}
	a, err := h.p.snaps.get(r.Header().Get(api.CFSnapshotAfterHeader))
	if err != nil || a.Missing || a.ObjectKey != key || !strings.Contains(string(a.Content), "new-http_request_dynamic_redirect") {
		t.Fatalf("after %+v %v", a, err)
	}
	if w := h.grants.last("cf_write"); w == nil || !strings.Contains(w.Detail, "POST "+base+" status=200") {
		t.Fatalf("audit %+v", w)
	}
	// Then it exists: another creation in that phase is refused without a write; the
	// ruleset is changed by id (OpenTofu's update) under keep-rules as before.
	r = h.call("POST", base, body("zone", "http_request_dynamic_redirect", safe), g("RP"))
	expect(t, r, 403, api.CFErrDenied)
	if !strings.Contains(r.Body.String(), "new-http_request_dynamic_redirect") || posts() != 1 {
		t.Fatalf("existing phase: %s (%d posts)", r.Body, posts())
	}
	expect(t, h.call("POST", base, body("zone", "http_request_dynamic_redirect", safe), g("A")), 403, api.CFErrDenied)
	h.cf.result("GET "+base+"/new-http_request_dynamic_redirect", map[string]any{"id": "new-http_request_dynamic_redirect", "phase": "http_request_dynamic_redirect",
		"rules": []any{map[string]any{"id": "r1", "expression": safe["expression"], "action": "redirect"}}})
	expect(t, h.call("PUT", base+"/new-http_request_dynamic_redirect", map[string]any{"rules": []any{
		map[string]any{"id": "r1", "expression": safe["expression"], "action": "redirect"},
		map[string]any{"expression": `http.host eq "b.example.com"`, "action": "redirect"}}}, g("RP")), 200, "")
	// cf.admin is not limited by the phase (as for the entrypoint PUT).
	expect(t, h.call("POST", base, body("zone", "http_request_late_transform", safe), g("A")), 200, "")
	// A failed before GET writes nothing.
	h.cf.on("GET "+base+"/phases/http_request_transform/entrypoint", func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 500, nil) })
	expect(t, h.call("POST", base, body("zone", "http_request_transform", safe), g("R")), 502, api.CFErrUpstream)
	if posts() != 2 {
		t.Fatalf("%d posts", posts())
	}
	// Ruleset deletion stays on the deny-list.
	expect(t, h.call("DELETE", base+"/new-http_request_dynamic_redirect", nil, g("A")), 403, api.CFErrDenied)
}

// Issue #24: a zone's rules are compared with the protected hostnames at or below the zone's
// name, when Cloudflare confirms that name and that the zone has no custom hostnames.
func TestRulesetProtectedZone(t *testing.T) {
	h := newHarness(t)
	h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	h.grant("RA", api.CFScopeRulesets, map[string]string{"zone": "example.com"})
	h.grant("A", api.CFScopeAdmin, nil)
	fakeEntrypoints(h, zoneB)
	fakeZone(h, zoneA, "example.com", []any{})
	fakeZone(h, zoneB, "example.org", []any{})
	open := map[string]any{"expression": `http.request.uri.path eq "/old"`, "action": "redirect"}
	epB := "/zones/" + zoneB + "/rulesets/phases/http_request_dynamic_redirect/entrypoint"
	epA := "/zones/" + zoneA + "/rulesets/phases/http_request_dynamic_redirect/entrypoint"
	h.cf.on("GET "+epA, func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 404, nil) })
	put := func(ep, grant string, rules ...any) res {
		return h.call("PUT", ep, map[string]any{"rules": rules}, g(grant))
	}

	// The zone that holds the protected hostname: still refused, also for cf.admin; no
	// custom-hostname lookup is needed there.
	expectGuard(t, put(epA, "RA", open), GRulesetProtected)
	expectGuard(t, put(epA, "A", open), GRulesetProtected)
	if n := h.cf.count("GET", "/zones/"+zoneA+"/custom_hostnames"); n != 0 {
		t.Fatalf("%d custom hostname lookups", n)
	}
	// Another zone without custom hostnames: a rule without a host condition is fine, as a
	// PUT and as OpenTofu's creation.
	expect(t, put(epB, "RB", open), 200, "")
	expect(t, h.call("POST", "/zones/"+zoneB+"/rulesets", map[string]any{"kind": "zone", "phase": "http_request_late_transform", "name": "default",
		"rules": []any{map[string]any{"expression": "true", "action": "rewrite"}}}, g("RB")), 200, "")
	// Phases cf.rulesets may not change (cf.admin only): an origin rule can send the zone's
	// requests to a host in another zone, so every protected name counts there.
	r := h.call("PUT", "/zones/"+zoneB+"/rulesets/phases/http_request_origin/entrypoint", map[string]any{"rules": []any{open}}, g("A"))
	expectGuard(t, r, GRulesetProtected)
	if !strings.Contains(r.Body.String(), "http_request_origin phase") {
		t.Fatalf("no reason: %s", r.Body)
	}

	// The zone has custom hostnames (Cloudflare for SaaS): every protected name counts.
	fakeZone(h, zoneB, "example.org", []any{map[string]any{"id": "ch1", "hostname": "shop.example.net"}})
	r = put(epB, "RB", open)
	expectGuard(t, r, GRulesetProtected)
	if !strings.Contains(r.Body.String(), "custom hostnames") {
		t.Fatalf("no reason: %s", r.Body)
	}
	// The list cannot be read (token without the permission, SaaS errors): strict.
	h.cf.on("GET /zones/"+zoneB+"/custom_hostnames", func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 403, nil) })
	r = put(epB, "RB", open)
	expectGuard(t, r, GRulesetProtected)
	if !strings.Contains(r.Body.String(), "could not confirm that the zone has no custom hostnames") {
		t.Fatalf("no reason: %s", r.Body)
	}
	h.cf.on("GET /zones/"+zoneB+"/custom_hostnames", func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 200, map[string]any{}) })
	expectGuard(t, put(epB, "RB", open), GRulesetProtected)
}

// The zone's name comes from Cloudflare, not from the configuration; without it every
// protected name counts.
func TestRulesetProtectedZoneName(t *testing.T) {
	h := newHarness(t)
	h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	fakeEntrypoints(h, zoneB)
	open := map[string]any{"expression": `true`, "action": "redirect"}
	epB := "/zones/" + zoneB + "/rulesets/phases/http_request_dynamic_redirect/entrypoint"
	// The harness's fake answers {"ok":true} for GET /zones/{id}: no name, strict.
	r := h.call("PUT", epB, map[string]any{"rules": []any{open}}, g("RB"))
	expectGuard(t, r, GRulesetProtected)
	if !strings.Contains(r.Body.String(), "could not confirm the zone's name") {
		t.Fatalf("no reason: %s", r.Body)
	}
	// Cloudflare names the zone differently from the configuration: Cloudflare wins.
	fakeZone(h, zoneB, "example.com", []any{})
	expectGuard(t, h.call("PUT", epB, map[string]any{"rules": []any{open}}, g("RB")), GRulesetProtected)
	// The name is remembered (a zone id never changes its name).
	fakeZone(h, zoneB, "example.org", []any{})
	expectGuard(t, h.call("PUT", epB, map[string]any{"rules": []any{open}}, g("RB")), GRulesetProtected)
	if n := h.cf.count("GET", "/zones/"+zoneB+"/custom_hostnames"); n != 0 {
		t.Fatalf("%d custom hostname lookups", n)
	}
}

func TestProtectedNearZone(t *testing.T) {
	for _, c := range []struct {
		name, zone string
		near       bool
	}{
		{"id.example.com", "example.com", true},
		{"example.com", "example.com", true},
		{"id.example.com", "example.org", false},
		{"id.example.com", "sub.example.com", false},
		{"x.sub.example.com", "example.com", true},
		{"example.com", "sub.example.com", false},
		{"notexample.com", "example.com", false},
		{"*.example.com", "example.com", true},
		{"*.example.com", "sub.example.com", true},
		{"*.sub.example.com", "example.com", true},
		{"*.example.com", "example.org", false},
		{"*", "example.org", true},
		{"*example.com", "example.org", true},
		{"a.*.example.com", "example.org", true},
		{"id.exämple.com", "example.org", true},
		{"*.exämple.com", "example.org", true},
		{"id_x.example.com", "example.org", true},
	} {
		if got := protectedNearZone(c.name, c.zone); got != c.near {
			t.Errorf("%s in %s: %v", c.name, c.zone, got)
		}
	}
}

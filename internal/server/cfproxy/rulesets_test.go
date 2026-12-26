package cfproxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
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
		`http.host eq "id.example.com" ||!ssl and http.host eq "safe.example.com"`,
		`http.host eq "id.example.com" ^^!ssl and http.host eq "safe.example.com"`,
		`http.host eq "id.example.com" ||!(http.host eq "safe.example.com") and http.host eq "safe.example.com"`,
		`(http.host eq "safe.example.com") or (http.request.uri.path eq "/")`,
		`((http.host eq "safe.example.com") or (http.request.uri.path eq "/"))`,
		`(http.host eq "safe.example.com") == (ssl and not ssl and http.host eq "safe.example.com")`,
		`http.host eq "safe.example.com" ||| ssl`,
		`http.host eq "safe.example.com" | ssl`,
		`) and http.host eq "safe.example.com" and (`,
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
		`(http.host eq "app.example.com") and (http.request.method eq "POST")`,
		`((http.host eq "app.example.com") and (http.request.method eq "POST"))`,
		`http.host eq "app.example.com" &&!ssl`,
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
	h := newHarness(t, adminRails)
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

// A rule that matches a protected hostname stays as it is: every field (not only action,
// action_parameters and enabled), the conditions of its expression beside the http.host
// names, and its place among the other rules that match the hostname.
func TestRulesetProtectedRuleUnchanged(t *testing.T) {
	h := newHarness(t, adminRails)
	h.grant("RL", api.CFScopeRulesets, map[string]string{"zone": "example.com", "phase": "http_ratelimit"})
	h.grant("RF", api.CFScopeRulesets, map[string]string{"zone": "example.com", "phase": "http_request_firewall_custom"})
	h.grant("A", api.CFScopeAdmin, nil)
	z := "/zones/" + zoneA + "/rulesets"
	with := func(r map[string]any, kv ...any) map[string]any {
		out := map[string]any{}
		for k, v := range r {
			out[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(out, kv[i].(string))
				continue
			}
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	expectChange := func(r res, what string) {
		t.Helper()
		expectGuard(t, r, GRulesetProtected)
		if !strings.Contains(r.Body.String(), what) {
			t.Fatalf("want %q: %s", what, r.Body)
		}
	}

	// A rate limit on every hostname of the zone: the limit itself is part of the rule.
	limit := func(perPeriod int) map[string]any {
		return map[string]any{"characteristics": []any{"cf.colo.id", "ip.src"}, "period": 10, "requests_per_period": perPeriod, "mitigation_timeout": 10}
	}
	rl := map[string]any{"id": "rl1", "version": "3", "last_updated": "2026-11-01T00:00:00Z", "expression": "true", "action": "block", "ratelimit": limit(10000)}
	ep := z + "/phases/http_ratelimit/entrypoint"
	h.cf.result("GET "+ep, map[string]any{"id": "rsr", "phase": "http_ratelimit", "rules": []any{rl}})
	putRL := func(grant string, rule map[string]any) res {
		return h.call("PUT", ep, map[string]any{"rules": []any{rule}}, g(grant))
	}
	expectChange(putRL("RL", with(rl, "ratelimit", limit(1))), "its ratelimit may not change")
	expectChange(putRL("RL", with(rl, "ratelimit", nil)), "its ratelimit may not change")
	expectChange(putRL("RL", with(rl, "logging", map[string]any{"enabled": false})), "its logging may not change")
	expectChange(putRL("A", with(rl, "ratelimit", limit(1))), "its ratelimit may not change")
	// As it is, without the fields Cloudflare sets and with another description: fine.
	expect(t, putRL("RL", with(rl, "version", nil, "last_updated", nil, "description", "limit")), 200, "")
	expect(t, putRL("RL", with(rl, "id", nil, "ref", "rl1", "version", nil, "last_updated", nil)), 200, "")

	// A block that exempts nothing, behind the skip that exempts the protected hostname.
	skip := map[string]any{"id": "s1", "expression": `http.host eq "id.example.com"`, "action": "skip", "action_parameters": map[string]any{"ruleset": "current"}}
	block := map[string]any{"id": "b1", "expression": `http.host in {"id.example.com" "app.example.com"} and ip.src eq 192.0.2.7`, "action": "block"}
	other := map[string]any{"id": "o1", "expression": `http.host eq "app.example.com"`, "action": "block"}
	off := map[string]any{"id": "d1", "expression": `http.host eq "id.example.com" and ip.src eq 192.0.2.8`, "action": "block", "enabled": false}
	fw := z + "/phases/http_request_firewall_custom/entrypoint"
	rules := map[string]any{"id": "rsf", "phase": "http_request_firewall_custom", "rules": []any{skip, block, other, off}}
	h.cf.result("GET "+fw, rules)
	h.cf.result("GET "+z+"/rsf", rules)
	putFW := func(rs ...any) res { return h.call("PUT", fw, map[string]any{"rules": rs}, g("RF")) }
	expect(t, putFW(skip, block, other, off), 200, "")
	// The expression: the names of its http.host conditions may change, nothing beside them.
	expect(t, putFW(skip, with(block, "expression", `http.host in {"id.example.com" "new.example.com"} and ip.src eq 192.0.2.7`), other, off), 200, "")
	expect(t, putFW(with(skip, "expression", `http.host in {"id.example.com"}`), block, other, off), 200, "")
	expectChange(putFW(skip, with(block, "expression", `http.host in {"id.example.com" "app.example.com"}`), other, off), "its expression")
	expectChange(putFW(skip, with(block, "expression", `http.host in {"id.example.com" "app.example.com"} and ip.src eq 192.0.2.9`), other, off), "its expression")
	expectChange(putFW(skip, with(block, "expression", `http.host in {"id.example.com" "app.example.com"} and (ip.src eq 192.0.2.7 or true)`), other, off), "its expression")
	// Unary "!" after "||"/"^^" and non-matching outer parens may not smuggle a rule change or
	// a new rule covering the protected hostname.
	for _, expr := range []string{
		`http.host eq "id.example.com" ||!ssl and http.host eq "safe.example.com"`,
		`http.host eq "id.example.com" ^^!ssl and http.host eq "safe.example.com"`,
		`(http.host eq "safe.example.com") or (ip.src eq 192.0.2.7)`,
		`(http.host eq "safe.example.com") == (ssl and not ssl and http.host eq "safe.example.com")`,
	} {
		expectGuard(t, putRL("RL", map[string]any{"id": "rl1", "expression": expr, "action": "block", "ratelimit": limit(1)}), GRulesetProtected)
		expectGuard(t, h.call("POST", z+"/rsf/rules", map[string]any{"expression": expr, "action": "block"}, g("RF")), GRulesetProtected)
		expectChange(putFW(skip, with(block, "expression", expr), other, off), "its expression")
		expectChange(putFW(skip, with(block, "expression", expr, "action_parameters", map[string]any{"response": map[string]any{"status_code": 500}}), other, off), "its action_parameters may not change")
	}
	// Non-boolean "enabled" values (null, 0, "false") are refused on a protected rule.
	for _, bad := range []string{`null`, `0`, `"false"`, `"true"`} {
		expectChange(h.call("PATCH", z+"/rsf/rules/b1", `{"enabled":`+bad+`}`, g("RF")), "its enabled may not change")
		expectChange(h.call("PATCH", z+"/rsf/rules/d1", `{"enabled":`+bad+`}`, g("RF")), "its enabled may not change")
	}
	// The order of the rules that match the hostname; a rule that never matches it may move,
	// and new ones may come between.
	expectChange(putFW(block, skip, other, off), "may not change their order")
	expectChange(putFW(skip, off, other, block), "may not change their order")
	expect(t, putFW(other, skip, map[string]any{"expression": `http.host eq "app.example.com" and ip.src eq 192.0.2.1`, "action": "block"}, block, off), 200, "")

	// One rule by PATCH: its position is part of it; a description is not.
	patch := func(id string, body map[string]any) res { return h.call("PATCH", z+"/rsf/rules/"+id, body, g("RF")) }
	expectChange(patch("b1", map[string]any{"position": map[string]any{"before": "s1"}}), "its position may not change")
	expect(t, patch("b1", map[string]any{"description": "from the office"}), 200, "")
	expect(t, patch("o1", map[string]any{"position": map[string]any{"index": 1}}), 200, "")
	// A body that could be the whole rule is also judged as the whole rule: Cloudflare may take
	// it so, and a field it leaves out (enabled, here) would be back at its default.
	r := patch("d1", map[string]any{"expression": off["expression"], "action": "block"})
	expectChange(r, "it may not become enabled")
	if !strings.Contains(r.Body.String(), "the PATCH body read as the whole rule") {
		t.Fatalf("%s", r.Body)
	}
	expect(t, patch("d1", map[string]any{"expression": off["expression"], "action": "block", "enabled": false, "description": "off"}), 200, "")
	expect(t, patch("b1", with(block, "description", "x")), 200, "")
	expectChange(patch("b1", map[string]any{"expression": block["expression"], "action": "block", "action_parameters": map[string]any{"response": map[string]any{"status_code": 500}}}), "its action_parameters may not change")
	if n := h.cf.count("PUT", z) + h.cf.count("PATCH", z); n != 10 {
		t.Fatalf("%d ruleset writes forwarded, want the 10 allowed ones", n)
	}
}

func TestSameExprBesideHosts(t *testing.T) {
	same := [][2]string{
		{`true`, `true`},
		{`http.host eq "a.example.com"`, `http.host eq "b.example.com"`},
		{`http.host eq "a.example.com"`, `http.host in {"a.example.com" "b.example.com"}`},
		{`http.host in {"a.example.com"} and ip.src eq 192.0.2.7`, `http.host in {"a.example.com", "c.example.com"} && ip.src   eq 192.0.2.7`},
		{`(http.host eq "a.example.com" and ssl) and http.request.method eq "POST"`, `(http.host eq "b.example.com" and ssl) and http.request.method eq "POST"`},
		{`(http.host eq "a.example.com") and (http.request.method eq "POST")`, `(http.host eq "b.example.com") and (http.request.method eq "POST")`},
		{`((http.host eq "a.example.com") and (ssl))`, `((http.host eq "b.example.com") and (ssl))`},
		{`http.host eq "a.example.com" &&!ssl`, `http.host eq "b.example.com" and !ssl`},
		{`http.host eq "\x61"`, `http.host eq "\x61"`}, // unjudgeable, but equal
	}
	for _, c := range same {
		if !sameExprBesideHosts(c[0], c[1]) || !sameExprBesideHosts(c[1], c[0]) {
			t.Errorf("%s / %s: should be the same beside the host names", c[0], c[1])
		}
	}
	differ := [][2]string{
		{`http.host eq "a.example.com" and ip.src eq 192.0.2.7`, `http.host eq "a.example.com"`},
		{`http.host eq "a.example.com" and ip.src eq 192.0.2.7`, `http.host eq "a.example.com" and ip.src eq 192.0.2.8`},
		{`http.host eq "a.example.com" and ip.src eq 192.0.2.7`, `http.host eq "a.example.com" or ip.src eq 192.0.2.7`},
		{`http.host eq "a.example.com" && !ssl`, `http.host eq "a.example.com" ||!ssl`},
		{`http.host eq "a.example.com" && !ssl`, `http.host eq "a.example.com" ^^!ssl`},
		{`(http.host eq "a.example.com") and (ssl)`, `(http.host eq "a.example.com") or (ssl)`},
		{`(http.host eq "a.example.com") == (ssl and http.host eq "a.example.com")`, `(http.host eq "b.example.com") == (ssl and http.host eq "b.example.com")`},
		{`http.host eq "a.example.com"`, `http.host ne "a.example.com"`},
		{`http.host eq "a.example.com"`, `lower(http.host) eq "a.example.com"`},
		{`http.host eq "a.example.com" and http.request.uri.path eq "/a"`, `http.host eq "a.example.com" and http.request.uri.path eq "/b"`},
		{`http.host eq "a.example.com" and http.request.uri.path eq "<host names>"`, `http.host eq "a.example.com" and http.host eq "b.example.com"`},
		{`(http.host eq "a.example.com" and ssl)`, `(http.host eq "a.example.com" or ssl)`},
		{`http.host eq "a.example.com" and not ssl`, `http.host eq "a.example.com" and ssl`},
		{`http.host eq "\x61"`, `http.host eq "\x62"`},
		{`true`, ``},
	}
	for _, c := range differ {
		if sameExprBesideHosts(c[0], c[1]) || sameExprBesideHosts(c[1], c[0]) {
			t.Errorf("%s / %s: should differ", c[0], c[1])
		}
	}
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
	h := newHarness(t, adminRails)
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

	// Other kinds, no kind, no phase: refused before anything is read upstream, also for cf.admin
	// with its guard rails kept (another kind is the guard rail ruleset-create-kind).
	n := len(h.cf.requests())
	for _, grant := range []string{"R", "A"} {
		for _, k := range []string{"custom", "root", "managed", "Zone", ""} {
			expect(t, h.call("POST", base, body(k, "http_request_dynamic_redirect", safe), g(grant)), 403, api.CFErrGuardRail)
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
	expectGuard(t, r, GRulesetCreateFirst)
	if !strings.Contains(r.Body.String(), "new-http_request_dynamic_redirect") || posts() != 1 {
		t.Fatalf("existing phase: %s (%d posts)", r.Body, posts())
	}
	expect(t, h.call("POST", base, body("zone", "http_request_dynamic_redirect", safe), g("A")), 403, api.CFErrGuardRail)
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
	// Deleting a whole ruleset: cf.admin may (the owner's answer on #25); with
	// exact_call_only_shapes only a grant for that exact call.
	expect(t, h.call("DELETE", base+"/new-http_request_dynamic_redirect", nil, g("A")), 200, "")
	hs := newHarness(t, adminRails, func(c *config.Cloudflare) { c.ExactCallOnlyShapes = true })
	hs.grant("A", api.CFScopeAdmin, nil)
	expect(t, hs.call("DELETE", base+"/new-http_request_dynamic_redirect", nil, g("A")), 403, api.CFErrNoGrant)
}

// Issue #24: a zone's rules are compared with the protected hostnames at or below the zone's
// name, when Cloudflare confirms that name and that the zone has no custom hostnames.
func TestRulesetProtectedZone(t *testing.T) {
	h := newHarness(t, adminRails)
	h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	h.grant("RA", api.CFScopeRulesets, map[string]string{"zone": "example.com"})
	h.grant("A", api.CFScopeAdmin, nil)
	fakeEntrypoints(h, zoneB)
	fakeZone(h, zoneA, "example.com", []any{})
	fakeZone(h, zoneB, "example.org", []any{})
	fakeDNS(h, zoneA, map[string]any{"name": "id.example.com", "type": "CNAME", "content": "tunnel.example.net", "proxied": true})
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

// fakeDNS answers a zone's DNS record list, filtered by ?name= as Cloudflare does.
func fakeDNS(h *harness, zone string, records ...any) {
	h.cf.on("GET /zones/"+zone+"/dns_records", func(w http.ResponseWriter, r *http.Request) {
		out := []any{}
		for _, rec := range records {
			if n := r.URL.Query().Get("name"); n == "" || n == rec.(map[string]any)["name"] {
				out = append(out, rec)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": out,
			"result_info": map[string]any{"page": 1, "per_page": 100, "count": len(out), "total_count": len(out)}})
	})
}

// A protected hostname outside the zone is dropped from the comparison only when its own zone
// serves it through a proxied record: a DNS-only record (a CNAME to a proxied hostname of
// this zone, say) hands its requests to this zone's rules, Host unchanged.
func TestRulesetProtectedZoneOwnRecord(t *testing.T) {
	h := newHarness(t, func(c *config.Cloudflare) {
		c.ProtectedDNSNames = append(c.ProtectedDNSNames, "auth.example.com")
	})
	h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	fakeEntrypoints(h, zoneB)
	fakeZone(h, zoneB, "example.org", []any{})
	open := map[string]any{"expression": `true`, "action": "redirect"}
	named := map[string]any{"expression": `http.host eq "id.example.com"`, "action": "redirect"}
	epB := "/zones/" + zoneB + "/rulesets/phases/http_request_dynamic_redirect/entrypoint"
	put := func(rule any) res { return h.call("PUT", epB, map[string]any{"rules": []any{rule}}, g("RB")) }
	refused := func(why string) {
		t.Helper()
		for _, rule := range []any{open, named} {
			r := put(rule)
			expectGuard(t, r, GRulesetProtected)
			if !strings.Contains(r.Body.String(), why) {
				t.Fatalf("no reason %q: %s", why, r.Body)
			}
		}
	}
	idP := map[string]any{"name": "id.example.com", "type": "CNAME", "content": "tunnel.example.net", "proxied": true}
	authP := map[string]any{"name": "auth.example.com", "type": "A", "content": "192.0.2.1", "proxied": true}

	// Both proxied in example.com: example.org's rules cannot see them.
	fakeDNS(h, zoneA, idP, authP)
	expect(t, put(open), 200, "")
	expect(t, put(named), 200, "")
	// id.example.com is a DNS-only CNAME to a proxied hostname of example.org: example.org's
	// settings and rules apply to its requests.
	fakeDNS(h, zoneA, map[string]any{"name": "id.example.com", "type": "CNAME", "content": "edge.example.org", "proxied": false}, authP)
	refused("id.example.com has a DNS-only record")
	// One DNS-only address among proxied ones: strict.
	fakeDNS(h, zoneA, idP, authP, map[string]any{"name": "auth.example.com", "type": "AAAA", "content": "2001:db8::1", "proxied": false})
	refused("auth.example.com has a DNS-only record")
	// No record of that name (a wildcard record may cover it), only other types, or an error.
	fakeDNS(h, zoneA, idP)
	refused("could not confirm that the protected hostname auth.example.com is served by a proxied record in its own zone")
	fakeDNS(h, zoneA, idP, map[string]any{"name": "auth.example.com", "type": "TXT", "content": "x", "proxied": false})
	refused("auth.example.com is served by a proxied record")
	h.cf.on("GET /zones/"+zoneA+"/dns_records", func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 500, nil) })
	refused("id.example.com is served by a proxied record")
	// A partial list: strict.
	h.cf.on("GET /zones/"+zoneA+"/dns_records", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{idP}, "result_info": map[string]any{"total_count": 2}})
	})
	refused("id.example.com is served by a proxied record")
}

// Protected names aqmasd cannot look up in their own zone keep every name in the comparison.
func TestRulesetProtectedZoneUnknownZone(t *testing.T) {
	for _, extra := range []string{"id.example.net", "*.example.net"} {
		h := newHarness(t, func(c *config.Cloudflare) { c.ProtectedDNSNames = append(c.ProtectedDNSNames, extra) })
		h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
		fakeEntrypoints(h, zoneB)
		fakeZone(h, zoneB, "example.org", []any{})
		fakeDNS(h, zoneA, map[string]any{"name": "id.example.com", "type": "CNAME", "content": "tunnel.example.net", "proxied": true})
		r := h.call("PUT", "/zones/"+zoneB+"/rulesets/phases/http_request_dynamic_redirect/entrypoint",
			map[string]any{"rules": []any{map[string]any{"expression": "true", "action": "redirect"}}}, g("RB"))
		expectGuard(t, r, GRulesetProtected)
		if !strings.Contains(r.Body.String(), "protected hostname "+extra+" is served by a proxied record") {
			t.Fatalf("%s: no reason: %s", extra, r.Body)
		}
	}
}

// The zone's name comes from Cloudflare, not from the configuration; without it every
// protected name counts.
func TestRulesetProtectedZoneName(t *testing.T) {
	h := newHarness(t)
	h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	fakeEntrypoints(h, zoneB)
	open := map[string]any{"expression": `true`, "action": "redirect"}
	epB := "/zones/" + zoneB + "/rulesets/phases/http_request_dynamic_redirect/entrypoint"
	// Cloudflare answers GET /zones/{id} without a name: strict.
	h.cf.result("GET /zones/"+zoneB, map[string]any{"ok": true})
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

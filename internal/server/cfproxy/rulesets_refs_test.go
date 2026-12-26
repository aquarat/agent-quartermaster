package cfproxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/testutil/fakecf"
)

// Issue #24 follow-ups (decision 261217-112314-01): rules paired by id or ref, dry runs
// marked and allowed under cf.read, origin-rule and redirect targets judged.

func TestPairRules(t *testing.T) {
	before := []map[string]any{
		{"id": "x1", "ref": "xff"},
		{"id": "y1"}, // created without a ref: its id is its ref
		{"id": "d1", "ref": "dup"},
		{"id": "d2", "ref": "dup"},
	}
	for _, c := range []struct {
		name    string
		body    []map[string]any
		olds    []string // id of each body rule's pair, "" for none
		removed []string
	}{
		{"by id", []map[string]any{{"id": "x1"}, {"id": "y1"}, {"id": "d1"}, {"id": "d2"}}, []string{"x1", "y1", "d1", "d2"}, nil},
		{"by ref (OpenTofu)", []map[string]any{{"ref": "xff"}, {"ref": "y1"}}, []string{"x1", "y1"}, []string{"d1", "d2"}},
		{"id and ref agree", []map[string]any{{"id": "x1", "ref": "xff"}, {"id": "y1", "ref": "y1"}}, []string{"x1", "y1"}, []string{"d1", "d2"}},
		{"id and ref disagree", []map[string]any{{"id": "y1", "ref": "xff"}}, []string{""}, []string{"x1", "y1", "d1", "d2"}},
		{"an id is not a ref once a ref is set", []map[string]any{{"ref": "x1"}}, []string{""}, []string{"x1", "y1", "d1", "d2"}},
		{"unknown id, known ref", []map[string]any{{"id": "zz", "ref": "xff"}}, []string{""}, []string{"x1", "y1", "d1", "d2"}},
		{"a ref two rules share", []map[string]any{{"ref": "dup"}}, []string{""}, []string{"x1", "y1", "d1", "d2"}},
		{"one earlier rule, two claims", []map[string]any{{"ref": "xff"}, {"id": "x1"}, {"ref": "xff"}, {"id": "y1"}}, []string{"", "", "", "y1"}, []string{"x1", "d1", "d2"}},
		{"a ref and the same rule's id", []map[string]any{{"ref": "xff"}, {"id": "x1"}}, []string{"", ""}, []string{"x1", "y1", "d1", "d2"}},
		{"new rules", []map[string]any{{"ref": "new"}, {}}, []string{"", ""}, []string{"x1", "y1", "d1", "d2"}},
	} {
		olds, removed := pairRules(c.body, before)
		for i, o := range olds {
			if got := str(o["id"]); got != c.olds[i] {
				t.Errorf("%s: rule %d paired with %q, want %q", c.name, i, got, c.olds[i])
			}
		}
		var rm []string
		for _, r := range removed {
			rm = append(rm, str(r["id"]))
		}
		if strings.Join(rm, ",") != strings.Join(c.removed, ",") {
			t.Errorf("%s: removed %v, want %v", c.name, rm, c.removed)
		}
	}
}

// fakecfHarness is the harness with the repo's stateful fake Cloudflare (internal/testutil/
// fakecf) upstream instead of per-test handlers.
func fakecfHarness(t *testing.T, mod ...func(*config.Cloudflare)) (*harness, func(path string) map[string]any) {
	t.Helper()
	fk, err := fakecf.New(fakecf.Options{Tokens: []string{fakeParent}, AccountID: acct,
		Zones: []fakecf.Named{{Name: "example.com", ID: zoneA}, {Name: "example.org", ID: zoneB}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(fk)
	t.Cleanup(srv.Close)
	h := newHarness(t, append([]func(*config.Cloudflare){func(c *config.Cloudflare) { c.APIBase = srv.URL + "/client/v4" }}, mod...)...)
	get := func(path string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/client/v4"+path, nil)
		req.Header.Set("Authorization", "Bearer "+fakeParent)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var doc map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		res, _ := doc["result"].(map[string]any)
		return res
	}
	return h, get
}

func redirectRule(ref, path, target string) map[string]any {
	return map[string]any{"ref": ref, "description": "redirect " + path, "action": "redirect",
		"expression":        `http.host eq "app.example.org" and http.request.uri.path eq "` + path + `"`,
		"action_parameters": map[string]any{"from_value": map[string]any{"status_code": 301, "target_url": map[string]any{"value": target}}}}
}

func ruleIDs(rs map[string]any) map[string]string {
	out := map[string]string{}
	for _, r := range arr(rs["rules"]) {
		out[str(obj(r)["ref"])] = str(obj(r)["id"])
	}
	return out
}

// OpenTofu's way, against the stateful fake: create a ruleset, plan (dry runs), then change one
// rule of several with a PUT that names rules by ref only. A PUT that really drops a rule is
// still refused.
func TestRulesetOpenTofuUpdateByRef(t *testing.T) {
	h, get := fakecfHarness(t)
	h.grant("R", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	h.grant("READ", api.CFScopeRead, nil)
	base := "/zones/" + zoneB + "/rulesets"
	a, b, c := redirectRule("a", "/a", "https://app.example.org/new-a"), redirectRule("b", "/b", "https://app.example.org/new-b"), redirectRule("c", "/c", "/new-c")
	r := h.call("POST", base, map[string]any{"kind": "zone", "phase": "http_request_dynamic_redirect", "name": "default", "rules": []any{a, b, c}}, g("R"))
	expect(t, r, 200, "")
	id := str(obj(r.doc["result"])["id"])
	created := get(base + "/" + id)
	ids := ruleIDs(created)
	if len(ids) != 3 || ids["a"] == "" {
		t.Fatalf("created %v", created)
	}

	b2 := redirectRule("b", "/b", "https://app.example.org/newer-b")
	b2["description"] = "changed"
	update := map[string]any{"name": "default", "rules": []any{a, b2, c}} // no rule ids, as the provider sends

	// The plan's dry run: under cf.rulesets and under cf.read alone. Nothing changes.
	for _, grant := range []string{"R", "READ"} {
		before := len(h.grants.audits)
		r = h.call("PUT", base+"/"+id+"?dry_run=true", update, g(grant))
		expect(t, r, 200, "")
		if r.doc["result"] != nil {
			t.Fatalf("%s: dry run answered %v", grant, r.doc["result"])
		}
		if v := get(base + "/" + id)["version"]; v != "1" {
			t.Fatalf("%s: the dry run wrote (version %v)", grant, v)
		}
		w := h.grants.last("cf_write")
		if len(h.grants.audits) == before || w == nil || !strings.Contains(w.Detail, "PUT "+base+"/"+id+"?dry_run=true (dry run) status=200") || strings.Contains(w.Detail, "dry_run_changed") {
			t.Fatalf("%s: audit %+v", grant, w)
		}
		if r.Header().Get(api.CFSnapshotBeforeHeader) == "" || r.Header().Get(api.CFSnapshotAfterHeader) == "" {
			t.Fatalf("%s: no snapshots", grant)
		}
		for _, wn := range r.Header().Values(api.CFWarningHeader) {
			if strings.Contains(wn, "dry run") {
				t.Fatalf("%s: warning %q", grant, wn)
			}
		}
	}
	if p := h.pushes[len(h.pushes)-1]; !strings.Contains(p, "(dry run)") {
		t.Fatalf("push %q", p)
	}
	// cf.read never writes: the same PUT without dry_run needs cf.rulesets.
	r = h.call("PUT", base+"/"+id, update, g("READ"))
	expect(t, r, 403, api.CFErrNoGrant)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.rulesets zone=example.org" {
		t.Fatalf("hint %q", got)
	}

	// The apply: rules kept by ref keep their ids; one rule changed.
	expect(t, h.call("PUT", base+"/"+id, update, g("R")), 200, "")
	after := get(base + "/" + id)
	if got := ruleIDs(after); got["a"] != ids["a"] || got["b"] != ids["b"] || got["c"] != ids["c"] || after["version"] != "2" {
		t.Fatalf("ids %v -> %v (version %v)", ids, got, after["version"])
	}
	if w := h.grants.last("cf_write"); w == nil || strings.Contains(w.Detail, "dry run") {
		t.Fatalf("a real write marked as a dry run: %+v", w)
	}

	// Really dropping a rule (c), or replacing it with a rule under another ref: refused.
	r = h.call("PUT", base+"/"+id, map[string]any{"rules": []any{a, b2}}, g("R"))
	expectGuard(t, r, GRulesetKeepRules)
	if !strings.Contains(r.Body.String(), "drops 1 existing rule") {
		t.Fatalf("%s", r.Body)
	}
	expectGuard(t, h.call("PUT", base+"/"+id, map[string]any{"rules": []any{a, b2, redirectRule("c2", "/c", "/new-c")}}, g("R")), GRulesetKeepRules)
	// The dry run gets the same answer.
	expectGuard(t, h.call("PUT", base+"/"+id+"?dry_run=true", map[string]any{"rules": []any{a, b2}}, g("READ")), GRulesetKeepRules)
	if v := get(base + "/" + id)["version"]; v != "2" {
		t.Fatalf("version %v", v)
	}
	if a := h.grants.last("cf_refused"); a == nil || !strings.Contains(a.Detail, "?dry_run=true (dry run) code=guard_rail guard=ruleset-keep-rules") {
		t.Fatalf("refusal audit %+v", a)
	}
	// A rule given by its id still counts as kept, as before.
	withIDs := []any{}
	for _, rl := range arr(after["rules"]) {
		withIDs = append(withIDs, map[string]any{"id": obj(rl)["id"], "expression": obj(rl)["expression"], "action": obj(rl)["action"], "action_parameters": obj(rl)["action_parameters"]})
	}
	expect(t, h.call("PUT", base+"/"+id, map[string]any{"rules": withIDs}, g("R")), 200, "")

	// A phase's first ruleset, planned under cf.read: nothing is created.
	r = h.call("POST", base+"?dry_run=true", map[string]any{"kind": "zone", "phase": "http_request_transform", "name": "default",
		"rules": []any{map[string]any{"ref": "t", "expression": `http.host eq "app.example.org"`, "action": "rewrite"}}}, g("READ"))
	expect(t, r, 200, "")
	if get(base+"/phases/http_request_transform/entrypoint") != nil {
		t.Fatal("the dry run created a ruleset")
	}
}

// A body that reuses a ref (or an id) can't pass a different rule off as a change of a rule
// that covers a protected hostname.
func TestRulesetRefSmuggling(t *testing.T) {
	h := newHarness(t, adminRails)
	h.grant("RT", api.CFScopeRulesets, map[string]string{"zone": "example.com", "phase": "http_request_late_transform"})
	h.grant("A", api.CFScopeAdmin, nil)
	rs := "/zones/" + zoneA + "/rulesets/rsl"
	params := map[string]any{"headers": map[string]any{"X-Forwarded-For": map[string]any{"operation": "remove"}}}
	xff := map[string]any{"id": "x1", "ref": "xff", "expression": `http.host in {"app.example.com" "id.example.com"}`, "action": "rewrite", "action_parameters": params}
	other := map[string]any{"id": "y1", "expression": `http.host eq "b.example.com"`, "action": "rewrite"}
	h.cf.result("GET "+rs, map[string]any{"id": "rsl", "phase": "http_request_late_transform", "rules": []any{xff, other}})
	evil := map[string]any{"headers": map[string]any{"X-Forwarded-For": map[string]any{"operation": "set", "value": "127.0.0.1"}}}
	rule := func(kv ...any) map[string]any {
		m := map[string]any{"expression": xff["expression"], "action": "rewrite", "action_parameters": params}
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(m, kv[i].(string))
				continue
			}
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	otherByRef := map[string]any{"ref": "y1", "expression": other["expression"], "action": "rewrite"}
	put := func(grant string, hdr map[string]string, rules ...any) res {
		if hdr == nil {
			hdr = map[string]string{}
		}
		hdr[api.CFGrantHeader] = grant
		return h.call("PUT", rs, map[string]any{"rules": rules}, hdr)
	}

	// OpenTofu's update: both rules by ref (y1 has its id as its ref), a description changed.
	expect(t, put("RT", nil, rule("ref", "xff", "description", "x"), otherByRef), 200, "")
	// The protected rule, paired by ref, changing its action parameters: refused as by id.
	expectGuard(t, put("RT", nil, rule("ref", "xff", "action_parameters", evil), otherByRef), GRulesetProtected)
	expectGuard(t, put("RT", nil, rule("id", "x1", "ref", "xff", "action_parameters", evil), otherByRef), GRulesetProtected)
	// Two rules claiming the same earlier rule (the same ref, or its ref and its id): neither
	// is paired, as Cloudflare might apply either to it. Both are new (a new rule may not match
	// the protected hostname) and the earlier rule counts as dropped.
	keep := map[string]string{api.CFOverrideHeader: GRulesetKeepRules + "," + GRulesetProtectedRemoval}
	for _, dup := range []map[string]any{rule("ref", "xff", "action_parameters", evil), rule("id", "x1", "action_parameters", evil)} {
		expectGuard(t, put("RT", nil, rule("ref", "xff"), otherByRef, dup), GRulesetKeepRules)
		r := put("A", keep, rule("ref", "xff"), otherByRef, dup)
		expectGuard(t, r, GRulesetProtected)
		if !strings.Contains(r.Body.String(), "a new rule could match the protected hostname id.example.com") {
			t.Fatalf("%s", r.Body)
		}
	}
	// The unchanged protective rule by ref, and the same rule's id on a rule for another host:
	// if Cloudflare applied the second to the rule, it would stop covering the protected
	// hostname. Neither is paired, so the drop is seen (this used to pass as "unchanged"), and
	// the rule by ref is new: even cf.admin overriding the overridable guards is refused.
	moved := rule("id", "x1", "expression", `http.host eq "b.example.com"`)
	expectGuard(t, put("RT", nil, rule("ref", "xff"), otherByRef, moved), GRulesetKeepRules)
	expectGuard(t, put("A", keep, rule("ref", "xff"), otherByRef, moved), GRulesetProtected)
	// An id and a ref naming different rules: new (and both earlier rules are dropped);
	// cf.admin overriding keep-rules still meets the never-overridable guard.
	expectGuard(t, put("RT", nil, rule("id", "y1", "ref", "xff")), GRulesetKeepRules)
	expectGuard(t, put("A", keep, rule("id", "y1", "ref", "xff", "action_parameters", evil)), GRulesetProtected)
	// Once a rule has a ref, its id is not a ref: a rule naming "x1" as its ref is new.
	expectGuard(t, put("RT", nil, rule("ref", "x1"), otherByRef), GRulesetKeepRules)
	expectGuard(t, put("A", keep, rule("ref", "x1", "action_parameters", evil), otherByRef), GRulesetProtected)
	// A ref spelled in another case is refused as a second spelling (strict JSON).
	expect(t, h.call("PUT", rs, `{"rules":[{"Ref":"xff","expression":"true","action":"rewrite"}]}`, g("RT")), 400, api.CFErrBadRequest)
	// Removal through a ref that no longer pairs: the protective rule's removal guard still sees it.
	expectGuard(t, put("A", map[string]string{api.CFOverrideHeader: GRulesetKeepRules}, rule("ref", "elsewhere", "expression", `http.host eq "b.example.com"`), otherByRef), GRulesetProtectedRemoval)
}

// A dry run is marked, and if the ruleset changed anyway (Cloudflare did not honour the flag),
// the write is flagged in the warning, the audit row and the push.
func TestRulesetDryRunChangedAlarm(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRulesets, map[string]string{"zone": "example.com"})
	rs := "/zones/" + zoneA + "/rulesets/rsr"
	version := 1
	h.cf.on("GET "+rs, func(w http.ResponseWriter, r *http.Request) {
		cfJSON(w, 200, map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "version": version, "rules": []any{}})
	})
	body := map[string]any{"rules": []any{map[string]any{"expression": `http.host eq "app.example.com"`, "action": "redirect"}}}
	// An upstream that honours dry_run.
	h.cf.on("PUT "+rs, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("dry_run") != "true" {
			version++
		}
		cfJSON(w, 200, nil)
	})
	r := h.call("PUT", rs+"?dry_run=true", body, g("R"))
	expect(t, r, 200, "")
	if len(r.Header().Values(api.CFWarningHeader)) != 0 || strings.Contains(h.grants.last("cf_write").Detail, "dry_run_changed") {
		t.Fatalf("false alarm: %v", r.Header().Values(api.CFWarningHeader))
	}
	// One that ignores it.
	h.cf.on("PUT "+rs, func(w http.ResponseWriter, r *http.Request) { version++; cfJSON(w, 200, nil) })
	r = h.call("PUT", rs+"?dry_run=true", body, g("R"))
	expect(t, r, 200, "")
	if ws := strings.Join(r.Header().Values(api.CFWarningHeader), "|"); !strings.Contains(ws, "dry run: the ruleset changed") {
		t.Fatalf("warnings %q", ws)
	}
	if w := h.grants.last("cf_write"); !strings.Contains(w.Detail, "dry_run_changed") {
		t.Fatalf("audit %+v", w)
	}
	if p := h.pushes[len(h.pushes)-1]; !strings.Contains(p, "DRY RUN CHANGED IT") {
		t.Fatalf("push %q", p)
	}
	// The after-snapshot fails: it can't be told, and the owner hears so as well as the agent.
	gets := 0
	h.cf.on("GET "+rs, func(w http.ResponseWriter, r *http.Request) {
		gets++
		if gets > 1 {
			cfJSON(w, 500, nil)
			return
		}
		cfJSON(w, 200, map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "version": version, "rules": []any{}})
	})
	h.cf.on("PUT "+rs, func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 200, nil) })
	r = h.call("PUT", rs+"?dry_run=true", body, g("R"))
	expect(t, r, 200, "")
	if ws := strings.Join(r.Header().Values(api.CFWarningHeader), "|"); !strings.Contains(ws, "could not confirm") {
		t.Fatalf("warnings %q", ws)
	}
	if w := h.grants.last("cf_write"); !strings.Contains(w.Detail, "dry_run_unconfirmed") || strings.Contains(w.Detail, "dry_run_changed") {
		t.Fatalf("audit %+v", w)
	}
	if p := h.pushes[len(h.pushes)-1]; !strings.Contains(p, "(dry run, unconfirmed") {
		t.Fatalf("push %q", p)
	}
	// A real write (no dry_run, or one Cloudflare would not read as a dry run) is not compared
	// and not marked.
	for _, q := range []string{"", "?dry_run=true&dry%5Frun=false"} {
		gets = 0
		r = h.call("PUT", rs+q, body, g("R"))
		expect(t, r, 200, "")
		if w := h.grants.last("cf_write"); strings.Contains(w.Detail, "dry run") || strings.Contains(w.Detail, "dry_run_") {
			t.Fatalf("%q: audit %+v", q, w)
		}
		if p := h.pushes[len(h.pushes)-1]; strings.Contains(p, "dry run") {
			t.Fatalf("%q: push %q", q, p)
		}
	}
}

// Only a zone ruleset write is ever reported as a dry run: Cloudflare documents dry_run there
// and aqmasd compares the snapshots. On any other route the parameter is forwarded as every
// query is, and the audit row, the push, the log and the answer's header report a write.
func TestDryRunMarkOnlyOnRulesetWrites(t *testing.T) {
	h := newHarness(t)
	h.grant("D", api.CFScopeDNSEdit, map[string]string{"zone": "example.com"})
	h.grant("T", api.CFScopeTunnelConfig, map[string]string{"tunnel": "home"})
	h.grant("A", api.CFScopeAdmin, nil)
	h.grant("R", api.CFScopeRulesets, map[string]string{"zone": "example.com"})
	recs := "/zones/" + zoneA + "/dns_records"
	h.cf.result("POST "+recs, map[string]any{"id": "new1"})
	h.cf.result("GET "+recs+"/new1", map[string]any{"id": "new1", "name": "www.example.com"})
	h.cf.result("GET "+recs, []any{})
	h.cf.result("GET "+tunPath, liveTunnel(1))
	expect(t, h.call("GET", tunPath, nil, g("T")), 200, "")
	acctRS := "/accounts/" + acct + "/rulesets/rsa"
	unmarked := func(what string, r res, action, wantDetail string) {
		t.Helper()
		if got := r.Header().Get(api.CFDryRunHeader); got != "" {
			t.Fatalf("%s: %s %q", what, api.CFDryRunHeader, got)
		}
		a := h.grants.last(action)
		if a == nil || !strings.Contains(a.Detail, wantDetail) || strings.Contains(a.Detail, "dry run") || strings.Contains(a.Detail, "dry_run_") {
			t.Fatalf("%s: audit %+v", what, a)
		}
		if p := h.pushes[len(h.pushes)-1]; strings.Contains(strings.ToLower(p), "dry run") {
			t.Fatalf("%s: push %q", what, p)
		}
	}
	// A DNS record: created for real whatever the query says, and reported so.
	r := h.call("POST", recs+"?dry_run=true", map[string]any{"name": "www.example.com", "type": "A", "content": "192.0.2.66"}, g("D"))
	expect(t, r, 200, "")
	if h.cf.count("POST", recs+"?dry_run=true") != 1 {
		t.Fatalf("not forwarded with its query: %+v", h.cf.requests())
	}
	unmarked("dns", r, "cf_write", "POST "+recs+"?dry_run=true status=200")
	// A tunnel configuration.
	body := tunnelBody(map[string]any{"hostname": "new.example.com", "service": "http://127.0.0.1:9"})
	r = h.call("PUT", tunPath+"?dry_run=true", body, g("T"))
	expect(t, r, 200, "")
	unmarked("tunnel", r, "cf_write", "PUT "+tunPath+"?dry_run=true status=200")
	// cf.admin on a path no route names (an account ruleset): no snapshots to compare, so no
	// mark either, although Cloudflare documents dry_run there.
	r = h.call("PUT", acctRS+"?dry_run=true", map[string]any{"rules": []any{}}, g("A"))
	expect(t, r, 200, "")
	unmarked("account ruleset", r, "cf_write", "PUT "+acctRS+"?dry_run=true status=200")
	// A refused write is not relabelled either (the zone apex: guard rail).
	r = h.call("POST", recs+"?dry_run=true", map[string]any{"name": "example.com", "type": "A", "content": "192.0.2.66"}, g("D"))
	expectGuard(t, r, GDNSProtected)
	unmarked("refused dns", r, "cf_refused", "POST "+recs+"?dry_run=true code=guard_rail")
	if !strings.Contains(h.logs.String(), "dry_run=false") || strings.Contains(h.logs.String(), "dry_run=true status") {
		t.Fatalf("log: %s", h.logs)
	}
	// The ruleset write keeps its mark, in the answer's header too; so does its refusal.
	rs := "/zones/" + zoneA + "/rulesets/rsr"
	h.cf.result("GET "+rs, map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "version": 1, "rules": []any{}})
	h.cf.result("PUT "+rs, nil)
	r = h.call("PUT", rs+"?dry_run=true", map[string]any{"rules": []any{map[string]any{"expression": `http.host eq "app.example.com"`, "action": "redirect"}}}, g("R"))
	expect(t, r, 200, "")
	if got := r.Header().Get(api.CFDryRunHeader); got != "true" {
		t.Fatalf("ruleset dry run: %s %q", api.CFDryRunHeader, got)
	}
	if a := h.grants.last("cf_write"); !strings.Contains(a.Detail, "PUT "+rs+"?dry_run=true (dry run) status=200") {
		t.Fatalf("ruleset dry run: audit %+v", a)
	}
	if p := h.pushes[len(h.pushes)-1]; !strings.HasSuffix(p, "(dry run) [ref REFR]") {
		t.Fatalf("ruleset dry run: push %q", p)
	}
	r = h.call("PUT", rs+"?dry_run=true", map[string]any{"rules": []any{}}, nil)
	expect(t, r, 403, api.CFErrNoGrant)
	if got := r.Header().Get(api.CFDryRunHeader); got != "true" {
		t.Fatalf("refused ruleset dry run: %s %q", api.CFDryRunHeader, got)
	}
	if a := h.grants.last("cf_refused"); !strings.Contains(a.Detail, "?dry_run=true (dry run) code=no_grant") {
		t.Fatalf("refused ruleset dry run: audit %+v", a)
	}
	// The real ruleset write: no header.
	r = h.call("PUT", rs, map[string]any{"rules": []any{map[string]any{"expression": `http.host eq "app.example.com"`, "action": "redirect"}}}, g("R"))
	expect(t, r, 200, "")
	if got := r.Header().Get(api.CFDryRunHeader); got != "" {
		t.Fatalf("real ruleset write: %s %q", api.CFDryRunHeader, got)
	}
}

// cf.read reaches only the four ruleset writes, only with exactly ?dry_run=true, and only as
// far as cf.rulesets (no phase) would: configured zones, the phases cf.rulesets may write, and
// every guard rail.
func TestRulesetDryRunUnderRead(t *testing.T) {
	h := newHarness(t)
	h.grant("READ", api.CFScopeRead, nil)
	z := "/zones/" + zoneA + "/rulesets"
	ep := z + "/phases/http_request_dynamic_redirect/entrypoint"
	h.cf.result("GET "+ep, map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "rules": []any{}})
	h.cf.result("GET "+z+"/rsr", map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "rules": []any{}})
	h.cf.result("GET "+z+"/rso", map[string]any{"id": "rso", "phase": "http_request_origin", "rules": []any{}})
	safe := map[string]any{"rules": []any{map[string]any{"expression": `http.host eq "app.example.com"`, "action": "redirect"}}}
	rule := map[string]any{"expression": `http.host eq "app.example.com"`, "action": "redirect"}
	expect(t, h.call("PUT", ep+"?dry_run=true", safe, g("READ")), 200, "")
	expect(t, h.call("PUT", z+"/rsr?dry_run=true", safe, g("READ")), 200, "")
	expect(t, h.call("POST", z+"/rsr/rules?dry_run=true", rule, g("READ")), 200, "")
	for _, q := range []string{"", "?dry_run=false", "?dry_run=true&dry_run=true", "?dry_run=true&x=1", "?x=1&dry_run=true", "?dry_run=TRUE", "?dry_run=%74rue", "?dry%5Frun=true"} {
		r := h.call("PUT", ep+q, safe, g("READ"))
		expect(t, r, 403, api.CFErrNoGrant)
		if got := r.Header().Get(api.CFNeedsScopeHeader); got != "cf.rulesets phase=http_request_dynamic_redirect;zone=example.com" {
			t.Fatalf("%q: hint %q", q, got)
		}
	}
	// Not the other ruleset writes, nor other writes.
	expect(t, h.call("PATCH", z+"/rsr/rules/r1?dry_run=true", rule, g("READ")), 403, api.CFErrNoGrant)
	expect(t, h.call("DELETE", z+"/rsr/rules/r1?dry_run=true", nil, g("READ")), 403, api.CFErrNoGrant)
	expect(t, h.call("POST", "/zones/"+zoneA+"/dns_records?dry_run=true", map[string]any{"type": "A", "name": "x", "content": "192.0.2.1"}, g("READ")), 403, api.CFErrNoGrant)
	// A phase cf.rulesets may not write, an unconfigured zone.
	r := h.call("PUT", z+"/phases/http_request_origin/entrypoint?dry_run=true", safe, g("READ"))
	expect(t, r, 403, api.CFErrNoGrant)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != api.CFScopeAdmin {
		t.Fatalf("hint %q", got)
	}
	expect(t, h.call("PUT", z+"/rso?dry_run=true", safe, g("READ")), 403, api.CFErrNoGrant)
	r = h.call("POST", z+"?dry_run=true", map[string]any{"kind": "zone", "phase": "http_request_origin", "rules": []any{}}, g("READ"))
	expect(t, r, 403, api.CFErrNoGrant)
	expect(t, h.call("PUT", "/zones/"+zoneX+"/rulesets/phases/http_request_dynamic_redirect/entrypoint?dry_run=true", safe, g("READ")), 403, api.CFErrNoGrant)
	// The guard rails apply as to the real write (example.com holds the protected hostname).
	expectGuard(t, h.call("PUT", ep+"?dry_run=true", map[string]any{"rules": []any{map[string]any{"expression": "true", "action": "redirect"}}}, g("READ")), GRulesetProtected)
	// A dry run without a grant: cf.read is enough, and the hint says so.
	r = h.call("PUT", ep+"?dry_run=true", safe, nil)
	expect(t, r, 403, api.CFErrNoGrant)
	if got := r.Header().Get(api.CFNeedsScopeHeader); got != api.CFScopeRead {
		t.Fatalf("hint %q", got)
	}
	// What reached upstream for the allowed dry runs: exactly the query aqmasd checked.
	for _, rq := range h.cf.requests() {
		if rq.Method != "GET" && !strings.HasSuffix(rq.URI, "?dry_run=true") {
			t.Fatalf("forwarded %s %s", rq.Method, rq.URI)
		}
	}
	n := h.cf.count("PUT", z)
	// Spellings, separators, encodings and path tricks: refused (400 or 403), never forwarded.
	for _, uri := range []string{
		ep + "?dry_run=true&dry_run=false", ep + "?dry_run=false&dry_run=true", ep + "?Dry_Run=true",
		ep + "?%64ry_run=true", ep + "?dry%5frun=true", ep + "?dry_run=true;x=1", ep + "?dry_run=true;dry_run=false",
		ep + "?dry_run=", ep + "?dry_run=true&", ep + "?&dry_run=true", ep + "?dry_run=true#x", ep + "?dry_run=true+",
		ep + "?dry_run=+true", ep + "?dry_run=true%26x=1", ep + "?dry_run=true%20", ep + "?dry_run=true ", ep + "?dry_run=true&waf_migration=pending",
		"/zones/" + zoneA + "//rulesets/phases/http_request_dynamic_redirect/entrypoint?dry_run=true",
		ep + "/?dry_run=true", z + "/phases/x/../http_request_dynamic_redirect/entrypoint?dry_run=true",
		z + "/phases%2Fhttp_request_dynamic_redirect/entrypoint?dry_run=true", z + "/PHASES/http_request_dynamic_redirect/entrypoint?dry_run=true",
		z + "/rsr/rules/r1?dry_run=true", z + "/rsr/rules?dry_run=true&dry_run=true",
	} {
		for _, m := range []string{"PUT", "POST"} {
			r := h.call(m, uri, safe, g("READ"))
			if r.Code != 400 && r.Code != 403 {
				t.Fatalf("%s %s: %d %s", m, uri, r.Code, r.Body)
			}
		}
	}
	// Method-override headers: refused before anything else.
	r = h.call("POST", ep+"?dry_run=true", safe, map[string]string{api.CFGrantHeader: "READ", "X-HTTP-Method-Override": "PATCH"})
	expect(t, r, 400, api.CFErrBadRequest)
	if h.cf.count("PUT", z) != n || h.cf.count("POST", z) != 1 {
		t.Fatalf("a refused call was forwarded: %+v", h.cf.requests())
	}
	// extra_deny on cf.read turns it off.
	h2 := newHarness(t, func(c *config.Cloudflare) {
		c.Scopes["cf.read"] = config.CFScopeOverride{ExtraDeny: []string{"PUT /zones/*/rulesets", "POST /zones/*/rulesets"}}
	})
	h2.grant("READ", api.CFScopeRead, nil)
	h2.cf.result("GET "+ep, map[string]any{"id": "rsr", "phase": "http_request_dynamic_redirect", "rules": []any{}})
	expect(t, h2.call("PUT", ep+"?dry_run=true", safe, g("READ")), 403, api.CFErrDenied)
	expect(t, h2.call("GET", ep, nil, g("READ")), 200, "")
	if h.cf.count("PUT", z) != n || h2.cf.count("PUT", z) != 0 {
		t.Fatal("a refused dry run was forwarded")
	}
}

func TestRedirectTargetHost(t *testing.T) {
	for _, c := range []struct {
		expr, host string
		ok         bool
	}{
		{`"https://id.example.com/login"`, "id.example.com", true},
		{`concat("https://id.example.com/", http.request.uri.path)`, "id.example.com", true},
		{`concat("https://app.example.org", http.request.uri.path)`, "app.example.org", true},
		{`concat("https://","www.example.org",http.request.uri.path)`, "www.example.org", true},
		{`concat("https://", "id.example.com", http.request.uri)`, "id.example.com", true},
		{`concat("https://", "id.example", ".com/", http.request.uri.path)`, "id.example.com", true},
		{`concat("https://", "app.example.org")`, "app.example.org", true},
		{`concat("https://app.example.org", http.request.uri.query)`, "", false},
		{`concat("https://app.example.org", http.host)`, "", false},
		{`concat("https://", http.request.uri.path)`, "", false},
		{`concat("https:", "//", "id.example.com", http.request.uri.path)`, "id.example.com", true},
		{`concat("https://", "", http.host, "/x")`, "", false},
		{`concat("https://app.example.org?x=", http.request.uri.path)`, "app.example.org", true},
		{`concat("https://", http.host, "/new", http.request.uri.path)`, "", true},
		{`concat("https://", http.host)`, "", true},
		{`concat("https://", http.host, ".evil.example/")`, "", false},
		{`concat("https://", ip.src.country, ".example.com")`, "", false},
		{`lower(concat("https://", ip.src.country, ".example.com"))`, "", false},
		{`lower(concat("https://APP.example.org/", http.request.uri.path))`, "app.example.org", true},
		{`concat("/new", http.request.uri.path)`, "", true},
		{`concat("/", http.request.uri.path)`, "", false},
		{`concat("//id.example.com/", "x")`, "id.example.com", true},
		{`wildcard_replace(http.request.full_uri, "https://old.example.org/*", "https://new.example.org/${1}")`, "new.example.org", true},
		{`wildcard_replace(http.request.full_uri, "https://*.example.org/*", "https://${1}.example.com/${2}")`, "", false},
		{`wildcard_replace(http.request.uri.path, "/*", "https://new.example.org/${1}")`, "", false},
		{`regex_replace(http.request.full_uri, "x", "https://new.example.org/")`, "", false},
		{`"https://id.example.com\\@x/"`, "", false},
		{`"/\\id.example.com"`, "", false},
		{`"javascript:alert(1)"`, "", false},
		{`http.request.full_uri`, "", false},
		{`concat(r"https://id.example.com/", "x")`, "", false},
	} {
		h, ok := exprHost(c.expr)
		if h != c.host || ok != c.ok {
			t.Errorf("%s: %q %v, want %q %v", c.expr, h, ok, c.host, c.ok)
		}
	}
}

// Origin rules and redirects may not send a zone's requests or visitors to a protected
// hostname, whichever zone the ruleset is in; never overridable.
func TestRulesetProtectedTargets(t *testing.T) {
	h := newHarness(t, adminRails, func(c *config.Cloudflare) {
		c.ProtectedDNSNames = append(c.ProtectedDNSNames, "*.internal.example.com")
	})
	h.grant("A", api.CFScopeAdmin, nil)
	h.grant("RB", api.CFScopeRulesets, map[string]string{"zone": "example.org"})
	fakeEntrypoints(h, zoneB)
	origin := "/zones/" + zoneB + "/rulesets/phases/http_request_origin/entrypoint"
	h.cf.on("GET "+origin, func(w http.ResponseWriter, r *http.Request) { cfJSON(w, 404, nil) })
	redirect := "/zones/" + zoneB + "/rulesets/phases/http_request_dynamic_redirect/entrypoint"
	route := func(ap map[string]any) map[string]any {
		return map[string]any{"ref": "o1", "expression": `http.host eq "app.example.org"`, "action": "route", "action_parameters": ap}
	}
	putOrigin := func(hdr map[string]string, rules ...any) res {
		m := g("A")
		for k, v := range hdr {
			m[k] = v
		}
		return h.call("PUT", origin, map[string]any{"rules": rules}, m)
	}
	for _, ap := range []map[string]any{
		{"host_header": "id.example.com"},
		{"host_header": "ID.Example.com:443"},
		{"origin": map[string]any{"host": "id.example.com."}},
		{"origin": map[string]any{"host": "db.internal.example.com", "port": 8443}},
		{"sni": map[string]any{"value": "*.example.com"}},
		{"host_header": "app.example.org", "sni": map[string]any{"value": "id.example.com"}},
		{"origin": map[string]any{"Host": "id.example.com"}}, // another spelling Cloudflare may read
		{"origin": "id.example.com"},                         // not the documented shape
		{"host_header": "id%2eexample.com"},                  // can't be judged
	} {
		r := putOrigin(nil, route(ap))
		expectGuard(t, r, GRulesetProtected)
		if !strings.Contains(r.Body.String(), "rule ref o1") {
			t.Fatalf("%v: %s", ap, r.Body)
		}
	}
	expect(t, putOrigin(map[string]string{api.CFOverrideHeader: GRulesetProtected}, route(map[string]any{"host_header": "id.example.com"})), 400, api.CFErrBadRequest)
	// Elsewhere: fine.
	expect(t, putOrigin(nil, route(map[string]any{"host_header": "app.example.org", "origin": map[string]any{"host": "origin.example.org", "port": 8443},
		"sni": map[string]any{"value": "app.example.org"}})), 200, "")
	// A rule the owner set up that names a protected hostname is not re-checked while unchanged;
	// changing it is refused.
	owned := map[string]any{"id": "own", "ref": "own", "expression": `http.host eq "legacy.example.org"`, "action": "route", "action_parameters": map[string]any{"host_header": "id.example.com"}}
	h.cf.result("GET "+origin, map[string]any{"id": "rso", "phase": "http_request_origin", "rules": []any{owned}})
	ownedByRef := map[string]any{"ref": "own", "expression": owned["expression"], "action": "route", "action_parameters": owned["action_parameters"], "description": "now described"}
	expect(t, putOrigin(nil, ownedByRef, route(map[string]any{"host_header": "app.example.org"})), 200, "")
	moved := map[string]any{"ref": "own", "expression": `http.host eq "other.example.org"`, "action": "route", "action_parameters": owned["action_parameters"]}
	expectGuard(t, putOrigin(nil, moved), GRulesetProtected)

	// Redirects (cf.rulesets may write http_request_dynamic_redirect).
	redir := func(tu map[string]any) map[string]any {
		return map[string]any{"ref": "r1", "expression": `http.host eq "app.example.org"`, "action": "redirect",
			"action_parameters": map[string]any{"from_value": map[string]any{"status_code": 302, "target_url": tu}}}
	}
	putRedir := func(rules ...any) res { return h.call("PUT", redirect, map[string]any{"rules": rules}, g("RB")) }
	for _, tu := range []map[string]any{
		{"value": "https://id.example.com/login"},
		{"value": "//id.example.com"},
		{"value": "https://x.internal.example.com/"},
		{"value": "id.example.com/login"},
		{"expression": `concat("https://id.example.com/", http.request.uri.path)`},
		{"expression": `concat("https://", "ID.example.com", http.request.uri.path)`},
		{"expression": `lower(concat("https://", ip.src.country, ".example.com"))`},
		{"expression": `wildcard_replace(http.request.full_uri, "https://*.example.org/*", "https://${1}.example.com/${2}")`},
	} {
		expectGuard(t, putRedir(redir(tu)), GRulesetProtected)
	}
	r := putRedir(map[string]any{"ref": "l1", "expression": `http.host eq "app.example.org"`, "action": "redirect", "action_parameters": map[string]any{"from_list": map[string]any{"name": "list", "key": "http.request.full_uri"}}})
	expectGuard(t, r, GRulesetProtected)
	for _, tu := range []map[string]any{
		{"value": "https://app.example.org/new"},
		{"value": "/new"},
		{"expression": `concat("https://", http.host, "/new", http.request.uri.path)`},
		{"expression": `concat("https://www.example.org", http.request.uri.path)`}, // Cloudflare's example
		{"expression": `concat("https://","www.example.org",http.request.uri.path)`},
		{"expression": `wildcard_replace(http.request.full_uri, "https://app.example.org/*", "https://www.example.org/${1}")`},
	} {
		expect(t, putRedir(redir(tu)), 200, "")
	}
}

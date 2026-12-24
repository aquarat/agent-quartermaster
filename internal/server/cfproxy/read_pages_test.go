package cfproxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
)

// pagesProjectFull is a Pages project as Cloudflare's list answers it: the whole object, the
// same as the single GET's.
func pagesProjectFull(name string) map[string]any {
	cfg := map[string]any{
		"env_vars": map[string]any{
			"API_BASE":  map[string]any{"type": "plain_text", "value": "PLAIN-LEAK-" + name},
			"API_TOKEN": map[string]any{"type": "secret_text", "value": "SECRET-LEAK-" + name},
		},
		"d1_databases":  map[string]any{"DB": map[string]any{"id": "BINDING-LEAK"}},
		"kv_namespaces": map[string]any{"KV": map[string]any{"namespace_id": "BINDING-LEAK"}},
	}
	dep := map[string]any{
		"id": "dep1", "url": "https://dep1." + name + ".pages.dev",
		"env_vars":           map[string]any{"API_BASE": map[string]any{"type": "plain_text", "value": "DEPLOY-LEAK"}},
		"build_config":       map[string]any{"build_command": "BUILD-LEAK"},
		"deployment_trigger": map[string]any{"metadata": map[string]any{"commit_message": "COMMIT-LEAK"}},
	}
	return map[string]any{
		"id": "7b162ea7-7367-4d67-bcde-1160995d5", "name": name, "subdomain": name + ".pages.dev",
		"domains": []any{name + ".pages.dev", "www.example.com"}, "production_branch": "main", "created_on": "2026-01-02T03:04:05Z",
		"build_config":       map[string]any{"build_command": "BUILD-LEAK", "web_analytics_token": "ANALYTICS-LEAK"},
		"source":             map[string]any{"type": "github", "config": map[string]any{"owner": "SOURCE-LEAK", "repo_name": "site"}},
		"deployment_configs": map[string]any{"production": cfg, "preview": cfg},
		"latest_deployment":  dep, "canonical_deployment": dep,
		"added_later": "LATER-LEAK",
	}
}

// cf.read (approved without a tap) lists the Pages projects by name only: Cloudflare's list
// answers whole projects, with what cf.read.private gates on the single project (plain-text
// environment variables, bindings, build configuration, source, deployments). A project's
// deployments and build logs are cf.read.private's as well.
func TestReadPagesProjectList(t *testing.T) {
	h := newHarness(t)
	h.grant("R", api.CFScopeRead, nil)
	h.grant("P", api.CFScopeReadPrivate, nil)
	h.grant("A", api.CFScopeAdmin, nil)
	pp := "/accounts/" + acct + "/pages/projects"
	h.cf.result("GET "+pp, []any{pagesProjectFull("blog"), pagesProjectFull("docs")})

	r := h.call("GET", pp+"?per_page=10", nil, g("R"))
	expect(t, r, 200, "")
	b := r.Body.String()
	if strings.Contains(b, "LEAK") {
		t.Fatalf("cf.read list: %s", b)
	}
	for _, want := range []string{`"name":"blog"`, `"name":"docs"`, `"subdomain":"blog.pages.dev"`, `"www.example.com"`, `"production_branch":"main"`, `"created_on":"2026-01-02T03:04:05Z"`, `"success":true`} {
		if !strings.Contains(b, want) {
			t.Fatalf("cf.read list lacks %s: %s", want, b)
		}
	}
	for _, gone := range []string{"deployment_configs", "env_vars", "build_config", "source", "latest_deployment", "canonical_deployment", "added_later"} {
		if strings.Contains(b, gone) {
			t.Fatalf("cf.read list has %s: %s", gone, b)
		}
	}
	if wn := r.Header().Values(api.CFWarningHeader); len(wn) != 1 || !strings.HasPrefix(wn[0], "redacted ") {
		t.Fatalf("warning %v", wn)
	}
	// Not under cf.read.private (the single project is); cf.admin, an owner tap, sees the list
	// whole, with the secret values redacted as everywhere.
	expect(t, h.call("GET", pp, nil, g("P")), 403, api.CFErrNoGrant)
	r = h.call("GET", pp, nil, g("A"))
	expect(t, r, 200, "")
	if b := r.Body.String(); !strings.Contains(b, "PLAIN-LEAK-blog") || strings.Contains(b, "SECRET-LEAK") {
		t.Fatalf("cf.admin list: %s", b)
	}
	// Not JSON: refused rather than passed on unchecked.
	h.cf.on("GET "+pp, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = rw.Write([]byte(`{"result":[{"name":"blog","deployment_configs":"PLAIN-LEAK"}]}`))
	})
	r = h.call("GET", pp, nil, g("R"))
	expect(t, r, 502, api.CFErrUpstream)
	if strings.Contains(r.Body.String(), "LEAK") {
		t.Fatalf("not JSON: %s", r.Body)
	}

	// Deployments and build logs: never cf.read, and nothing is forwarded for it.
	dep := pp + "/blog/deployments"
	h.cf.result("GET "+dep, []any{pagesProjectFull("blog")["latest_deployment"]})
	h.cf.result("GET "+dep+"/dep1", pagesProjectFull("blog")["latest_deployment"])
	h.cf.result("GET "+dep+"/dep1/history/logs", map[string]any{"total": 1, "data": []any{map[string]any{"ts": "2026-01-02T03:04:05Z", "line": "LOG-LEAK"}}})
	n := len(h.cf.requests())
	for _, p := range []string{dep, dep + "/dep1", dep + "/dep1/history/logs"} {
		expect(t, h.call("GET", p, nil, g("R")), 403, api.CFErrNoGrant)
	}
	if len(h.cf.requests()) != n {
		t.Fatal("a refused read was forwarded")
	}
	for p, want := range map[string]string{dep: "DEPLOY-LEAK", dep + "/dep1": "COMMIT-LEAK", dep + "/dep1/history/logs": "LOG-LEAK"} {
		r := h.call("GET", p, nil, g("P"))
		expect(t, r, 200, "")
		if !strings.Contains(r.Body.String(), want) {
			t.Fatalf("cf.read.private %s: %s", p, r.Body)
		}
	}
	// The single project stays cf.read.private's, as before.
	h.cf.result("GET "+pp+"/blog", pagesProjectFull("blog"))
	expect(t, h.call("GET", pp+"/blog", nil, g("R")), 403, api.CFErrNoGrant)
	r = h.call("GET", pp+"/blog", nil, g("P"))
	expect(t, r, 200, "")
	if b := r.Body.String(); !strings.Contains(b, "PLAIN-LEAK-blog") || strings.Contains(b, "SECRET-LEAK") {
		t.Fatalf("cf.read.private project: %s", b)
	}
}

// The list reduction on its own: only the listed keys of each project, spelled exactly so and
// with plain values; an entry that is no object, a result of another type and keys outside
// Cloudflare's envelope are not passed on; an error answer stays as it is.
func TestRedactPagesProjectsShapes(t *testing.T) {
	names := []string{cfscope.RedactPagesProjects}
	for _, tc := range []struct{ in, want string }{
		{`{"success":true,"result":[{"name":"a","id":"1","Name":"LEAK","domains":["a.pages.dev"],"deployment_configs":{"x":"LEAK"}}],"result_info":{"page":1}}`,
			`{"result":[{"domains":["a.pages.dev"],"id":"1","name":"a"}],"result_info":{"page":1},"success":true}`},
		// A listed key whose value is not plain is dropped; so is a nested list.
		{`{"result":[{"name":{"x":"LEAK"},"domains":[{"x":"LEAK"}],"subdomain":"a.pages.dev","created_on":null}]}`,
			`{"result":[{"created_on":null,"subdomain":"a.pages.dev"}]}`},
		// Entries that are no objects, a result of another type, another top-level key.
		{`{"result":["LEAK",7,null,[{"name":"LEAK"}],{"name":"a"}]}`, `{"result":["[redacted by aqmas]","[redacted by aqmas]",null,"[redacted by aqmas]",{"name":"a"}]}`},
		{`{"result":"LEAK"}`, `{"result":"[redacted by aqmas]"}`},
		{`{"Result":[{"name":"a","source":"LEAK"}],"extra":[{"env_vars":"LEAK"}]}`, `{"Result":[{"name":"a"}]}`},
		{`{"result":{"name":"a","build_config":{"x":"LEAK"}}}`, `{"result":{"name":"a"}}`},
		// An error answer.
		{`{"success":false,"errors":[{"code":7003,"message":"no route"}],"messages":[],"result":null}`,
			`{"errors":[{"code":7003,"message":"no route"}],"messages":[],"result":null,"success":false}`},
	} {
		out, _, err := redactJSON([]byte(tc.in), names)
		if err != nil || string(out) != tc.want {
			t.Errorf("%s:\n got %s (%v)\nwant %s", tc.in, out, err, tc.want)
		}
	}
}

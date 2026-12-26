package server

import (
	"net/http/httptest"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
)

// Revoking a GitHub grant that a "don't ask again" rule approved ends that rule and the other
// grants it approved; the grant whose approval made the rule stays until it is revoked itself.
func TestGitHubGrantRevokeEndsTheRuleThatApprovedIt(t *testing.T) {
	v := newVault(t)
	srv := httptest.NewServer(&ghUpstream{})
	defer srv.Close()
	v.s.gh.base = srv.URL
	const id = "dddddddddddddddddddddddddddddddd"
	path := "client-a/paas/gh"
	v.ghCreate(id, "gh", ghMainToken, "")
	g, err := v.s.store.Q().GitHubItem(t.Context(), id)
	requireNoError(t, err)
	nb := g.Bounds
	nb.StandingCap = 3600
	mustStatus(t, "bounds with a limit", v.ghDecide("github-bounds", id, map[string]any{"bounds": nb}), 200)
	status := func(id string) api.GHRequest {
		t.Helper()
		var got api.GHRequest
		mustStatus(t, "status", v.host(v.agent, "GET", "/v2/github/requests/"+id, nil, &got), 200)
		return got
	}
	ask := func() api.GHRequest {
		t.Helper()
		r, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 300)
		mustStatus(t, "request", st, 200)
		return r
	}
	req := ask()
	mustStatus(t, "approve with a rule", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 300, "standing_seconds": 3600}), 200)
	first, second := ask(), ask()
	if status(first.ID).Status != "approved" || status(second.ID).Status != "approved" {
		t.Fatal("not approved by the rule")
	}

	mustStatus(t, "revoke a grant the rule approved", v.ghDecide("github-revoke", first.ID, nil), 200)
	if !v.audited("vault_github_revoke", path+" host=workload rule_ended="+req.ID) {
		t.Fatal("the end of the rule is not in the audit row")
	}
	if got := status(second.ID); got.Status != "revoked" {
		t.Fatalf("another grant of the ended rule is %s", got.Status)
	}
	if got := status(req.ID); got.Status != "approved" {
		t.Fatalf("the grant the owner approved with a tap is %s", got.Status)
	}
	if got := status(ask().ID); got.Status != "pending" {
		t.Fatalf("approved without a tap after the revoke: %+v", got)
	}
}

// The same for Forgejo.
func TestForgejoGrantRevokeEndsTheRuleThatApprovedIt(t *testing.T) {
	v := newVault(t)
	_, base := newForgejo(t, v)
	const id = "ffffffffffffffffffffffffffffffff"
	path := "client-a/paas/fj"
	bounds := fjaccess.DefaultBounds()
	bounds.StandingCap = 3600
	v.fjCreate(id, "fj", base, bounds)
	b := v.fjBinding(v.agent, path)
	status := func(id string) api.FJRequest {
		t.Helper()
		var got api.FJRequest
		mustStatus(t, "status", v.host(v.agent, "GET", "/v2/forgejo/requests/"+id, nil, &got), 200)
		return got
	}
	ask := func() api.FJRequest {
		t.Helper()
		var out api.FJRequest
		mustStatus(t, "request", v.host(v.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: b, Reason: "test forgejo", Repositories: []string{"aquarat/web"}, Level: "read", TTLSeconds: 300}, &out), 200)
		return out
	}
	req := ask()
	mustStatus(t, "approve with a rule", v.fjDecide("forgejo-approve", req.ID, map[string]any{"repositories": []string{"aquarat/web"}, "level": "read", "ttl_seconds": 300, "standing_seconds": 3600}, ""), 200)
	first, second := ask(), ask()
	if status(first.ID).Status != "approved" || status(second.ID).Status != "approved" {
		t.Fatal("not approved by the rule")
	}

	mustStatus(t, "revoke a grant the rule approved", v.fjDecide("forgejo-revoke", first.ID, nil, ""), 200)
	if !v.audited("vault_forgejo_revoke", path+" host=workload rule_ended="+req.ID) {
		t.Fatal("the end of the rule is not in the audit row")
	}
	if got := status(second.ID); got.Status != "revoked" {
		t.Fatalf("another grant of the ended rule is %s", got.Status)
	}
	if got := status(req.ID); got.Status != "approved" {
		t.Fatalf("the grant the owner approved with a tap is %s", got.Status)
	}
	if got := status(ask().ID); got.Status != "pending" {
		t.Fatalf("approved without a tap after the revoke: %+v", got)
	}
}

// The same for Linear.
func TestLinearGrantRevokeEndsTheRuleThatApprovedIt(t *testing.T) {
	v := newVault(t)
	newLinear(t, v)
	const id = "abababababababababababababababab"
	path := "client-a/paas/linear"
	bounds := linaccess.DefaultBounds()
	bounds.StandingCap = 3600
	v.linCreate(id, "linear", bounds)
	b := v.linBinding(v.agent, path)
	status := func(id string) api.LinRequest {
		t.Helper()
		var got api.LinRequest
		mustStatus(t, "status", v.host(v.agent, "GET", "/v2/linear/requests/"+id, nil, &got), 200)
		return got
	}
	ask := func() api.LinRequest {
		t.Helper()
		var out api.LinRequest
		mustStatus(t, "request", v.host(v.agent, "POST", "/v2/linear/requests", api.LinRequestIn{Binding: b, Reason: "triage the open bugs", Level: "read", TTLSeconds: 300}, &out), 200)
		return out
	}
	req := ask()
	mustStatus(t, "approve with a rule", v.linDecide("linear-approve", req.ID, map[string]any{"level": "read", "caps": []string{}, "ttl_seconds": 300, "standing_seconds": 3600}, ""), 200)
	first, second := ask(), ask()
	if status(first.ID).Status != "approved" || status(second.ID).Status != "approved" {
		t.Fatal("not approved by the rule")
	}

	mustStatus(t, "revoke a grant the rule approved", v.linDecide("linear-revoke", first.ID, nil, ""), 200)
	if !v.audited("vault_linear_revoke", path+" host=workload rule_ended="+req.ID) {
		t.Fatal("the end of the rule is not in the audit row")
	}
	if got := status(second.ID); got.Status != "revoked" {
		t.Fatalf("another grant of the ended rule is %s", got.Status)
	}
	if got := status(req.ID); got.Status != "approved" {
		t.Fatalf("the grant the owner approved with a tap is %s", got.Status)
	}
	if got := status(ask().ID); got.Status != "pending" {
		t.Fatalf("approved without a tap after the revoke: %+v", got)
	}
}

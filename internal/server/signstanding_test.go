package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// signApproveStanding reviews a signing approval with "don't ask again": the canonical carries
// the rule's length and its hourly cap on signatures.
func (v *vaultEnv) signApproveStanding(f signerFixture, req signer.Request, ttl, max, standing, perHour int) (vaultReviewResp, int) {
	v.t.Helper()
	var r vaultReviewResp
	st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "sign-approve", "id": req.ID, "ttl_seconds": ttl, "max_signatures": max, "standing_seconds": standing}, &r)
	if st == 200 {
		v.expect(r, "sign-approve", req.ID, with(v.target, "set_id", f.id, "set_slug", strings.TrimPrefix(f.path, "client-a/paas/"), "set_title", "Release key", "kind", "signer", "revision", 0,
			"request_id", req.ID, "host", req.Host, "enrollment", req.Enrollment, "address", "127.0.0.1", "scheme", f.scheme.ID, "fingerprint", signer.Fingerprint(f.pub), "items", publicItems(req.Items),
			"requested_ttl_seconds", req.TTL, "requested_max_signatures", req.Max, "ttl_seconds", ttl, "max_signatures", max,
			"admission_generation", req.Generation, "policy_revision", req.PolicyRevision, "service_revision", req.ServiceRevision, "soft_cap_seconds", req.Soft, "beyond_soft_cap", ttl > req.Soft,
			"standing_seconds", standing, "standing_signatures_per_hour", perHour))
	}
	return r, st
}

func (v *vaultEnv) keyCap(id string, seconds int) int {
	v.t.Helper()
	var r vaultReviewResp
	st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "standing-cap", "id": id, "standing_cap_seconds": seconds}, &r)
	if st != 200 {
		return st
	}
	return v.tap(r, nil)
}

// "Don't ask again" for signing (the owner's answer on issue #23, 2026-12-17: "please offer the
// oracle option"). Off until the owner sets the signing key's limit; chosen on the card, up to
// it and the configured ceiling. Under a rule the same host from the same address gets its
// single-use requests signed without a tap, whatever they contain, up to the rule's hourly cap
// on signatures (over it the request is a card); a time-boxed request still asks. A restart
// or Close all pauses the rule until a tap on the key re-arms it; Revoke on Approvals ends it,
// and so does a change of the key's limit or of the organisation's policy.
func TestSigningDontAskAgain(t *testing.T) {
	v := newVault(t)
	f := v.createSigner("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "release-key", "ed25519", "")
	item := func(n int) signer.Item {
		return signItemFor(f.scheme, fmt.Sprintf("a%d.bin", n), []byte(fmt.Sprintf("artifact %d", n)))
	}
	items := func(from, n int) []signer.Item {
		out := make([]signer.Item, n)
		for i := range out {
			out[i] = item(from + i)
		}
		return out
	}
	status := func(id string) signer.Request {
		t.Helper()
		var got signer.Request
		mustStatus(t, "status", v.host(v.agent, "GET", "/v2/sign/requests/"+id, nil, &got), 200)
		return got
	}
	req, st := v.askSign(v.agent, f, 0, 0, item(0))
	mustStatus(t, "request", st, 200)

	// Off by default.
	if _, st := v.signApproveStanding(f, req, 0, 1, 3600, 30); st != 400 {
		t.Fatalf("a rule while the key's limit is off: %d", st)
	}
	for _, bad := range []int{-60, 90, 86460} {
		if st := v.keyCap(f.id, bad); st != 400 {
			t.Fatalf("limit %d: %d", bad, st)
		}
	}
	mustStatus(t, "limit 6 h", v.keyCap(f.id, 21600), 200)
	if !v.audited("vault_standing_cap", f.path+" standing_cap=21600 was=0") {
		t.Fatal("limit change not audited")
	}
	if _, st := v.signApproveStanding(f, req, 0, 1, 25200, 30); st != 400 {
		t.Fatalf("beyond the key's limit: %d", st)
	}
	r, st := v.signApproveStanding(f, req, 0, 1, 21600, 30)
	mustStatus(t, "challenge with a rule", st, 200)
	if r.Open == nil || !strings.Contains(r.Open.Descriptor, "key don't-ask-again rule") {
		t.Fatalf("the tap does not say it keeps the key open for the rule: %+v", r.Open)
	}
	mustStatus(t, "approve with a rule", v.tap(r, nil), 200)
	if !v.audited("sign_standing_create", f.path+" host=workload address=127.0.0.1 max_ttl=600 max=16 per_hour=30 seconds=21600") {
		t.Fatal("rule not audited")
	}
	rules := v.sshRules()
	if len(rules) != 1 || rules[0].Kind != store.KeyRuleSign || rules[0].PerHour != 30 || rules[0].ID != req.ID {
		t.Fatalf("rules: %+v", rules)
	}

	// The next single-use request: answered pending, signed without a tap, whatever it holds.
	next, st := v.askSign(v.agent, f, 0, 0, items(1, 2)...)
	mustStatus(t, "matching request", st, 200)
	if next.Status != "pending" || next.Grant != "" {
		t.Fatalf("the POST answer changed shape: %+v", next)
	}
	got := status(next.ID)
	if got.Status != "approved" || got.Rule != req.ID || got.Max != 2 || got.TTL != 0 {
		t.Fatalf("not approved by the rule: %+v", got)
	}
	if _, st := v.sign(v.agent, got.Grant, items(1, 2)...); st != 200 {
		t.Fatalf("signing under a rule's grant: %d", st)
	}
	if !v.audited("sign_auto_approve", "rule="+req.ID+" host=workload") || !v.audited("sign_auto_approve", "signatures_in_hour=2/30") {
		t.Fatal("automatic approval not audited")
	}
	// A time-boxed request, another host, a closed bucket: the owner decides.
	timed, st := v.askSign(v.agent, f, 600, 5, item(9))
	mustStatus(t, "time-boxed request", st, 200)
	if status(timed.ID).Status != "pending" {
		t.Fatal("a rule approved a time-boxed request")
	}
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/sign/requests/"+timed.ID+"/cancel", nil, nil), 200)
	other, st := v.askSign(v.other, f, 0, 0, item(10))
	mustStatus(t, "another host", st, 200)
	var o signer.Request
	mustStatus(t, "other status", v.host(v.other, "GET", "/v2/sign/requests/"+other.ID, nil, &o), 200)
	if o.Status != "pending" {
		t.Fatal("another host used the rule")
	}

	// The hourly cap on signatures: 2 so far; 16 more is 18, another 16 would be 34 > 30.
	big, st := v.askSign(v.agent, f, 0, 0, items(20, 16)...)
	mustStatus(t, "16 artifacts", st, 200)
	if status(big.ID).Status != "approved" {
		t.Fatal("a request within the hourly cap was not approved")
	}
	over, st := v.askSign(v.agent, f, 0, 0, items(40, 16)...)
	mustStatus(t, "over the cap", st, 200)
	if status(over.ID).Status != "pending" {
		t.Fatal("a request beyond the rule's hourly cap was approved without a tap")
	}
	if !v.audited("sign_rule_over_cap", "signatures_in_hour=18 asked=16 per_hour=30") {
		t.Fatal("the cap was not audited")
	}
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/sign/requests/"+over.ID+"/cancel", nil, nil), 200)
	v.clock.Advance(time.Hour) // a new hour: for the cap, and for the host's request budget

	// A restart pauses the rule: the next request is a card, and its tap re-arms the rule.
	v.restart(v.logs)
	v.agent = v.agentClient(v.agentCert())
	if n := len(v.sshRules()); n != 1 {
		t.Fatalf("%d rules after the restart", n)
	}
	paused, st := v.askSign(v.agent, f, 0, 0, item(60))
	mustStatus(t, "request after restart", st, 200)
	if status(paused.ID).Status != "pending" {
		t.Fatal("a rule signed after a restart without a tap")
	}
	r, st = v.signChallenge(f, paused, "sign-approve", 0, 1)
	mustStatus(t, "re-arming challenge", st, 200)
	if r.Open == nil || !strings.Contains(r.Open.Descriptor, "re-arms key don't-ask-again rule") {
		t.Fatalf("the tap does not say it re-arms the rule: %+v", r.Open)
	}
	mustStatus(t, "re-arming tap", v.tap(r, nil), 200)
	again, st := v.askSign(v.agent, f, 0, 0, item(61))
	mustStatus(t, "after re-arming", st, 200)
	if status(again.ID).Status != "approved" {
		t.Fatal("the tap that reopened the key did not re-arm the rule")
	}
	// Close all pauses it too.
	v.lock()
	closed, st := v.askSign(v.agent, f, 0, 0, item(62))
	mustStatus(t, "request after Close all", st, 200)
	if status(closed.ID).Status != "pending" {
		t.Fatal("a rule signed after Close all")
	}
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/sign/requests/"+closed.ID+"/cancel", nil, nil), 200)

	// Revoke with a tap: the rule ends, with the grants it approved.
	var rr vaultReviewResp
	mustStatus(t, "revoke challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "ssh-standing-revoke", "id": req.ID}, &rr), 200)
	rule := v.sshRules()[0]
	v.expect(rr, "ssh-standing-revoke", req.ID, with(v.target, "set_id", f.id, "set_slug", "release-key", "set_title", "Release key", "kind", "signer", "revision", 0,
		"rule_id", req.ID, "host", "workload", "enrollment", req.Enrollment, "address", "127.0.0.1", "max_ttl_seconds", 600, "max_signatures", 16, "expires_at", rule.Expires, "signatures_per_hour", 30))
	mustStatus(t, "revoke", v.tap(rr, nil), 200)
	if len(v.sshRules()) != 0 {
		t.Fatal("the rule is still listed")
	}
	if got := status(again.ID); got.Status != "revoked" {
		t.Fatalf("a grant the rule approved outlived it: %s", got.Status)
	}

	// The hourly cap is a setting, signed into each new rule; a change of the organisation's
	// policy ends the rule.
	v.s.cfg.TTL.SigningRulePerHour = 3
	req2, st := v.askSign(v.agent, f, 0, 0, item(70))
	mustStatus(t, "request", st, 200)
	r, st = v.signApproveStanding(f, req2, 0, 1, 3600, 3)
	mustStatus(t, "challenge", st, 200)
	mustStatus(t, "approve", v.tap(r, nil), 200)
	small, _ := v.askSign(v.agent, f, 0, 0, items(80, 3)...)
	if status(small.ID).Status != "approved" {
		t.Fatal("3 signatures under a cap of 3")
	}
	if x, _ := v.askSign(v.agent, f, 0, 0, item(90)); status(x.ID).Status != "pending" {
		t.Fatal("a fourth signature in the hour under a cap of 3")
	}
	mustStatus(t, "policy change", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	if len(v.sshRules()) != 0 {
		t.Fatal("a policy change left the signing rule")
	}
}

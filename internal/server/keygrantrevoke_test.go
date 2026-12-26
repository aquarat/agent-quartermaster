package server

import (
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// keyOpen reports whether a key's bucket is open.
func (v *vaultEnv) keyOpen(set string) bool {
	v.t.Helper()
	row, err := v.s.store.Q().BucketByRef(v.t.Context(), "signer", set)
	requireNoError(v.t, err)
	return v.s.seal.pool.isOpen(bucketSealID(row))
}

// Revoking a login grant (Vault → the key → Revoke) ends the "don't ask again" rule made with
// its approval, and the grants that rule approved: the same host's next request is a card again
// and nothing keeps the key open.
func TestKeyGrantRevokeEndsItsRule(t *testing.T) {
	v := newVault(t)
	f := v.createSSHKey(sshID, "deploy-key", signer.SSHEd25519, true, "")
	mustStatus(t, "limit 6 h", v.sshCap(f, 21600), 200)
	req, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request", st, 200)
	r, st := v.sshApproveStanding(f, req, 300, 3, 3600)
	mustStatus(t, "challenge with a rule", st, 200)
	mustStatus(t, "approve with a rule", v.tap(r, nil), 200)
	issued, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request under the rule", st, 200)
	under := v.sshStatus(issued.ID)
	if under.Status != "approved" || under.Rule != req.ID {
		t.Fatalf("not approved by the rule: %+v", under)
	}

	r, st = v.sshDecision(f, v.sshStatus(req.ID), "sign-revoke", 0, 0)
	mustStatus(t, "revoke challenge", st, 200)
	mustStatus(t, "revoke", v.tap(r, nil), 200)
	if got := v.sshStatus(req.ID); got.Status != "revoked" {
		t.Fatalf("grant not revoked: %+v", got)
	}
	if rules := v.sshRules(); len(rules) != 0 {
		t.Fatalf("the rule made with a revoked grant survived: %+v", rules)
	}
	if !v.audited("vault_sign_revoke", f.path+" host=workload use=ssh-agent rules_ended="+req.ID) {
		t.Fatal("the end of the rule is not in the audit row")
	}
	if got := v.sshStatus(issued.ID); got.Status != "revoked" {
		t.Fatalf("a grant the rule approved outlived it: %s", got.Status)
	}
	if _, st := v.sign(v.agent, under.Grant, f.login("git", 1)); st == 200 {
		t.Fatal("a login under a grant of the ended rule")
	}
	if v.keyOpen(f.id) {
		t.Fatal("the key's bucket is still held open")
	}
	next, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "ask again", st, 200)
	if got := v.sshStatus(next.ID); got.Status != "pending" || got.Rule != "" {
		t.Fatalf("approved without a tap after the revoke: %+v", got)
	}
}

// Revoking a login grant that a "don't ask again" rule approved ends that rule too; the grant
// whose approval made the rule is the owner's own tap and stays until it is revoked itself.
func TestKeyGrantRevokeEndsTheRuleThatApprovedIt(t *testing.T) {
	v := newVault(t)
	f := v.createSSHKey(sshID, "deploy-key", signer.SSHEd25519, true, "")
	mustStatus(t, "limit 6 h", v.sshCap(f, 21600), 200)
	req, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request", st, 200)
	r, st := v.sshApproveStanding(f, req, 300, 3, 3600)
	mustStatus(t, "challenge with a rule", st, 200)
	mustStatus(t, "approve with a rule", v.tap(r, nil), 200)
	first, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "first request under the rule", st, 200)
	second, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "second request under the rule", st, 200)
	issued := v.sshStatus(first.ID)
	if issued.Status != "approved" || issued.Rule != req.ID || v.sshStatus(second.ID).Status != "approved" {
		t.Fatalf("not approved by the rule: %+v", issued)
	}

	r, st = v.sshDecision(f, issued, "sign-revoke", 0, 0)
	mustStatus(t, "revoke challenge", st, 200)
	mustStatus(t, "revoke", v.tap(r, nil), 200)
	if rules := v.sshRules(); len(rules) != 0 {
		t.Fatalf("the rule that approved a revoked grant survived: %+v", rules)
	}
	if !v.audited("vault_sign_revoke", "rules_ended="+req.ID) {
		t.Fatal("the end of the rule is not in the audit row")
	}
	if got := v.sshStatus(second.ID); got.Status != "revoked" {
		t.Fatalf("another grant of the ended rule is %s", got.Status)
	}
	if got := v.sshStatus(req.ID); got.Status != "approved" {
		t.Fatalf("the grant the owner approved with a tap is %s", got.Status)
	}
	next, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "ask again", st, 200)
	if got := v.sshStatus(next.ID); got.Status != "pending" || got.Rule != "" {
		t.Fatalf("approved without a tap after the revoke: %+v", got)
	}
	// A grant with no rule behind it: only the grant ends.
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/sign/requests/"+next.ID+"/cancel", nil, nil), 200)
	r, st = v.sshDecision(f, v.sshStatus(req.ID), "sign-revoke", 0, 0)
	mustStatus(t, "plain revoke challenge", st, 200)
	mustStatus(t, "plain revoke", v.tap(r, nil), 200)
	var named int
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='vault_sign_revoke' AND instr(detail,'rules_ended=')>0`).Scan(&named))
	if named != 1 || v.keyOpen(f.id) {
		t.Fatalf("a revoke with no live rule named one (%d rows), or left the key open", named)
	}
}

// The same for signing keys: revoking a signing grant ends the signing rule made with its
// approval, and revoking a grant that rule approved ends the rule.
func TestSigningGrantRevokeEndsItsRule(t *testing.T) {
	v := newVault(t)
	f := v.createSigner("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "release-key", "ed25519", "")
	status := func(id string) signer.Request {
		t.Helper()
		var got signer.Request
		mustStatus(t, "status", v.host(v.agent, "GET", "/v2/sign/requests/"+id, nil, &got), 200)
		return got
	}
	mustStatus(t, "limit 6 h", v.keyCap(f.id, 21600), 200)

	// A time-boxed grant approved with a rule; the owner revokes the grant.
	timed, st := v.askSign(v.agent, f, 600, 5, signItemFor(f.scheme, "a.bin", []byte("a")))
	mustStatus(t, "time-boxed request", st, 200)
	r, st := v.signApproveStanding(f, timed, 600, 5, 3600, 30)
	mustStatus(t, "challenge with a rule", st, 200)
	mustStatus(t, "approve with a rule", v.tap(r, nil), 200)
	if len(v.sshRules()) != 1 {
		t.Fatal("no rule")
	}
	r, st = v.signChallenge(f, status(timed.ID), "sign-revoke", 0, 0)
	mustStatus(t, "revoke challenge", st, 200)
	mustStatus(t, "revoke", v.tap(r, nil), 200)
	if rules := v.sshRules(); len(rules) != 0 {
		t.Fatalf("the signing rule made with a revoked grant survived: %+v", rules)
	}
	if !v.audited("vault_sign_revoke", f.path+" host=workload rules_ended="+timed.ID) {
		t.Fatal("the end of the rule is not in the audit row")
	}
	next, st := v.askSign(v.agent, f, 0, 0, signItemFor(f.scheme, "b.bin", []byte("b")))
	mustStatus(t, "single-use request", st, 200)
	if got := status(next.ID); got.Status != "pending" {
		t.Fatalf("signed without a tap after the revoke: %+v", got)
	}

	// A rule made on that card; the owner revokes a grant the rule approved before it is used.
	r, st = v.signApproveStanding(f, next, 0, 1, 3600, 30)
	mustStatus(t, "second challenge with a rule", st, 200)
	mustStatus(t, "second approve with a rule", v.tap(r, nil), 200)
	item := signItemFor(f.scheme, "c.bin", []byte("c"))
	auto, st := v.askSign(v.agent, f, 0, 0, item)
	mustStatus(t, "request under the rule", st, 200)
	issued := status(auto.ID)
	if issued.Status != "approved" || issued.Rule != next.ID {
		t.Fatalf("not approved by the rule: %+v", issued)
	}
	r, st = v.signChallenge(f, issued, "sign-revoke", 0, 0)
	mustStatus(t, "revoke of the rule's grant: challenge", st, 200)
	mustStatus(t, "revoke of the rule's grant", v.tap(r, nil), 200)
	if rules := v.sshRules(); len(rules) != 0 {
		t.Fatalf("the signing rule that approved a revoked grant survived: %+v", rules)
	}
	if _, st := v.sign(v.agent, issued.Grant, item); st == 200 {
		t.Fatal("a revoked grant signed")
	}
	last, st := v.askSign(v.agent, f, 0, 0, signItemFor(f.scheme, "d.bin", []byte("d")))
	mustStatus(t, "ask again", st, 200)
	if got := status(last.ID); got.Status != "pending" {
		t.Fatalf("signed without a tap after the revoke: %+v", got)
	}
}

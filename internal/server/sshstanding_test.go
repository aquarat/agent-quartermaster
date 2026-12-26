package server

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// sshApproveStanding reviews an SSH login approval with "don't ask again"; the canonical
// carries standing_seconds only when there is one.
func (v *vaultEnv) sshApproveStanding(f sshFixture, req signer.Request, ttl, max, standing int) (vaultReviewResp, int) {
	v.t.Helper()
	var r vaultReviewResp
	st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "sign-approve", "id": req.ID, "ttl_seconds": ttl, "max_signatures": max, "standing_seconds": standing}, &r)
	if st == 200 {
		v.expect(r, "sign-approve", req.ID, with(f.target(v),
			"request_id", req.ID, "host", req.Host, "enrollment", req.Enrollment, "address", "127.0.0.1", "scheme", f.scheme, "fingerprint", f.fingerprint, "items", []any{}, "use", req.Use,
			"requested_ttl_seconds", req.TTL, "requested_max_signatures", req.Max, "ttl_seconds", ttl, "max_signatures", max,
			"admission_generation", req.Generation, "policy_revision", req.PolicyRevision, "service_revision", req.ServiceRevision, "soft_cap_seconds", req.Soft, "beyond_soft_cap", ttl > req.Soft,
			"standing_seconds", standing))
	}
	return r, st
}

func (v *vaultEnv) sshCap(f sshFixture, seconds int) int {
	v.t.Helper()
	var r vaultReviewResp
	st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "standing-cap", "id": f.id, "standing_cap_seconds": seconds}, &r)
	if st != 200 {
		return st
	}
	return v.tap(r, nil)
}

func (v *vaultEnv) sshRules() []store.SSHStanding {
	v.t.Helper()
	var s struct {
		Rules []store.SSHStanding `json:"ssh_standing"`
	}
	mustStatus(v.t, "state", v.web("GET", "/api/ui/seal/vault/state", nil, &s), 200)
	return s.Rules
}

func (v *vaultEnv) sshStatus(id string) signer.Request {
	v.t.Helper()
	var got signer.Request
	mustStatus(v.t, "status", v.host(v.agent, "GET", "/v2/sign/requests/"+id, nil, &got), 200)
	return got
}

// "Don't ask again" for SSH logins with a key that stays in aqmas (issue #23): off until the
// owner sets the key's limit (a tap), never longer than it or than 24 hours, never for a
// hand-out or a signing key. Under a rule the same host, address and binding get a grant no
// larger than the approved one without a tap, while the key's bucket is open; a closed bucket
// asks again and that tap re-arms the rule; a rule approves 20 grants an hour at most; the
// owner ends it with a tap (with the grants it approved), and a new limit ends it too.
func TestSSHKeyDontAskAgain(t *testing.T) {
	v := newVault(t)
	f := v.createSSHKey(sshID, "deploy-key", signer.SSHEd25519, true, "")
	req, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request", st, 200)

	// Off by default: no rule at any length.
	if _, st := v.sshApproveStanding(f, req, 300, 3, 3600); st != 400 {
		t.Fatalf("a rule while the limit is off: %d", st)
	}
	// The limit: whole minutes up to 24 hours, set with a tap.
	for _, bad := range []int{-60, 90, 86460} {
		if st := v.sshCap(f, bad); st != 400 {
			t.Fatalf("limit %d: %d", bad, st)
		}
	}
	mustStatus(t, "limit 6 h", v.sshCap(f, 21600), 200)
	if !v.audited("vault_standing_cap", f.path+" standing_cap=21600 was=0") {
		t.Fatal("limit change not audited")
	}
	for name, s := range map[string]int{"beyond the limit": 25200, "under a minute": 30, "not whole minutes": 3630} {
		if _, st := v.sshApproveStanding(f, req, 300, 3, s); st != 400 {
			t.Fatalf("%s: %d", name, st)
		}
	}
	r, st := v.sshApproveStanding(f, req, 300, 3, 3600)
	mustStatus(t, "challenge with a rule", st, 200)
	if r.Open == nil || !strings.Contains(r.Open.Descriptor, "key don't-ask-again rule") {
		t.Fatalf("the tap does not say it keeps the key open for the rule: %+v", r.Open)
	}
	mustStatus(t, "approve with a rule", v.tap(r, nil), 200)
	if !v.audited("ssh_standing_create", f.path+" host=workload address=127.0.0.1 max_ttl=300 max=3 per_hour=0 seconds=3600") {
		t.Fatal("rule not audited")
	}

	// The next request: answered pending, approved at once, capped at what was approved.
	next, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 900, 10)
	mustStatus(t, "matching request", st, 200)
	if next.Status != "pending" || next.Grant != "" {
		t.Fatalf("the POST answer changed shape: %+v", next)
	}
	got := v.sshStatus(next.ID)
	if got.Status != "approved" || got.Rule != req.ID || got.TTL != 300 || got.Max != 3 || got.Until != v.clock.Now().Add(300*time.Second).UnixMilli() {
		t.Fatalf("not approved by the rule, or larger than approved: %+v", got)
	}
	if _, st := v.sign(v.agent, got.Grant, f.login("git", 1)); st != 200 {
		t.Fatalf("login under a rule's grant: %d", st)
	}
	if !v.audited("ssh_auto_approve", f.path+" scheme=ssh-ed25519 use=ssh-agent rule="+req.ID+" host=workload ttl=300 max=3 address=127.0.0.1") {
		t.Fatal("automatic approval not audited")
	}
	if rules := v.sshRules(); len(rules) != 1 || rules[0].ID != req.ID || rules[0].Uses != 1 || rules[0].Host != "workload" || rules[0].Path != f.path {
		t.Fatalf("rules: %+v", rules)
	}
	// What does not match asks the owner: another host, a hand-out.
	other, st := v.askSSH(v.other, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "another host", st, 200)
	var o signer.Request
	mustStatus(t, "other status", v.host(v.other, "GET", "/v2/sign/requests/"+other.ID, nil, &o), 200)
	if o.Status != "pending" {
		t.Fatal("another host used the rule")
	}
	hand, st := v.askSSH(v.agent, f, signer.UseSSHHandout, 0, 0)
	mustStatus(t, "hand-out", st, 200)
	if v.sshStatus(hand.ID).Status != "pending" {
		t.Fatal("a rule approved a hand-out")
	}
	// Another address of the same host asks the owner too.
	db := v.s.store.DB()
	_, err := db.Exec(`UPDATE sign_standing SET peer='192.0.2.7' WHERE id=?`, req.ID)
	requireNoError(t, err)
	moved, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "another address", st, 200)
	if v.sshStatus(moved.ID).Status != "pending" {
		t.Fatal("a rule approved a request from another address")
	}
	_, err = db.Exec(`UPDATE sign_standing SET peer='127.0.0.1' WHERE id=?`, req.ID)
	requireNoError(t, err)
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/sign/requests/"+moved.ID+"/cancel", nil, nil), 200)
	// Deleting the key would end the rule: the deletion card and the answer count it.
	uses, err := v.s.store.Q().ItemUses(t.Context(), f.id, v.clock.Now())
	requireNoError(t, err)
	if !slices.ContainsFunc(uses, func(u api.ItemUse) bool { return u.What == "ssh-login" && u.Kind == "rule" && u.Host == "workload" }) {
		t.Fatalf("the rule is not among the key's uses: %+v", uses)
	}
	// Never a rule on a hand-out (break-glass), nor on a signing key whose own limit is off.
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "sign-approve", "id": hand.ID, "ttl_seconds": 0, "max_signatures": 1, "standing_seconds": 3600}, nil); st != 400 {
		t.Fatalf("a rule on a hand-out: %d", st)
	}
	sig := v.createSigner("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "release-key", "ed25519", "")
	sc, _ := signer.Lookup("ed25519")
	sreq, st := v.askSign(v.agent, sig, 600, 5, signItemFor(sc, "a.bin", []byte("a")))
	mustStatus(t, "signing request", st, 200)
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "sign-approve", "id": sreq.ID, "ttl_seconds": 600, "max_signatures": 5, "standing_seconds": 3600}, nil); st != 400 {
		t.Fatalf("a rule on a signing key with its limit off: %d", st)
	}
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "sign-deny", "id": other.ID, "standing_seconds": 3600}, nil); st != 400 {
		t.Fatalf("a rule on a denial: %d", st)
	}

	// A closed bucket: the rule stays, nothing is issued without a tap; that tap re-arms it.
	v.lock()
	closed, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request while closed", st, 200)
	if v.sshStatus(closed.ID).Status != "pending" || len(v.sshRules()) != 1 {
		t.Fatal("a rule issued while its bucket was closed, or was lost")
	}
	r, st = v.sshDecision(f, closed, "sign-approve", 300, 3)
	mustStatus(t, "re-arming challenge", st, 200)
	if r.Open == nil || !strings.Contains(r.Open.Descriptor, "re-arms key don't-ask-again rule") {
		t.Fatalf("the tap does not say it re-arms the rule: %+v", r.Open)
	}
	mustStatus(t, "re-arming tap", v.tap(r, nil), 200)
	again, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "after re-arming", st, 200)
	if v.sshStatus(again.ID).Status != "approved" {
		t.Fatal("the tap that reopened the bucket did not re-arm the rule")
	}

	// At most MaxSSHStandingPerHour grants an hour from one rule.
	for i := 2; i < MaxSSHStandingPerHour; i++ {
		x, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 60, 1)
		mustStatus(t, "within the hourly limit", st, 200)
		if v.sshStatus(x.ID).Status != "approved" {
			t.Fatalf("grant %d not approved", i+1)
		}
	}
	if _, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 60, 1); st != 429 {
		t.Fatalf("beyond the hourly limit: %d", st)
	}

	// Revoke with a tap: the rule and the grants it approved end; the next request asks.
	var rr vaultReviewResp
	mustStatus(t, "revoke challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "ssh-standing-revoke", "id": req.ID}, &rr), 200)
	rule := v.sshRules()[0]
	v.expect(rr, "ssh-standing-revoke", req.ID, with(f.target(v), "rule_id", req.ID, "host", "workload", "enrollment", req.Enrollment, "address", "127.0.0.1", "max_ttl_seconds", 300, "max_signatures", 3, "expires_at", rule.Expires))
	if rr.Open != nil {
		t.Fatal("revoking a rule opens a bucket")
	}
	mustStatus(t, "revoke", v.tap(rr, nil), 200)
	if _, st := v.sign(v.agent, got.Grant, f.login("git", 2)); st == 200 {
		t.Fatal("a grant the rule approved outlived the rule")
	}
	if len(v.sshRules()) != 0 {
		t.Fatal("the rule is still listed")
	}
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "ssh-standing-revoke", "id": req.ID}, nil); st != 409 {
		t.Fatalf("revoking twice: %d", st)
	}

	// A new limit ends the key's rules.
	v.clock.Advance(time.Hour) // a new hour for the host's request budget
	req2, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request", st, 200)
	r, st = v.sshApproveStanding(f, req2, 600, 5, 21600)
	mustStatus(t, "challenge", st, 200)
	mustStatus(t, "approve", v.tap(r, nil), 200)
	if len(v.sshRules()) != 1 {
		t.Fatal("no rule")
	}
	mustStatus(t, "limit off", v.sshCap(f, 0), 200)
	if len(v.sshRules()) != 0 {
		t.Fatal("turning the limit off left a rule")
	}
	if x, _ := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5); v.sshStatus(x.ID).Status != "pending" {
		t.Fatal("a rule approved after its key's limit was turned off")
	}

	// The store refuses a rule beyond the configured ceiling (24 hours by default), whoever asks.
	now := v.clock.Now()
	err = v.s.store.Q().NewSSHStanding(t.Context(), store.SSHStanding{ID: "x", HostID: 1, Binding: req.Binding, Peer: "127.0.0.1", MaxTTL: 60, MaxSignatures: 1, Created: now.UnixMilli(), Expires: now.Add(24*time.Hour + time.Second).UnixMilli()})
	if !errors.Is(err, store.ErrStandingCeiling) {
		t.Fatalf("a 24 h 1 s rule: %v", err)
	}
}

// A paused rule (a restart, Close all) comes back only by a tap that names it. Approving a
// hand-out of the same key opens the key's bucket without naming the rule, so the rule stays
// paused: the next login request is a card, and its tap re-arms the rule and says so.
func TestKeyHandoutLeavesPausedRulesPaused(t *testing.T) {
	v := newVault(t)
	f := v.createSSHKey(sshID, "deploy-key", signer.SSHEd25519, true, "")
	mustStatus(t, "limit 6 h", v.sshCap(f, 21600), 200)
	req, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "request", st, 200)
	r, st := v.sshApproveStanding(f, req, 300, 3, 3600)
	mustStatus(t, "challenge with a rule", st, 200)
	mustStatus(t, "approve with a rule", v.tap(r, nil), 200)

	v.lock() // Close all pauses the rule
	hand, st := v.askSSH(v.other, f, signer.UseSSHHandout, 0, 0)
	mustStatus(t, "hand-out request from another host", st, 200)
	r, st = v.sshDecision(f, hand, "sign-approve", 0, 1)
	mustStatus(t, "hand-out challenge", st, 200)
	if r.Open == nil || strings.Contains(r.Open.Descriptor, "re-arms") {
		t.Fatalf("the hand-out tap opens nothing, or says it re-arms a rule: %+v", r.Open)
	}
	mustStatus(t, "hand-out tap", v.tap(r, nil), 200)
	row, err := v.s.store.Q().BucketByRef(t.Context(), "signer", f.id)
	requireNoError(t, err)
	if !v.s.seal.pool.isOpen(bucketSealID(row)) {
		t.Fatal("the hand-out did not open the key's bucket")
	}

	next, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "login request while the key is open for the hand-out", st, 200)
	if got := v.sshStatus(next.ID); got.Status != "pending" || len(v.sshRules()) != 1 {
		t.Fatalf("a paused rule approved without a tap that names it, or was lost: %+v", got)
	}
	r, st = v.sshDecision(f, next, "sign-approve", 300, 3)
	mustStatus(t, "re-arming challenge", st, 200)
	if r.Open == nil || !strings.Contains(r.Open.Descriptor, "re-arms key don't-ask-again rule") {
		t.Fatalf("the tap does not say it re-arms the rule: %+v", r.Open)
	}
	mustStatus(t, "re-arming tap", v.tap(r, nil), 200)
	again, st := v.askSSH(v.agent, f, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "after re-arming", st, 200)
	if got := v.sshStatus(again.ID); got.Status != "approved" || got.Rule != req.ID {
		t.Fatalf("the tap that named the rule did not re-arm it: %+v", got)
	}
}

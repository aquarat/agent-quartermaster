package server

import (
	"context"
	"fmt"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// "Don't ask again" for SSH logins with a key that stays in aqmas (issue #23; docs/SSH-KEYS.md
// "Don't ask again"). The owner may add a rule to the approval of a login request, up to the
// key's own limit (off by default) and never beyond 24 hours. While it lives, the same host
// from the same address asking for the same key at the same binding gets a login grant no
// longer and no larger than the approved one, without a tap, as long as the key's bucket is
// open: after a restart the first such request is a card again, and its tap re-arms the rule.
// A hand-out (the private key leaves aqmas) and a signing key never carry a rule.

// MaxSSHStandingPerHour bounds the login grants one rule approves in an hour (each host's
// requests for keys are also bounded, signer.MaxRequestsPerHour).
const MaxSSHStandingPerHour = 20

func sshStandingHold(rule string, until time.Time) bucketHold {
	return bucketHold{Kind: "standing", Ref: "sshstanding:" + rule, Reason: "SSH key don't-ask-again rule", Many: "%d SSH key don't-ask-again rules", Until: untilOf(until)}
}

// sshStandingFor finds the live rule that approves r without a tap, with the key's bucket
// row; nil when none does (no rule, another address or binding, the key's limit off, or
// the bucket closed).
func (s *Server) sshStandingFor(ctx context.Context, q *store.Q, host int64, r signer.Request) (*store.SSHStanding, store.BucketRow, error) {
	if r.Use != signer.UseSSHAgent || !s.sealServing() {
		return nil, store.BucketRow{}, nil
	}
	rules, err := q.ActiveSSHStanding(ctx, host, r.Set, s.now())
	if err != nil || len(rules) == 0 {
		return nil, store.BucketRow{}, err
	}
	if limit, err := q.SSHStandingCap(ctx, r.Set); err != nil || limit == 0 {
		return nil, store.BucketRow{}, err
	}
	row, err := s.setRow(ctx, q, "signer", r.Set)
	if err != nil || !s.seal.pool.isOpen(bucketSealID(row)) {
		return nil, store.BucketRow{}, nil
	}
	for _, st := range rules {
		if st.HostID == host && st.Peer == r.Peer && signBindingEqual(st.Binding, r.Binding) {
			return &st, row, nil
		}
	}
	return nil, store.BucketRow{}, nil
}

// sshByRule approves a login request under a rule, if one applies: the grant is the request's,
// capped at what the owner approved. It reports whether it did.
func (s *Server) sshByRule(ctx context.Context, q *store.Q, h *store.Host, out *signer.Request, now time.Time) (bool, error) {
	st, row, err := s.sshStandingFor(ctx, q, h.ID, *out)
	if err != nil || st == nil {
		return false, err
	}
	// A rule replaces the owner's tap, not every limit.
	recent, err := q.SSHStandingRecent(ctx, st.ID, now.Add(secs(s.cfg.TTL.PendingExpirySeconds)-time.Hour))
	if err != nil {
		return false, err
	}
	if recent >= MaxSSHStandingPerHour {
		return false, &apiErr{429, "rate_limited", fmt.Sprintf("this don't-ask-again rule has approved %d login grants in the last hour, its limit: wait, or ask the owner", recent)}
	}
	out.TTL, out.Max = min(out.TTL, st.MaxTTL), min(out.Max, st.MaxSignatures)
	out.Grant, out.Until = ids.New(), now.Add(secs(out.TTL)).UnixMilli()
	if err = q.ApproveSignBy(ctx, h.ID, *out, st.ID); err != nil {
		return false, err
	}
	if err = q.Audit(ctx, now, "system", "ssh_auto_approve", "request:"+out.ID, fmt.Sprintf("%s scheme=%s use=%s rule=%s host=%s ttl=%d max=%d address=%s", out.Path, out.Scheme, out.Use, st.ID, h.Name, out.TTL, out.Max, out.Peer)); err != nil {
		return false, err
	}
	hold := signHold(out.ID, time.UnixMilli(out.Until))
	s.afterCommit(ctx, func() {
		s.seal.pool.hold(bucketSealID(row), hold)
		s.bcast.notify()
	})
	// The answer is "pending" as for every new request (every CLI expects that of a request it
	// just made); its first poll finds it approved, with its grant and rule.
	out.Grant, out.Until = "", 0
	return true, nil
}

// checkSSHStandingChoice checks the owner's "don't ask again" on a sign-approve: SSH logins
// only (never a hand-out, never a signing key), a timed grant, whole minutes from one minute
// to the key's limit, and never beyond the 24-hour ceiling.
func checkSSHStandingChoice(v signer.Request, t store.VaultTarget, c vaultChoice) error {
	if c.StandingSeconds == 0 {
		return nil
	}
	if v.Use != signer.UseSSHAgent || t.Kind != "ssh-key" {
		return errBad("never “don't ask again” for this request: only SSH logins with a key that stays in aqmas may have one")
	}
	if c.TTL <= 0 || c.StandingSeconds < 60 || c.StandingSeconds%60 != 0 || c.StandingSeconds > t.StandingCap || !standingWithinCeiling(c.StandingSeconds) {
		return errBad("“don't ask again” is off for this SSH key, or longer than its limit")
	}
	return nil
}

// sshStandingNeeds are the holds an approval with a rule adds: the new rule's, and the key's
// live rules re-armed (after a restart they wait for a tap like this one).
func (s *Server) sshStandingNeeds(ctx context.Context, q *store.Q, v signer.Request, c vaultChoice) ([]bucketHold, error) {
	var out []bucketHold
	now := s.now()
	if c.StandingSeconds > 0 {
		out = append(out, sshStandingHold(v.ID, now.Add(secs(c.StandingSeconds))))
	}
	if v.Use != signer.UseSSHAgent {
		return out, nil
	}
	rules, err := q.ActiveSSHStanding(ctx, 0, v.Set, now)
	if err != nil {
		return nil, err
	}
	for _, st := range rules {
		h := sshStandingHold(st.ID, time.UnixMilli(st.Expires))
		h.Reason, h.Many = "re-arms SSH key don't-ask-again rule "+ref(st.ID), "re-arms %d SSH key don't-ask-again rules"
		out = append(out, h)
	}
	return out, nil
}

// makeSSHStanding records the rule of an approval, under the request's ID.
func (s *Server) makeSSHStanding(ctx context.Context, q *store.Q, host int64, v signer.Request, ttl, max, seconds int, now time.Time) error {
	if seconds == 0 {
		return nil
	}
	st := store.SSHStanding{ID: v.ID, HostID: host, Binding: v.Binding, Peer: v.Peer, MaxTTL: ttl, MaxSignatures: max, Created: now.UnixMilli(), Expires: now.Add(secs(seconds)).UnixMilli()}
	if err := q.NewSSHStanding(ctx, st); err != nil {
		return err
	}
	return q.Audit(ctx, now, "owner", "ssh_standing_create", "standing:"+v.ID, fmt.Sprintf("%s host=%s address=%s max_ttl=%d max=%d seconds=%d", v.Path, v.Host, v.Peer, ttl, max, seconds))
}

// reviewSSHStandingRevoke is the signed text of ending a rule: the rule as it is.
func (s *Server) reviewSSHStandingRevoke(ctx context.Context, q *store.Q, owner func(string) error, c vaultChoice) (map[string]any, error) {
	if c.TTL != 0 || c.Max != 0 || c.StandingSeconds != 0 || c.StandingCap != nil {
		return nil, errBad("a revocation carries no choices")
	}
	st, err := q.SSHStandingRule(ctx, c.ID, s.now())
	if err != nil {
		return nil, errConflict("no live don't-ask-again rule")
	}
	if err = owner(st.Binding.Org); err != nil {
		return nil, err
	}
	t, err := q.VaultSet(ctx, st.Set)
	if err != nil || t.Kind != "ssh-key" {
		return nil, errConflict("the SSH key is no longer available")
	}
	m := targetFields(t)
	m["rule_id"], m["host"], m["enrollment"], m["address"] = st.ID, st.Host, st.Enrollment, st.Peer
	m["max_ttl_seconds"], m["max_signatures"], m["expires_at"] = st.MaxTTL, st.MaxSignatures, st.Expires
	return m, nil
}

// endSSHStanding ends rules (or every rule of a key) and the login grants they approved, and
// drops their holds.
func (s *Server) endSSHStanding(ctx context.Context, q *store.Q, now time.Time, set string, rules ...string) error {
	grants, err := q.EndSSHStanding(ctx, now, set, rules...)
	if err != nil {
		return err
	}
	refs := make([]string, 0, len(rules)+len(grants))
	for _, r := range rules {
		refs = append(refs, "sshstanding:"+r)
	}
	for _, g := range grants {
		refs = append(refs, "sign:"+g)
	}
	s.seal.pool.release(refs...)
	return nil
}

// sshStandingLiveHolds are the holds the live rules of a key's bucket need.
func (s *Server) sshStandingLiveHolds(ctx context.Context, q *store.Q, set string) ([]bucketHold, error) {
	rules, err := q.ActiveSSHStanding(ctx, 0, set, s.now())
	if err != nil {
		return nil, err
	}
	out := make([]bucketHold, 0, len(rules))
	for _, st := range rules {
		out = append(out, sshStandingHold(st.ID, time.UnixMilli(st.Expires)))
	}
	return out, nil
}

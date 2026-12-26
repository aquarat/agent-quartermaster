package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// "Don't ask again" for keys that stay in aqmas (issue #23; docs/SSH-KEYS.md and
// docs/SIGNING.md "Don't ask again"). The owner may add a rule to the approval of a request,
// up to the key's own limit (off by default) and the configured ceiling ([ttl]
// rule_max_hours):
//
//   - SSH logins with an SSH key: the same host from the same address asking for the same
//     key at the same binding gets a login grant no longer and no larger than the approved
//     one, MaxSSHStandingPerHour grants an hour at most;
//   - signing with a signing key (the "oracle" rule, owner's answer of 2026-12-17): the same
//     host from the same address gets its single-use requests signed, whatever they contain,
//     up to the rule's hourly cap on signatures ([ttl] signing_rule_per_hour when it was
//     made). A time-boxed request (--ttl) still asks.
//
// Both work only while the key's bucket is open with the rule's own hold on it: after a
// restart or Close all the first such request is a card again, and its tap re-arms the key's
// rules (it names them). A hand-out (the private key leaves aqmas) never carries a rule, and
// its tap re-arms none.

// MaxSSHStandingPerHour bounds the login grants one rule approves in an hour (each host's
// requests for keys are also bounded, signer.MaxRequestsPerHour).
const MaxSSHStandingPerHour = 20

func sshStandingHold(rule string, until time.Time) bucketHold {
	return bucketHold{Kind: "standing", Ref: "sshstanding:" + rule, Reason: "key don't-ask-again rule", Many: "%d key don't-ask-again rules", Until: untilOf(until)}
}

// ruleCovers reports whether a request is of the kind a key rule may approve: logins with an
// SSH key, or a single-use signing request.
func ruleCovers(r signer.Request) bool {
	return r.Use == signer.UseSSHAgent || r.Use == "" && r.TTL == 0
}

// sshStandingFor finds the live rule that approves r without a tap, with the key's bucket
// row; nil when none does (no rule, another address or binding, the key's limit off, the
// bucket closed, or the rule waiting for a tap that re-arms it).
func (s *Server) sshStandingFor(ctx context.Context, q *store.Q, host int64, r signer.Request) (*store.SSHStanding, store.BucketRow, error) {
	if !ruleCovers(r) || !s.sealServing() {
		return nil, store.BucketRow{}, nil
	}
	rules, err := q.ActiveSSHStanding(ctx, host, r.Set, s.now())
	if err != nil || len(rules) == 0 {
		return nil, store.BucketRow{}, err
	}
	if limit, err := q.KeyStandingCap(ctx, r.Set); err != nil || limit == 0 {
		return nil, store.BucketRow{}, err
	}
	row, err := s.setRow(ctx, q, "signer", r.Set)
	if err != nil || !s.seal.pool.isOpen(bucketSealID(row)) {
		return nil, store.BucketRow{}, nil
	}
	for _, st := range rules {
		// In force only while the rule's own hold is on the bucket: the tap that made it or a
		// tap that named it put it there. A bucket that something else opened (a hand-out of
		// the same key) leaves a paused rule paused.
		if st.HostID == host && st.Peer == r.Peer && signBindingEqual(st.Binding, r.Binding) && (st.Kind == store.KeyRuleSSHLogin) == (r.Use == signer.UseSSHAgent) && s.seal.pool.holding(bucketSealID(row), "sshstanding:"+st.ID) {
			return &st, row, nil
		}
	}
	return nil, store.BucketRow{}, nil
}

// sshByRule approves a request under a rule, if one applies: an SSH login grant is the
// request's, capped at what the owner approved; a signing request is signed exactly as asked,
// once. It reports whether it did. Over a signing rule's hourly cap the request is a card.
func (s *Server) sshByRule(ctx context.Context, q *store.Q, h *store.Host, out *signer.Request, now time.Time) (bool, error) {
	st, row, err := s.sshStandingFor(ctx, q, h.ID, *out)
	if err != nil || st == nil {
		return false, err
	}
	// A rule replaces the owner's tap, not every limit.
	grants, signatures, err := q.SSHStandingRecent(ctx, st.ID, now.Add(secs(s.cfg.TTL.PendingExpirySeconds)-time.Hour))
	if err != nil {
		return false, err
	}
	action, until := "ssh_auto_approve", now
	switch st.Kind {
	case store.KeyRuleSSHLogin:
		if grants >= MaxSSHStandingPerHour {
			return false, &apiErr{429, "rate_limited", fmt.Sprintf("this don't-ask-again rule has approved %d login grants in the last hour, its limit: wait, or ask the owner", grants)}
		}
		out.TTL, out.Max = min(out.TTL, st.MaxTTL), min(out.Max, st.MaxSignatures)
		until = now.Add(secs(out.TTL))
	default:
		if signatures+len(out.Items) > st.PerHour || len(out.Items) > st.MaxSignatures {
			// The owner decides this one: it goes on the Approvals page as usual.
			return false, q.Audit(ctx, now, "system", "sign_rule_over_cap", "standing:"+st.ID, fmt.Sprintf("%s host=%s signatures_in_hour=%d asked=%d per_hour=%d", out.Path, h.Name, signatures, len(out.Items), st.PerHour))
		}
		action, until = "sign_auto_approve", now.Add(signer.CollectSeconds*time.Second)
	}
	out.Grant, out.Until = ids.New(), until.UnixMilli()
	if err = q.ApproveSignBy(ctx, h.ID, *out, st.ID); err != nil {
		return false, err
	}
	detail := fmt.Sprintf("%s scheme=%s use=%s rule=%s host=%s ttl=%d max=%d address=%s", out.Path, out.Scheme, out.Use, st.ID, h.Name, out.TTL, out.Max, out.Peer)
	if st.Kind == store.KeyRuleSign {
		detail = fmt.Sprintf("%s scheme=%s rule=%s host=%s items=%s signatures_in_hour=%d/%d address=%s", out.Path, out.Scheme, st.ID, h.Name, itemDigests(out.Items), signatures+len(out.Items), st.PerHour, out.Peer)
	}
	if err = q.Audit(ctx, now, "system", action, "request:"+out.ID, detail); err != nil {
		return false, err
	}
	hold := signHold(out.ID, until)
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
// with an SSH key (a timed grant) or signing with a signing key, never a hand-out; whole
// minutes from one minute to the key's limit, and never beyond the configured ceiling.
func (s *Server) checkSSHStandingChoice(v signer.Request, t store.VaultTarget, c vaultChoice) error {
	if c.StandingSeconds == 0 {
		return nil
	}
	login := v.Use == signer.UseSSHAgent && t.Kind == "ssh-key"
	sign := v.Use == "" && t.Kind == "signer"
	if !login && !sign {
		return errBad("never “don't ask again” for this request: only SSH logins and signing with a key that stays in aqmas may have one")
	}
	if login && c.TTL <= 0 || c.StandingSeconds < 60 || c.StandingSeconds%60 != 0 || c.StandingSeconds > t.StandingCap || !s.standingWithinCeiling(c.StandingSeconds) {
		return errBad("“don't ask again” is off for this key, or longer than its limit")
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
	if v.Use == signer.UseSSHHandout { // a hand-out re-arms no rule (sshStandingFor)
		return out, nil
	}
	rules, err := q.ActiveSSHStanding(ctx, 0, v.Set, now)
	if err != nil {
		return nil, err
	}
	for _, st := range rules {
		h := sshStandingHold(st.ID, time.UnixMilli(st.Expires))
		h.Reason, h.Many = "re-arms key don't-ask-again rule "+ref(st.ID), "re-arms %d key don't-ask-again rules"
		out = append(out, h)
	}
	return out, nil
}

// makeSSHStanding records the rule of an approval, under the request's ID. A signing rule
// covers single-use requests of up to signer.MaxItems artifacts, each collected within
// signer.CollectSeconds, at most perHour signatures an hour.
func (s *Server) makeSSHStanding(ctx context.Context, q *store.Q, host int64, v signer.Request, ttl, max, seconds, perHour int, now time.Time) error {
	if seconds == 0 {
		return nil
	}
	st := store.SSHStanding{ID: v.ID, HostID: host, Binding: v.Binding, Peer: v.Peer, MaxTTL: ttl, MaxSignatures: max, Created: now.UnixMilli(), Expires: now.Add(secs(seconds)).UnixMilli()}
	action := "ssh_standing_create"
	if v.Use == "" {
		st.MaxTTL, st.MaxSignatures, st.PerHour, action = signer.CollectSeconds, signer.MaxItems, perHour, "sign_standing_create"
	}
	if err := q.NewSSHStanding(ctx, st); err != nil {
		return err
	}
	return q.Audit(ctx, now, "owner", action, "standing:"+v.ID, fmt.Sprintf("%s host=%s address=%s max_ttl=%d max=%d per_hour=%d seconds=%d", v.Path, v.Host, v.Peer, st.MaxTTL, st.MaxSignatures, st.PerHour, seconds))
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
	if err != nil || t.Kind != "ssh-key" && t.Kind != "signer" {
		return nil, errConflict("the key is no longer available")
	}
	m := targetFields(t)
	m["rule_id"], m["host"], m["enrollment"], m["address"] = st.ID, st.Host, st.Enrollment, st.Peer
	m["max_ttl_seconds"], m["max_signatures"], m["expires_at"] = st.MaxTTL, st.MaxSignatures, st.Expires
	if st.Kind == store.KeyRuleSign {
		m["signatures_per_hour"] = st.PerHour
	}
	return m, nil
}

// endSSHStanding ends rules (or every rule of a key) and the grants they approved, and drops
// their holds.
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

// endSSHStandingOf ends the rules behind a grant the owner revokes: the rule made by its
// approval (a rule has the ID of that request) and the rule that approved it, each with the
// grants it approved. It returns the rules that were live, for the audit row.
func (s *Server) endSSHStandingOf(ctx context.Context, q *store.Q, now time.Time, v signer.Request) ([]string, error) {
	var ids, live []string
	for _, id := range []string{v.ID, v.Rule} {
		if id == "" {
			continue
		}
		ids = append(ids, id)
		if _, err := q.SSHStandingRule(ctx, id, now); err == nil {
			live = append(live, id)
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return live, s.endSSHStanding(ctx, q, now, "", ids...)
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

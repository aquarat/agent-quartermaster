package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Time limits of policy automatic approvals (the owner's answer on issue #23, 2026-12-17;
// decision 261217-120000-01). A setting in a signed policy that approves matching requests
// without a tap:
//
//   - a Cloudflare scope marked automatic in an organisation's rules (cf.read, cf.cache.purge,
//     for one item's set);
//   - an exec template whose approval is auto;
//
// stays on for [ttl] auto_approval_hours (24 by default) after the owner's tap and then lapses:
// the requests it covered become cards again until the owner renews it with a passkey tap (or
// turns it on again in its policy). The limit lives in auto_approvals, outside the signed
// policy, so the policy and catalogue formats are unchanged. A workload launcher's automatic
// approval has its own signed duration (workload.go), bounded by the same setting. There is no
// automatic approval for SSH logins: an SSH target's rule cannot be marked automatic.
//
// At upgrade, settings that are already on get the full time from the broker's first start
// (armExistingAutoApprovals), not an immediate lapse.

// autoSetting is one setting that is on in its policy.
type autoSetting struct {
	Kind, Key, OrgID, What string
}

// autoNoticeLead is how long before its end the owner is told an automatic approval lapses
// (a quarter of the time when that is shorter).
const autoNoticeLead = time.Hour

// autoSettings lists every automatic approval setting that is on in its policy now.
func (s *Server) autoSettings(ctx context.Context, q *store.Q) ([]autoSetting, error) {
	var out []autoSetting
	cf, err := q.AutoCFOn(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range cf {
		path, err := q.SetPath(ctx, r[0])
		if err != nil {
			return nil, err
		}
		out = append(out, autoSetting{Kind: api.AutoKindCloudflare, Key: r[0] + "/" + r[1], OrgID: r[2], What: r[1] + " on " + path})
	}
	orgs, err := q.LiveOrgIDs(ctx)
	if err != nil {
		return nil, err
	}
	for _, org := range orgs {
		l, _, err := q.ExecTemplates(ctx, org)
		if err != nil {
			return nil, err
		}
		for _, t := range l {
			if t.Approval == execspec.ApprovalAuto {
				out = append(out, autoSetting{Kind: api.AutoKindExec, Key: org + "/" + t.ID, OrgID: org, What: "exec template " + t.Name})
			}
		}
	}
	return out, nil
}

// syncAutoApprovals makes the time limits follow the policies: a setting turned off forgets its
// limit (so turning it on again starts a new one), and a setting that is on without one gets
// one now, audited with by ("upgrade" at start-up, "policy" after the owner's tap that turned it
// on).
func (s *Server) syncAutoApprovals(ctx context.Context, q *store.Q, by string, now time.Time) error {
	on, err := s.autoSettings(ctx, q)
	if err != nil {
		return err
	}
	rows, err := q.AutoApprovals(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, r := range rows {
		have[r.Kind+"\x00"+r.Key] = true
	}
	want := map[string]bool{}
	for _, x := range on {
		want[x.Kind+"\x00"+x.Key] = true
		if !have[x.Kind+"\x00"+x.Key] {
			if err := s.armAuto(ctx, q, x, by, now); err != nil {
				return err
			}
		}
	}
	for _, r := range rows {
		if !want[r.Kind+"\x00"+r.Key] {
			if err := q.DropAuto(ctx, r.Kind, r.Key); err != nil {
				return err
			}
		}
	}
	return nil
}

// armAuto starts a setting's time limit now, audited.
func (s *Server) armAuto(ctx context.Context, q *store.Q, x autoSetting, by string, now time.Time) error {
	secs := s.cfg.TTL.AutoApprovalSeconds()
	if err := q.ArmAuto(ctx, x.Kind, x.Key, x.OrgID, by, secs, now); err != nil {
		return err
	}
	return q.Audit(ctx, now, "system", "auto_approval_armed", "auto_approval:"+api.AutoApprovalID(x.Kind, x.Key),
		fmt.Sprintf("%s by=%s until=%s", x.What, by, now.Add(time.Duration(secs)*time.Second).UTC().Format(time.RFC3339)))
}

// armExistingAutoApprovals runs at every start of a serving broker: the settings that are on
// and have no time limit yet (all of them at the upgrade to 0.24.0, or any turned on by a
// 0.23.0 broker after a rollback) get the full time from now. A failure is logged; autoLive
// then arms such a setting at its first use.
func (s *Server) armExistingAutoApprovals(ctx context.Context) {
	if !s.store.Q().Scoped() {
		return
	}
	err := s.store.Tx(ctx, func(q *store.Q) error { return s.syncAutoApprovals(ctx, q, "upgrade", s.now()) })
	if err != nil && !errors.Is(err, context.Canceled) {
		s.log.Error("automatic approvals: time limits could not be set", "error", err)
	}
}

// autoLive reports whether an automatic approval setting that is on in its policy may approve
// now. A setting without a time limit was turned on since the last start by a path that sets
// none itself (an activation, a configuration review): it gets one now.
func (s *Server) autoLive(ctx context.Context, q *store.Q, x autoSetting, now time.Time) (bool, error) {
	r, err := q.AutoApproval(ctx, x.Kind, x.Key)
	if errors.Is(err, store.ErrNotFound) {
		if full, err := s.autoFind(ctx, q, api.AutoApprovalID(x.Kind, x.Key)); err == nil {
			x = full // as the page names it
		}
		return true, s.armAuto(ctx, q, x, "turned-on", now)
	}
	if err != nil {
		return false, err
	}
	return r.Live(now), nil
}

// autoInForce is autoLive without arming anything, for what follows a setting rather than
// decides a request: the "auto" holds that keep a bucket open for automatic approvals, and the
// approval cards that say they re-arm them. A setting with no time limit yet counts as live
// (its first use arms it); one that cannot be read does not (fails closed).
func (s *Server) autoInForce(ctx context.Context, q *store.Q, kind, key string, now time.Time) bool {
	r, err := q.AutoApprovalPeek(ctx, kind, key)
	if errors.Is(err, store.ErrNotFound) {
		return true
	}
	return err == nil && r.Live(now)
}

// cfAutoSetting is the setting of a Cloudflare scope of a set.
func cfAutoSetting(set, scope, org string) autoSetting {
	return autoSetting{Kind: api.AutoKindCloudflare, Key: set + "/" + scope, OrgID: org, What: scope}
}

// execAutoSetting is the setting of an exec template.
func execAutoSetting(org string, t api.ExecTemplate) autoSetting {
	return autoSetting{Kind: api.AutoKindExec, Key: org + "/" + t.ID, OrgID: org, What: "exec template " + t.Name}
}

// autoApprovalSweep tells the owner before a setting lapses and audits each lapse (from the
// sweeper).
func (s *Server) autoApprovalSweep(ctx context.Context) {
	now := s.now()
	var notices []string
	err := s.store.Tx(ctx, func(q *store.Q) error {
		notices = nil
		on, err := s.autoSettings(ctx, q)
		if err != nil {
			return err
		}
		what := map[string]autoSetting{}
		for _, x := range on {
			what[x.Kind+"\x00"+x.Key] = x
		}
		rows, err := q.AutoApprovals(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			x, ok := what[r.Kind+"\x00"+r.Key]
			if !ok || r.EndedAt != 0 {
				continue
			}
			lead := min(autoNoticeLead, time.Duration(r.Expires-r.ArmedAt)*time.Millisecond/4)
			switch {
			case r.Expires <= now.UnixMilli() && r.Noticed < 2:
				if err := q.MarkAutoNoticed(ctx, r.Kind, r.Key, 2, r.Expires); err != nil {
					return err
				}
				if err := q.Audit(ctx, now, "system", "auto_approval_lapsed", "auto_approval:"+api.AutoApprovalID(r.Kind, r.Key), x.What); err != nil {
					return err
				}
				notices = append(notices, fmt.Sprintf("automatic approval of %s lapsed: its requests ask you again until you renew it on the Approvals page", x.What))
			case r.Expires > now.UnixMilli() && r.Noticed < 1 && time.UnixMilli(r.Expires).Sub(now) <= lead:
				if err := q.MarkAutoNoticed(ctx, r.Kind, r.Key, 1, r.Expires); err != nil {
					return err
				}
				notices = append(notices, fmt.Sprintf("automatic approval of %s ends in %s: renew it on the Approvals page to keep it", x.What, time.UnixMilli(r.Expires).Sub(now).Round(time.Minute)))
			}
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.log.Warn("automatic approval sweep failed", "error", err)
		}
		return
	}
	for _, n := range notices {
		s.notify.Send("aqmas: automatic approval", "aqmas: "+n, s.cfg.PublicBaseURL)
	}
	if len(notices) > 0 {
		s.bcast.notify()
	}
}

// ---- the owner's page ----

func (s *Server) autoApprovalRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/auto-approvals", s.requireSession(s.autoView))
	m.Handle("POST /api/ui/auto-approvals/challenge", s.requireSession(s.autoChallenge))
	m.Handle("POST /api/ui/auto-approvals/renew", s.requireSession(s.autoRenew))
	m.Handle("POST /api/ui/auto-approvals/off", s.requireSession(s.autoOff))
}

// autoItems lists the settings that are on with their time limits, for the owner (every
// organisation) or a person who approves for some organisations (those).
func (s *Server) autoItems(ctx context.Context, q *store.Q, shown func(string) bool, now time.Time) ([]api.AutoApproval, error) {
	on, err := s.autoSettings(ctx, q)
	if err != nil {
		return nil, err
	}
	out := []api.AutoApproval{}
	for _, x := range on {
		if !shown(x.OrgID) {
			continue
		}
		slug, err := q.OrgSlugByID(ctx, x.OrgID)
		if err != nil {
			return nil, err
		}
		// Without a time limit yet (turned on by a path that sets none) it approves, and its
		// first use starts the limit (autoLive): live, with no end to show.
		it := api.AutoApproval{ID: api.AutoApprovalID(x.Kind, x.Key), Kind: x.Kind, Key: x.Key, OrgID: x.OrgID, Organisation: slug, What: x.What, Live: true}
		if r, err := q.AutoApproval(ctx, x.Kind, x.Key); err == nil {
			it.ArmedAt, it.ArmedBy, it.ExpiresAt, it.Live, it.Off = r.ArmedAt, r.ArmedBy, r.Expires, r.Live(now), r.EndedAt != 0
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		out = append(out, it)
	}
	return out, nil
}

// autoFind is the setting with this ID that is on in its policy now.
func (s *Server) autoFind(ctx context.Context, q *store.Q, id string) (autoSetting, error) {
	on, err := s.autoSettings(ctx, q)
	if err != nil {
		return autoSetting{}, err
	}
	for _, x := range on {
		if api.AutoApprovalID(x.Kind, x.Key) == id {
			return x, nil
		}
	}
	return autoSetting{}, errConflict("no such automatic approval is on in its policy any more: reload")
}

// autoRecord is what the owner signs to renew a setting.
func (s *Server) autoRecord(ctx context.Context, q *store.Q, x autoSetting) (string, error) {
	slug, err := q.OrgSlugByID(ctx, x.OrgID)
	if err != nil {
		return "", err
	}
	return canon.AutoApprovalParams(api.AutoApprovalRecord{Kind: x.Kind, Key: x.Key, OrgID: x.OrgID, Organisation: slug, What: x.What, Seconds: s.cfg.TTL.AutoApprovalSeconds()})
}

// autoView is GET /api/ui/auto-approvals.
func (s *Server) autoView(w http.ResponseWriter, r *http.Request, sess string) {
	out := api.AutoApprovalView{Items: []api.AutoApproval{}, Seconds: s.cfg.TTL.AutoApprovalSeconds()}
	if !s.workloadsOn() {
		writeJSON(w, http.StatusOK, out)
		return
	}
	ctx := r.Context()
	q := s.store.Q()
	now := s.now()
	shown := func(string) bool { return true }
	if _, err := s.wlSessionDecider(ctx, q, sess, ""); err != nil {
		orgs, err := q.ApproverOrgs(ctx, sess, now)
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		shown = func(org string) bool { return orgs[org] }
	}
	items, err := s.autoItems(ctx, q, shown, now)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	out.Items = items
	writeJSON(w, http.StatusOK, out)
}

// autoChallenge is POST /api/ui/auto-approvals/challenge {id}: the text the owner signs to
// renew a setting. Only the owner renews (an automatic approval is part of a policy).
func (s *Server) autoChallenge(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.AutoApprovalIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	q := s.store.Q()
	if _, err := s.wlSessionDecider(ctx, q, sess, ""); err != nil {
		s.writeErr(w, r, err)
		return
	}
	x, err := s.autoFind(ctx, q, in.ID)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	params, err := s.autoRecord(ctx, q, x)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	now := s.now()
	text, err := canon.Build(canon.Action{Object: canon.ObjectAutoApproval, Action: canon.AutoApprovalRenew, ID: in.ID, Params: params}, canon.NewNonce(), now)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	o, err := s.loadOwner(ctx)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	opts, err := s.requestOptions(o, canon.Challenge(text))
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	c := &store.Challenge{ID: ids.New(), Purpose: "action", ObjectType: canon.ObjectAutoApproval, ObjectID: in.ID, Canonical: text,
		SessionHash: sess, CreatedAt: now, ExpiresAt: now.Add(ChallengeTTL)}
	if err := q.InsertChallenge(ctx, c); err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ChallengeResponse{ChallengeID: c.ID, Canonical: text, PublicKey: opts})
}

// autoRenew is POST /api/ui/auto-approvals/renew {challenge_id, assertion}: the setting stays
// on for the signed time from now.
func (s *Server) autoRenew(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if in.Note != "" {
		s.writeErr(w, r, errBad("a renewal carries no note"))
		return
	}
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	sg, pk, settle, err := s.verifyAction(ctx, sess, canon.ObjectAutoApproval, "", in.ChallengeID, in.Assertion, in.Open)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	settle(false)
	var x autoSetting
	var until time.Time
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.wlDecider(ctx, q, sess, pk, ""); err != nil {
			return err
		}
		var err error
		if x, err = s.autoFind(ctx, q, sg.ID); err != nil {
			return err
		}
		params, err := s.autoRecord(ctx, q, x)
		if err != nil {
			return err
		}
		if params != sg.Params {
			return errConflict("what you signed is no longer the setting as it is: reload and renew again")
		}
		now := s.now()
		if err := q.ArmAuto(ctx, x.Kind, x.Key, x.OrgID, "renew", s.cfg.TTL.AutoApprovalSeconds(), now); err != nil {
			return err
		}
		until = now.Add(time.Duration(s.cfg.TTL.AutoApprovalSeconds()) * time.Second)
		return q.Audit(ctx, now, "owner", "auto_approval_renew", "auto_approval:"+sg.ID, fmt.Sprintf("%s signer=%d nonce=%s until=%s", x.What, pk, sg.Nonce, until.UTC().Format(time.RFC3339)))
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.rearmAutoHold(ctx, x)
	s.bcast.notify()
	// Approval without a tap is on again: the owner is told what was renewed and until when.
	s.notify.Send("aqmas: automatic approval", autoRenewNotice(x.What, until, sg.ID), s.cfg.PublicBaseURL)
	writeJSON(w, http.StatusOK, api.OK{OK: true})
}

// rearmAutoHold gives a renewed setting back the "auto" hold its lapse took away, on a bucket
// that is open now (the Cloudflare item's, or the SSH CA for an exec template). A renewal opens
// no bucket: on a closed one the next request is a card whose tap re-arms it, as after a
// restart.
func (s *Server) rearmAutoHold(ctx context.Context, x autoSetting) {
	if !s.sealServing() {
		return
	}
	q := s.store.Q()
	owner, _, _ := strings.Cut(x.Key, "/")
	switch x.Kind {
	case api.AutoKindCloudflare:
		if row, err := s.cfRowOf(ctx, q, owner); err == nil {
			s.seal.pool.hold(bucketSealID(row), s.cfAutoHoldOf(ctx, q, owner))
		}
	case api.AutoKindExec:
		_, rev, err := q.ExecTemplates(ctx, owner)
		if err != nil || rev == 0 {
			return
		}
		if row, err := s.caRow(ctx, q, seal.RoleSSHCA); err == nil {
			s.seal.pool.hold(bucketSealID(row), execAutoHold(owner, rev))
		}
	}
}

// autoOff is POST /api/ui/auto-approvals/off {id}: the setting stops approving now, without a
// tap (it only takes access away); its policy is unchanged, and Renew turns it on again. The
// owner, or a person who approves for the setting's organisation.
func (s *Server) autoOff(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.AutoApprovalIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	err := s.store.Tx(ctx, func(q *store.Q) error {
		x, err := s.autoFind(ctx, q, in.ID)
		if err != nil {
			return err
		}
		who, err := s.wlSessionDecider(ctx, q, sess, x.OrgID)
		if err != nil {
			return err
		}
		now := s.now()
		// A setting with no time limit yet approves (its first use would start one): give it
		// one now, so that it can be turned off like any other.
		if _, err := q.AutoApproval(ctx, x.Kind, x.Key); errors.Is(err, store.ErrNotFound) {
			if err := s.armAuto(ctx, q, x, "turned-on", now); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		ok, err := q.EndAuto(ctx, x.Kind, x.Key, now)
		if err != nil {
			return err
		}
		if !ok {
			return errConflict("this automatic approval is not on (it lapsed or was turned off): reload")
		}
		return q.Audit(ctx, now, who, "auto_approval_off", "auto_approval:"+in.ID, x.What)
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.bcast.notify()
	writeJSON(w, http.StatusOK, api.OK{OK: true})
}

package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// "Don't ask again" for up to 24 hours (issue #23, decision 261215-150000-01). Every rule of
// every kind lasts api.MaxStandingSeconds at most; nothing is "until revoked". The kinds that
// may never carry a rule (break-glass) and those where one makes no sense (one-off content)
// are listed in standingKinds below, which the shared test walks.

// standingWithinCeiling is the check each place that creates a rule makes first.
func standingWithinCeiling(seconds int) bool {
	return seconds >= 0 && seconds <= api.MaxStandingSeconds
}

// actionWithinCeiling checks a signed SSH, exec or Cloudflare approval's rule: never "until
// revoked", never longer than 24 hours. The choice was checked at the challenge; this is the
// check where the rule is made.
func actionWithinCeiling(a canon.Action) error {
	if a.StandingIndefinite || a.StandingHours < 0 || a.StandingHours > api.MaxStandingSeconds/3600 || !standingWithinCeiling(a.StandingHours*3600+a.StandingSeconds) {
		return errConflict("a don't-ask-again rule lasts 24 hours at most")
	}
	return nil
}

// endLongStanding applies the ceiling to rules made before it, once at start-up, and audits
// each one it changes. It only removes access; a failure is logged and serving goes on (every
// new rule is within the ceiling regardless).
func (s *Server) endLongStanding(ctx context.Context) {
	now := s.now()
	err := s.store.Tx(ctx, func(q *store.Q) error {
		changed, err := q.EndLongStanding(ctx, now)
		if err != nil {
			return err
		}
		for _, c := range changed {
			action, detail := "standing_shortened", fmt.Sprintf("table=%s ends %s: no don't-ask-again rule lasts longer than 24 hours", c.Table, now.Add(secs(api.MaxStandingSeconds)).UTC().Format("2006-01-02T15:04:05Z"))
			if c.Ended {
				action, detail = "standing_ended", fmt.Sprintf("table=%s: a rule until revoked ended at upgrade; no don't-ask-again rule lasts longer than 24 hours", c.Table)
			}
			if err := q.Audit(ctx, now, "system", action, "standing:"+c.ID, detail); err != nil {
				return err
			}
		}
		if len(changed) > 0 {
			s.log.Warn("don't ask again: rules beyond the 24-hour ceiling were ended or shortened", "count", len(changed))
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		s.log.Error("don't ask again: rules beyond the 24-hour ceiling could not be checked", "error", err)
	}
}

// Whether a kind of request may carry a "don't ask again" rule.
const (
	// standingRule: the owner may add a rule on the card, up to 24 hours, within the
	// item's limit or the organisation's rule.
	standingRule = "rule"
	// standingBreakGlass: never a rule, refused by the broker whatever the page sends.
	standingBreakGlass = "break-glass"
	// standingOneOff: each request carries content the owner reads and decides on once
	// (a text, a file, a value, a deletion); a rule would approve content nobody saw.
	standingOneOff = "one-off"
)

// standingKinds lists every kind of request an agent can make, keyed by its route, with
// whether it may carry a "don't ask again" rule. A route that files a request and is missing
// here fails TestEveryRequestKindDecidesStanding: a new kind cannot ship without deciding.
// Where one route serves both (an SSH-key request for logins or for a hand-out), the
// entry names the variant after the route.
var standingKinds = map[string]string{
	"POST /v1/requests ssh":                   standingRule,       // not a high-risk or unbound target, root, or a TTL over 4 h
	"POST /v1/requests ssh high-risk":         standingBreakGlass, // web.go highRisk
	"POST /v1/requests exec":                  standingRule,       // the ordinary tier, exactly this command
	"POST /v1/requests exec high":             standingBreakGlass, // exec.go: OffersStanding false
	"POST /v1/requests cloudflare proxy":      standingRule,       // scopes with StandingAllowed only
	"POST /v1/requests cloudflare restricted": standingBreakGlass, // cf.admin, cf.read.private, cf.access.idp-org, cf.email
	"POST /v1/requests cloudflare token":      standingBreakGlass, // the token leaves aqmas
	"POST /v1/bastion/requests":               standingBreakGlass, // inspect and root sessions, bastion exec
	"POST /v1/setup-requests":                 standingBreakGlass, // maintenance tasks, configuration proposals (config-apply) too: a pinned passkey signs each one
	"POST /v1/enroll":                         standingOneOff,
	"POST /v2/env/requests":                   standingRule, // the set's limit, 1 h by default
	"POST /v2/env/groups":                     standingRule, // every member's own rule
	"POST /v2/env/proposals":                  standingOneOff,
	"POST /v2/sign/requests":                  standingBreakGlass, // the owner's choice (#23 question 2): a tap every time
	"POST /v2/ssh/requests ssh-agent":         standingRule,       // the key's limit, off by default
	"POST /v2/ssh/requests ssh-handout":       standingBreakGlass, // the private key leaves aqmas
	"POST /v2/github/requests":                standingRule,       // not with a high-risk capability
	"POST /v2/github/requests high-risk":      standingBreakGlass,
	"POST /v2/forgejo/requests":               standingRule,
	"POST /v2/forgejo/requests high-risk":     standingBreakGlass,
	"POST /v2/forgejo/issues":                 standingOneOff,
	"POST /v2/linear/requests":                standingRule,
	"POST /v2/linear/requests high-risk":      standingBreakGlass,
	"POST /v2/tree/requests":                  standingRule,   // reads; the rule covers the path and below, from the same host and address
	"POST /v2/tree/writes":                    standingOneOff, // each batch shows old and new values
	"POST /v2/target-proposals":               standingOneOff,
	"POST /v2/describe/proposals":             standingOneOff,
	"POST /v2/org-requests":                   standingOneOff,
	"POST /v2/items/deletions":                standingOneOff,
	"POST /v2/workload/principals":            standingOneOff,
	// A workload grant's "don't ask again" is its launcher's automatic approval (issue #16,
	// decision 261215-160000-01): a signed subset of the ceiling, for at most 24 hours.
	"POST /v2/workloads/{id}/grants": standingRule,
}

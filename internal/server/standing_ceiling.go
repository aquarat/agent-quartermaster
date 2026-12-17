package server

import (
	"fmt"

	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// "Don't ask again" ceilings (issue #23; decisions 261215-150000-01 and 261217-120000-01).
// Every rule of every kind lasts at most the configured ceiling of its kind:
//   - SSH and exec rules: [ttl] max_standing_hours, or owner_max_standing_hours on an owner
//     device (720 by default);
//   - Cloudflare rules: the same hours, or "until revoked" where the organisation's policy
//     offers it (standing_indefinite);
//   - every other kind: [ttl] rule_max_hours (24 by default).
//
// Rules made before 0.24.0 are kept as they were. The kinds that may never carry a rule
// (break-glass) and those where one makes no sense (one-off content) are listed in
// standingKinds below, which the shared test walks.

// ruleMaxSeconds is the ceiling of every kind without a setting of its own: SSH keys, signing
// keys, env sets and secrets, GitHub, Forgejo, Linear and tree reads.
func (s *Server) ruleMaxSeconds() int { return s.cfg.TTL.RuleMaxSeconds() }

// standingWithinCeiling is the check each place that creates a rule of such a kind makes
// first.
func (s *Server) standingWithinCeiling(seconds int) bool {
	return seconds >= 0 && seconds <= s.ruleMaxSeconds()
}

// itemCapWithin checks the "longest don't ask again" in a GitHub, Forgejo or Linear item's
// bounds the owner chose (decision 261217-163555-01): a new or changed limit is at most the
// configured ceiling; one the bounds already had is kept, even above a ceiling lowered since
// (every rule is still checked against the ceiling where it is made, and the cards offer no
// more). old is 0 for a new item.
func (s *Server) itemCapWithin(limit, old int) error {
	if p := s.itemCapProblem(limit, old); p != "" {
		return errBad(p)
	}
	return nil
}

// itemCapProblem is itemCapWithin's refusal in words, or "": the data tree's bounds writes
// check it before a card (treeBoundsAfter), as the Vault's bounds action does at the tap.
func (s *Server) itemCapProblem(limit, old int) string {
	if limit != old && limit > s.ruleMaxSeconds() {
		return fmt.Sprintf("standing_cap_seconds is at most %d ([ttl] rule_max_hours)", s.ruleMaxSeconds())
	}
	return ""
}

// itemCapOffered is what a card may offer for an item's request: the item's limit within the
// configured ceiling.
func (s *Server) itemCapOffered(limit int) int { return min(limit, s.ruleMaxSeconds()) }

// storeLimits are the ceilings the store checks as the last line.
func (s *Server) storeLimits() store.Limits {
	t := s.cfg.TTL
	return store.Limits{RuleMaxSeconds: t.RuleMaxSeconds(), StandingMaxSeconds: t.StandingMaxSeconds()}
}

// actionWithinCeiling checks a signed SSH, exec or Cloudflare approval's rule against the host
// class's configured hours, and "until revoked" only where forever says the organisation's
// policy offers it (Cloudflare). The choice was checked at the challenge; this is the check
// where the rule is made.
func actionWithinCeiling(a canon.Action, maxHours int, forever bool) error {
	if a.StandingIndefinite && (!forever || a.StandingHours != 0 || a.StandingSeconds != 0) || a.StandingHours < 0 || a.StandingSeconds < 0 ||
		a.StandingHours > maxHours || a.StandingHours*3600+a.StandingSeconds > maxHours*3600 {
		return errConflict("signed standing_hours outside policy")
	}
	return nil
}

// Whether a kind of request may carry a "don't ask again" rule.
const (
	// standingRule: the owner may add a rule on the card, up to the kind's configured
	// ceiling, within the item's limit or the organisation's rule.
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
	"POST /v1/requests cloudflare restricted": standingBreakGlass, // cf.admin, cf.call, cf.read.private, cf.access.idp-org, cf.email
	"POST /v1/requests cloudflare token":      standingBreakGlass, // the token leaves aqmas
	"POST /v1/bastion/requests":               standingBreakGlass, // inspect and root sessions, bastion exec
	"POST /v1/setup-requests":                 standingBreakGlass, // maintenance tasks, configuration proposals (config-apply) too: a pinned passkey signs each one
	"POST /v1/enroll":                         standingOneOff,
	"POST /v2/env/requests":                   standingRule, // the set's limit, 1 h by default
	"POST /v2/env/groups":                     standingRule, // every member's own rule
	"POST /v2/env/proposals":                  standingOneOff,
	"POST /v2/sign/requests":                  standingRule,       // single-use requests, the key's limit (off by default), an hourly cap on signatures (owner, 2026-12-17)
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
	// decision 261215-160000-01): a signed subset of the ceiling, on for a limited time.
	"POST /v2/workloads/{id}/grants": standingRule,
}

package store

import (
	"errors"
)

// The ceilings of "don't ask again" rules (issue #23, decisions 261215-150000-01 and
// 261217-120000-01). The broker checks each choice against its kind's configured ceiling
// before it gets here; the store refuses a longer rule as the last line, whichever path made
// it. The ceilings come from the broker's configuration ([ttl]), through SetLimits.

// ErrStandingCeiling refuses a rule that would last longer than its kind's ceiling.
var ErrStandingCeiling = errors.New("a don't-ask-again rule may not last that long: longer than its configured ceiling")

// Limits are the configured ceilings the store checks.
type Limits struct {
	// RuleMaxSeconds: every kind without a setting of its own (SSH keys, signing keys, env
	// sets and secrets, GitHub, Forgejo, Linear, tree reads).
	RuleMaxSeconds int
	// StandingMaxSeconds: a finite SSH, exec or Cloudflare rule (the standing table), for the
	// host class with the longest limit. A Cloudflare rule "until revoked" is allowed where
	// its organisation's policy offers one; the broker checks that.
	StandingMaxSeconds int
}

// DefaultLimits are the ceilings of a store whose broker set none (tests, tools): the defaults
// of the configuration.
var DefaultLimits = Limits{RuleMaxSeconds: 24 * 3600, StandingMaxSeconds: 720 * 3600}

// SetLimits makes the store check rules against the ceilings f returns (read at each check,
// so a configuration the broker replaces is followed).
func (s *Store) SetLimits(f func() Limits) { s.limits = f }

func (q *Q) ceilings() Limits {
	if q.limits == nil {
		return DefaultLimits
	}
	return q.limits()
}

// standingWithin checks one rule's span in milliseconds, created to expires, against the
// ceiling of the kinds without a setting of their own.
func (q *Q) standingWithin(created, expires int64) error {
	if expires-created > int64(q.ceilings().RuleMaxSeconds)*1000 {
		return ErrStandingCeiling
	}
	return nil
}

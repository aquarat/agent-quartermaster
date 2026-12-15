// Package policy holds the TTL and standing-approval rules.
package policy

import (
	"fmt"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// ClampTTL turns a requested TTL into the policy TTL: 0 or negative means the default; values
// are clamped into [min, max].
func ClampTTL(requested int, t config.TTL) int {
	switch {
	case requested <= 0:
		return t.DefaultSeconds
	case requested < t.MinSeconds:
		return t.MinSeconds
	case requested > t.MaxSeconds:
		return t.MaxSeconds
	}
	return requested
}

// ApproverTTL applies the approver's choice: 0 keeps the (already clamped) requested TTL; the
// approver may shorten it, never lengthen it.
func ApproverTTL(requested, chosen int, t config.TTL) (int, error) {
	if chosen == 0 {
		return requested, nil
	}
	if chosen < t.MinSeconds {
		return 0, fmt.Errorf("ttl_seconds must be at least %d", t.MinSeconds)
	}
	if chosen > requested {
		return 0, fmt.Errorf("ttl_seconds may only shorten the requested %d", requested)
	}
	return chosen, nil
}

// StandingHours validates the approver's "approve similar requests for N hours".
func StandingHours(h int, t config.TTL) error {
	m := min(t.MaxStandingHours, config.MaxStandingHoursCeiling)
	if h < 0 || h > m {
		return fmt.Errorf("standing_hours must be between 0 and %d", m)
	}
	return nil
}

// Rule is a standing approval.
type Rule struct {
	HostID      int64
	PeerAddress string
	Kind        string
	Target      string
	LoginUser   string
	MaxTTL      int
	ExpiresAt   time.Time
	Revoked     bool
	// Kind "cloudflare": the exact scope, canonical scope_params and mode ("proxy").
	Scope       string
	ScopeParams string
	Mode        string
	// SetID is the set the rule's source request was bound to (scoped stores): a rule made
	// for one Cloudflare item never approves another's request (decision 261205-093808-01).
	SetID string
}

// Candidate is a new request that might be auto-approved.
type Candidate struct {
	HostID      int64
	PeerAddress string
	Kind        string
	Target      string
	LoginUser   string
	TTL         int // after clamping
	Scope       string
	ScopeParams string
	Mode        string
	SetID       string // the set the request is bound to ("" on an unscoped store)
}

// KindCloudflare mirrors api.KindCloudflare; ModeProxy mirrors api.CFModeProxy.
const (
	KindCloudflare = "cloudflare"
	ModeProxy      = "proxy"
)

// Matches reports whether rule auto-approves c at now: same enrolled host connecting from the
// same address as the request the owner approved, kind, target and login user, TTL within the
// rule's maximum, rule neither expired nor revoked. Binding the address means a host's stolen
// client key used from another machine gets no silent approvals. Cloudflare rules also need the
// identical scope and scope_params, and match proxy-mode requests only (never child tokens).
func Matches(r Rule, c Candidate, now time.Time) bool {
	return !r.Revoked &&
		now.Before(r.ExpiresAt) &&
		r.HostID == c.HostID &&
		r.PeerAddress != "" && r.PeerAddress == c.PeerAddress &&
		r.Kind == c.Kind &&
		r.Target == c.Target &&
		r.LoginUser == c.LoginUser &&
		r.Scope == c.Scope &&
		r.ScopeParams == c.ScopeParams &&
		r.Mode == c.Mode &&
		r.SetID == c.SetID &&
		(c.Kind != KindCloudflare || (c.Mode == ModeProxy && c.Scope != "")) &&
		c.TTL > 0 && c.TTL <= r.MaxTTL
}

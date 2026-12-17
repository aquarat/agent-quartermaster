package api

import (
	"crypto/sha256"
	"encoding/hex"
)

// MaxStandingSeconds is the default ceiling of a "don't ask again" rule of every kind without a
// setting of its own (24 hours; [ttl] rule_max_hours changes it, decision 261217-120000-01).
// Since the release after 0.24.0 (decision 261217-163555-01) every such kind follows the
// setting up to 720 hours: env sets, secrets, GitHub, Forgejo, Linear and tree reads too.
const MaxStandingSeconds = 86400

// Policy automatic approvals (issue #23 follow-up, decision 261217-120000-01): a setting in a
// signed policy that approves matching requests without a tap (a Cloudflare scope marked
// automatic, an exec template whose approval is auto) stays on for a limited time after the
// owner's tap ([ttl] auto_approval_hours, 24 by default) and then lapses until the owner renews
// it. The time limit lives outside the signed policy, keyed by the setting.
const (
	AutoKindCloudflare = "cloudflare" // key: set ID "/" scope
	AutoKindExec       = "exec"       // key: organisation ID "/" template ID
)

// AutoApprovalID is the ID of an automatic approval setting: 32 hex digits of the SHA-256 of
// its kind and key.
func AutoApprovalID(kind, key string) string {
	h := sha256.Sum256([]byte("aqmas.auto-approval.v1\x00" + kind + "\x00" + key))
	return hex.EncodeToString(h[:16])
}

// AutoApproval is one automatic approval setting as the owner's page lists it
// (GET /api/ui/auto-approvals).
type AutoApproval struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Key          string `json:"key"`
	OrgID        string `json:"org_id"`
	Organisation string `json:"organisation"` // the organisation's slug
	What         string `json:"what"`         // e.g. "cf.read on personal/dns-cdn/proxy"
	ArmedAt      int64  `json:"armed_at"`
	// ArmedBy is "upgrade" (the time limit started when the broker that brought it started),
	// "policy" (the owner's tap turned the setting on), "renew" (the owner renewed it) or
	// "turned-on" (first seen on, made by a path that sets no time limit itself).
	ArmedBy   string `json:"armed_by"`
	ExpiresAt int64  `json:"expires_at"`
	// Live: it approves now (not lapsed, not turned off). Off: the owner turned it off.
	Live bool `json:"live"`
	Off  bool `json:"off"`
}

// AutoApprovalView is GET /api/ui/auto-approvals.
type AutoApprovalView struct {
	Items []AutoApproval `json:"items"`
	// Seconds is how long a renewal keeps a setting on ([ttl] auto_approval_hours).
	Seconds int `json:"seconds"`
}

// AutoApprovalRecord is what the owner signs to renew an automatic approval (canon object
// auto_approval, action renew, id AutoApprovalID): the setting and how long it stays on.
type AutoApprovalRecord struct {
	Kind         string `json:"kind"`
	Key          string `json:"key"`
	OrgID        string `json:"org_id"`
	Organisation string `json:"organisation"`
	What         string `json:"what"`
	Seconds      int    `json:"seconds"`
}

// AutoApprovalIn names one setting: POST /api/ui/auto-approvals/challenge (renew) and
// POST /api/ui/auto-approvals/off (no tap).
type AutoApprovalIn struct {
	ID string `json:"id"`
}

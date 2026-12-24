package api

import "encoding/json"

// aqmas's own data tree (docs/TREE.md, decision 261215-150000-02): an agent asks to read a
// branch, or proposes a batch of writes to settings; the owner decides each with a passkey.

// Tree request kinds and the statuses only the tree uses.
const (
	TreeRead  = "read"
	TreeWrite = "write"
	// StatusApplied: a write batch the owner approved, applied in full.
	StatusApplied = "applied"
	// StatusStale: a write batch that can no longer apply as shown, because a value or a
	// revision it was proposed against changed. Read again and propose again.
	StatusStale = "stale"
)

// Tree limits.
const (
	TreeMaxWrites         = 16
	TreeMaxReadSeconds    = 86400   // the longest read grant
	TreeMaxRuleSeconds    = 2592000 // the most a read rule can be: [ttl] rule_max_hours at its highest (720 h); the broker checks the configured ceiling
	TreeDefaultSeconds    = 3600    // a read grant's default length (owner, 2026-12-11)
	TreeAuditDefault      = 200     // audit entries a read returns by default
	TreeAuditMax          = 1000    // and at most
	TreeAuditMaxBytes     = 1 << 20 // and about this much text: page back with before
	TreeMaxNodes          = 20000   // a read of a larger subtree is refused: read a narrower path
	TreeMaxStringValue    = 32      // a written string value is an enumerated word
	TreeMaxPendingPerHost = 5
	TreeMaxRuleGrants     = 16 // live read grants one "don't ask again" rule holds at once (one per path)
)

// TreeNode is one node of the tree as a host reads it: a value, children, or both. Values
// are strings, whole numbers, booleans, or (audit only) a list of entries; every field is
// one the tree's allowlist names (docs/TREE.md), never a secret.
type TreeNode struct {
	Value any `json:"value,omitempty"`
	// Writable: an agent may propose a write here (POST /v2/tree/writes).
	Writable bool                 `json:"writable,omitempty"`
	Children map[string]*TreeNode `json:"children,omitempty"`
}

// TreeAuditEntry is one audit entry in the tree.
type TreeAuditEntry struct {
	ID     int64  `json:"id"`
	At     string `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Object string `json:"object"`
	Detail string `json:"detail,omitempty"`
}

// TreeGet is GET /v2/tree?path=P: the node at P and everything below it.
type TreeGet struct {
	Path  string    `json:"path"`
	Grant string    `json:"grant"` // the read grant that covers P
	Node  *TreeNode `json:"node"`
}

// TreeReadIn is POST /v2/tree/requests: ask the owner to read one branch.
type TreeReadIn struct {
	Path       string `json:"path"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"` // 0: one hour
	Reason     string `json:"reason"`
}

// TreeWriteItem is one proposed write: the path, the new value and, optionally, the value
// the agent read (the broker refuses the proposal if it is no longer current).
type TreeWriteItem struct {
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
	Old   json.RawMessage `json:"old,omitempty"`
}

// TreeWriteIn is POST /v2/tree/writes: a batch of writes, approved or refused as one.
type TreeWriteIn struct {
	Writes []TreeWriteItem `json:"writes"`
	Reason string          `json:"reason"`
}

// TreeChange is one write of a batch as the broker holds it and the owner signs it: the path,
// the value when proposed (old) and the value asked for (new), the revision of the thing it
// belongs to then, and the canonical action that applies it. Fields in alphabetical order.
type TreeChange struct {
	Action   string          `json:"action"`
	New      json.RawMessage `json:"new"`
	Old      json.RawMessage `json:"old"`
	Path     string          `json:"path"`
	Revision int             `json:"revision"`
}

// TreeRequest is a read request or a write batch, as its host and the owner see it.
type TreeRequest struct {
	ID         string `json:"id"`
	Ref        string `json:"ref"`
	Kind       string `json:"kind"` // read | write
	Status     string `json:"status"`
	Host       string `json:"host"`
	Enrollment string `json:"enrollment"`
	Address    string `json:"address"`
	Reason     string `json:"reason"`
	Created    int64  `json:"created"`
	Expires    int64  `json:"expires"`
	Decided    int64  `json:"decided,omitempty"`
	// Read: the branch and the length asked for; once approved, the grant's length and end,
	// and the end of the "don't ask again" rule the owner added (0: none). Rule names the rule
	// that approved this request without a card.
	Path          string `json:"path,omitempty"`
	TTLSeconds    int    `json:"ttl_seconds,omitempty"`
	GrantSeconds  int    `json:"grant_seconds,omitempty"`
	Until         int64  `json:"until,omitempty"`
	StandingUntil int64  `json:"standing_until,omitempty"`
	Rule          string `json:"rule,omitempty"`
	// RulePaused: the "don't ask again" rule has not been armed by a tap since the broker
	// started (or since Close all), so it approves nothing: the next matching request is a
	// card, as for every other kind of rule.
	RulePaused bool `json:"rule_paused,omitempty"`
	// Write: the batch.
	Writes     []TreeChange `json:"writes,omitempty"`
	Note       string       `json:"note,omitempty"`
	OwnerNote  string       `json:"owner_note,omitempty"`
	ApproveURL string       `json:"approve_url,omitempty"`
}

// TreeRequests is GET /v2/tree/requests: this host's pending requests and live grants.
type TreeRequests struct {
	Requests []TreeRequest `json:"requests"`
}

// TreeView is GET /api/ui/tree: what waits for the owner and what is live.
type TreeView struct {
	Pending []TreeRequest `json:"pending"`
	Live    []TreeRequest `json:"live"`
	// Caps the owner may choose within when approving a read.
	MaxRuleSeconds int `json:"max_rule_seconds"`
}

// TreeChallengeIn is POST /api/ui/tree/challenge.
type TreeChallengeIn struct {
	Action          string `json:"action"`
	ID              string `json:"id"`
	TTLSeconds      int    `json:"ttl_seconds,omitempty"`      // read-approve: at most what was asked
	StandingSeconds int    `json:"standing_seconds,omitempty"` // read-approve: "don't ask again"
}

// TreeRevokeIn is POST /api/ui/tree/revoke: end a read grant and its rule, and with a rule
// the grants it approved (the owner's session, no passkey).
type TreeRevokeIn struct {
	ID string `json:"id"`
}

// TreeReadRecord is what the owner signs for a read request (canon object "tree", actions
// read-approve and read-deny, key "params"): the request, the host, the branch, the grant's
// length and the "don't ask again" length. Fields in alphabetical order. The reason is not
// in it: free text a host wrote is never signed.
type TreeReadRecord struct {
	Address         string `json:"address"`
	Enrollment      string `json:"enrollment"`
	Host            string `json:"host"`
	Path            string `json:"path"`
	Request         string `json:"request"`
	StandingSeconds int    `json:"standing_seconds"`
	TTLSeconds      int    `json:"ttl_seconds"`
}

// TreeWriteRecord is what the owner signs for a write batch (actions write-approve and
// write-deny): the request, the host and every change with its old and new value.
type TreeWriteRecord struct {
	Address    string       `json:"address"`
	Enrollment string       `json:"enrollment"`
	Host       string       `json:"host"`
	Request    string       `json:"request"`
	Writes     []TreeChange `json:"writes"`
}

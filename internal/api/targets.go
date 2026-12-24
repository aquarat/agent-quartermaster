package api

// SSH target proposals (docs/API.md "SSH target proposals", decision 261206-130000-01): a host
// admitted to the personal organisation proposes a new SSH target; the owner approves it on a
// card with one passkey tap, which re-pins the configuration with the target added. Targets
// added this way live in the configuration pin, not in the configuration file.

// TargetProposalBody is POST /v2/target-proposals.
type TargetProposalBody struct {
	ProposedTarget
	Reason string `json:"reason"`
}

// ProposedTarget is the target an agent proposes: the subset of a [[targets]] entry it may
// set. Everything else (principal overrides, source_address, user-owned exec helpers, the
// exec CA file and state directory) stays file-only.
type ProposedTarget struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Port    int      `json:"port"` // 0 in a request: 22
	Users   []string `json:"users"`
	Aliases []string `json:"aliases,omitempty"`
	// HostKey is the key the agent read ("TYPE BASE64", no comment), or "". The broker reads
	// the key itself when the owner reviews the proposal; a different key cannot be approved.
	HostKey string `json:"host_key,omitempty"`
	// ExecHelper is the target's root-owned aqmas binary, an absolute path (docs/EXEC.md), or "".
	ExecHelper    string `json:"exec_helper,omitempty"`
	HighRisk      bool   `json:"high_risk,omitempty"`
	MaxTTLSeconds int    `json:"max_ttl_seconds,omitempty"`
}

// Target proposal statuses.
const (
	TargetProposalPending    = "pending"
	TargetProposalApproved   = "approved" // the target was added (the configuration re-pinned)
	TargetProposalDenied     = "denied"
	TargetProposalCancelled  = "cancelled"
	TargetProposalExpired    = "expired"
	TargetProposalSuperseded = "superseded" // the host's enrolment was revoked or replaced, or a passkey recovery
)

// TargetProposal is one proposal as its host and the owner's page see it. The answer at
// submission is the same whether or not a target of that name exists: the card says so.
type TargetProposal struct {
	ID        string         `json:"id"`
	Ref       string         `json:"ref"`
	Host      string         `json:"host"`
	Address   string         `json:"address"` // the address the proposal came from
	Target    ProposedTarget `json:"target"`
	Reason    string         `json:"reason"`
	Status    string         `json:"status"`
	OwnerNote string         `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	Created   int64          `json:"created"`              // unix ms
	Expires   int64          `json:"expires"`              // unix ms
	// PinnedKey is the host key that was pinned (approved only): the broker's own reading,
	// or the agent's when the broker could not reach the target.
	PinnedKey string `json:"pinned_host_key,omitempty"`
}

// TargetProposalRecord is what the owner signs about a proposal (never its reason).
type TargetProposalRecord struct {
	ID      string         `json:"id"`
	Ref     string         `json:"ref"`
	Host    string         `json:"host"`
	Address string         `json:"address"`
	Target  ProposedTarget `json:"target"`
}

// Record is the signed part of p.
func (p TargetProposal) Record() TargetProposalRecord {
	return TargetProposalRecord{ID: p.ID, Ref: p.Ref, Host: p.Host, Address: p.Address, Target: p.Target}
}

// WebTarget is an SSH target added on the approval page, as Settings lists it.
type WebTarget struct {
	Name          string   `json:"name"`
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	Users         []string `json:"users"`
	Aliases       []string `json:"aliases,omitempty"`
	HostKey       string   `json:"host_key,omitempty"`
	ExecHelper    string   `json:"exec_helper,omitempty"`
	HighRisk      bool     `json:"high_risk,omitempty"`
	MaxTTLSeconds int      `json:"max_ttl_seconds,omitempty"`
}

// WebTargetView is a WebTarget as GET /api/ui/targets lists it, with its key's fingerprint.
type WebTargetView struct {
	WebTarget
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
}

// OwnerTargets is GET /api/ui/targets: the pending proposals (oldest first) and the targets
// added on the page. Reason says why nothing can be changed here now ("" when it can).
type OwnerTargets struct {
	Proposals []TargetProposal `json:"proposals"`
	Web       []WebTargetView  `json:"web"`
	PinnedSHA string           `json:"pinned_sha256"`
	Reason    string           `json:"reason,omitempty"`
}

// TargetChange is the body of POST /api/ui/targets/preview and /challenge: approve or deny a
// proposal (ID), or remove a target added on the page (Name), against the pin the page read.
type TargetChange struct {
	Action    string `json:"action"` // add, deny, remove
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	PinnedSHA string `json:"pinned_sha256"`
}

// Why the broker's own reading of a host key failed (TargetKeyCheck.ScanResult).
const (
	// TargetScanNoAnswer: nothing answered (the name did not resolve, the connection was
	// refused or timed out).
	TargetScanNoAnswer = "no_answer"
	// TargetScanAnswered: a machine answered, but no host key that can be pinned was read.
	TargetScanAnswered = "answered"
	// TargetScanAddress: the address is, or resolves on the bastion to, one the broker does
	// not connect to (loopback, link-local, multicast, unspecified). Cannot be approved.
	TargetScanAddress = "address"
)

// TargetKeyCheck is what the broker found when it read the target's host key itself.
type TargetKeyCheck struct {
	// Scanned is the key the broker read ("" when it could not), ScanError why it could not:
	// one of the broker's own fixed sentences, never text the machine at the address sent.
	Scanned            string `json:"scanned,omitempty"`
	ScannedFingerprint string `json:"scanned_fingerprint,omitempty"`
	ScanError          string `json:"scan_error,omitempty"`
	// ScanResult is the kind of failure ("" when a key was read; absent from an earlier
	// broker): TargetScanNoAnswer, TargetScanAnswered or TargetScanAddress.
	ScanResult string `json:"scan_result,omitempty"`
	// Supplied is the agent's key and its fingerprint ("" when it gave none).
	Supplied            string `json:"supplied,omitempty"`
	SuppliedFingerprint string `json:"supplied_fingerprint,omitempty"`
	// Match: "match" (both, equal), "mismatch" (both, different: cannot be approved),
	// "scanned" (the broker's only), "supplied" (the agent's only: the broker read none,
	// ScanResult says why) or "none" (neither: cannot be approved).
	Match string `json:"match"`
	// Pinned is the key approving pins ("" when it cannot be approved), and its fingerprint.
	Pinned            string `json:"pinned,omitempty"`
	PinnedFingerprint string `json:"pinned_fingerprint,omitempty"`
}

// TargetPreview is the answer of POST /api/ui/targets/preview.
type TargetPreview struct {
	Action    string          `json:"action"`
	Proposal  *TargetProposal `json:"proposal,omitempty"`
	Target    *WebTarget      `json:"target,omitempty"` // remove: the target
	Key       *TargetKeyCheck `json:"key,omitempty"`    // add
	PinnedSHA string          `json:"pinned_sha256"`
	ConfigSHA string          `json:"config_sha256,omitempty"`
	// Review is the configuration review (JSON text) the tap signs (add, remove).
	Review string `json:"review,omitempty"`
	// ProposalText (add, deny) and TargetText (remove) are the signed text's "proposal" and
	// "target" fields exactly: the page shows what it parses from them.
	ProposalText string `json:"proposal_text,omitempty"`
	TargetText   string `json:"target_text,omitempty"`
	// Problems: why it cannot be approved now (add, remove); Deny is always possible.
	Problems []string `json:"problems"`
	Warnings []string `json:"warnings"`
}

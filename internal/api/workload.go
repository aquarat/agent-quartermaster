package api

// Workload grants (docs/WORKLOADS.md, decision 261213-235700-01): a trusted launcher on an
// enrolled host asks for a narrow grant for one workload (one job), bound to a proof key the
// job never holds; a trusted resource service checks each use online. Everything here is
// additive: no existing route, type or client changes.

// Headers.
const (
	// HeaderWorkloadAuth authenticates a principal's call: "ID.TS.NONCE.SIG" (internal/workload).
	HeaderWorkloadAuth = "Aqmas-Workload-Auth"
	// HeaderWorkloadProof carries a workload's proof from its launcher's helper to the
	// resource service: "PAYLOAD.SIG" (internal/workload). aqmas never receives it in a header;
	// the resource sends it in the check's body.
	HeaderWorkloadProof = "Aqmas-Workload-Proof"
)

// Principal roles.
const (
	WorkloadLauncher = "launcher"
	WorkloadResource = "resource"
)

// Statuses of principals, workloads and grants (besides the request statuses).
const (
	WorkloadActive = "active"
	WorkloadEnded  = "ended"
)

// WorkloadCeiling is what a launcher may ever ask for. Every list is sorted, distinct and
// non-empty; the fields are in alphabetical order so that encoding/json writes the canonical
// form the owner signs.
type WorkloadCeiling struct {
	Audiences     []string `json:"audiences"`
	MaxTTLSeconds int      `json:"max_ttl_seconds"`
	MaxUses       int      `json:"max_uses"`
	Operations    []string `json:"operations"`
	Organisations []string `json:"organisations"`
	Projects      []string `json:"projects"`
	Resources     []string `json:"resources"`
}

// WorkloadPrincipalIn is POST /v2/workload/principals: a host proposes a launcher or a
// resource principal, signed with the new key (principal ID "new").
type WorkloadPrincipalIn struct {
	Role      string           `json:"role"`
	Name      string           `json:"name"`
	PublicKey string           `json:"public_key"` // raw Ed25519 key, unpadded base64url
	Ceiling   *WorkloadCeiling `json:"ceiling,omitempty"`
	Audience  string           `json:"audience,omitempty"`
	Reason    string           `json:"reason"`
}

// WorkloadPrincipal is a principal as its host and the owner see it.
type WorkloadPrincipal struct {
	ID             string           `json:"id"`
	Ref            string           `json:"ref"`
	Role           string           `json:"role"`
	Name           string           `json:"name"`
	Host           string           `json:"host"`
	Enrollment     string           `json:"enrollment"`
	Address        string           `json:"address"`
	KeyFingerprint string           `json:"key_fingerprint"`
	Ceiling        *WorkloadCeiling `json:"ceiling,omitempty"`
	Audience       string           `json:"audience,omitempty"`
	Reason         string           `json:"reason"`
	Status         string           `json:"status"` // pending, active, denied, expired, revoked
	Created        int64            `json:"created"`
	Expires        int64            `json:"expires"` // while pending: when the proposal lapses
	Decided        int64            `json:"decided,omitempty"`
	OwnerNote      string           `json:"owner_note,omitempty"`
	// Automatic (0.24.0) is a launcher's automatic approval while it is on (decision
	// 261215-160000-01): the subset of its ceiling whose grants need no tap.
	Automatic *WorkloadAutomaticState `json:"automatic,omitempty"`
}

// WorkloadAutomatic is the part of a launcher's ceiling the owner signed as automatic: a grant
// request inside it is approved without a tap (decision 261215-160000-01). Every list is
// sorted, distinct, non-empty and inside the ceiling's; the fields are in alphabetical order so
// that encoding/json writes the canonical form the owner signs.
type WorkloadAutomatic struct {
	Audiences        []string `json:"audiences"`
	DurationSeconds  int      `json:"duration_seconds"`    // how long it stays on, from the tap (at most 24 h)
	MaxGrantsPerHour int      `json:"max_grants_per_hour"` // automatic grants of this launcher in any hour
	MaxTTLSeconds    int      `json:"max_ttl_seconds"`
	MaxUses          int      `json:"max_uses"`
	Operations       []string `json:"operations"`
	Organisations    []string `json:"organisations"`
	Projects         []string `json:"projects"`
	Resources        []string `json:"resources"`
}

// WorkloadAutomaticState is a launcher's automatic approval as the owner and the launcher see
// it.
type WorkloadAutomaticState struct {
	ID             string            `json:"id"`
	Subset         WorkloadAutomatic `json:"subset"`
	Since          int64             `json:"since"`
	Until          int64             `json:"until"`
	GrantsLastHour int               `json:"grants_last_hour"`
}

// WorkloadIn is POST /v2/workloads (launcher): one fresh workload.
type WorkloadIn struct {
	Organisation string `json:"organisation"`
	Project      string `json:"project"`
	Label        string `json:"label"`     // display only: never looked up, confers nothing
	ProofKey     string `json:"proof_key"` // raw Ed25519 key, unpadded base64url
	ProofPoP     string `json:"proof_pop"` // the proof key's signature (internal/workload.BindMessage)
}

// Workload is one workload (one job's run).
type Workload struct {
	ID                  string `json:"id"`
	Ref                 string `json:"ref"`
	Launcher            string `json:"launcher"`
	LauncherID          string `json:"launcher_id"`
	Host                string `json:"host"`
	Organisation        string `json:"organisation"`
	Project             string `json:"project"`
	Label               string `json:"label"`
	ProofKeyFingerprint string `json:"proof_key_fingerprint"`
	Status              string `json:"status"` // active, ended
	Created             int64  `json:"created"`
	Ended               int64  `json:"ended,omitempty"`
	EndReason           string `json:"end_reason,omitempty"`
}

// WorkloadGrantIn is POST /v2/workloads/{id}/grants (launcher).
type WorkloadGrantIn struct {
	Audience   string `json:"audience"`
	Resource   string `json:"resource"`
	Operation  string `json:"operation"`
	TTLSeconds int    `json:"ttl_seconds"`
	MaxUses    int    `json:"max_uses"`
	Reason     string `json:"reason"`
}

// WorkloadGrant is a grant request and, once approved, the grant.
type WorkloadGrant struct {
	ID                  string `json:"id"`
	Ref                 string `json:"ref"`
	Workload            string `json:"workload"`
	Label               string `json:"label"`
	Launcher            string `json:"launcher"`
	LauncherID          string `json:"launcher_id"`
	LauncherKey         string `json:"launcher_key"`
	Host                string `json:"host"`
	Enrollment          string `json:"enrollment"`
	Address             string `json:"address"`
	OrgID               string `json:"org_id"`
	Organisation        string `json:"organisation"`
	Project             string `json:"project"`
	ProofKeyFingerprint string `json:"proof_key_fingerprint"`
	Audience            string `json:"audience"`
	Resource            string `json:"resource"`
	Operation           string `json:"operation"`
	TTLSeconds          int    `json:"ttl_seconds"`
	MaxUses             int    `json:"max_uses"`
	Uses                int    `json:"uses"`
	Reason              string `json:"reason"`
	Status              string `json:"status"` // pending, approved, denied, expired, cancelled, revoked
	Created             int64  `json:"created"`
	Deadline            int64  `json:"deadline"`            // while pending: when the request lapses
	NotAfter            int64  `json:"not_after,omitempty"` // once approved: when the grant ends
	Decided             int64  `json:"decided,omitempty"`
	ApproveURL          string `json:"approve_url,omitempty"`
	OwnerNote           string `json:"owner_note,omitempty"`
	// Automatic (0.24.0) is the ID of the launcher's automatic approval that approved this
	// grant without a tap; empty when a person approved it.
	Automatic string `json:"automatic,omitempty"`
}

// WorkloadList is GET /v2/workloads (launcher, 0.24.0): the launcher itself, its workloads
// that have not ended and their grant requests and grants still in force.
type WorkloadList struct {
	Principal WorkloadPrincipal `json:"principal"`
	Workloads []Workload        `json:"workloads"`
	Grants    []WorkloadGrant   `json:"grants"`
}

// WorkloadCheckIn is POST /v2/workload/check (resource): the proof the resource received and
// its own reading of the request it is about to serve.
type WorkloadCheckIn struct {
	Proof      string `json:"proof"`
	Resource   string `json:"resource"`
	Operation  string `json:"operation"`
	BodySHA256 string `json:"body_sha256"` // lowercase hex SHA-256 of the request body
}

// Check reasons (WorkloadCheck.Reason when Allow is false).
const (
	CheckInvalidProof  = "invalid_proof"  // malformed, unknown grant, or not signed by the grant's key
	CheckStaleProof    = "stale_proof"    // issued too long ago or in the future
	CheckReplay        = "replay"         // this proof (its jti) was presented before
	CheckWrongAudience = "wrong_audience" // the proof or grant is for another resource service
	CheckOutOfScope    = "out_of_scope"   // resource, operation or body differ from the grant or the proof
	CheckNotApproved   = "not_approved"   // pending, denied, cancelled or lapsed
	CheckExpired       = "expired"
	CheckRevoked       = "revoked" // the grant, its workload or its launcher ended
	CheckNotAdmitted   = "not_admitted"
	CheckExhausted     = "exhausted" // the grant's uses are spent
)

// WorkloadCheck is the check's answer. A denial is a 200 with Allow false; any other answer
// (or none) means the check is unavailable, and the resource must refuse.
type WorkloadCheck struct {
	Allow        bool   `json:"allow"`
	Reason       string `json:"reason,omitempty"`
	Grant        string `json:"grant,omitempty"`
	Workload     string `json:"workload,omitempty"`
	Launcher     string `json:"launcher,omitempty"`
	Organisation string `json:"organisation,omitempty"`
	Project      string `json:"project,omitempty"`
	Resource     string `json:"resource,omitempty"`
	Operation    string `json:"operation,omitempty"`
	NotAfter     int64  `json:"not_after,omitempty"`
	Uses         int    `json:"uses,omitempty"`
	MaxUses      int    `json:"max_uses,omitempty"`
}

// WorkloadView is GET /api/ui/workloads (owner session; an organisation's approver sees the
// grants and workloads of its organisations only, and no principals).
type WorkloadView struct {
	Principals []WorkloadPrincipal `json:"principals"` // pending and active
	Grants     []WorkloadGrant     `json:"grants"`     // pending and live
	Workloads  []Workload          `json:"workloads"`  // active
	// Owner (0.24.0): the session is the owner's (else an organisation's approver).
	Owner bool `json:"owner"`
	// Projects (0.24.0): the project tags on live Vault items, by organisation slug.
	Projects map[string][]string `json:"projects"`
}

// WorkloadPrincipalRecord is the canonical params of principal-approve and principal-deny
// (fields in alphabetical order: encoding/json writes the signed form).
type WorkloadPrincipalRecord struct {
	Address    string           `json:"address"`
	Audience   string           `json:"audience"`
	Ceiling    *WorkloadCeiling `json:"ceiling"`
	Enrollment string           `json:"enrollment"`
	Host       string           `json:"host"`
	Key        string           `json:"key"`
	Name       string           `json:"name"`
	Principal  string           `json:"principal"`
	Role       string           `json:"role"`
}

// WorkloadGrantRecord is the canonical params of grant-approve and grant-deny (alphabetical).
// The reason and the label are not in it: free text a host wrote is never signed.
type WorkloadGrantRecord struct {
	Audience     string `json:"audience"`
	Enrollment   string `json:"enrollment"`
	Grant        string `json:"grant"`
	Host         string `json:"host"`
	Launcher     string `json:"launcher"`
	LauncherID   string `json:"launcher_id"`
	LauncherKey  string `json:"launcher_key"`
	MaxUses      int    `json:"max_uses"`
	Operation    string `json:"operation"`
	OrgID        string `json:"org_id"`
	Organisation string `json:"organisation"`
	Project      string `json:"project"`
	ProofKey     string `json:"proof_key"`
	Resource     string `json:"resource"`
	TTLSeconds   int    `json:"ttl_seconds"`
	Workload     string `json:"workload"`
}

// WorkloadAutomaticRecord is the canonical params of automatic-on (alphabetical): the launcher
// and the subset of its ceiling the owner makes automatic.
type WorkloadAutomaticRecord struct {
	Automatic  WorkloadAutomatic `json:"automatic"`
	Enrollment string            `json:"enrollment"`
	Host       string            `json:"host"`
	Key        string            `json:"key"`
	Name       string            `json:"name"`
	Principal  string            `json:"principal"`
}

// WorkloadChallengeIn is POST /api/ui/workloads/challenge: a decision about a principal or a
// grant, or (automatic-on) the subset of a launcher's ceiling the owner chose.
type WorkloadChallengeIn struct {
	Action    string             `json:"action"`
	ID        string             `json:"id"`
	Automatic *WorkloadAutomatic `json:"automatic,omitempty"`
}

// WorkloadRevokeIn is POST /api/ui/workloads/revoke (session; it only takes access away).
type WorkloadRevokeIn struct {
	What string `json:"what"` // grant, workload, principal, automatic (ID: the launcher's)
	ID   string `json:"id"`
}

// ItemTagIn is POST /api/ui/seal/vault/tags (0.24.0, session): add or remove one project tag
// on a Vault item. A tag grants nothing (decision 261215-160000-01).
type ItemTagIn struct {
	SetID  string `json:"set_id"`
	Add    string `json:"add,omitempty"`
	Remove string `json:"remove,omitempty"`
}

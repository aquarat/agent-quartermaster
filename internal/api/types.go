// Package api holds the wire types shared by aqmasd (server), aqmas (CLI) and the web UI.
// It is the contract between the parallel workstreams: change it only by agreement, and keep
// docs/API.md in step.
package api

import (
	"encoding/json"
	"time"
)

// Error is the body of every non-2xx response.
type Error struct {
	Code    string `json:"error"`   // see the Err* constants
	Message string `json:"message"` // human text
}

// Status values for requests, enrollments and grants.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
	StatusRevoked  = "revoked"
	// StatusCancelled: the requesting host withdrew a pending request (POST /v1/requests/{id}/cancel).
	StatusCancelled = "cancelled"
)

// Error codes (Error.Code).
const (
	ErrBadRequest      = "bad_request"
	ErrUnauthenticated = "unauthenticated"
	ErrForbidden       = "forbidden"
	ErrNotFound        = "not_found"
	// ErrNotAdmitted (HTTP 404, like not_found): the calling host is enrolled but holds no
	// active admission to any organisation. Sent in place of not_found for that host only.
	ErrNotAdmitted = "not_admitted"
	// ErrScopeMissing and ErrScopeUntested (409, 0.15.0): a first write into an organisation
	// whose encryption (scope) key does not exist yet, or exists but no passkey has opened it.
	ErrScopeMissing  = "scope_missing"
	ErrScopeUntested = "scope_untested"
	// ErrPRFMissing (HTTP 423, 0.15.0): a "Create and admit" tap that should carry the new
	// organisation's key came without a PRF result; the page then creates it without one.
	ErrPRFMissing  = "prf_missing"
	ErrConflict    = "conflict"
	ErrExpired     = "expired"
	ErrDenied      = "denied"
	ErrRateLimited = "rate_limited" // HTTP 429: too many pending requests/enrollments
	ErrInternal    = "internal"
	// ErrConfigReview (HTTP 409): the broker's configuration changed for what was asked for (an
	// SSH target, Cloudflare) and the owner has not reviewed the change yet. Asking again does
	// not help until the owner has (docs/ORGANISATIONS.md "Configuration changes").
	ErrConfigReview = "config_review"
	// ErrHeld (HTTP 409, decision 261205-093808-01): the Cloudflare item is held (its
	// configuration chain does not match its anchor, its token reaches another account, or its
	// guard rails differ from the account's) until the owner acts in the Vault. Asking again
	// does not help.
	ErrHeld = "held"
	// ErrCommandUnreadable (HTTP 400, 0.18.0): the static analysis of an exec command
	// (docs/EXEC.md §5.1) refused it before the owner was asked: it is too dynamic or too
	// obfuscated to read. The message names what, and how to write a plainer command.
	ErrCommandUnreadable = "command_unreadable"
)

// Request kinds. KindSSH since milestone 1; KindCloudflare since milestone 2 (cloudflare.go).
const (
	KindSSH        = "ssh"
	KindCloudflare = "cloudflare"
)

// Byte limits the server enforces on untrusted text (UTF-8 bytes, not characters).
const (
	MaxReasonBytes    = 500  // AccessRequest.Reason, EnrollRequest.Note
	MaxSessionIDBytes = 128  // Requester.SessionID
	MaxCWDBytes       = 1024 // Requester.CWD
)

// ---- Host enrollment (agent API, no client certificate) ----

// EnrollTokenHeader carries EnrollRequest.PollToken on GET /v1/enroll/{id}.
const EnrollTokenHeader = "X-Aqmas-Enroll-Token"

type EnrollRequest struct {
	Class                  string   `json:"class,omitempty"`
	Hostname               string   `json:"hostname"`
	CSRPEM                 string   `json:"csr_pem"`
	SSHHostKeyFingerprints []string `json:"ssh_host_key_fingerprints,omitempty"`
	Note                   string   `json:"note,omitempty"`
	// PollToken is a random secret (32-128 characters) the enrolling host keeps; only a poll
	// that presents it in EnrollTokenHeader sees the status and collects the certificate.
	PollToken string `json:"poll_token"`
}

type EnrollResponse struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	ApproveURL  string `json:"approve_url"`
	PollAfterMS int    `json:"poll_after_ms"`
}

type EnrollStatus struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	OwnerNote     string `json:"owner_note,omitempty"`      // the owner's reason for refusing, if they gave one
	ClientCertPEM string `json:"client_cert_pem,omitempty"` // returned once
	CACertPEM     string `json:"ca_cert_pem,omitempty"`     // client CA, returned with the cert
}

// ---- Access requests (agent API, client certificate required) ----

type Requester struct {
	Tool      string `json:"tool"` // claude-code, opencode, owner-cli, other (self-reported, untrusted)
	SessionID string `json:"session_id,omitempty"`
	CWD       string `json:"cwd,omitempty"`
	PID       int    `json:"pid,omitempty"`
	User      string `json:"user"`
}

type SSHRequest struct {
	TargetHost string `json:"target_host"`
	LoginUser  string `json:"login_user"`
	PublicKey  string `json:"public_key"` // ephemeral ed25519, authorized_keys format
}

type AccessRequest struct {
	Indefinite bool               `json:"indefinite,omitempty"`
	Kind       string             `json:"kind"`
	SSH        *SSHRequest        `json:"ssh,omitempty"`
	Exec       *ExecRequest       `json:"exec,omitempty"`       // kind "exec" (exec.go)
	Cloudflare *CloudflareRequest `json:"cloudflare,omitempty"` // kind "cloudflare" (milestone 2)
	Reason     string             `json:"reason"`               // untrusted, display only, max 500 chars
	TTLSeconds int                `json:"ttl_seconds"`
	Requester  Requester          `json:"requester"`
}

type RequestCreated struct {
	ID          string    `json:"id"`
	Status      string    `json:"status"`
	ApproveURL  string    `json:"approve_url"`
	PollAfterMS int       `json:"poll_after_ms"`
	ExpiresAt   time.Time `json:"expires_at"` // when an undecided request expires
	// Item (kind "cloudflare"): the path of the Cloudflare item the request was bound to
	// (decision 261205-093808-01 item 6). A client that named an item refuses an answer
	// without it.
	Item string `json:"item,omitempty"`
}

type SSHGrant struct {
	Certificate    string   `json:"certificate"` // OpenSSH user certificate, authorized_keys format
	Principals     []string `json:"principals"`
	TargetHost     string   `json:"target_host"`
	TargetAddress  string   `json:"target_address"`
	TargetPort     int      `json:"target_port"`
	LoginUser      string   `json:"login_user"`
	KnownHostsLine string   `json:"known_hosts_line,omitempty"`
}

type Grant struct {
	Indefinite bool       `json:"indefinite,omitempty"`
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	NotBefore  time.Time  `json:"not_before"`
	NotAfter   time.Time  `json:"not_after"`
	SSH        *SSHGrant  `json:"ssh,omitempty"`
	Exec       *ExecGrant `json:"exec,omitempty"` // kind "exec"
	// Cloudflare is set for kind "cloudflare" (milestone 2).
	Cloudflare *CloudflareGrant `json:"cloudflare,omitempty"`
}

type RequestStatus struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Status       string     `json:"status"`
	OwnerNote    string     `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
	// DecidedBy (kind "exec"): owner, template:<name>, standing.
	DecidedBy string `json:"decided_by,omitempty"`
	Grant     *Grant `json:"grant,omitempty"`
}

type GrantSummary struct {
	Indefinite  bool           `json:"indefinite,omitempty"`
	ScopedFacts map[string]any `json:"scoped_facts,omitempty"`
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Status      string         `json:"status"`
	TargetHost  string         `json:"target_host,omitempty"`
	LoginUser   string         `json:"login_user,omitempty"`
	NotBefore   time.Time      `json:"not_before"`
	NotAfter    time.Time      `json:"not_after"`
	// RequestingHost is set in the web UI's state (who holds the access); the agent API's
	// GET /v1/grants omits it (always the calling host).
	RequestingHost string `json:"requesting_host,omitempty"`
	// Kind "cloudflare" (milestone 2): scope, canonical scope parameters and mode.
	Scope       string `json:"scope,omitempty"`
	ScopeParams string `json:"scope_params,omitempty"`
	Mode        string `json:"mode,omitempty"`
	// Item (kind "cloudflare"): the path of the Cloudflare item the grant is for.
	Item string `json:"item,omitempty"`
	// NotAddressBound (web UI state, kind "ssh"): the issued certificate carries no
	// source-address option (a target with source_address = false): a copy works from any
	// address until it expires.
	NotAddressBound bool `json:"not_address_bound,omitempty"`
}

// SSHCA is the body of GET /v1/ssh-ca: the SSH user CA that signs every grant certificate.
type SSHCA struct {
	PublicKey   string `json:"public_key"`  // authorized_keys format
	Fingerprint string `json:"fingerprint"` // SHA256:<base64>, as ssh-keygen -l prints it
}

type GrantList struct {
	Grants []GrantSummary `json:"grants"`
}

// ---- Web UI API ----

type PendingSSH struct {
	Principal       string `json:"principal"`
	RequestedTarget string `json:"requested_target"`
	TargetAddress   string `json:"target_address"`
	TargetPort      int    `json:"target_port"`
	TargetHost      string `json:"target_host"`
	LoginUser       string `json:"login_user"`
	KeyFingerprint  string `json:"key_fingerprint"`
}

// PendingEnrollment is the enrollment detail of a PendingItem with kind "enrollment".
type PendingEnrollment struct {
	ReplacesID             string   `json:"replaces_id"`
	MaxSSHSeconds          int      `json:"max_ssh_seconds"`
	MaxStandingHours       int      `json:"max_standing_hours"`
	Class                  string   `json:"class"`
	CSRFingerprint         string   `json:"csr_fingerprint"`           // SHA256:<hex> of the CSR's PKIX public key
	SSHHostKeyFingerprints []string `json:"ssh_host_key_fingerprints"` // as reported by the host (untrusted)
	ReplacesExisting       bool     `json:"replaces_existing"`         // approving revokes the current host of that name
}

// PendingItem is an SSH request (kind "ssh") or a host enrollment (kind "enrollment") in the
// web UI. For enrollments requesting_host is the proposed name, reason the enroll note, and
// ttl_requested/ttl_max are 0.
type PendingItem struct {
	ScopedFacts       map[string]any     `json:"scoped_facts,omitempty"`
	MaxStandingHours  int                `json:"max_standing_hours"`
	ID                string             `json:"id"`
	Kind              string             `json:"kind"` // ssh, enrollment, cloudflare
	CreatedAt         time.Time          `json:"created_at"`
	ExpiresAt         time.Time          `json:"expires_at"`
	RequestingHost    string             `json:"requesting_host"`
	RequestingAddress string             `json:"requesting_address"`
	Requester         Requester          `json:"requester"`
	Reason            string             `json:"reason"`
	SSH               *PendingSSH        `json:"ssh,omitempty"`
	Exec              *PendingExec       `json:"exec,omitempty"` // kind "exec"
	TTLRequested      int                `json:"ttl_requested"`
	TTLMax            int                `json:"ttl_max"`
	Risk              string             `json:"risk"` // normal, high
	SimilarRecent     int                `json:"similar_recent"`
	Enrollment        *PendingEnrollment `json:"enrollment,omitempty"`
	Cloudflare        *PendingCloudflare `json:"cloudflare,omitempty"` // kind "cloudflare" (milestone 2)
	Bastion           *PendingBastion    `json:"bastion,omitempty"`    // kind "bastion" (bastion.go)
	Setup             *PendingSetup      `json:"setup,omitempty"`      // kind "setup": a task queued by an agent
	// Status is set by GET /api/ui/requests/{id} and /api/ui/enrollments/{id} (the item may
	// have been decided since); UIState.pending items are always pending and omit it.
	Status string `json:"status,omitempty"`
}

type StandingApproval struct {
	Indefinite     bool           `json:"indefinite,omitempty"`
	ScopedFacts    map[string]any `json:"scoped_facts,omitempty"`
	ID             string         `json:"id"`
	RequestingHost string         `json:"requesting_host"`
	Kind           string         `json:"kind"`
	TargetHost     string         `json:"target_host"`
	LoginUser      string         `json:"login_user"`
	MaxTTLSeconds  int            `json:"max_ttl_seconds"`
	ExpiresAt      time.Time      `json:"expires_at"`
	Uses           int            `json:"uses"`
	// Kind "cloudflare" (milestone 2); TargetHost and LoginUser are empty then.
	Scope       string `json:"scope,omitempty"`
	ScopeParams string `json:"scope_params,omitempty"`
	Mode        string `json:"mode,omitempty"`
	// Item (kind "cloudflare"): the path of the Cloudflare item the rule is for.
	Item string `json:"item,omitempty"`
}

type AuditEntry struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"` // owner, host:<name>, system
	Action string    `json:"action"`
	Object string    `json:"object"` // request:<id>, grant:<id>, enrollment:<id>, ...
	Detail string    `json:"detail,omitempty"`
}

type UIOwner struct {
	Name     string `json:"name"`
	Passkeys int    `json:"passkeys"`
}

type UIState struct {
	SealEnabled      bool               `json:"seal_enabled,omitempty"`
	CatalogueEnabled bool               `json:"catalogue_enabled,omitempty"`
	Owner            UIOwner            `json:"owner"`
	Pending          []PendingItem      `json:"pending"`
	Standing         []StandingApproval `json:"standing"`
	Grants           []GrantSummary     `json:"grants"` // active grants, newest first, with requesting_host
	Recent           []AuditEntry       `json:"recent"`
	Passkeys         []PasskeyInfo      `json:"passkeys"` // the owner's passkeys, oldest first
	// BastionRootUntil is set while a root certificate for the bastion is unexpired and
	// unrevoked (the UI shows a banner on every page).
	BastionRootUntil *time.Time `json:"bastion_root_until,omitempty"`
	// ConfigChanged: the configuration file differs from the pinned one and parts of it are
	// held back until the owner reviews the change (GET /api/ui/config/review).
	ConfigChanged bool `json:"config_changed,omitempty"`
}

// Passkey icon keys (PasskeyInfo.Icon); the web UI draws one glyph per key.
const (
	PasskeyIconApple       = "apple"
	PasskeyIconBitwarden   = "bitwarden"
	PasskeyIconOnePassword = "onepassword"
	PasskeyIconGoogle      = "google"
	PasskeyIconChrome      = "chrome"
	PasskeyIconWindows     = "windows"
	PasskeyIconMicrosoft   = "microsoft"
	PasskeyIconSamsung     = "samsung"
	PasskeyIconYubiKey     = "yubikey"
	PasskeyIconManager     = "manager" // another password manager
	PasskeyIconUnknown     = "unknown"
)

// PasskeyInfo is one registered owner passkey as the web UI lists it (public data only).
type PasskeyInfo struct {
	RawID    string     `json:"raw_id,omitempty"`
	TestedAt *time.Time `json:"unlock_tested_at,omitempty"`
	// ID is the hex of the first 16 bytes of SHA-256(credential ID): the passkey's id in
	// /api/ui/passkeys/{id}/... and in the canonical "passkey" object.
	ID            string `json:"id"`
	Nickname      string `json:"nickname"`
	Authenticator string `json:"authenticator"` // friendly name from the AAGUID, or "Unknown authenticator"
	Icon          string `json:"icon"`          // PasskeyIcon* key
	// AAGUID as a UUID string; "" when the authenticator reported none (all zeros).
	AAGUID     string   `json:"aaguid"`
	Transports []string `json:"transports"` // as the browser reported them at registration
	// BackupEligible: a synced (multi-device) passkey; false means device-bound (e.g. a
	// hardware security key). BackupState: currently backed up.
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	SignCount      uint32     `json:"sign_count"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	// Current: the passkey this web session signed in with.
	Current bool `json:"current"`
}

// MaxNicknameBytes limits a passkey nickname (UTF-8 bytes, no control or format characters).
const MaxNicknameBytes = 64

// UISession is the body of GET /api/ui/session (works without a session).
type UISession struct {
	Authenticated bool    `json:"authenticated"`
	Owner         UIOwner `json:"owner"`
}

// OK is the body of calls that only report success (login/finish, register/finish, logout).
type OK struct {
	OK bool `json:"ok"`
}

// RevokeResult is the body of /api/ui/standing/{id}/revoke and /api/ui/grants/{id}/revoke.
type RevokeResult struct {
	OK     bool   `json:"ok"`
	ID     string `json:"id"`
	Status string `json:"status"`
}

// CeremonyBegin is the response of login/begin and passkeys/register/begin. PublicKey is the
// bare WebAuthn options object (PublicKeyCredentialRequestOptions for login,
// PublicKeyCredentialCreationOptions for registration). The WebAuthn session state stays on
// the server, keyed by ChallengeID, which the matching finish call must send back.
type CeremonyBegin struct {
	ChallengeID string `json:"challenge_id"`
	PublicKey   any    `json:"public_key"`
}

// LoginFinish is the body of POST /api/ui/login/finish.
type LoginFinish struct {
	ChallengeID string          `json:"challenge_id"`
	Assertion   json.RawMessage `json:"assertion"` // PublicKeyCredential JSON from the browser
}

// RegisterBegin is the body of POST /api/ui/passkeys/register/begin: EnrollCode for the first
// passkey (from aqmasd passkey-enroll-code), otherwise a session plus ChallengeID/Assertion
// for a {"action":"add","object":"passkey"} challenge from POST /api/ui/passkeys/challenge.
type RegisterBegin struct {
	EnrollCode  string          `json:"enroll_code,omitempty"`
	ChallengeID string          `json:"challenge_id,omitempty"`
	Assertion   json.RawMessage `json:"assertion,omitempty"`
}

// RegisterFinish is the body of POST /api/ui/passkeys/register/finish. Name is the nickname;
// empty means "name it after the authenticator" (made unique with a " 2", " 3"... suffix).
type RegisterFinish struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"` // PublicKeyCredential JSON from the browser
	Name        string          `json:"name,omitempty"`
}

// RegisterResult is the response of POST /api/ui/passkeys/register/finish.
type RegisterResult struct {
	OK      bool         `json:"ok"`
	Passkey *PasskeyInfo `json:"passkey,omitempty"`
}

// PasskeyChange is the response of POST /api/ui/passkeys/{id}/rename and /remove.
// SignedOut is true when the removed passkey was the one this session signed in with: the
// session has ended and the UI must sign in again.
type PasskeyChange struct {
	OK        bool   `json:"ok"`
	ID        string `json:"id"`
	Action    string `json:"action"`   // rename, remove
	Nickname  string `json:"nickname"` // the nickname after the change (rename) or of the removed passkey
	SignedOut bool   `json:"signed_out"`
}

// ChallengeRequest asks for a WebAuthn challenge that commits to one exact action.
type ChallengeRequest struct {
	StandingSeconds    int    `json:"standing_seconds,omitempty"`
	Plan               string `json:"plan,omitempty"`
	Indefinite         bool   `json:"indefinite,omitempty"`
	StandingIndefinite bool   `json:"standing_indefinite,omitempty"`
	Action             string `json:"action"` // approve, deny (requests, enrollments); revoke (standing, grants); add, rename, remove (passkeys)
	TTLSeconds         int    `json:"ttl_seconds,omitempty"`
	StandingHours      int    `json:"standing_hours,omitempty"`
	Nickname           string `json:"nickname,omitempty"` // passkey rename: the new nickname
	// CloseBuckets is the owner's choice on a root bastion card in a sealed store: close
	// every open bucket before the certificate is issued. Required there, refused elsewhere.
	CloseBuckets *bool `json:"close_buckets,omitempty"`
}

// ChallengeResponse carries the WebAuthn PublicKeyCredentialRequestOptions as raw JSON so the
// browser can pass it to navigator.credentials.get after base64url decoding, plus the exact
// canonical action text the challenge commits to (shown to the owner).
type ChallengeResponse struct {
	ChallengeID string     `json:"challenge_id"`
	Canonical   string     `json:"canonical"`
	PublicKey   any        `json:"public_key"`
	Open        *OpenOffer `json:"open,omitempty"`
}

// OpenOffer is the bucket-open descriptor of an approval tap (docs/BUCKETS.md
// §4.2): canonical JSON the page verifies, shows and binds into the challenge.
type OpenOffer struct {
	Descriptor string `json:"descriptor"`
	// Browsers lists the (passkey, remembered browser) pairs that can open every
	// scope of the descriptor (docs/BUCKETS.md §13). A hint for the page, which
	// compares it with the key its own profile holds; it is not signed.
	Browsers []BrowserOpener `json:"browsers,omitempty"`
}

// BrowserOpener is one passkey's remembered browser: the passkey's raw
// credential ID (base64url), the browser key's fingerprint and its label.
type BrowserOpener struct {
	CredentialID string `json:"credential_id"`
	KeyID        string `json:"key_id"`
	Label        string `json:"label"`
}

// OpenPacket carries the passkey's key-encryption keys, HPKE-sealed by the page
// to the descriptor's recipient (docs/BUCKETS.md §4.3). Unpadded base64url.
type OpenPacket struct {
	AttemptID  string `json:"attempt_id"`
	Enc        string `json:"enc"`
	Ciphertext string `json:"ciphertext"`
}

// DecideRequest carries the assertion for a previously issued challenge.
type DecideRequest struct {
	ChallengeID string          `json:"challenge_id"`
	Assertion   json.RawMessage `json:"assertion"` // PublicKeyCredential JSON from the browser
	Open        *OpenPacket     `json:"open,omitempty"`
	// Note is the owner's reason for a refusal, shown to the agent that asked: optional, at
	// most 500 characters, not part of what the passkey signs. Refused on anything else.
	Note string `json:"note,omitempty"`
}

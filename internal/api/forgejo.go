package api

import "github.com/aquarat/agent-quartermaster/internal/fjaccess"

// Forgejo through aqmas (docs/FORGEJO.md). Calls act as the item's bot account. Times are
// Unix milliseconds, like the GitHub routes.

// KindForgejo is the Vault kind of an item holding a Forgejo bot account's token.
const KindForgejo = "forgejo"

// Agent-API headers of the Forgejo proxy (the same names as GitHub's).
const (
	HeaderFJGrant = "X-Aqmas-Grant" // one grant ID
	HeaderFJError = "X-Aqmas-Error"
	HeaderFJNeeds = "X-Aqmas-Needs" // aqmas fj flags a grant would need
)

// FJBinding is an item as an admitted host sees it (GET /v2/forgejo/item).
type FJBinding struct {
	Path                string `json:"path"`
	Title               string `json:"title"`
	Org                 string `json:"org"`
	Service             string `json:"service"`
	Set                 string `json:"set"`
	Revision            int    `json:"revision"`
	ServiceRevision     int    `json:"service_revision"`
	PolicyRevision      int    `json:"policy_revision"`
	AdmissionGeneration int    `json:"admission_generation"`
	Enrollment          string `json:"enrollment"`
	Host                string `json:"host"`
	Class               string `json:"class"`
	DefaultSeconds      int    `json:"default_seconds"`
	SoftCapSeconds      int    `json:"soft_cap_seconds"`
	BaseURL             string `json:"base_url"`
	Login               string `json:"login"`
	UserID              int64  `json:"user_id"`
	// CloneHosts are the host names a `git remote` of a repository on this Forgejo uses (the
	// web host, and the SSH host when the broker learnt it): how the CLI recognises one.
	CloneHosts []string        `json:"clone_hosts"`
	Bounds     fjaccess.Bounds `json:"bounds"`
}

// FJRequestIn is the body of POST /v2/forgejo/requests.
type FJRequestIn struct {
	Binding      FJBinding `json:"binding"`
	Reason       string    `json:"reason"`
	Repositories []string  `json:"repositories"`
	Level        string    `json:"level"`
	Caps         []string  `json:"caps"`
	TTLSeconds   int       `json:"ttl_seconds"`
	// Registry: owners whose container registry the grant would reach (with the registry
	// capability; docs/FORGEJO.md §6).
	Registry []string `json:"registry,omitempty"`
}

// FJGrant is an approved request as the host sees it.
type FJGrant struct {
	ID           string   `json:"id"`
	Until        int64    `json:"until"`
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
	Registry     []string `json:"registry,omitempty"`
	Standing     bool     `json:"standing"`
}

// FJRequest is a request and, once approved, its grant.
type FJRequest struct {
	ID           string   `json:"id"`
	Ref          string   `json:"ref"`
	Status       string   `json:"status"` // pending approved denied expired cancelled revoked
	OwnerNote    string   `json:"owner_note,omitempty"`
	ApproveURL   string   `json:"approve_url"`
	CreatedAt    int64    `json:"created_at"`
	ExpiresAt    int64    `json:"expires_at"`
	Path         string   `json:"path"`
	Login        string   `json:"login"`
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
	TTLSeconds   int      `json:"ttl_seconds"`
	Registry     []string `json:"registry,omitempty"`
	Grant        *FJGrant `json:"grant,omitempty"`
}

// FJGrantList is GET /v2/forgejo/grants.
type FJGrantList struct {
	Grants []FJRequest `json:"grants"`
}

// FJIssueIn is the body of POST /v2/forgejo/issues: an issue filed with its exact text. Body
// is without the footer (the broker adds it).
type FJIssueIn struct {
	Binding    FJBinding `json:"binding"`
	Reason     string    `json:"reason"`
	Repository string    `json:"repository"`
	Title      string    `json:"title"`
	Body       string    `json:"body"`
	Labels     []string  `json:"labels"`
}

// FJIssue is an issue request as its host sees it. Status: pending, filed, failed, denied,
// expired, cancelled.
type FJIssue struct {
	ID         string   `json:"id"`
	Ref        string   `json:"ref"`
	Status     string   `json:"status"`
	OwnerNote  string   `json:"owner_note,omitempty"`
	ApproveURL string   `json:"approve_url"`
	CreatedAt  int64    `json:"created_at"`
	ExpiresAt  int64    `json:"expires_at"`
	Path       string   `json:"path"`
	Repository string   `json:"repository"`
	Title      string   `json:"title"`
	Labels     []string `json:"labels"`
	Number     int64    `json:"number,omitempty"` // filed
	URL        string   `json:"url,omitempty"`    // filed
	Error      string   `json:"error,omitempty"`  // failed: what Forgejo answered
}

// FJCheck is what POST /api/ui/forgejo/check found out about a pasted URL and token.
type FJCheck struct {
	BaseURL    string   `json:"base_url"`
	Version    string   `json:"version"`
	Login      string   `json:"login"`
	UserID     int64    `json:"user_id"`
	Digest     string   `json:"digest"` // of the token: what the signed metadata names
	CloneHosts []string `json:"clone_hosts"`
	Warnings   []string `json:"warnings"`
}

// FJRecheck is what POST /api/ui/forgejo/recheck found out about an item's sealed token now.
type FJRecheck struct {
	SetID     string   `json:"set_id"`
	CheckedAt int64    `json:"checked_at"`
	OK        bool     `json:"ok"`
	Status    string   `json:"status"` // ok, refused, admin, other_user, forgejo_error, unreachable
	Problems  []string `json:"problems"`
}

// FJOwnerRequest is one Forgejo grant request, grant or rule on the owner's page.
type FJOwnerRequest struct {
	ID                  string   `json:"id"`
	Ref                 string   `json:"ref"`
	Kind                string   `json:"kind"` // "forgejo"
	Status              string   `json:"status"`
	Path                string   `json:"path"`
	SetID               string   `json:"set_id"`
	Host                string   `json:"host"`
	Address             string   `json:"address"`
	Enrollment          string   `json:"enrollment"`
	Class               string   `json:"class"`
	AdmissionGeneration int      `json:"admission_generation"`
	PolicyRevision      int      `json:"policy_revision"`
	ServiceRevision     int      `json:"service_revision"`
	Login               string   `json:"login"`
	Reason              string   `json:"reason"`
	CreatedAt           int64    `json:"created_at"`
	ExpiresAt           int64    `json:"expires_at"`
	Repositories        []string `json:"repositories"`
	Level               string   `json:"level"`
	Caps                []string `json:"caps"`
	Registry            []string `json:"registry,omitempty"`
	TTLSeconds          int      `json:"ttl_seconds"`
	HighRisk            bool     `json:"high_risk"`
	SoftCapSeconds      int      `json:"soft_cap_seconds"`
	StandingCapSeconds  int      `json:"standing_cap_seconds"`
	GrantRepositories   []string `json:"grant_repositories,omitempty"`
	GrantLevel          string   `json:"grant_level,omitempty"`
	GrantCaps           []string `json:"grant_caps,omitempty"`
	GrantRegistry       []string `json:"grant_registry,omitempty"`
	GrantTTLSeconds     int      `json:"grant_ttl_seconds,omitempty"`
	Until               int64    `json:"until,omitempty"`
	StandingUntil       int64    `json:"standing_until,omitempty"`
	Calls               int      `json:"calls"`
	Writes              int      `json:"writes"`
	ApprovedByRule      string   `json:"rule,omitempty"`
}

// FJOwnerIssue is one pending issue request on the owner's page: everything the card shows
// and the passkey signs (Body with the footer; BodySHA256 its hex SHA-256).
type FJOwnerIssue struct {
	ID                  string   `json:"id"`
	Ref                 string   `json:"ref"`
	Kind                string   `json:"kind"` // "forgejo-issue"
	Status              string   `json:"status"`
	Path                string   `json:"path"`
	SetID               string   `json:"set_id"`
	Host                string   `json:"host"`
	Address             string   `json:"address"`
	Enrollment          string   `json:"enrollment"`
	Class               string   `json:"class"`
	AdmissionGeneration int      `json:"admission_generation"`
	PolicyRevision      int      `json:"policy_revision"`
	ServiceRevision     int      `json:"service_revision"`
	Login               string   `json:"login"`
	BaseURL             string   `json:"base_url"` // signed with the decision
	Reason              string   `json:"reason"`
	CreatedAt           int64    `json:"created_at"`
	ExpiresAt           int64    `json:"expires_at"`
	Repository          string   `json:"repository"`
	Title               string   `json:"title"`
	Body                string   `json:"body"`
	BodySHA256          string   `json:"body_sha256"`
	Labels              []string `json:"labels"`
}

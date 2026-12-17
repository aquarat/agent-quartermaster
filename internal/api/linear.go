package api

import "github.com/aquarat/agent-quartermaster/internal/linaccess"

// Linear through aqmas (docs/LINEAR.md). Calls act as the owner (the item holds the owner's
// personal API key, restricted in Linear to the teams it may reach). Times are Unix
// milliseconds, like the GitHub and Forgejo routes.

// KindLinear is the Vault kind of an item holding a Linear personal API key.
const KindLinear = "linear"

// LinearUpstream is the one address the broker sends Linear calls to.
const LinearUpstream = "https://api.linear.app/graphql"

// Agent-API headers of the Linear proxy (the same names as GitHub's and Forgejo's).
const (
	HeaderLinGrant = "X-Aqmas-Grant" // one grant ID
	HeaderLinError = "X-Aqmas-Error"
	HeaderLinNeeds = "X-Aqmas-Needs" // aqmas linear flags a grant would need
)

// LinBinding is an item as an admitted host sees it (GET /v2/linear/item).
type LinBinding struct {
	Path                string           `json:"path"`
	Title               string           `json:"title"`
	Org                 string           `json:"org"`
	Service             string           `json:"service"`
	Set                 string           `json:"set"`
	Revision            int              `json:"revision"`
	ServiceRevision     int              `json:"service_revision"`
	PolicyRevision      int              `json:"policy_revision"`
	AdmissionGeneration int              `json:"admission_generation"`
	Enrollment          string           `json:"enrollment"`
	Host                string           `json:"host"`
	Class               string           `json:"class"`
	DefaultSeconds      int              `json:"default_seconds"`
	SoftCapSeconds      int              `json:"soft_cap_seconds"`
	ViewerID            string           `json:"viewer_id"`
	ViewerName          string           `json:"viewer_name"`
	Workspace           string           `json:"workspace"`     // the organisation's name
	WorkspaceKey        string           `json:"workspace_key"` // its URL key
	Teams               []linaccess.Team `json:"teams"`
	Bounds              linaccess.Bounds `json:"bounds"`
}

// LinRequestIn is the body of POST /v2/linear/requests.
type LinRequestIn struct {
	Binding    LinBinding `json:"binding"`
	Reason     string     `json:"reason"`
	Level      string     `json:"level"`
	Caps       []string   `json:"caps"`
	TTLSeconds int        `json:"ttl_seconds"`
}

// LinGrant is an approved request as the host sees it.
type LinGrant struct {
	ID       string   `json:"id"`
	Until    int64    `json:"until"`
	Level    string   `json:"level"`
	Caps     []string `json:"caps"`
	Standing bool     `json:"standing"`
}

// LinRequest is a request and, once approved, its grant.
type LinRequest struct {
	ID         string    `json:"id"`
	Ref        string    `json:"ref"`
	Status     string    `json:"status"` // pending approved denied expired cancelled revoked
	OwnerNote  string    `json:"owner_note,omitempty"`
	ApproveURL string    `json:"approve_url"`
	CreatedAt  int64     `json:"created_at"`
	ExpiresAt  int64     `json:"expires_at"`
	Path       string    `json:"path"`
	ViewerName string    `json:"viewer_name"`
	Level      string    `json:"level"`
	Caps       []string  `json:"caps"`
	TTLSeconds int       `json:"ttl_seconds"`
	Grant      *LinGrant `json:"grant,omitempty"`
}

// LinGrantList is GET /v2/linear/grants.
type LinGrantList struct {
	Grants []LinRequest `json:"grants"`
	// HostUsage is this host's Linear use in the last hour (0.24.0; absent from older brokers).
	HostUsage *LinHostUsage `json:"host_usage,omitempty"`
}

// LinHostUsage is what one host sent to Linear in the last hour, across all its grants and
// items, and the broker's caps on it ([linear] host_calls_per_hour and host_points_per_hour).
// Past a cap a call is refused with 429 rate_limited until enough of the hour has passed.
type LinHostUsage struct {
	Calls     int `json:"calls"`
	Points    int `json:"points"` // estimated complexity points
	CallsCap  int `json:"calls_cap"`
	PointsCap int `json:"points_cap"`
}

// LinCheck is what POST /api/ui/linear/check found out about a pasted key: who it acts as,
// the workspace and the teams it reaches.
type LinCheck struct {
	ViewerID     string           `json:"viewer_id"`
	ViewerName   string           `json:"viewer_name"`
	Admin        bool             `json:"admin"` // the key's user is a workspace admin
	Workspace    string           `json:"workspace"`
	WorkspaceID  string           `json:"workspace_id"`
	WorkspaceKey string           `json:"workspace_key"`
	Teams        []linaccess.Team `json:"teams"`
	Digest       string           `json:"digest"` // of the key: what the signed metadata names
	Warnings     []string         `json:"warnings"`
}

// LinRecheck is what POST /api/ui/linear/recheck found out about an item's sealed key now.
type LinRecheck struct {
	SetID     string           `json:"set_id"`
	CheckedAt int64            `json:"checked_at"`
	OK        bool             `json:"ok"`
	Status    string           `json:"status"` // ok, refused, other_user, other_workspace, linear_error, unreachable
	Problems  []string         `json:"problems"`
	Teams     []linaccess.Team `json:"teams"` // the teams the key reaches now (ok only)
}

// LinOwnerRequest is one Linear grant request, grant or rule on the owner's page.
type LinOwnerRequest struct {
	ID                  string   `json:"id"`
	Ref                 string   `json:"ref"`
	Kind                string   `json:"kind"` // "linear"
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
	ViewerID            string   `json:"viewer_id"`
	ViewerName          string   `json:"viewer_name"`
	Workspace           string   `json:"workspace"`
	Reason              string   `json:"reason"`
	CreatedAt           int64    `json:"created_at"`
	ExpiresAt           int64    `json:"expires_at"`
	Level               string   `json:"level"`
	Caps                []string `json:"caps"`
	TTLSeconds          int      `json:"ttl_seconds"`
	HighRisk            bool     `json:"high_risk"`
	SoftCapSeconds      int      `json:"soft_cap_seconds"`
	StandingCapSeconds  int      `json:"standing_cap_seconds"`
	GrantLevel          string   `json:"grant_level,omitempty"`
	GrantCaps           []string `json:"grant_caps,omitempty"`
	GrantTTLSeconds     int      `json:"grant_ttl_seconds,omitempty"`
	Until               int64    `json:"until,omitempty"`
	StandingUntil       int64    `json:"standing_until,omitempty"`
	Calls               int      `json:"calls"`
	Writes              int      `json:"writes"`
	ApprovedByRule      string   `json:"rule,omitempty"`
	// HostUsage is the requesting host's Linear use in the last hour, all its grants together.
	HostUsage LinHostUsage `json:"host_usage"`
}

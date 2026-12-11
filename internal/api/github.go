package api

import "github.com/aquarat/agent-quartermaster/internal/ghaccess"

// GitHub through the aqmas proxy (docs/GITHUB.md, docs/API.md "GitHub proxy"). Times are
// Unix milliseconds, like the signing routes.

// KindGitHub is the Vault kind of an item holding the owner's GitHub token.
const KindGitHub = "github"

// GitHub hosts the proxy serves; nothing else is ever forwarded with the token.
var GitHubHosts = []string{"github.com", "api.github.com", "uploads.github.com"}

// Agent-API headers of the proxy.
const (
	HeaderGHGrant   = "X-Aqmas-Grant" // the grants a host offers, comma-separated (at most 8)
	HeaderGHUsed    = "X-Aqmas-Grant-Used"
	HeaderGHError   = "X-Aqmas-Error"
	HeaderGHNeeds   = "X-Aqmas-Needs"   // aqmas gh flags a grant would need
	HeaderGHWarning = "X-Aqmas-Warning" // e.g. the token lacks a scope GitHub asked for
)

// GHBinding is an item as an admitted host sees it (GET /v2/github/item).
type GHBinding struct {
	Path                string          `json:"path"`
	Title               string          `json:"title"`
	Org                 string          `json:"org"`
	Service             string          `json:"service"`
	Set                 string          `json:"set"`
	Revision            int             `json:"revision"`
	ServiceRevision     int             `json:"service_revision"`
	PolicyRevision      int             `json:"policy_revision"`
	AdmissionGeneration int             `json:"admission_generation"`
	Enrollment          string          `json:"enrollment"`
	Host                string          `json:"host"`
	Class               string          `json:"class"`
	DefaultSeconds      int             `json:"default_seconds"`
	SoftCapSeconds      int             `json:"soft_cap_seconds"`
	Login               string          `json:"login"`
	UserID              int64           `json:"user_id"`
	WorkflowToken       bool            `json:"workflow_token"`
	Bounds              ghaccess.Bounds `json:"bounds"`
}

// GHRequestIn is the body of POST /v2/github/requests.
type GHRequestIn struct {
	Binding      GHBinding `json:"binding"`
	Reason       string    `json:"reason"`
	Repositories []string  `json:"repositories"`
	Level        string    `json:"level"`
	Caps         []string  `json:"caps"`
	TTLSeconds   int       `json:"ttl_seconds"`
}

// GHGrant is an approved request as the host sees it.
type GHGrant struct {
	ID           string   `json:"id"`
	Until        int64    `json:"until"`
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
	Standing     bool     `json:"standing"`
}

// GHRequest is a request and, once approved, its grant.
type GHRequest struct {
	ID           string   `json:"id"`
	Ref          string   `json:"ref"`
	Status       string   `json:"status"`               // pending approved denied expired cancelled revoked
	OwnerNote    string   `json:"owner_note,omitempty"` // the owner's reason for refusing, if they gave one
	ApproveURL   string   `json:"approve_url"`
	CreatedAt    int64    `json:"created_at"`
	ExpiresAt    int64    `json:"expires_at"`
	Path         string   `json:"path"`
	Login        string   `json:"login"`
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
	TTLSeconds   int      `json:"ttl_seconds"`
	Grant        *GHGrant `json:"grant,omitempty"`
}

// GHGrantList is GET /v2/github/grants.
type GHGrantList struct {
	Grants []GHRequest `json:"grants"`
}

// GHTokenRecord is the public description of one stored token (signed in Vault metadata).
// An absent workflow token is the zero record with Scopes [].
type GHTokenRecord struct {
	Digest    string   `json:"digest"`
	ExpiresAt string   `json:"expires_at"`
	Scopes    []string `json:"scopes"`
}

// GHCheck is what POST /api/ui/github/check found out about pasted tokens.
type GHCheck struct {
	Login    string        `json:"login"`
	UserID   int64         `json:"user_id"`
	Main     GHTokenRecord `json:"main"`
	Workflow GHTokenRecord `json:"workflow"`
	Warnings []string      `json:"warnings"`
}

// GHRecheck is what POST /api/ui/github/recheck found out about an item's sealed tokens: what
// GitHub says about them now. It changes nothing that was signed; only CheckedAt is recorded,
// and only when OK.
type GHRecheck struct {
	SetID     string `json:"set_id"`
	CheckedAt int64  `json:"checked_at"` // ms
	// OK: every token answered as the item's user.
	OK bool `json:"ok"`
	// Main and Workflow are the stored digests with the scopes and expiry GitHub reports now
	// (scopes [] and expires_at "" when GitHub refused the token or there is none).
	Main     GHTokenRecord `json:"main"`
	Workflow GHTokenRecord `json:"workflow"`
	// MainStatus, WorkflowStatus: "ok"; "refused" (401 only: the token is bad); "rate_limited"
	// (429, or 403 with no requests left); "github_error" (any other status, or an unreadable
	// answer); "unreachable"; "other_user"; "none" (no workflow token). Only "refused" and
	// "other_user" say something about the token itself.
	MainStatus     string   `json:"main_status"`
	WorkflowStatus string   `json:"workflow_status"`
	Problems       []string `json:"problems"`
}

// GHOwnerRequest is one GitHub request or grant on the owner's page.
type GHOwnerRequest struct {
	ID                   string   `json:"id"`
	Ref                  string   `json:"ref"`
	Kind                 string   `json:"kind"` // "github"
	Status               string   `json:"status"`
	Path                 string   `json:"path"`
	SetID                string   `json:"set_id"`
	Host                 string   `json:"host"`
	Address              string   `json:"address"`
	Enrollment           string   `json:"enrollment"`
	Class                string   `json:"class"`
	AdmissionGeneration  int      `json:"admission_generation"`
	PolicyRevision       int      `json:"policy_revision"`
	ServiceRevision      int      `json:"service_revision"`
	Login                string   `json:"login"`
	Reason               string   `json:"reason"`
	CreatedAt            int64    `json:"created_at"`
	ExpiresAt            int64    `json:"expires_at"`
	Repositories         []string `json:"repositories"`
	Level                string   `json:"level"`
	Caps                 []string `json:"caps"`
	TTLSeconds           int      `json:"ttl_seconds"`
	HighRisk             bool     `json:"high_risk"`
	SoftCapSeconds       int      `json:"soft_cap_seconds"`
	StandingCapSeconds   int      `json:"standing_cap_seconds"`
	GrantRepositories    []string `json:"grant_repositories,omitempty"`
	GrantLevel           string   `json:"grant_level,omitempty"`
	GrantCaps            []string `json:"grant_caps,omitempty"`
	GrantTTLSeconds      int      `json:"grant_ttl_seconds,omitempty"`
	Until                int64    `json:"until,omitempty"`
	StandingUntil        int64    `json:"standing_until,omitempty"`
	Calls                int      `json:"calls"`
	Writes               int      `json:"writes"`
	ApprovedByRule       string   `json:"rule,omitempty"`
	MainHasWorkflowScope bool     `json:"main_has_workflow_scope"`
}

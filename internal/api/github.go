package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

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

// GHRequestHeaders are the request headers the GitHub proxy passes on to GitHub, as GitHub
// spells them; both the local proxy and aqmasd drop every other header of a call
// (Authorization and Cookie included; aqmasd adds its own Authorization). The first ten go on
// as they are, the last two only as GHForwardHeader allows (docs/GITHUB.md §3.1, decision
// 261223-144245-01).
var GHRequestHeaders = []string{"Accept", "Accept-Encoding", "Content-Type", "Content-Encoding", "Git-Protocol", "User-Agent",
	"X-GitHub-Api-Version", "If-None-Match", "If-Modified-Since", "Range", "Time-Zone", "GraphQL-Features"}

// GHGraphQLFeatures are the feature names passed on in GraphQL-Features. gh sends merge_queue
// with every GraphQL call. A name is added here only once what it switches on has been read
// against the route catalogue: a feature may add fields, arguments or behaviour to GraphQL.
var GHGraphQLFeatures = []string{"merge_queue"}

// GHForwardHeader is what the proxy passes on of one request header (its values as received)
// of a call to host and escaped path: nil when the header is dropped.
//
//   - Time-Zone (api.github.com): one IANA zone name. GitHub stamps what a write creates in
//     that zone when the call gives no time of its own.
//   - GraphQL-Features (POST api.github.com/graphql): the names of GHGraphQLFeatures among the
//     comma-separated values, the others dropped.
func GHForwardHeader(host, path, name string, values []string) []string {
	if len(values) == 0 {
		return nil
	}
	switch name = http.CanonicalHeaderKey(name); name {
	case "Time-Zone":
		if host != "api.github.com" || len(values) != 1 || !ghTimeZone(values[0]) {
			return nil
		}
		return []string{values[0]}
	case "Graphql-Features":
		if host != "api.github.com" || path != "/graphql" {
			return nil
		}
		var keep []string
		for _, v := range values {
			for _, f := range strings.Split(v, ",") {
				if f = strings.TrimSpace(f); slices.Contains(GHGraphQLFeatures, f) && !slices.Contains(keep, f) {
					keep = append(keep, f)
				}
			}
		}
		if len(keep) == 0 {
			return nil
		}
		return []string{strings.Join(keep, ",")}
	}
	for _, k := range GHRequestHeaders {
		if http.CanonicalHeaderKey(k) == name {
			return slices.Clone(values)
		}
	}
	return nil
}

// ghTimeZone: the shape of an IANA zone name (Europe/Amsterdam, Etc/GMT+1, UTC): parts of
// letters, digits, "_", "+" and "-" that start with a letter, joined by "/", 64 bytes at most.
func ghTimeZone(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || !(part[0] >= 'A' && part[0] <= 'Z' || part[0] >= 'a' && part[0] <= 'z') {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			switch {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '+', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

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

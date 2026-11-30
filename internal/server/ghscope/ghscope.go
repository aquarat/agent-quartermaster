// Package ghscope decides what one call through the GitHub proxy needs (docs/GITHUB.md §3.3):
// which repositories it touches, at which level, with which capabilities. It reads the
// method, the escaped path, the query and, where a rule needs it, the start of the body; for
// GraphQL it parses the document against GitHub's public schema and resolves node IDs through
// a Resolver. A call it cannot attribute is refused. No I/O except through the Resolver.
package ghscope

import (
	"context"
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// Request is one call as the proxy received it.
type Request struct {
	Host     string // github.com, api.github.com or uploads.github.com
	Method   string
	Path     string // escaped, as received, starting with "/"
	RawQuery string
	Header   http.Header
	// Body is the first Peek(...) bytes of the body (nil when Peek is 0); Complete says the
	// whole body is in it.
	Body     []byte
	Complete bool
	// Login is the token owner's login, lower case (for /user/repos, forks, gists).
	Login string
}

// Node is a GraphQL node's type (`__typename`), the repository it belongs to ("" for users,
// organisations, bots, teams and other nodes outside a repository) and, for a user,
// organisation, bot or mannequin, its login; names and logins lower case.
type Node struct {
	Type       string
	Repository string
	Login      string
}

// Resolver looks up what the proxy cannot see in the call itself, with the owner's token.
type Resolver interface {
	// Nodes resolves GraphQL node IDs. An ID it cannot resolve is absent from the map.
	Nodes(ctx context.Context, ids []string) (map[string]Node, error)
	// RepoByID maps a repository's numeric ID to its lower-case owner/name.
	RepoByID(ctx context.Context, id int64) (string, error)
	// OwnerByID maps an organisation's (org) or user's numeric ID to its lower-case login.
	OwnerByID(ctx context.Context, org bool, id int64) (string, error)
	// Canonical is a repository's current lower-case owner/name (after renames and
	// transfers); an error when there is none.
	Canonical(ctx context.Context, name string) (string, error)
}

// Refusal is a call the proxy will not forward. Status is the HTTP status (400 for a
// malformed call, 403 for one that cannot be attributed, 405, 413); Code is the
// X-Aqmas-Error code (bad_path, bad_request, refused).
type Refusal struct {
	Status  int
	Code    string
	Message string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

// Need is ghaccess.Need (the grant check lives there).
type Need = ghaccess.Need

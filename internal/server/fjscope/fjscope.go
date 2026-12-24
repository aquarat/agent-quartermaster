// Package fjscope decides what one call through the Forgejo proxy needs (docs/FORGEJO.md
// §3.1): which repositories or owners it touches, at which level, with which capabilities.
// It reads the method, the escaped path (below /api/v1), the query and, for the few routes
// whose decision depends on it, the whole body. Every operation of Forgejo's API description
// is in the catalogue (catalogue.go); a call that matches none of them, or that the catalogue
// refuses, is refused. No I/O except through the Resolver.
package fjscope

import (
	"context"
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// Request is one call as the proxy received it.
type Request struct {
	Method string
	// Path is escaped, as received, below /api/v1, starting with "/" (e.g.
	// "/repos/aquarat/x/issues").
	Path     string
	RawQuery string
	// Body is the whole body when NeedsBody said so (at most fjaccess.MaxBodyBytes), else nil.
	Body []byte
	// Login is the bot's login, lower case (the owner of POST /user/repos, forks and
	// migrations that name no owner).
	Login string
}

// Resolver looks up, with the bot's token, what the call itself does not say.
type Resolver interface {
	// Canonical is a repository's current lower-case owner/name (after renames and
	// transfers); an error when there is none.
	Canonical(ctx context.Context, name string) (string, error)
	// RepoByID maps a repository's numeric ID to its lower-case owner/name. One the grant
	// does not cover is an error like an unknown ID: the refusal must not name it.
	RepoByID(ctx context.Context, id int64) (string, error)
	// TeamOrg is the lower-case name of the organisation that owns a team; an error, as for
	// an unknown ID, when the grant covers no repository of that organisation.
	TeamOrg(ctx context.Context, id int64) (string, error)
	// PullFiles lists the paths a pull request changes (old and new names of a rename);
	// an error when they cannot all be read.
	PullFiles(ctx context.Context, name string, n int64) ([]string, error)
	// RefExists reports whether the repository has exactly this branch (ref is
	// refs/heads/NAME) or tag (refs/tags/NAME) now; an error when Forgejo could not say.
	RefExists(ctx context.Context, name, ref string) (bool, error)
}

// Refusal is a call the proxy will not forward. Status is the HTTP status (400 for a
// malformed call, 403 for one aqmas will not attribute or allow, 405 for a method it does not
// forward); Code is the X-Aqmas-Error code (bad_path, bad_request, refused).
type Refusal struct {
	// Needs, when set, is the aqmas fj flags a grant would need (X-Aqmas-Needs).
	Needs   string
	Status  int
	Code    string
	Message string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

func refusal(status int, code, msg string) *Refusal {
	return &Refusal{Status: status, Code: code, Message: msg}
}

func refused(msg string) *Refusal { return refusal(http.StatusForbidden, "refused", msg) }
func badPath(msg string) *Refusal { return refusal(http.StatusBadRequest, "bad_path", msg) }
func badReq(msg string) *Refusal  { return refusal(http.StatusBadRequest, "bad_request", msg) }

// Need is fjaccess.Need (the grant check lives there).
type Need = fjaccess.Need

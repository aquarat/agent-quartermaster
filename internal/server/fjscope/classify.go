package fjscope

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

const (
	maxPathLen  = 4096
	maxQueryLen = 4096
)

// unknownRoute is the refusal for a call that matches no operation of the catalogue.
const unknownRoute = "aqmas does not know this route"

// queryRefused are query parameters that change who Forgejo thinks is calling: an access token
// in the query takes precedence over the bot's header, and sudo acts as another user. Compared
// ignoring case.
var queryRefused = []string{"token", "access_token", "sudo"}

// NeedsBody reports whether Classify must see the whole body of this call: the routes whose
// decision reads it (repository settings, reviews, contents, pull request creation, issue
// dependencies, forks and the creating calls). A path Classify would refuse needs none.
func NeedsBody(method, path string) bool {
	segs, err := splitPath(path)
	if err != nil {
		return false
	}
	rt, _ := lookup(method, segs)
	return rt != nil && rt.body
}

// Classify decides what one call needs. It reports what the call touches; whether a grant
// allows it is fjaccess.Access.Allows. Errors are *Refusal.
func Classify(ctx context.Context, r Request, res Resolver) (Need, error) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return Need{}, refusal(http.StatusMethodNotAllowed, "bad_request", "method not allowed")
	}
	segs, err := splitPath(r.Path)
	if err != nil {
		return Need{}, err
	}
	if err := checkQuery(r.RawQuery); err != nil {
		return Need{}, err
	}
	// Site administration and federation are never proxied, whatever the sub-path.
	if len(segs) > 0 {
		switch segs[0] {
		case "admin":
			return Need{}, refused("site administration (/admin) is never proxied")
		case "activitypub":
			return Need{}, refused("ActivityPub (/activitypub) is never proxied")
		}
	}
	rt, params := lookup(r.Method, segs)
	if rt == nil {
		return Need{}, refused(unknownRoute)
	}
	if rt.body {
		// A body the decision reads must be the bytes the decision read. Forgejo binds form
		// fields from the query too (with a form Content-Type), so these calls carry none.
		if r.RawQuery != "" {
			return Need{}, badReq("this call is decided on its body: send it without a query string")
		}
		if len(r.Body) > fjaccess.MaxBodyBytes {
			return Need{}, badReq("body too large for the proxy to check")
		}
	}
	c := &call{ctx: ctx, r: r, res: res, rt: rt, p: params, login: strings.ToLower(r.Login)}
	n, err := rt.rule(c)
	if err != nil {
		return Need{}, err
	}
	return finish(n)
}

// finish puts a Need in its canonical form and checks every name in it.
func finish(n Need) (Need, error) {
	n.Repositories = fjaccess.SortedSet(n.Repositories)
	n.Caps = fjaccess.SortedSet(n.Caps)
	if len(n.Caps) == 0 {
		n.Caps = nil
	}
	if len(n.Owners) > 0 {
		n.Owners = fjaccess.SortedSet(n.Owners)
	} else {
		n.Owners = nil
	}
	if n.Level == "" {
		n.Level = fjaccess.LevelRead
	}
	for _, x := range n.Repositories {
		if !fjaccess.ValidName(x) {
			return Need{}, badPath("not a repository name: " + x)
		}
	}
	for _, o := range n.Owners {
		if !fjaccess.ValidOwner(o) {
			return Need{}, badPath("not an owner name: " + o)
		}
	}
	return n, nil
}

// call is one call being classified.
type call struct {
	ctx   context.Context
	r     Request
	res   Resolver
	rt    *route
	p     map[string]string // path parameters, decoded; a rest parameter's segments joined by "/"
	login string
}

func (c *call) read() bool { return c.r.Method == http.MethodGet || c.r.Method == http.MethodHead }

func (c *call) level() string {
	if c.read() {
		return fjaccess.LevelRead
	}
	return fjaccess.LevelWrite
}

// route is the audit's template: the method as received and the catalogue's path.
func (c *call) route() string { return c.r.Method + " " + c.rt.name }

// need builds a Need with the call's own level and write flag.
func (c *call) need(repos []string, caps ...string) Need {
	return Need{Repositories: repos, Level: c.level(), Caps: caps, Write: !c.read(), Route: c.route()}
}

// splitPath checks the escaped path and returns its decoded segments. The path must be
// canonical, so that Forgejo's router sees the same segments: non-empty segments, no dot
// segments, only URL path characters, valid percent-encoding, no percent-encoded unreserved
// character (Forgejo's router matches the escaped form, so "%69ssues" is not "issues" there),
// and no segment that decodes to "/", "\", "%", a control character, invalid UTF-8, "." or "..".
func splitPath(path string) ([]string, error) {
	if len(path) < 1 || path[0] != '/' {
		return nil, badPath("empty path")
	}
	if len(path) > maxPathLen {
		return nil, badPath("path too long")
	}
	if path == "/" {
		return []string{}, nil
	}
	for i := 0; i < len(path); i++ {
		if !pathByteOK(path[i]) {
			return nil, badPath("character not allowed in path")
		}
	}
	if !validPercent(path) {
		return nil, badPath("invalid percent-encoding")
	}
	raw := strings.Split(path[1:], "/")
	out := make([]string, len(raw))
	for i, s := range raw {
		switch s {
		case "":
			return nil, badPath("empty path segment (// or trailing /)")
		case ".", "..":
			return nil, badPath("dot segment in path")
		}
		if encodesUnreserved(s) {
			return nil, badPath("percent-encoded letter, digit or -._~ in path")
		}
		d, err := url.PathUnescape(s)
		if err != nil || d == "" || d == "." || d == ".." || !utf8.ValidString(d) || strings.ContainsAny(d, "/\\%") || hasControl(d) {
			return nil, badPath("percent-encoded segment decodes to a forbidden value")
		}
		out[i] = d
	}
	return out, nil
}

// checkQuery checks the escaped query: only URL query characters, valid percent-encoding, no
// NUL, backslash or invalid UTF-8 once decoded, and none of queryRefused. A parameter may
// appear more than once (Forgejo reads some as lists); the decision never depends on one.
func checkQuery(q string) error {
	if q == "" {
		return nil
	}
	if len(q) > maxQueryLen {
		return badPath("query too long")
	}
	for i := 0; i < len(q); i++ {
		if !queryByteOK(q[i]) {
			return badPath("character not allowed in query")
		}
	}
	if !validPercent(q) {
		return badPath("invalid percent-encoding in query")
	}
	v, err := url.ParseQuery(q)
	if err != nil {
		return badPath("invalid query")
	}
	for k, vals := range v {
		for _, r := range queryRefused {
			if strings.EqualFold(strings.TrimSpace(k), r) {
				return badReq("query parameter " + r + " is refused: calls are made with the bot's token only")
			}
		}
		for _, s := range append([]string{k}, vals...) {
			if !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\\") {
				return badPath("query decodes to a NUL, a backslash or invalid UTF-8")
			}
		}
	}
	return nil
}

func pathByteOK(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("._~-!$&'()*+,=:@/%", c) >= 0
}

func queryByteOK(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("._~-%=&+,:*/@!$'()", c) >= 0
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

func validPercent(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

// encodesUnreserved reports whether s (valid percent-encoding) percent-encodes a letter, a
// digit or one of -._~, which a canonical path never does.
func encodesUnreserved(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		b := unhex(s[i+1])<<4 | unhex(s[i+2])
		if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("-._~", b) >= 0 {
			return true
		}
		i += 2
	}
	return false
}

// hasControl reports whether s contains an ASCII control character or DEL.
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ownerParam is a path parameter naming a user or organisation, lower-cased and checked.
func (c *call) ownerParam(key string) (string, error) {
	o := strings.ToLower(c.p[key])
	if !fjaccess.ValidOwner(o) {
		return "", badPath("not a user or organisation name: " + c.p[key])
	}
	return o, nil
}

// repoName is the lower-case owner/name of two path values, which must be a valid name as
// they stand: a ".git" or ".wiki" suffix is refused, not stripped.
func repoName(owner, name string) (string, error) {
	n := strings.ToLower(owner + "/" + name)
	if !fjaccess.ValidName(n) {
		return "", badPath("not a repository name: " + owner + "/" + name)
	}
	return n, nil
}

// canonical confirms a repository's current name with the Resolver: a renamed or transferred
// repository is the grant's only under its new name.
func (c *call) canonical(name string) (string, error) {
	cur, err := c.res.Canonical(c.ctx, name)
	var rf *Refusal
	if errors.As(err, &rf) {
		return "", rf // the resolver's own refusal (a name the grant does not cover)
	}
	if err != nil {
		return "", refused("repository " + name + " could not be resolved")
	}
	cur = strings.ToLower(cur)
	if !fjaccess.ValidName(cur) {
		return "", refused("repository " + name + " could not be resolved")
	}
	return cur, nil
}

// pathRepo is the current name of the repository the path names in parameters {o} and {r}.
func (c *call) pathRepo() (string, error) {
	n, err := repoName(c.p["o"], c.p["r"])
	if err != nil {
		return "", err
	}
	return c.canonical(n)
}

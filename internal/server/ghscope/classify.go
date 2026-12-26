package ghscope

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// Hosts the proxy serves.
const (
	HostGit     = "github.com"
	HostAPI     = "api.github.com"
	HostUploads = "uploads.github.com"
)

// PeekBytes is how much of a body the rules that read one need.
const PeekBytes = 64 << 10

const (
	maxPathLen  = 4096
	maxQueryLen = 2048
)

var methodOverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

func refuse(status int, code, msg string) *Refusal {
	return &Refusal{Status: status, Code: code, Message: msg}
}

func refused(msg string) *Refusal { return refuse(http.StatusForbidden, "refused", msg) }
func badPath(msg string) *Refusal { return refuse(http.StatusBadRequest, "bad_path", msg) }
func badReq(msg string) *Refusal  { return refuse(http.StatusBadRequest, "bad_request", msg) }

// Peek says how many body bytes Classify needs for this call (0: none). The proxy reads at
// most that many before classifying and forwards them followed by the rest of the body.
func Peek(host, method, path, rawQuery string) int {
	segs, err := splitHostPath(host, path)
	if err != nil {
		return 0
	}
	low := lowered(segs)
	switch host {
	case HostAPI:
		if method == http.MethodPost && len(low) == 1 && low[0] == "graphql" {
			return PeekBytes
		}
		if method == http.MethodPost && (eq(low, "user", "repos") || eq(low, "user", "codespaces") || len(low) == 3 && (low[0] == "orgs" || low[0] == "organizations") && low[2] == "repos") {
			return PeekBytes
		}
		var rest []string
		switch {
		case len(low) >= 3 && low[0] == "repos":
			rest = low[3:]
		case len(low) >= 2 && low[0] == "repositories":
			rest = low[2:]
		default:
			return 0
		}
		{
			switch {
			case method == http.MethodPost && len(rest) == 1 && (rest[0] == "generate" || rest[0] == "forks" || rest[0] == "pulls"):
				return PeekBytes
			case method == http.MethodPatch && len(rest) == 0:
				return PeekBytes
			case method == http.MethodPost && len(rest) == 3 && rest[0] == "pulls" && rest[2] == "reviews":
				return PeekBytes
			case method == http.MethodPost && len(rest) == 5 && rest[0] == "pulls" && rest[2] == "reviews" && rest[4] == "events":
				return PeekBytes
			}
		}
	case HostGit:
		if method == http.MethodPost && len(low) >= 3 {
			tail := strings.Join(low[2:], "/")
			if tail == "git-receive-pack" || tail == "info/lfs/objects/batch" {
				return PeekBytes
			}
		}
	}
	return 0
}

// Classify decides what one call needs. It reports what the call touches; whether a grant
// allows it is ghaccess.Access.Allows.
func Classify(ctx context.Context, r Request, res Resolver) (Need, error) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return Need{}, refuse(http.StatusMethodNotAllowed, "bad_request", "method not allowed")
	}
	for _, h := range methodOverrideHeaders {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			return Need{}, badReq("method-override headers are refused")
		}
	}
	segs, err := splitHostPath(r.Host, r.Path)
	if err != nil {
		return Need{}, err
	}
	if msg := checkQuery(r.RawQuery); msg != "" {
		return Need{}, badPath(msg)
	}
	// One value per parameter: GitHub and Go's url package may not agree on which of two wins,
	// or on what a "key[]" array means.
	q, qerr := url.ParseQuery(r.RawQuery)
	if qerr != nil {
		return Need{}, badPath("invalid query")
	}
	for k, v := range q {
		if len(v) > 1 || strings.ContainsAny(k, "[]") {
			return Need{}, badPath("a query parameter may appear once, without [] (" + k + ")")
		}
	}
	// A body the decision reads must be the bytes the decision read: no content coding, and no
	// query string that GitHub might read in its place.
	if n := Peek(r.Host, r.Method, r.Path, r.RawQuery); n > 0 && !(r.Host == HostGit && strings.HasSuffix(r.Path, "/git-receive-pack")) {
		if ce := strings.TrimSpace(r.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
			return Need{}, badReq("a compressed body cannot be checked by the proxy; send it uncompressed")
		}
		if r.RawQuery != "" {
			return Need{}, badReq("this call is decided on its body: send it without a query string")
		}
	}
	c := &call{ctx: ctx, r: r, res: res, segs: segs, low: lowered(segs), login: strings.ToLower(r.Login)}
	var n Need
	switch r.Host {
	case HostAPI:
		n, err = c.api()
	case HostUploads:
		n, err = c.uploads()
	case HostGit:
		n, err = c.git()
	default:
		return Need{}, badPath("not a GitHub host the proxy serves")
	}
	if err != nil {
		return Need{}, err
	}
	n.Caps = ghaccess.SortedSet(n.Caps)
	if c.notices(&n); len(n.Notices) > 0 {
		n.Notices = ghaccess.SortedSet(n.Notices)
	}
	n.Repositories = ghaccess.SortedSet(n.Repositories)
	if len(n.Owners) > 0 {
		n.Owners = ghaccess.SortedSet(n.Owners)
	}
	if n.Level == "" {
		n.Level = ghaccess.LevelRead
	}
	for _, x := range n.Repositories {
		if !ghaccess.ValidName(x) {
			return Need{}, badPath("not a repository name: " + x)
		}
	}
	return n, nil
}

type call struct {
	ctx   context.Context
	r     Request
	res   Resolver
	segs  []string // decoded segments
	low   []string // decoded, lower case
	login string
}

func (c *call) read() bool { return c.r.Method == http.MethodGet || c.r.Method == http.MethodHead }

func (c *call) level() string {
	if c.read() {
		return ghaccess.LevelRead
	}
	return ghaccess.LevelWrite
}

// need builds a Need with the call's own level and write flag.
func (c *call) need(route string, repos []string, caps ...string) Need {
	return Need{Repositories: repos, Level: c.level(), Caps: caps, Write: !c.read(), Route: c.r.Method + " " + c.r.Host + route}
}

// slashTails are the routes under /repos/{owner}/{repo} (and /repositories/{id}) whose last
// parameter is a ref, a branch, a tag, a label or a file path: a name that may hold "/", which
// gh and other clients send as %2F. They are the parameters GitHub's REST description marks
// multi-segment (the ones addressed by commit or tree SHA left out), and a label's name.
// After these words, and nowhere else, a segment may decode to a value with "/" in it; the
// value is then read as the segments it names, so "git/refs/heads%2Ffix" is classified exactly
// as "git/refs/heads/fix" is (decision 261223-143507-01).
var slashTails = [][]string{
	{"branches"}, {"commits"}, {"compare"}, {"contents"},
	{"git", "matching-refs"}, {"git", "ref"}, {"git", "refs"},
	{"labels"}, {"readme"}, {"releases", "tags"}, {"rules", "branches"},
	{"tarball"}, {"zipball"},
}

// tailStart is the index of the first escaped segment of a slash tail, or -1 when the path is
// not one of slashTails. The segments before the tail are compared as written: the repository
// (or its ID) and the route words carry no percent-encoding at all.
func tailStart(host string, raw []string) int {
	if host != HostAPI || len(raw) < 3 {
		return -1
	}
	at := 0
	switch {
	case strings.EqualFold(raw[0], "repos") && !strings.Contains(raw[1], "%") && !strings.Contains(raw[2], "%"):
		at = 3
	case strings.EqualFold(raw[0], "repositories") && !strings.Contains(raw[1], "%"):
		at = 2
	default:
		return -1
	}
next:
	for _, words := range slashTails {
		if len(raw) <= at+len(words) {
			continue
		}
		for i, w := range words {
			if !strings.EqualFold(raw[at+i], w) {
				continue next
			}
		}
		return at + len(words)
	}
	return -1
}

// encodedTwice reports whether a decoded segment still holds a percent-escape ("%2F" from
// "%252F"): a server that decoded once more would read another path than the one classified.
func encodedTwice(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHex(s[i+1]) && isHex(s[i+2]) {
			return true
		}
	}
	return false
}

// splitPath checks the escaped path (the Cloudflare proxy's rules, docs/CLOUDFLARE.md §3.1)
// and returns its decoded segments. No segment may decode to a value with "/" in it.
func splitPath(path string) ([]string, error) { return splitHostPath("", path) }

// splitHostPath is splitPath for a call to host: on api.github.com the tail of a slashTails
// route may hold encoded slashes, and each segment of it decodes to one or more segments.
// Every decoded segment passes the same checks either way (not empty, no dot segment, no
// backslash or NUL), so "a%2F..%2Fb", "a%2F%2Fb" and a trailing "%2F" are refused.
func splitHostPath(host, path string) ([]string, error) {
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
	tail := tailStart(host, raw)
	out := make([]string, 0, len(raw))
	for i, s := range raw {
		switch s {
		case "":
			return nil, badPath("empty path segment (// or trailing /)")
		case ".", "..":
			return nil, badPath("dot segment in path")
		}
		d, err := url.PathUnescape(s)
		if err != nil {
			return nil, badPath("percent-encoded segment decodes to a forbidden value")
		}
		parts := []string{d}
		if tail >= 0 && i >= tail {
			if encodedTwice(d) {
				return nil, badPath("percent-encoded twice: encode the path once")
			}
			parts = strings.Split(d, "/")
		} else if strings.Contains(d, "/") {
			return nil, badPath("an encoded slash (%2F) is accepted only in a ref, branch, tag, label or file path that ends a /repos/{owner}/{repo} route")
		}
		for _, p := range parts {
			if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "/\\\x00") {
				return nil, badPath("percent-encoded segment decodes to a forbidden value")
			}
		}
		out = append(out, parts...)
	}
	return out, nil
}

func lowered(segs []string) []string {
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = strings.ToLower(s)
	}
	return out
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

func checkQuery(q string) string {
	if len(q) > maxQueryLen {
		return "query too long"
	}
	for i := 0; i < len(q); i++ {
		if !queryByteOK(q[i]) {
			return "character not allowed in query"
		}
	}
	if !validPercent(q) {
		return "invalid percent-encoding in query"
	}
	return ""
}

// eq reports whether segs is exactly want.
func eq(segs []string, want ...string) bool { return slices.Equal(segs, want) }

// repoName is the lower-case owner/name of two path segments, ".git" stripped.
func repoName(owner, name string) (string, error) {
	n := ghaccess.Normalise(owner + "/" + name)
	if !ghaccess.ValidName(n) {
		return "", badPath("not a repository name: " + owner + "/" + name)
	}
	return n, nil
}

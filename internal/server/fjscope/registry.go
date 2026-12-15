package fjscope

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// The container registry (docs/FORGEJO.md §6): what one call to the OCI distribution API
// below /v2 needs. A repository name is `owner/image[/more]`; the owner (its first component)
// is what a grant names. Pulls read, pushes write, deletes need `packages` too. The catalogue
// is never listed.

// RegistryCall is a classified registry call.
type RegistryCall struct {
	Need fjaccess.Need
	// Name is the repository name (`owner/image...`), "" for /v2/ itself.
	Name string
	// Query is the query to forward, rebuilt from the parsed values.
	Query string
	// MountFrom is the owner of a cross-repository mount's source (`from`), "" without one.
	// The proxy forwards QueryNoMount instead when the grant does not reach that owner: the
	// registry then starts an ordinary upload (the distribution spec's fallback).
	MountFrom    string
	QueryNoMount string
}

var (
	regComponentRE = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	regDigestRE    = regexp.MustCompile(`^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$`)
	regTagRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	regUploadRE    = regexp.MustCompile(`^[A-Za-z0-9_=-][A-Za-z0-9_.=-]{0,199}$`)
)

// RegistryName parses a repository name: components of lower-case letters and digits joined
// by '.', '_', "__" or dashes, at least two, at most 255 characters; the first is a valid
// owner. It returns the lower-case owner.
func RegistryName(name string) (string, bool) {
	if len(name) > 255 {
		return "", false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 {
		return "", false
	}
	for _, p := range parts {
		if !regComponentRE.MatchString(p) {
			return "", false
		}
	}
	if !fjaccess.ValidOwner(parts[0]) {
		return "", false
	}
	return parts[0], true
}

// regQuery parses a query strictly: each key at most once, only the keys allowed, each value
// checked; it returns the values.
func regQuery(raw string, allowed map[string]*regexp.Regexp) (url.Values, error) {
	if raw == "" {
		return url.Values{}, nil
	}
	if len(raw) > 4096 || strings.ContainsAny(raw, "#;") {
		return nil, badPath("query not accepted")
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		return nil, badPath("query not accepted")
	}
	for k, vals := range v {
		re, ok := allowed[k]
		if !ok {
			return nil, badPath("aqmas does not pass on the query parameter " + strconv.Quote(k) + " here")
		}
		if len(vals) != 1 || !re.MatchString(vals[0]) {
			return nil, badPath("invalid value of the query parameter " + strconv.Quote(k))
		}
	}
	return v, nil
}

var (
	regNameQueryRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,254}$`)
	regCountRE     = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	regMediaTypeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9!#$&^_.+/-]{0,254}$`)
)

// ClassifyRegistry decides what a call below /v2 needs. path is escaped, below /v2, starting
// with "/" ("/" is /v2/ itself).
func ClassifyRegistry(method, path, rawQuery string) (RegistryCall, error) {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return RegistryCall{}, refusal(http.StatusMethodNotAllowed, "bad_request", "method not allowed")
	}
	if !strings.HasPrefix(path, "/") || len(path) > 1024 || strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '%' || r == '\\' || r == '?' || r == '#' }) {
		return RegistryCall{}, badPath("path not accepted")
	}
	read := func(route string) fjaccess.Need {
		return fjaccess.Need{Level: fjaccess.LevelRead, Caps: []string{fjaccess.CapRegistry}, Route: route, Repositories: []string{}}
	}
	if path == "/" {
		if method != http.MethodGet && method != http.MethodHead {
			return RegistryCall{}, refusal(http.StatusMethodNotAllowed, "bad_request", "method not allowed")
		}
		if rawQuery != "" {
			return RegistryCall{}, badPath("query not accepted")
		}
		return RegistryCall{Need: read(method + " /v2/")}, nil
	}
	trailing := strings.HasSuffix(path, "/")
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return RegistryCall{}, badPath("path not accepted")
		}
	}
	if segs[0] == "_catalog" {
		return RegistryCall{}, refused("aqmas does not pass on the registry's catalogue; name the image")
	}
	n := len(segs)
	var (
		kind, ref string
		nameEnd   int
	)
	switch {
	case n >= 4 && segs[n-2] == "blobs" && segs[n-1] == "uploads":
		kind, nameEnd = "upload-start", n-2
	case n >= 5 && segs[n-3] == "blobs" && segs[n-2] == "uploads":
		kind, ref, nameEnd = "upload", segs[n-1], n-3
	case n >= 4 && segs[n-2] == "manifests":
		kind, ref, nameEnd = "manifest", segs[n-1], n-2
	case n >= 4 && segs[n-2] == "blobs":
		kind, ref, nameEnd = "blob", segs[n-1], n-2
	case n >= 4 && segs[n-2] == "tags" && segs[n-1] == "list":
		kind, nameEnd = "tags", n-2
	case n >= 4 && segs[n-2] == "referrers":
		kind, ref, nameEnd = "referrers", segs[n-1], n-2
	default:
		return RegistryCall{}, refused("aqmas does not know this registry route")
	}
	if trailing && kind != "upload-start" {
		return RegistryCall{}, badPath("path not accepted")
	}
	name := strings.Join(segs[:nameEnd], "/")
	owner, ok := RegistryName(name)
	if !ok {
		return RegistryCall{}, badPath("not a repository name (owner/image, lower case)")
	}
	out := RegistryCall{Name: name}
	need := func(level, route string, caps ...string) {
		out.Need = fjaccess.Need{Repositories: []string{}, Registry: []string{owner}, Level: level, Caps: fjaccess.SortedSet(append([]string{fjaccess.CapRegistry}, caps...)), Write: level == fjaccess.LevelWrite, Route: method + " /v2/{name}" + route}
	}
	wrongMethod := func() (RegistryCall, error) {
		return RegistryCall{}, refusal(http.StatusMethodNotAllowed, "bad_request", "method not allowed on this registry route")
	}
	allowed := map[string]*regexp.Regexp{}
	switch kind {
	case "manifest":
		if !regDigestRE.MatchString(ref) && !regTagRE.MatchString(ref) {
			return RegistryCall{}, badPath("not a tag or digest")
		}
		switch method {
		case http.MethodGet, http.MethodHead:
			need(fjaccess.LevelRead, "/manifests/{reference}")
		case http.MethodPut:
			need(fjaccess.LevelWrite, "/manifests/{reference}")
		case http.MethodDelete:
			need(fjaccess.LevelWrite, "/manifests/{reference}", fjaccess.CapPackages)
		default:
			return wrongMethod()
		}
	case "blob":
		if !regDigestRE.MatchString(ref) {
			return RegistryCall{}, badPath("not a digest")
		}
		switch method {
		case http.MethodGet, http.MethodHead:
			need(fjaccess.LevelRead, "/blobs/{digest}")
		case http.MethodDelete:
			need(fjaccess.LevelWrite, "/blobs/{digest}", fjaccess.CapPackages)
		default:
			return wrongMethod()
		}
	case "tags":
		if method != http.MethodGet && method != http.MethodHead {
			return wrongMethod()
		}
		need(fjaccess.LevelRead, "/tags/list")
		allowed = map[string]*regexp.Regexp{"n": regCountRE, "last": regTagRE}
	case "referrers":
		if !regDigestRE.MatchString(ref) {
			return RegistryCall{}, badPath("not a digest")
		}
		if method != http.MethodGet && method != http.MethodHead {
			return wrongMethod()
		}
		need(fjaccess.LevelRead, "/referrers/{digest}")
		allowed = map[string]*regexp.Regexp{"artifactType": regMediaTypeRE}
	case "upload-start":
		if method != http.MethodPost {
			return wrongMethod()
		}
		need(fjaccess.LevelWrite, "/blobs/uploads/")
		allowed = map[string]*regexp.Regexp{"digest": regDigestRE, "mount": regDigestRE, "from": regNameQueryRE}
	case "upload":
		if !regUploadRE.MatchString(ref) {
			return RegistryCall{}, badPath("not an upload ID")
		}
		switch method {
		case http.MethodGet, http.MethodPatch, http.MethodPut, http.MethodDelete:
			// DELETE here cancels an upload in progress, not an image.
		default:
			return wrongMethod()
		}
		need(fjaccess.LevelWrite, "/blobs/uploads/{uuid}")
		if method == http.MethodPut {
			allowed = map[string]*regexp.Regexp{"digest": regDigestRE}
		}
	}
	q, err := regQuery(rawQuery, allowed)
	if err != nil {
		return RegistryCall{}, err
	}
	if kind == "upload-start" {
		_, hasMount := q["mount"]
		from := q.Get("from")
		if hasMount != (from != "") {
			return RegistryCall{}, badPath("mount and from go together")
		}
		if from != "" {
			fo, ok := RegistryName(from)
			if !ok {
				return RegistryCall{}, badPath("from is not a repository name")
			}
			out.MountFrom = fo
			plain := url.Values{}
			if d := q.Get("digest"); d != "" {
				plain.Set("digest", d)
			}
			out.QueryNoMount = plain.Encode()
		}
	}
	out.Query = q.Encode()
	return out, nil
}

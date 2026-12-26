package ghscope

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// git classifies github.com: git smart HTTP, LFS, archives and raw files of a repository.
// The website itself is not reachable through the proxy.
func (c *call) git() (Need, error) {
	l := c.low
	if len(l) < 3 {
		return Need{}, refused("the GitHub website is not reachable through aqmas; only git, LFS, archives and raw files")
	}
	name, err := repoName(c.segs[0], c.segs[1])
	if err != nil {
		return Need{}, err
	}
	// GitHub serves an old name from the repository it moved to: both names are touched.
	canon, err := c.res.Canonical(c.ctx, name)
	canon = ghaccess.Normalise(canon)
	if err != nil || !ghaccess.ValidName(canon) {
		return Need{}, refused("repository " + name + " could not be resolved")
	}
	repos := []string{name, canon}
	tail := strings.Join(l[2:], "/")
	m := c.r.Method
	mk := func(route, level string, write bool) Need {
		return Need{Repositories: repos, Level: level, Write: write, Route: m + " github.com/{o}/{r}/" + route}
	}
	switch {
	case tail == "info/refs" && (m == http.MethodGet || m == http.MethodHead):
		v, err := url.ParseQuery(c.r.RawQuery)
		if err != nil {
			return Need{}, badPath("invalid query")
		}
		switch v.Get("service") {
		case "git-receive-pack":
			return mk("info/refs?service=git-receive-pack", ghaccess.LevelWrite, false), nil
		case "", "git-upload-pack":
			return mk("info/refs?service=git-upload-pack", ghaccess.LevelRead, false), nil
		}
		return Need{}, badPath("unknown git service")
	case tail == "git-upload-pack" && m == http.MethodPost:
		return mk("git-upload-pack", ghaccess.LevelRead, false), nil
	case tail == "git-receive-pack" && m == http.MethodPost:
		n := mk("git-receive-pack", ghaccess.LevelWrite, true)
		body, err := c.pushStart()
		if err != nil {
			return Need{}, err
		}
		n.Detail = PushDetail(body)
		return n, nil
	case tail == "info/lfs/objects/batch" && m == http.MethodPost:
		body, err := c.strictObject(false)
		if err != nil {
			return Need{}, err
		}
		op, _ := str(body, "operation")
		switch op {
		case "download":
			return withBody(mk("info/lfs/objects/batch download", ghaccess.LevelRead, false), body)
		case "upload":
			return withBody(mk("info/lfs/objects/batch upload", ghaccess.LevelWrite, true), body)
		}
		return Need{}, badReq("LFS operation is download or upload")
	case tail == "info/lfs/locks" || strings.HasPrefix(tail, "info/lfs/locks/"):
		if m == http.MethodGet || m == http.MethodHead {
			return mk("info/lfs/locks", ghaccess.LevelRead, false), nil
		}
		return mk("info/lfs/locks", ghaccess.LevelWrite, true), nil
	case (l[2] == "archive" || l[2] == "raw" || l[2] == "releases" && len(l) > 4 && l[3] == "download") && (m == http.MethodGet || m == http.MethodHead):
		return mk(l[2]+"/…", ghaccess.LevelRead, false), nil
	}
	return Need{}, refused("the GitHub website is not reachable through aqmas; only git, LFS, archives and raw files")
}

// pushStart is the start of a push's body as git wrote it. A push may carry a content coding
// (it is exempt from the "no content coding" rule, and the header is forwarded): a gzip-coded
// body is inflated, so that the audit row and the notice name the ref updates GitHub will
// read, not none. Any other coding cannot be read here and is refused.
func (c *call) pushStart() ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(strings.Join(c.r.Header.Values("Content-Encoding"), ","))) {
	case "", "identity":
		return c.r.Body, nil
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(c.r.Body))
		if err != nil {
			return nil, nil // not gzip: nothing is read, and PushDetail says so
		}
		// The bytes read may end inside the stream: what inflates up to there is used.
		out, _ := io.ReadAll(io.LimitReader(zr, PeekBytes))
		return out, nil
	}
	return nil, badReq("a push's body is sent as it is or gzip-coded; this Content-Encoding cannot be read by the proxy")
}

// pushUnread marks a push detail whose list of ref updates was not read to its end.
const pushUnread = "(ref updates not read in full)"

// PushDetail summarises the ref updates at the start of a git-receive-pack body, for the audit
// row and the push notice: "refs/heads/main 1a2b3c4..5d6e7f8" per ref, at most 20, best effort.
// A list that does not end in git's flush packet within the bytes given (more commands than
// were read, or a body that is not a push's) ends in pushUnread, so that an empty or short
// detail is never taken for the whole push.
func PushDetail(body []byte) string {
	var out []string
	more := 0
	whole := false
	for len(body) >= 4 {
		n, err := strconv.ParseUint(string(body[:4]), 16, 16)
		if err != nil {
			break
		}
		if n == 0 { // flush: the commands are over
			whole = true
			break
		}
		if n < 4 || int(n) > len(body) {
			break
		}
		line := string(body[4:n])
		body = body[n:]
		line, _, _ = strings.Cut(line, "\x00")
		line = strings.TrimRight(line, "\n")
		f := strings.Fields(line)
		if len(f) != 3 || len(f[0]) < 7 || len(f[1]) < 7 {
			continue
		}
		if len(out) >= 20 {
			more++
			continue
		}
		ref := strings.Map(func(r rune) rune {
			if r < 0x21 || r > 0x7e {
				return '?'
			}
			return r
		}, f[2])
		switch {
		case strings.Trim(f[1], "0") == "":
			out = append(out, ref+" deleted")
		case strings.Trim(f[0], "0") == "":
			out = append(out, ref+" new "+f[1][:7])
		default:
			out = append(out, ref+" "+f[0][:7]+".."+f[1][:7])
		}
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("(+%d more)", more))
	}
	if !whole {
		out = append(out, pushUnread)
	}
	return strings.Join(out, " ")
}

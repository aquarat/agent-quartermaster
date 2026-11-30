package ghscope

import (
	"fmt"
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
		n.Detail = PushDetail(c.r.Body)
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

// PushDetail summarises the ref updates at the start of a git-receive-pack body, for the audit
// row and the push notice: "refs/heads/main 1a2b3c4..5d6e7f8" per ref, at most 20, best effort.
func PushDetail(body []byte) string {
	var out []string
	more := 0
	for len(body) >= 4 {
		n, err := strconv.ParseUint(string(body[:4]), 16, 16)
		if err != nil {
			break
		}
		if n == 0 { // flush: the commands are over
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
	return strings.Join(out, " ")
}

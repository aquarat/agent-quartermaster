package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// Forgejo through aqmas (docs/FORGEJO.md): the agent API calls of `aqmas fj`, the grant
// flow, and the calls themselves (ANY /fj/api/v1/{path} with the grant). Calls act as the
// item's bot account; the token never leaves the bastion.

// FJProxyPrefix is the agent-API path of the Forgejo proxy.
const FJProxyPrefix = "/fj/api/v1"

// FJRefusedError is a request the broker refused before any card (outside the item's bounds),
// or one this CLI refuses for the same reason: exit 3, do not retry.
type FJRefusedError struct{ Msg string }

func (e *FJRefusedError) Error() string { return "refused: " + e.Msg }

// FJCallError is a call Forgejo or aqmas answered with a status of 400 or more.
type FJCallError struct {
	Status int
	Code   string // X-Aqmas-Error when aqmas refused it; "" when Forgejo answered
	Needs  string // the aqmas fj flags a grant would need
	Msg    string
}

func (e *FJCallError) Error() string {
	who := "Forgejo"
	if e.Code != "" {
		who = "aqmas (" + e.Code + ")"
	}
	s := fmt.Sprintf("%s answered %d", who, e.Status)
	if e.Msg != "" {
		s += ": " + sanitize(e.Msg)
	}
	if e.Needs != "" {
		s += " (ask again with " + sanitize(e.Needs) + ")"
	}
	return s
}

// ---- the agent API ----

func (c *APIClient) ForgejoItem(ctx context.Context, path string) (api.FJBinding, error) {
	var b api.FJBinding
	p := "/v2/forgejo/item"
	if path != "" {
		p += "?path=" + url.QueryEscape(path)
	}
	err := c.do(ctx, http.MethodGet, p, nil, &b)
	return b, err
}

func fjRefused(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.HTTPStatus == http.StatusForbidden && ae.Code == api.ErrForbidden {
		return &FJRefusedError{Msg: sanitize(ae.Message)}
	}
	return err
}

func (c *APIClient) ForgejoRequest(ctx context.Context, in api.FJRequestIn) (api.FJRequest, error) {
	var out api.FJRequest
	err := c.do(ctx, http.MethodPost, "/v2/forgejo/requests", in, &out)
	return out, fjRefused(err)
}

func (c *APIClient) ForgejoRequestStatus(ctx context.Context, id string, wait bool) (api.FJRequest, error) {
	var out api.FJRequest
	q := ""
	if wait {
		q = "?wait=25s"
	}
	err := c.do(ctx, http.MethodGet, "/v2/forgejo/requests/"+url.PathEscape(id)+q, nil, &out)
	return out, err
}

func (c *APIClient) ForgejoCancel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/v2/forgejo/requests/"+url.PathEscape(id)+"/cancel", map[string]any{}, nil)
}

func (c *APIClient) ForgejoGrants(ctx context.Context, path string) ([]api.FJRequest, error) {
	var out api.FJGrantList
	err := c.do(ctx, http.MethodGet, "/v2/forgejo/grants?path="+url.QueryEscape(path), nil, &out)
	return out.Grants, err
}

func (c *APIClient) ForgejoEndGrant(ctx context.Context, grant string) error {
	return c.do(ctx, http.MethodPost, "/v2/forgejo/grants/"+url.PathEscape(grant)+"/end", map[string]any{}, nil)
}

func (c *APIClient) ForgejoIssue(ctx context.Context, in api.FJIssueIn) (api.FJIssue, error) {
	var out api.FJIssue
	err := c.do(ctx, http.MethodPost, "/v2/forgejo/issues", in, &out)
	return out, fjRefused(err)
}

func (c *APIClient) ForgejoIssueStatus(ctx context.Context, id string, wait bool) (api.FJIssue, error) {
	var out api.FJIssue
	q := ""
	if wait {
		q = "?wait=25s"
	}
	err := c.do(ctx, http.MethodGet, "/v2/forgejo/issues/"+url.PathEscape(id)+q, nil, &out)
	return out, err
}

func (c *APIClient) ForgejoIssueCancel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/v2/forgejo/issues/"+url.PathEscape(id)+"/cancel", map[string]any{}, nil)
}

// fjPathOK: an escaped API path below /api/v1, printable, without query or fragment.
func fjPathOK(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > 8192 {
		return false
	}
	return !strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '?' || r == '#' })
}

// ForgejoCall makes one call through the proxy with grant. The caller closes the body.
func (c *APIClient) ForgejoCall(ctx context.Context, grant, method, path, query string, header http.Header, body []byte) (*http.Response, error) {
	if !fjPathOK(path) || !ghQueryOK(query) {
		return nil, &UsageError{Msg: "invalid API path or query"}
	}
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	u.Opaque = FJProxyPrefix + path
	u.RawQuery = query
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "", rd)
	if err != nil {
		return nil, err
	}
	req.URL, req.Host = u, u.Host
	req.ContentLength = int64(len(body))
	for _, k := range []string{"Accept", "Content-Type", "If-None-Match", "If-Modified-Since", "Range"} {
		if v := header.Values(k); len(v) > 0 {
			req.Header[k] = slices.Clone(v)
		}
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "aqmas/"+Version)
	req.Header.Set(api.HeaderFJGrant, grant)
	resp, err := c.proxyHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &UnreachableError{Err: fmt.Errorf("%s %s%s: %w", method, FJProxyPrefix, sanitize(path), err)}
	}
	return resp, nil
}

// ---- options, binding, grants ----

// FJOptions are the flags common to `aqmas fj` commands.
type FJOptions struct {
	Item   string   // org/service/name; "" = the host's only Forgejo item
	Repos  []string // owner/name; none = from the API path, else this directory's remotes
	Access string   // read or write; "" = what the command needs
	Caps   []string
	Why    string
	TTL    int    // seconds; 0 = the item's default
	Dir    string // where remotes are read ("" = the current directory)
	JSON   bool   // the curated commands print Forgejo's JSON
}

func (e *Env) fjBinding(ctx context.Context, c *APIClient, item string) (api.FJBinding, error) {
	if item != "" && !envset.ValidPath(item) {
		return api.FJBinding{}, &UsageError{Msg: "--item is an exact organisation/service/name path"}
	}
	b, err := c.ForgejoItem(ctx, item)
	if err != nil {
		if plainNotFound(err) {
			if item == "" {
				return b, fmt.Errorf("%w (no single Forgejo item for this host: there is none, or several; name one with --item ORG/SERVICE/NAME. If there is none, the owner sets one up on the approval page: Vault → Add item → Forgejo bot)", err)
			}
			return b, fmt.Errorf("%w (no Forgejo item %s for this host)", err, sanitize(item))
		}
		return b, err
	}
	if !envset.ValidPath(b.Path) || item != "" && b.Path != item || b.Set == "" || b.Login == "" || !strings.HasPrefix(b.BaseURL, "https://") {
		return b, errors.New("unexpected Forgejo item binding")
	}
	return b, nil
}

// ParseForgejoRemote returns the lower-case owner/name of a remote URL on one of hosts, or "".
// Accepted: ssh://[user@]HOST[:port]/OWNER/NAME[.git], [user@]HOST:OWNER/NAME[.git],
// https://[user@]HOST[:port][/prefix]/OWNER/NAME[.git].
func ParseForgejoRemote(u string, hosts []string) string {
	u = strings.TrimSpace(u)
	var host, path string
	if scheme, after, ok := strings.Cut(u, "://"); ok {
		if scheme != "ssh" && scheme != "https" && scheme != "http" {
			return ""
		}
		hp, p, ok := strings.Cut(after, "/")
		if !ok {
			return ""
		}
		if _, h, ok := strings.Cut(hp, "@"); ok {
			hp = h
		}
		if h, _, ok := strings.Cut(hp, ":"); ok {
			hp = h
		}
		host, path = hp, p
	} else if at, rest, ok := strings.Cut(u, "@"); ok && !strings.Contains(at, "/") {
		h, p, ok := strings.Cut(rest, ":")
		if !ok {
			return ""
		}
		host, path = h, p
	} else {
		return ""
	}
	if !slices.Contains(hosts, strings.ToLower(host)) {
		return ""
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) < 2 {
		return ""
	}
	name := fjaccess.Normalise(segs[len(segs)-2] + "/" + segs[len(segs)-1])
	if !fjaccess.ValidName(name) {
		return ""
	}
	return name
}

// fjRemotes reads `git remote -v` in dir: the repositories on the item's Forgejo.
func (e *Env) fjRemotes(ctx context.Context, dir string, hosts []string) []string {
	if dir == "" {
		if e.Getwd != nil {
			dir, _ = e.Getwd()
		} else {
			dir, _ = os.Getwd()
		}
	}
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "remote", "-v")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			if n := ParseForgejoRemote(f[1], hosts); n != "" {
				names = append(names, n)
			}
		}
	}
	return fjaccess.SortedSet(names)
}

// fjRepoOfPath returns the repository a /repos/{owner}/{repo}/... path names, or "".
func fjRepoOfPath(p string) string {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(segs) < 3 || segs[0] != "repos" {
		return ""
	}
	o, err1 := url.PathUnescape(segs[1])
	n, err2 := url.PathUnescape(segs[2])
	if err1 != nil || err2 != nil {
		return ""
	}
	name := fjaccess.Normalise(o + "/" + n)
	if !fjaccess.ValidName(name) {
		return ""
	}
	return name
}

// fjRepos is the repositories a command acts on: --repo, else the one in the API path, else
// this directory's remotes on the item's Forgejo.
func (e *Env) fjRepos(ctx context.Context, o FJOptions, b api.FJBinding, path string) []string {
	var repos []string
	for _, r := range o.Repos {
		repos = append(repos, fjaccess.Normalise(r))
	}
	if len(repos) == 0 && path != "" {
		if r := fjRepoOfPath(path); r != "" {
			repos = []string{r}
		}
	}
	if len(repos) == 0 {
		if repos = e.fjRemotes(ctx, o.Dir, b.CloneHosts); len(repos) > 0 {
			e.logf("repositories from this directory's git remotes: %s (name others with --repo)", strings.Join(repos, ", "))
		}
	}
	return fjaccess.SortedSet(repos)
}

// fjAsk builds and checks what a command asks for.
func fjAsk(o FJOptions, b api.FJBinding, repos []string, level string) (fjaccess.Access, error) {
	if o.Access != "" {
		if fjaccess.LevelRank(o.Access) < 0 {
			return fjaccess.Access{}, &UsageError{Msg: "--access is read or write"}
		}
		if fjaccess.LevelRank(o.Access) > fjaccess.LevelRank(level) {
			level = o.Access
		}
	}
	for _, cp := range o.Caps {
		if _, ok := fjaccess.Lookup(cp); !ok {
			return fjaccess.Access{}, &UsageError{Msg: fmt.Sprintf("unknown capability %q (one of %s)", cp, strings.Join(fjaccess.CapNames(), ", "))}
		}
	}
	ask := fjaccess.Access{Repositories: fjaccess.SortedSet(repos), Level: level, Caps: fjaccess.SortedSet(o.Caps)}
	if len(ask.Repositories) == 0 && len(ask.Caps) == 0 {
		return ask, &UsageError{Msg: "name the repository with --repo OWNER/NAME (or run in a clone of it); for account-wide calls add --cap account"}
	}
	if err := ask.Validate(b.Bounds.Wildcards); err != nil {
		return ask, &UsageError{Msg: err.Error()}
	}
	if err := b.Bounds.Admits(ask); err != nil {
		return ask, &FJRefusedError{Msg: err.Error() + " (" + b.Path + "'s bounds; the owner sets them in the Vault)"}
	}
	return ask, nil
}

func fjGrantAccess(g *api.FJGrant) fjaccess.Access {
	a := fjaccess.Access{Repositories: fjaccess.SortedSet(g.Repositories), Level: g.Level, Caps: fjaccess.SortedSet(g.Caps)}
	if len(g.Registry) > 0 {
		a.Registry = fjaccess.SortedSet(g.Registry)
	}
	return a
}

func fjDescribe(a fjaccess.Access) string {
	s := a.Level
	if len(a.Repositories) > 0 {
		s += " on " + strings.Join(a.Repositories, ", ")
	}
	if len(a.Registry) > 0 {
		if len(a.Repositories) > 0 {
			s += " and"
		}
		s += " on the registry of " + strings.Join(a.Registry, ", ")
	}
	if caps := slices.DeleteFunc(slices.Clone(a.Caps), func(c string) bool { return c == fjaccess.CapRegistry && len(a.Registry) > 0 }); len(caps) > 0 {
		s += " + " + strings.Join(caps, ", ")
	}
	return s
}

// fjGrant returns a live grant covering ask: one this host already holds, or a new one the
// owner approves now.
func (e *Env) fjGrant(ctx context.Context, c *APIClient, b api.FJBinding, ask fjaccess.Access, o FJOptions) (*api.FJGrant, error) {
	if g, err := e.fjFindGrant(ctx, c, b, ask, 0); err != nil || g != nil {
		return g, err
	}
	return e.fjNewGrant(ctx, c, b, ask, o.Why, o.TTL)
}

// fjFindGrant returns an open grant of this host covering ask that lasts beyond after (Unix
// milliseconds; 0 = now), or nil.
func (e *Env) fjFindGrant(ctx context.Context, c *APIClient, b api.FJBinding, ask fjaccess.Access, after int64) (*api.FJGrant, error) {
	list, err := c.ForgejoGrants(ctx, b.Path)
	if err != nil && !plainNotFound(err) {
		return nil, err
	}
	now := e.now()
	after = max(after, now.Add(5*time.Second).UnixMilli())
	for i := range list {
		g := list[i].Grant
		if list[i].Status != api.StatusApproved || g == nil || !safeID(g.ID) || g.Until <= after {
			continue
		}
		if ask.Within(fjGrantAccess(g)) {
			e.logf("using the open Forgejo grant %s (%s, until %s)", RefCode(list[i].ID), fjDescribe(fjGrantAccess(g)), time.UnixMilli(g.Until).Local().Format(time.RFC3339))
			return g, nil
		}
	}
	return nil, nil
}

// fjNewGrant asks the owner for a grant and waits for the decision.
func (e *Env) fjNewGrant(ctx context.Context, c *APIClient, b api.FJBinding, ask fjaccess.Access, whyIn string, ttl int) (*api.FJGrant, error) {
	why, err := e.checkWhy(whyIn)
	if err != nil {
		return nil, err
	}
	v, err := c.ForgejoRequest(ctx, api.FJRequestIn{Binding: b, Reason: why, Repositories: ask.Repositories, Level: ask.Level, Caps: ask.Caps, Registry: ask.Registry, TTLSeconds: ttl})
	if err != nil {
		return nil, err
	}
	if !safeID(v.ID) || v.Path != b.Path || v.Status != api.StatusPending && v.Status != api.StatusApproved {
		return nil, errors.New("invalid Forgejo request response")
	}
	id := v.ID
	e.logf("awaiting approval for Forgejo %s as %s via %s; open the approval page · Ref %s", fjDescribe(ask), sanitize(b.Login), b.Path, RefCode(id))
	if v.ApproveURL != "" {
		e.logf("approve: %s", sanitize(v.ApproveURL))
	}
	if ask.HighRisk() {
		e.logf("this asks for high-risk capabilities: a red card for the owner, at most one hour")
	}
	defer func() {
		if ctx.Err() != nil {
			bg, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.ForgejoCancel(bg, id)
		}
	}()
	end := time.Now().Add(min(time.Until(time.UnixMilli(v.ExpiresAt))+2*time.Minute, 24*time.Hour))
	if v.ExpiresAt == 0 {
		end = time.Now().Add(12 * time.Minute)
	}
	for first := true; v.Status != api.StatusApproved; first = false {
		if !first {
			if err := sleepCtx(ctx, e.pollDelay(1000, 0)); err != nil {
				return nil, err
			}
		}
		v, err = c.ForgejoRequestStatus(ctx, id, true)
		if err != nil {
			if plainNotFound(err) {
				return nil, &DecisionError{Status: api.StatusExpired, What: "Forgejo request " + RefCode(id)}
			}
			return nil, err
		}
		if v.ID != id || v.Path != b.Path {
			return nil, errors.New("Forgejo request changed")
		}
		switch v.Status {
		case api.StatusPending:
			if time.Now().After(end) {
				return nil, &DecisionError{Status: api.StatusExpired, What: "Forgejo request " + RefCode(id)}
			}
		case api.StatusApproved:
		default:
			return nil, &DecisionError{Status: v.Status, What: "Forgejo request " + RefCode(id), OwnerNote: v.OwnerNote}
		}
	}
	g := v.Grant
	if g == nil || !safeID(g.ID) || g.Until <= e.now().UnixMilli() {
		return nil, errors.New("invalid Forgejo grant")
	}
	granted := fjGrantAccess(g)
	if !granted.Within(ask) {
		return nil, errors.New("the broker granted more than was asked for; refusing to use it")
	}
	if !ask.Within(granted) {
		e.logf("the owner narrowed the grant to %s; calls outside it will be refused", fjDescribe(granted))
	}
	e.logf("Forgejo grant open until %s; further `aqmas fj` calls for no more than this reuse it without asking; end it with `aqmas fj end`", time.UnixMilli(g.Until).Local().Format(time.RFC3339))
	return g, nil
}

// fjSession is a resolved item and a live grant for one command.
type fjSession struct {
	c     *APIClient
	b     api.FJBinding
	grant string
}

// fjOpen resolves the item, works out the repositories (path may name one) and gets a grant
// at least at level.
func (e *Env) fjOpen(ctx context.Context, o FJOptions, path, level string) (*fjSession, error) {
	_, c, err := e.authedClient()
	if err != nil {
		return nil, err
	}
	b, err := e.fjBinding(ctx, c, o.Item)
	if err != nil {
		return nil, err
	}
	ask, err := fjAsk(o, b, e.fjRepos(ctx, o, b, path), level)
	if err != nil {
		return nil, err
	}
	g, err := e.fjGrant(ctx, c, b, ask, o)
	if err != nil {
		return nil, err
	}
	return &fjSession{c: c, b: b, grant: g.ID}, nil
}

// call makes one call and returns Forgejo's status, headers and body (at most 64 MiB). A
// refusal by aqmas or a status of 400 or more is an *FJCallError (the body is still returned).
func (s *fjSession) call(ctx context.Context, method, path, query string, header http.Header, body []byte) (int, http.Header, []byte, error) {
	if header == nil {
		header = http.Header{}
	}
	resp, err := s.c.ForgejoCall(ctx, s.grant, method, path, query, header, body)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, fjaccess.MaxResponseBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, &UnreachableError{Err: err}
	}
	if len(data) > fjaccess.MaxResponseBytes {
		return resp.StatusCode, resp.Header, nil, errors.New("the answer is larger than aqmas passes on")
	}
	if resp.StatusCode >= 400 {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &m)
		return resp.StatusCode, resp.Header, data, &FJCallError{Status: resp.StatusCode, Code: resp.Header.Get(api.HeaderFJError), Needs: resp.Header.Get(api.HeaderFJNeeds), Msg: m.Message}
	}
	return resp.StatusCode, resp.Header, data, nil
}

// getJSON makes a GET and decodes the answer.
func (s *fjSession) getJSON(ctx context.Context, path, query string, out any) error {
	_, _, data, err := s.call(ctx, http.MethodGet, path, query, http.Header{"Accept": {"application/json"}}, nil)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("Forgejo's answer is not the JSON expected")
	}
	return nil
}

// sendJSON makes a write with a JSON body and decodes the answer (out may be nil).
func (s *fjSession) sendJSON(ctx context.Context, method, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	_, _, data, err := s.call(ctx, method, path, "", http.Header{"Accept": {"application/json"}, "Content-Type": {"application/json"}}, b)
	if err != nil {
		return err
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return errors.New("Forgejo's answer is not the JSON expected")
	}
	return nil
}

// ---- aqmas fj api ----

// FJAPIOptions are the flags of `aqmas fj api` besides FJOptions.
type FJAPIOptions struct {
	Method  string
	Path    string   // below /api/v1, may carry ?query
	Headers []string // "Name: value"
	Fields  []string // key=value: a JSON body of strings (numbers and true/false as such)
	Input   []byte   // a body as given (--input)
}

// ForgejoAPI runs `aqmas fj api`: one call, the answer printed as received. Exit 1 for a
// status of 400 or more (after printing it).
func (e *Env) ForgejoAPI(ctx context.Context, o FJOptions, a FJAPIOptions) (int, error) {
	method := strings.ToUpper(a.Method)
	if method == "" {
		method = http.MethodGet
		if len(a.Fields) > 0 || a.Input != nil {
			method = http.MethodPost
		}
	}
	if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}, method) {
		return 0, &UsageError{Msg: "-X is GET, HEAD, POST, PUT, PATCH or DELETE"}
	}
	p := strings.TrimPrefix(a.Path, "/api/v1")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	path, query, _ := strings.Cut(p, "?")
	if !fjPathOK(path) || !ghQueryOK(query) {
		return 0, &UsageError{Msg: "the API path is /repos/OWNER/NAME/... (below /api/v1), printable, without spaces"}
	}
	var body []byte
	switch {
	case a.Input != nil && len(a.Fields) > 0:
		return 0, &UsageError{Msg: "use --input or -f, not both"}
	case a.Input != nil:
		body = a.Input
	case len(a.Fields) > 0:
		m := map[string]any{}
		for _, f := range a.Fields {
			k, v, ok := strings.Cut(f, "=")
			if !ok || k == "" {
				return 0, &UsageError{Msg: "-f is key=value"}
			}
			switch {
			case v == "true" || v == "false":
				m[k] = v == "true"
			default:
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					m[k] = n
				} else {
					m[k] = v
				}
			}
		}
		body, _ = json.Marshal(m)
	}
	if body != nil && (method == http.MethodGet || method == http.MethodHead) {
		return 0, &UsageError{Msg: "a GET or HEAD has no body"}
	}
	header := http.Header{"Accept": {"application/json"}}
	for _, h := range a.Headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return 0, &UsageError{Msg: "-H is 'Name: value'"}
		}
		header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	level := fjaccess.LevelRead
	if method != http.MethodGet && method != http.MethodHead {
		level = fjaccess.LevelWrite
	}
	s, err := e.fjOpen(ctx, o, path, level)
	if err != nil {
		return 0, err
	}
	_, _, data, err := s.call(ctx, method, path, query, header, body)
	if data != nil {
		e.Stdout.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			fmt.Fprintln(e.Stdout)
		}
	}
	var ce *FJCallError
	if errors.As(err, &ce) {
		if ce.Code != "" {
			return 0, &FJRefusedError{Msg: ce.Error()}
		}
		e.logf("%s", ce.Error())
		return 1, nil
	}
	return 0, err
}

// ---- issues filed with their exact text ----

// FJIssueOptions are the flags of `aqmas fj issue create`.
type FJIssueOptions struct {
	Title  string
	Body   string
	Labels []string
	// Filed, when set, receives the filed issue (the MCP tool reports it).
	Filed *api.FJIssue
}

// ForgejoIssueCreate asks the owner to approve an issue with its exact text and waits until
// the bastion filed it; it prints the issue's URL.
func (e *Env) ForgejoIssueCreate(ctx context.Context, o FJOptions, in FJIssueOptions) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.fjBinding(ctx, c, o.Item)
	if err != nil {
		return err
	}
	repos := e.fjRepos(ctx, o, b, "")
	if len(repos) != 1 {
		return &UsageError{Msg: "name the one repository the issue goes to with --repo OWNER/NAME"}
	}
	labels := fjaccess.SortedSet(in.Labels)
	issue := fjaccess.Issue{Repository: repos[0], Title: strings.TrimSpace(in.Title), Body: strings.ReplaceAll(in.Body, "\r\n", "\n") + fjaccess.Footer(b.Host, "XXXXXX"), Labels: labels}
	if err := issue.Validate(); err != nil {
		return &UsageError{Msg: err.Error()}
	}
	if !b.Bounds.Issues {
		return &FJRefusedError{Msg: "issues are off for " + b.Path + " (the owner turns them on in the Vault)"}
	}
	if !b.Bounds.Covers(issue.Repository) {
		return &FJRefusedError{Msg: issue.Repository + " is not among the repositories " + b.Path + " allows"}
	}
	why, err := e.checkWhy(o.Why)
	if err != nil {
		return err
	}
	v, err := c.ForgejoIssue(ctx, api.FJIssueIn{Binding: b, Reason: why, Repository: issue.Repository, Title: issue.Title, Body: strings.ReplaceAll(in.Body, "\r\n", "\n"), Labels: labels})
	if err != nil {
		return err
	}
	if !safeID(v.ID) || v.Status != "pending" || v.Repository != issue.Repository {
		return errors.New("invalid Forgejo issue response")
	}
	id := v.ID
	e.logf("awaiting approval to file an issue in %s as %s: %q · Ref %s", issue.Repository, sanitize(b.Login), sanitize(issue.Title), RefCode(id))
	if v.ApproveURL != "" {
		e.logf("approve: %s", sanitize(v.ApproveURL))
	}
	defer func() {
		if ctx.Err() != nil {
			bg, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.ForgejoIssueCancel(bg, id)
		}
	}()
	end := time.Now().Add(min(time.Until(time.UnixMilli(v.ExpiresAt))+2*time.Minute, 24*time.Hour))
	for first := true; v.Status == "pending" || v.Status == "approved"; first = false {
		if !first {
			if err := sleepCtx(ctx, e.pollDelay(1000, 0)); err != nil {
				return err
			}
		}
		v, err = c.ForgejoIssueStatus(ctx, id, true)
		if err != nil {
			if plainNotFound(err) {
				return &DecisionError{Status: api.StatusExpired, What: "issue request " + RefCode(id)}
			}
			return err
		}
		if v.ID != id {
			return errors.New("issue request changed")
		}
		if v.Status == "pending" && time.Now().After(end) {
			return &DecisionError{Status: api.StatusExpired, What: "issue request " + RefCode(id)}
		}
	}
	switch v.Status {
	case "filed":
		if in.Filed != nil {
			*in.Filed = v
		}
		fmt.Fprintln(e.Stdout, sanitize(v.URL))
		e.logf("filed %s#%d", issue.Repository, v.Number)
		return nil
	case "failed":
		return fmt.Errorf("the owner approved the issue but filing it failed: %s", sanitize(v.Error))
	}
	return &DecisionError{Status: v.Status, What: "issue request " + RefCode(id), OwnerNote: v.OwnerNote}
}

// ---- show, end ----

// ForgejoShow runs `aqmas fj show`.
func (e *Env) ForgejoShow(ctx context.Context, item string) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.fjBinding(ctx, c, item)
	if err != nil {
		return err
	}
	bd := b.Bounds
	onoff := func(x bool) string {
		if x {
			return "yes"
		}
		return "no"
	}
	standing := "off"
	if bd.StandingCap > 0 {
		standing = (time.Duration(bd.StandingCap) * time.Second).String()
	}
	caps := make([]string, len(bd.Caps))
	for i, cp := range bd.Caps {
		caps[i] = cp
		if x, ok := fjaccess.Lookup(cp); ok && x.High {
			caps[i] += " (high risk)"
		}
	}
	_, err = fmt.Fprintf(e.Stdout, "item            %s (%s)\nforgejo         %s\nacts as         %s (Forgejo user %d): everything done through it shows this account\nrepositories    %s\nlevels          %s\ncapabilities    %s\nwildcards       %s\nissues          %s (each one approved with its exact text: aqmas fj issue create)\nper request     at most %d repositories, default %s, at most %s\ndon't ask again %s\n",
		b.Path, sanitize(b.Title), sanitize(b.BaseURL), sanitize(b.Login), b.UserID, strings.Join(bd.Repositories, ", "), strings.Join(bd.Levels, ", "), strings.Join(caps, ", "), onoff(bd.Wildcards), onoff(bd.Issues),
		bd.MaxRepositories, time.Duration(bd.DefaultTTL)*time.Second, time.Duration(bd.MaxTTL)*time.Second, standing)
	if err != nil {
		return err
	}
	if slices.Contains(bd.Caps, fjaccess.CapRegistry) {
		reg := "the Forgejo address's host"
		if bd.RegistryURL != "" {
			reg = sanitize(bd.RegistryURL)
		}
		fmt.Fprintf(e.Stdout, "registry        %s (aqmas fj registry push|pull)\n", reg)
	}
	list, err := c.ForgejoGrants(ctx, b.Path)
	if err != nil {
		return err
	}
	for _, r := range list {
		if r.Grant != nil {
			fmt.Fprintf(e.Stdout, "grant           %s %s until %s\n", RefCode(r.ID), fjDescribe(fjGrantAccess(r.Grant)), time.UnixMilli(r.Grant.Until).Local().Format(time.RFC3339))
		}
	}
	return nil
}

// ForgejoEnd runs `aqmas fj end`: end this host's live grants for the item.
func (e *Env) ForgejoEnd(ctx context.Context, item string) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.fjBinding(ctx, c, item)
	if err != nil {
		return err
	}
	list, err := c.ForgejoGrants(ctx, b.Path)
	if err != nil {
		return err
	}
	n := 0
	for _, r := range list {
		if r.Grant == nil || !safeID(r.Grant.ID) {
			continue
		}
		err := c.ForgejoEndGrant(ctx, r.Grant.ID)
		var ae *APIError
		if err != nil && !(errors.As(err, &ae) && (ae.HTTPStatus == 404 || ae.HTTPStatus == 409)) {
			return err
		}
		n++
	}
	e.logf("ended %d Forgejo grant(s) for %s", n, b.Path)
	return nil
}

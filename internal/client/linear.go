package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
)

// Linear through aqmas (docs/LINEAR.md): `aqmas linear [flags] -- COMMAND` gets (or reuses) a
// grant and runs COMMAND (the linear CLI) with LINEAR_GRAPHQL_ENDPOINT pointing at a local
// endpoint on 127.0.0.1 and LINEAR_API_KEY set to a per-run placeholder. The local endpoint
// answers only that placeholder and forwards each GraphQL call over the mutual-TLS agent
// channel to aqmasd's POST /linear/graphql with the grant; aqmasd classifies it, adds the
// owner's key and sends it to Linear. The key never reaches this host.

// LinProxyPath is the agent-API path of the Linear proxy.
const LinProxyPath = "/linear/graphql"

// LinRefusedError is a request the broker refused before any card (outside the item's bounds),
// or one this CLI refuses for the same reason: exit 3, do not retry.
type LinRefusedError struct{ Msg string }

func (e *LinRefusedError) Error() string { return "refused: " + e.Msg }

// linCredentialEnv is removed from the child's environment and replaced by the endpoint and
// the placeholder: no other Linear credential reaches the command.
var linCredentialEnv = []string{"LINEAR_API_KEY", "LINEAR_GRAPHQL_ENDPOINT", "LINEAR_ACCESS_TOKEN", "LINEAR_TOKEN", "LINEAR_OAUTH_TOKEN"}

// ---- the agent API ----

func (c *APIClient) LinearItem(ctx context.Context, path string) (api.LinBinding, error) {
	var b api.LinBinding
	p := "/v2/linear/item"
	if path != "" {
		p += "?path=" + url.QueryEscape(path)
	}
	err := c.do(ctx, http.MethodGet, p, nil, &b)
	return b, err
}

func linRefused(err error) error {
	var ae *APIError
	if errors.As(err, &ae) && ae.HTTPStatus == http.StatusForbidden && ae.Code == api.ErrForbidden {
		return &LinRefusedError{Msg: sanitize(ae.Message)}
	}
	return err
}

func (c *APIClient) LinearRequest(ctx context.Context, in api.LinRequestIn) (api.LinRequest, error) {
	var out api.LinRequest
	err := c.do(ctx, http.MethodPost, "/v2/linear/requests", in, &out)
	return out, linRefused(err)
}

func (c *APIClient) LinearRequestStatus(ctx context.Context, id string, wait bool) (api.LinRequest, error) {
	var out api.LinRequest
	q := ""
	if wait {
		q = "?wait=25s"
	}
	err := c.do(ctx, http.MethodGet, "/v2/linear/requests/"+url.PathEscape(id)+q, nil, &out)
	return out, err
}

func (c *APIClient) LinearCancel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/v2/linear/requests/"+url.PathEscape(id)+"/cancel", map[string]any{}, nil)
}

func (c *APIClient) LinearGrants(ctx context.Context, path string) ([]api.LinRequest, error) {
	out, err := c.LinearGrantList(ctx, path)
	return out.Grants, err
}

// LinearGrantList is this host's live grants for the item and, from 0.24.0 brokers, its
// Linear use in the last hour.
func (c *APIClient) LinearGrantList(ctx context.Context, path string) (api.LinGrantList, error) {
	var out api.LinGrantList
	err := c.do(ctx, http.MethodGet, "/v2/linear/grants?path="+url.QueryEscape(path), nil, &out)
	return out, err
}

func (c *APIClient) LinearEndGrant(ctx context.Context, grant string) error {
	return c.do(ctx, http.MethodPost, "/v2/linear/grants/"+url.PathEscape(grant)+"/end", map[string]any{}, nil)
}

// LinearCall sends one GraphQL body through the proxy with grant. The caller closes the body.
func (c *APIClient) LinearCall(ctx context.Context, grant string, body []byte) (*http.Response, error) {
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	u.Path, u.RawPath, u.RawQuery = LinProxyPath, "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aqmas/"+Version)
	req.Header.Set(api.HeaderLinGrant, grant)
	resp, err := c.proxyHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &UnreachableError{Err: fmt.Errorf("POST %s: %w", LinProxyPath, err)}
	}
	return resp, nil
}

// ---- options, binding, grants ----

// LinOptions are the flags of `aqmas linear`.
type LinOptions struct {
	Item    string // org/service/name; "" = the host's only Linear item
	Access  string // read (default), comment or write
	Caps    []string
	Why     string
	TTL     int // seconds; 0 = the item's default
	Command []string
	// Run replaces starting Command (the MCP tool captures its output).
	Run func(exe string, argv, env []string) (int, error)
	// Granted, when set, receives the grant the command ran under.
	Granted *LinGrantInfo
}

// LinGrantInfo is what the MCP tool reports about the grant.
type LinGrantInfo struct {
	Ref   string   `json:"ref"`
	Until string   `json:"until"`
	Level string   `json:"level"`
	Caps  []string `json:"caps"`
}

func (e *Env) linBinding(ctx context.Context, c *APIClient, item string) (api.LinBinding, error) {
	if item != "" && !envset.ValidPath(item) {
		return api.LinBinding{}, &UsageError{Msg: "--item is an exact organisation/service/name path"}
	}
	b, err := c.LinearItem(ctx, item)
	if err != nil {
		if plainNotFound(err) {
			if item == "" {
				return b, fmt.Errorf("%w (no single Linear item for this host: there is none, or several; name one with --item ORG/SERVICE/NAME. If there is none, the owner sets one up on the approval page: Vault → Add item → Linear)", err)
			}
			return b, fmt.Errorf("%w (no Linear item %s for this host)", err, sanitize(item))
		}
		return b, err
	}
	if !envset.ValidPath(b.Path) || item != "" && b.Path != item || b.Set == "" || b.ViewerID == "" {
		return b, errors.New("unexpected Linear item binding")
	}
	return b, nil
}

// linAsk builds and checks what a command asks for.
func linAsk(o LinOptions, b api.LinBinding) (linaccess.Access, error) {
	level := o.Access
	if level == "" {
		level = linaccess.LevelRead
	}
	if linaccess.LevelRank(level) < 0 {
		return linaccess.Access{}, &UsageError{Msg: "--access is read, comment or write"}
	}
	for _, cp := range o.Caps {
		if _, ok := linaccess.Lookup(cp); !ok {
			return linaccess.Access{}, &UsageError{Msg: fmt.Sprintf("unknown capability %q (one of %s)", cp, strings.Join(linaccess.CapNames(), ", "))}
		}
	}
	ask := linaccess.Access{Level: level, Caps: linaccess.SortedSet(o.Caps)}
	if err := b.Bounds.Admits(ask); err != nil {
		return ask, &LinRefusedError{Msg: err.Error() + " (" + b.Path + "'s bounds; the owner sets them in the Vault)"}
	}
	return ask, nil
}

func linGrantAccess(g *api.LinGrant) linaccess.Access {
	return linaccess.Access{Level: g.Level, Caps: linaccess.SortedSet(g.Caps)}
}

func linDescribe(a linaccess.Access) string {
	s := a.Level
	if len(a.Caps) > 0 {
		s += " + " + strings.Join(a.Caps, ", ")
	}
	return s
}

// linGrant returns a live grant covering ask: one this host already holds, or a new one the
// owner approves now.
func (e *Env) linGrant(ctx context.Context, c *APIClient, b api.LinBinding, ask linaccess.Access, o LinOptions) (*api.LinRequest, error) {
	list, err := c.LinearGrants(ctx, b.Path)
	if err != nil && !plainNotFound(err) {
		return nil, err
	}
	now := e.now()
	for i := range list {
		g := list[i].Grant
		if list[i].Status != api.StatusApproved || g == nil || !safeID(g.ID) || g.Until <= now.Add(5*time.Second).UnixMilli() {
			continue
		}
		if ask.Within(linGrantAccess(g)) {
			e.logf("using the open Linear grant %s (%s, until %s)", RefCode(list[i].ID), linDescribe(linGrantAccess(g)), time.UnixMilli(g.Until).Local().Format(time.RFC3339))
			return &list[i], nil
		}
	}
	why, err := e.checkWhy(o.Why)
	if err != nil {
		return nil, err
	}
	v, err := c.LinearRequest(ctx, api.LinRequestIn{Binding: b, Reason: why, Level: ask.Level, Caps: ask.Caps, TTLSeconds: o.TTL})
	if err != nil {
		return nil, err
	}
	if !safeID(v.ID) || v.Path != b.Path || v.Status != api.StatusPending && v.Status != api.StatusApproved {
		return nil, errors.New("invalid Linear request response")
	}
	id := v.ID
	e.logf("awaiting approval for Linear %s as %s in %s via %s; open the approval page · Ref %s", linDescribe(ask), sanitize(b.ViewerName), sanitize(b.Workspace), b.Path, RefCode(id))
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
			_ = c.LinearCancel(bg, id)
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
		v, err = c.LinearRequestStatus(ctx, id, true)
		if err != nil {
			if plainNotFound(err) {
				return nil, &DecisionError{Status: api.StatusExpired, What: "Linear request " + RefCode(id)}
			}
			return nil, err
		}
		if v.ID != id || v.Path != b.Path {
			return nil, errors.New("Linear request changed")
		}
		switch v.Status {
		case api.StatusPending:
			if time.Now().After(end) {
				return nil, &DecisionError{Status: api.StatusExpired, What: "Linear request " + RefCode(id)}
			}
		case api.StatusApproved:
		default:
			return nil, &DecisionError{Status: v.Status, What: "Linear request " + RefCode(id), OwnerNote: v.OwnerNote}
		}
	}
	g := v.Grant
	if g == nil || !safeID(g.ID) || g.Until <= e.now().UnixMilli() {
		return nil, errors.New("invalid Linear grant")
	}
	granted := linGrantAccess(g)
	if !granted.Within(ask) {
		return nil, errors.New("the broker granted more than was asked for; refusing to use it")
	}
	if !ask.Within(granted) {
		e.logf("the owner narrowed the grant to %s; calls outside it will be refused", linDescribe(granted))
	}
	e.logf("Linear grant open until %s; further `aqmas linear` runs for no more than this reuse it without asking; end it with `aqmas linear end`", time.UnixMilli(g.Until).Local().Format(time.RFC3339))
	return &v, nil
}

// Linear runs `aqmas linear ... -- COMMAND` and returns the command's exit status.
func (e *Env) Linear(ctx context.Context, o LinOptions) (int, error) {
	if len(o.Command) == 0 {
		return 0, &UsageError{Msg: "usage: aqmas linear [--item PATH] [--access read|comment|write] [--cap NAME ...] [--ttl D] --why REASON -- COMMAND... (or aqmas linear show|end)"}
	}
	exe, err := exec.LookPath(o.Command[0])
	if err != nil {
		return 0, err // before the owner is asked for anything
	}
	_, c, err := e.authedClient()
	if err != nil {
		return 0, err
	}
	b, err := e.linBinding(ctx, c, o.Item)
	if err != nil {
		return 0, err
	}
	ask, err := linAsk(o, b)
	if err != nil {
		return 0, err
	}
	r, err := e.linGrant(ctx, c, b, ask, o)
	if err != nil {
		return 0, err
	}
	if o.Granted != nil {
		ga := linGrantAccess(r.Grant)
		*o.Granted = LinGrantInfo{Ref: RefCode(r.ID), Until: time.UnixMilli(r.Grant.Until).UTC().Format(time.RFC3339), Level: ga.Level, Caps: ga.Caps}
	}
	p, err := e.StartLinProxy(ctx, c, r.Grant.ID)
	if err != nil {
		return 0, err
	}
	defer p.Close()
	env := LinChildEnv(e.environ(), p.Endpoint(), p.Placeholder())
	if o.Run != nil {
		return o.Run(exe, o.Command, env)
	}
	return runWithEnv(exe, o.Command, env)
}

// LinChildEnv is the command's environment (docs/LINEAR.md §4): base without other Linear
// credentials, with the local endpoint and the placeholder key, and loopback kept away from
// any HTTP proxy the environment names.
func LinChildEnv(base []string, endpoint, placeholder string) []string {
	set := map[string]string{"LINEAR_GRAPHQL_ENDPOINT": endpoint, "LINEAR_API_KEY": placeholder,
		"NO_PROXY": withNoProxy(lookupEnv(base, "NO_PROXY")), "no_proxy": withNoProxy(lookupEnv(base, "no_proxy"))}
	return childEnv(base, set, linCredentialEnv)
}

// ---- the local endpoint ----

// LinProxy is the local GraphQL endpoint `aqmas linear` gives a command: http on 127.0.0.1,
// POST /graphql only, answering only the per-run placeholder key and never a browser.
type LinProxy struct {
	e           *Env
	c           *APIClient
	grant       string
	placeholder string
	addr        string
	ln          net.Listener
	srv         *http.Server
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	hinted      map[string]bool
}

// StartLinProxy starts the endpoint for one grant. Calls it forwards run under ctx without its
// cancellation (an approval deadline must not cut a running command); Close ends them.
func (e *Env) StartLinProxy(ctx context.Context, c *APIClient, grant string) (*LinProxy, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	p := &LinProxy{e: e, c: c, grant: grant, placeholder: "aqmas_placeholder_" + hex.EncodeToString(b), hinted: map[string]bool{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("linear: %w", err)
	}
	p.ln, p.addr = ln, ln.Addr().String()
	p.ctx, p.cancel = context.WithCancel(context.WithoutCancel(ctx))
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go p.srv.Serve(ln)
	return p, nil
}

// Endpoint is the LINEAR_GRAPHQL_ENDPOINT value.
func (p *LinProxy) Endpoint() string { return "http://" + p.addr + "/graphql" }

// Placeholder is the per-run LINEAR_API_KEY value: worthless outside this run.
func (p *LinProxy) Placeholder() string { return p.placeholder }

// Close stops the endpoint and its calls.
func (p *LinProxy) Close() error {
	p.cancel()
	return p.srv.Close()
}

// linLocalError answers in GraphQL's error shape, so the linear CLI prints it.
func linLocalError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set(api.HeaderLinError, code)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"message": "aqmas " + code + ": " + msg, "extensions": map[string]string{"code": "AQMAS_" + strings.ToUpper(code)}}}})
}

// authorized accepts the placeholder as Linear's own form (the key as is) or as a bearer.
func (p *LinProxy) authorized(r *http.Request) bool {
	a := strings.TrimSpace(r.Header.Get("Authorization"))
	if t, ok := strings.CutPrefix(a, "Bearer "); ok {
		a = strings.TrimSpace(t)
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(p.placeholder)) == 1
}

func (p *LinProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "":
		linLocalError(w, http.StatusForbidden, "bad_request", "browser requests are not accepted")
		return
	case r.Host != p.addr:
		linLocalError(w, http.StatusMisdirectedRequest, "bad_request", "this endpoint answers only as "+p.addr)
		return
	case !p.authorized(r):
		linLocalError(w, http.StatusUnauthorized, "unauthorized", "this endpoint answers only the LINEAR_API_KEY aqmas linear set for this run")
		return
	case r.URL.Path != "/graphql" || r.URL.RawQuery != "":
		linLocalError(w, http.StatusNotFound, "bad_request", "only POST /graphql is served here (file downloads from uploads.linear.app are not proxied)")
		return
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", "POST")
		linLocalError(w, http.StatusMethodNotAllowed, "bad_request", "Linear's API takes POST")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, linaccess.MaxBodyBytes))
	if err != nil {
		linLocalError(w, http.StatusRequestEntityTooLarge, "bad_request", "body unreadable or too large")
		return
	}
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	go func() {
		select {
		case <-r.Context().Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	resp, err := p.c.LinearCall(ctx, p.grant, body)
	if err != nil {
		p.e.logf("linear: aqmasd unreachable: %s", sanitize(err.Error()))
		linLocalError(w, http.StatusBadGateway, "upstream", "aqmasd unreachable")
		return
	}
	defer resp.Body.Close()
	var rd io.Reader = resp.Body
	if resp.Header.Get(api.HeaderLinError) != "" {
		head, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		p.report(resp.Header, head)
		rd = io.MultiReader(bytes.NewReader(head), resp.Body)
	}
	for k, v := range resp.Header {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Content-Type" || ck == "Retry-After" || ck == "X-Complexity" || strings.HasPrefix(ck, "X-Ratelimit-") || strings.HasPrefix(ck, "X-Aqmas-") {
			w.Header()[ck] = slices.Clone(v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, io.LimitReader(rd, linaccess.MaxResponseBytes))
}

// report prints aqmas's refusals for the agent to see, once each: the tool may show only its
// own summary.
func (p *LinProxy) report(h http.Header, body []byte) {
	var m struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(body, &m)
	line := "linear: refused by aqmasd (" + sanitize(h.Get(api.HeaderLinError)) + ")"
	if len(m.Errors) > 0 && m.Errors[0].Message != "" {
		line += ": " + sanitize(m.Errors[0].Message)
	}
	if needs := h.Get(api.HeaderLinNeeds); needs != "" {
		line += "; a grant with " + sanitize(needs) + " would allow it (aqmas linear " + sanitize(needs) + " --why \"...\" -- COMMAND)"
	}
	p.mu.Lock()
	seen := p.hinted[line]
	p.hinted[line] = true
	p.mu.Unlock()
	if !seen {
		p.e.logf("%s", line)
	}
}

// ---- show, end ----

// LinearShow runs `aqmas linear show`: the item, the teams its key reaches, its bounds and
// this host's live grants. No approval.
func (e *Env) LinearShow(ctx context.Context, item string) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.linBinding(ctx, c, item)
	if err != nil {
		return err
	}
	bd := b.Bounds
	standing := "off"
	if bd.StandingCap > 0 {
		standing = "up to " + (time.Duration(bd.StandingCap) * time.Second).String()
	}
	caps := make([]string, len(bd.Caps))
	for i, cp := range bd.Caps {
		caps[i] = cp
		if x, ok := linaccess.Lookup(cp); ok && x.High {
			caps[i] += " (high risk)"
		}
	}
	teams := make([]string, len(b.Teams))
	for i, t := range b.Teams {
		teams[i] = sanitize(t.Key) + " (" + sanitize(t.Name) + ")"
	}
	if len(teams) == 0 {
		teams = []string{"none"}
	}
	_, err = fmt.Fprintf(e.Stdout, "item            %s (%s)\nacts as         %s, in the Linear workspace %s: everything done through it shows this account\nteams           %s (as Linear reported when the key was stored; the key's own restriction decides)\nlevels          %s\ncapabilities    %s\nper grant       default %s, at most %s\ndon't ask again %s\nfiles           uploads with --cap files; downloads from uploads.linear.app are not proxied in this release\n",
		b.Path, sanitize(b.Title), sanitize(b.ViewerName), sanitize(b.Workspace), strings.Join(teams, ", "), strings.Join(bd.Levels, ", "), strings.Join(caps, ", "),
		time.Duration(bd.DefaultTTL)*time.Second, time.Duration(bd.MaxTTL)*time.Second, standing)
	if err != nil {
		return err
	}
	list, err := c.LinearGrantList(ctx, b.Path)
	if err != nil {
		return err
	}
	if u := list.HostUsage; u != nil {
		fmt.Fprintf(e.Stdout, "this host       %d of %d calls and %d of %d estimated points in the last hour, all its Linear grants and items together (past either cap calls are refused until enough of the hour has passed)\n", u.Calls, u.CallsCap, u.Points, u.PointsCap)
	}
	for _, r := range list.Grants {
		if r.Grant != nil {
			fmt.Fprintf(e.Stdout, "grant           %s %s until %s\n", RefCode(r.ID), linDescribe(linGrantAccess(r.Grant)), time.UnixMilli(r.Grant.Until).Local().Format(time.RFC3339))
		}
	}
	return nil
}

// LinearEnd runs `aqmas linear end`: end this host's live grants for the item.
func (e *Env) LinearEnd(ctx context.Context, item string) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.linBinding(ctx, c, item)
	if err != nil {
		return err
	}
	list, err := c.LinearGrants(ctx, b.Path)
	if err != nil {
		return err
	}
	n := 0
	for _, r := range list {
		if r.Grant == nil || !safeID(r.Grant.ID) {
			continue
		}
		err := c.LinearEndGrant(ctx, r.Grant.ID)
		var ae *APIError
		if err != nil && !(errors.As(err, &ae) && (ae.HTTPStatus == 404 || ae.HTTPStatus == 409)) {
			return err
		}
		n++
	}
	e.logf("ended %d Linear grant(s) for %s", n, b.Path)
	return nil
}

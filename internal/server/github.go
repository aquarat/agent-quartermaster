package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/ghscope"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// GitHub through the aqmas proxy (docs/GITHUB.md): the owner's classic token stays sealed in
// a `github` item's bucket; admitted hosts ask for grants (repositories, a level,
// capabilities); `ANY /gh/{host}/{path}` checks each call against a grant and forwards it to
// GitHub with the token. No route returns the token.

// GHProxyTimeout bounds one proxied call (a large push or clone included).
const GHProxyTimeout = 30 * time.Minute

// ghState is the GitHub part of a Server.
type ghState struct {
	// base, when set (tests, interop builds), replaces https://{host} by base+"/"+host.
	base      string
	client    *http.Client
	mu        sync.Mutex
	nodes     map[string]ghCached // "set|node id" → node
	repos     map[string]ghCached // "set|repo id" → owner/name
	rate      map[int64]*ghRate   // per host, per minute
	grantRate map[string]*ghRate  // per grant, per hour
	inflight  map[int64]int       // per host, calls in flight
	// The guided setup's helpers (github_guide.go): the last "check again" per item and the
	// expiry sweep's last run (the day of each notice is in the store).
	recheckAt map[string]time.Time
	expiryAt  time.Time
}

type ghCached struct {
	node ghscope.Node
	at   time.Time
}

type ghRate struct {
	start         time.Time
	calls, writes int
}

// ghCacheTTL is short: issues move between repositories, repositories are renamed and
// transferred, and a stale answer would attribute a call to the wrong one.
const ghCacheTTL = time.Minute

// ghTestBase is set by the interop build (github_interop.go) from AQMASD_GITHUB_TEST_BASE.
var ghTestBase func() string

func (s *Server) setupGitHub(o Options) {
	s.gh.base = o.GitHubBase
	if s.gh.base == "" && ghTestBase != nil {
		s.gh.base = ghTestBase()
	}
	s.gh.client = o.GitHubClient
	if s.gh.client == nil {
		s.gh.client = &http.Client{Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 2 * time.Minute,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}}
	}
	// Never follow a redirect with the token: the client gets the 3xx.
	c := *s.gh.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.gh.client = &c
	s.gh.nodes, s.gh.repos, s.gh.rate, s.gh.grantRate, s.gh.inflight = map[string]ghCached{}, map[string]ghCached{}, map[int64]*ghRate{}, map[string]*ghRate{}, map[int64]int{}
	s.gh.recheckAt = map[string]time.Time{}
}

func (s *Server) ghURL(host, path, rawQuery string) string {
	u := "https://" + host + path
	if s.gh.base != "" {
		u = strings.TrimSuffix(s.gh.base, "/") + "/" + host + path
	}
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	return u
}

// ghTokens is the sealed record of an item.
type ghTokens struct {
	Main     string `json:"main"`
	Workflow string `json:"workflow"`
}

func ghDigest(tok string) string {
	if tok == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:8])
}

// ghCheckToken asks GitHub who a token is (GET /user) and describes it without its value.
func (s *Server) ghCheckToken(ctx context.Context, tok string) (login string, id int64, rec api.GHTokenRecord, err error) {
	w := s.ghWhoAmI(ctx, tok)
	if w.Outcome != ghWhoOK {
		return "", 0, rec, errBad(w.Words("the token"))
	}
	return w.Login, w.ID, w.Rec, nil
}

// GitHub's answer about one token (ghWhoAmI). Only a 401 says the token itself is bad.
const (
	ghWhoOK          = "ok"
	ghWhoRefused     = "refused"      // 401: wrong, deleted, regenerated or expired
	ghWhoRateLimited = "rate_limited" // 429, or 403 with no requests left or a Retry-After
	ghWhoError       = "github_error" // any other status, or an answer that cannot be read
	ghWhoUnreachable = "unreachable"
)

type ghWho struct {
	Login   string
	ID      int64
	Rec     api.GHTokenRecord
	Outcome string
	Status  int  // GitHub's HTTP status (0: not reached)
	Garbled bool // a 200 whose body could not be read
}

// Words says what went wrong for `what` ("the token", "the main token"), for a refusal or a
// problem line; "" for ok.
func (w ghWho) Words(what string) string {
	switch w.Outcome {
	case ghWhoRefused:
		return fmt.Sprintf("GitHub refuses %s (HTTP 401): it is wrong, or was deleted, regenerated or has expired on GitHub", what)
	case ghWhoRateLimited:
		return fmt.Sprintf("GitHub is rate limiting %s (HTTP %d); nothing is known about it yet: try again later", what, w.Status)
	case ghWhoError:
		if w.Garbled {
			return fmt.Sprintf("GitHub's answer about %s could not be read; try again later", what)
		}
		return fmt.Sprintf("GitHub answered HTTP %d about %s, which says nothing about the token: try again later", w.Status, what)
	case ghWhoUnreachable:
		return fmt.Sprintf("GitHub could not be reached to check %s; try again later", what)
	}
	return ""
}

// ghWhoAmI asks GitHub who a token is (GET /user) and describes it without its value.
func (s *Server) ghWhoAmI(ctx context.Context, tok string) ghWho {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.ghURL("api.github.com", "/user", ""), nil)
	if err != nil {
		return ghWho{Outcome: ghWhoUnreachable}
	}
	req.Header.Set("Authorization", "token "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "aqmas")
	resp, err := s.gh.client.Do(req)
	if err != nil {
		return ghWho{Outcome: ghWhoUnreachable}
	}
	defer resp.Body.Close()
	switch st := resp.StatusCode; {
	case st == http.StatusOK:
	case st == http.StatusUnauthorized:
		return ghWho{Outcome: ghWhoRefused, Status: st}
	case st == http.StatusTooManyRequests, st == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != ""):
		return ghWho{Outcome: ghWhoRateLimited, Status: st}
	default:
		return ghWho{Outcome: ghWhoError, Status: st}
	}
	var u struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&u); err != nil || u.Login == "" || u.ID <= 0 {
		return ghWho{Outcome: ghWhoError, Status: resp.StatusCode, Garbled: true}
	}
	rec := api.GHTokenRecord{Digest: ghDigest(tok), Scopes: []string{}}
	for _, sc := range strings.Split(resp.Header.Get("X-OAuth-Scopes"), ",") {
		if sc = strings.TrimSpace(sc); sc != "" {
			rec.Scopes = append(rec.Scopes, sc)
		}
	}
	rec.Scopes = ghaccess.SortedSet(rec.Scopes)
	if exp := strings.TrimSpace(resp.Header.Get("github-authentication-token-expiration")); exp != "" {
		if t, err := parseGHTime(exp); err == nil {
			rec.ExpiresAt = t.UTC().Format(time.RFC3339)
		}
	}
	return ghWho{Login: strings.ToLower(u.Login), ID: u.ID, Rec: rec, Outcome: ghWhoOK, Status: resp.StatusCode}
}

func parseGHTime(v string) (time.Time, error) {
	for _, f := range []string{"2006-01-02 15:04:05 MST", "2006-01-02 15:04:05 -0700", time.RFC3339} {
		if t, err := time.Parse(f, v); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("unknown time format")
}

// ---- agent routes ----

func (s *Server) githubAgentRoutes(m *http.ServeMux) {
	s.signRoute(m, "GET /v2/github/item", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		return q.GitHubBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
	})
	s.signRoute(m, "POST /v2/github/requests", s.ghRequest)
	m.Handle("GET /v2/github/requests/{id}", s.requireHost(s.ghRequestStatus))
	s.signRoute(m, "POST /v2/github/requests/{id}/cancel", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleGHRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
		if err != nil {
			return nil, err
		}
		if err = q.GHCancel(ctx, v.ID); err != nil {
			return nil, errConflict("request no longer pending")
		}
		if err = q.Audit(ctx, s.now(), "host:"+h.Name, "github_cancelled", "request:"+v.ID, v.Binding.Path); err != nil {
			return nil, err
		}
		v.Status = "cancelled"
		s.afterCommit(ctx, s.bcast.notify)
		return s.ghView(v), nil
	})
	s.signRoute(m, "GET /v2/github/grants", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		b, err := q.GitHubBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
		if err != nil {
			return nil, err
		}
		rs, err := q.GHHostGrants(ctx, h.ID, b.Set, s.now())
		if err != nil {
			return nil, err
		}
		out := api.GHGrantList{Grants: []api.GHRequest{}}
		for _, v := range rs {
			if v.Peer == peerIP(r) && ghBindingEqual(v.Binding, b) {
				out.Grants = append(out.Grants, s.ghView(v))
			}
		}
		return out, nil
	})
	s.signRoute(m, "POST /v2/github/grants/{id}/end", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleGHRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), true, s.now())
		if err != nil {
			return nil, err
		}
		if err = q.EndGHGrant(ctx, v.ID, s.now()); err != nil {
			return nil, errConflict("grant no longer active")
		}
		if v.StandingUntil <= s.now().UnixMilli() {
			s.releaseAfter(ctx, "gh:"+v.ID)
		}
		s.afterCommit(ctx, s.bcast.notify)
		return api.OK{OK: true}, q.Audit(ctx, s.now(), "host:"+h.Name, "github_end", "grant:"+v.Grant, v.Binding.Path)
	})
}

// afterCommit runs f once the route's transaction has committed.
func (s *Server) afterCommit(ctx context.Context, f func()) {
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		prev := c.after
		c.after = func() {
			if prev != nil {
				prev()
			}
			f()
		}
	}
}

func ghBindingEqual(a, b api.GHBinding) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// ghView is a request as its host sees it.
func (s *Server) ghView(v store.GHReq) api.GHRequest {
	out := api.GHRequest{ID: v.ID, Ref: ref(v.ID), Status: v.Status, ApproveURL: s.approveURL(v.ID), CreatedAt: v.Created, ExpiresAt: v.Deadline,
		Path: v.Binding.Path, Login: v.Binding.Login, Repositories: v.Ask.Repositories, Level: v.Ask.Level, Caps: v.Ask.Caps, TTLSeconds: v.TTL}
	if v.Status == "approved" {
		out.Grant = &api.GHGrant{ID: v.Grant, Until: v.Until, Repositories: v.Granted.Repositories, Level: v.Granted.Level, Caps: v.Granted.Caps, Standing: v.Rule != ""}
		if v.Until <= s.now().UnixMilli() {
			out.Status = "expired"
		}
	}
	return out
}

func ghAsk(in api.GHRequestIn) ghaccess.Access {
	a := ghaccess.Access{Level: in.Level, Repositories: []string{}, Caps: ghaccess.SortedSet(in.Caps)}
	for _, r := range in.Repositories {
		a.Repositories = append(a.Repositories, ghaccess.Normalise(r))
	}
	a.Repositories = ghaccess.SortedSet(a.Repositories)
	return a
}

func (s *Server) ghRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.GHRequestIn
	if err := signInput(ctx, &in); err != nil {
		return nil, err
	}
	now := s.now()
	if err := q.SweepGitHub(ctx, now); err != nil {
		return nil, err
	}
	b, err := q.GitHubBinding(ctx, h.ID, in.Binding.Path, now)
	if err != nil {
		return nil, err
	}
	if !ghBindingEqual(b, in.Binding) {
		return nil, errConflict("revision changed: the item, its bounds or this host's admission changed; read it again")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || hasControl(in.Reason, false) {
		return nil, errBad("invalid reason" + textNote(in.Reason, false))
	}
	ask := ghAsk(in)
	refuse := func(msg string) error {
		// The refusal is answered as one, and audited after the rollback.
		if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
			c.onErr = func() {
				bg := context.WithoutCancel(ctx)
				if err := s.store.Tx(bg, func(q *store.Q) error {
					return q.Audit(bg, now, "host:"+h.Name, "github_refused", "set:"+b.Set, b.Path+" "+msg)
				}); err != nil {
					s.log.Warn("github: audit of a refusal failed", "error", err)
				}
			}
		}
		return errForbidden(msg)
	}
	ttl := in.TTLSeconds
	switch {
	case ttl == 0:
		ttl = b.Bounds.DefaultTTL
		if ask.HighRisk() {
			ttl = min(ttl, ghaccess.HighRiskMaxSeconds)
		}
	case ttl < ghaccess.MinTTLSeconds:
		return nil, errBad("the TTL is at least one minute")
	}
	var msg string
	if err := b.Bounds.Admits(ask); err != nil {
		msg = err.Error()
	} else if ttl > b.Bounds.MaxTTL {
		msg = fmt.Sprintf("the TTL is at most %d seconds for this item", b.Bounds.MaxTTL)
	} else if ask.HighRisk() && ttl > ghaccess.HighRiskMaxSeconds {
		msg = "a grant with a high-risk capability lasts at most one hour"
	} else if slices.Contains(ask.Caps, ghaccess.CapWorkflows) && !ghItemWorkflowCapable(ctx, q, b.Set) {
		msg = "this item has no token that can change workflow files"
	}
	if msg != "" {
		if strings.Contains(msg, "sorted") || strings.Contains(msg, "not a repository name") || strings.Contains(msg, "unknown") || strings.Contains(msg, "at least one") || strings.Contains(msg, "*/*") {
			return nil, errBad(msg)
		}
		return nil, refuse(msg)
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	if recent, err := q.GHRecent(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if recent >= ghaccess.MaxRequestsPerHour {
		return nil, &apiErr{429, "rate_limited", "too many GitHub requests this hour; a grant covers a run of commands"}
	}
	v := store.GHReq{Binding: b, ID: ids.New(), HostID: h.ID, Peer: peer, Reason: in.Reason, Ask: ask, TTL: ttl, Created: now.UnixMilli(), Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Status: "pending"}
	// A "don't ask again" rule approves it while the item's bucket is open.
	if rule, ok, err := s.ghMatchRule(ctx, q, v, now); err != nil {
		return nil, err
	} else if ok {
		v.Status, v.Grant, v.Granted, v.GTTL, v.Until, v.Rule = "approved", ids.New(), ask, ttl, now.Add(secs(ttl)).UnixMilli(), rule.ID
		if err = q.NewGHRequest(ctx, v); err != nil {
			return nil, err
		}
		if err = q.Audit(ctx, now, "system", "github_auto_approve", "request:"+v.ID, fmt.Sprintf("%s host=%s rule=%s ttl=%d address=%s %s", b.Path, h.Name, rule.ID, ttl, peer, ghAccessText(ask))); err != nil {
			return nil, err
		}
		row, _ := s.setRow(ctx, q, "signer", b.Set)
		s.afterCommit(ctx, func() {
			s.seal.pool.hold(bucketSealID(row), ghGrantHold(v.ID, time.UnixMilli(v.Until)))
			s.bcast.notify()
		})
		out := s.ghView(v)
		out.Status, out.Grant = "pending", nil // as for every new request: the first poll finds it approved
		return out, nil
	}
	n, err := s.allPending(ctx, q, h.ID, now)
	if err != nil {
		return nil, err
	}
	if n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	if err = q.NewGHRequest(ctx, v); err != nil {
		return nil, err
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "github_request", "request:"+v.ID, fmt.Sprintf("%s ttl=%d %s", b.Path, ttl, ghAccessText(ask))); err != nil {
		return nil, err
	}
	s.afterCommit(ctx, func() {
		s.bcast.notify()
		// ntfy as before, and a Web Push snapshot (docs/NOTIFICATIONS.md).
		s.announce(notice{Title: "aqmas: " + h.Name, Text: ghNotice(h.Name, ask, v.ID), URL: s.cfg.PublicBaseURL + "/", ID: v.ID, Host: h.Name, Kind: pkGitHub})
	})
	return s.ghView(v), nil
}

func ghItemWorkflowCapable(ctx context.Context, q *store.Q, set string) bool {
	g, err := q.GitHubItem(ctx, set)
	return err == nil && g.WorkflowCapable()
}

func ghAccessText(a ghaccess.Access) string {
	return fmt.Sprintf("level=%s repositories=%s caps=%s", a.Level, strings.Join(a.Repositories, ","), strings.Join(a.Caps, ","))
}

func ghNotice(host string, a ghaccess.Access, id string) string {
	what := "nothing"
	if len(a.Repositories) > 0 {
		what = a.Repositories[0]
		if len(a.Repositories) > 1 {
			what += fmt.Sprintf(" (+%d)", len(a.Repositories)-1)
		}
	}
	text := fmt.Sprintf("aqmas: %s wants GitHub %s on %s", host, a.Level, what)
	if len(a.Caps) > 0 {
		text += " + " + strings.Join(a.Caps, ", ")
	}
	if a.HighRisk() {
		text += " HIGH RISK"
	}
	return text + " [ref " + ref(id) + "]"
}

// ghMatchRule finds a live "don't ask again" rule that approves v, with the bucket open.
func (s *Server) ghMatchRule(ctx context.Context, q *store.Q, v store.GHReq, now time.Time) (store.GHReq, bool, error) {
	if v.Ask.HighRisk() || !s.sealServing() {
		return store.GHReq{}, false, nil
	}
	rules, err := q.GHRules(ctx, v.Binding.Set, now)
	if err != nil {
		return store.GHReq{}, false, err
	}
	for _, r := range rules {
		if r.HostID != v.HostID || r.Peer != v.Peer || !ghBindingEqual(r.Binding, v.Binding) || !v.Ask.Within(r.Granted) || v.TTL > r.GTTL || r.Granted.HighRisk() {
			continue
		}
		row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
		if err != nil || !s.seal.pool.isOpen(bucketSealID(row)) {
			return store.GHReq{}, false, nil
		}
		return r, true, nil
	}
	return store.GHReq{}, false, nil
}

// ghRequestStatus long-polls a request while it is pending.
func (s *Server) ghRequestStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	var out api.GHRequest
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		var done bool
		err := s.store.Tx(ctx, func(q *store.Q) error {
			if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
				return err
			}
			if err := q.SweepGitHub(ctx, s.now()); err != nil {
				return err
			}
			v, err := q.VisibleGHRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
			if err != nil {
				return err
			}
			out, done = s.ghView(v), v.Status != "pending"
			out.OwnerNote = ownerNoteFor(ctx, q, noteGitHub, out.ID, out.Status)
			return nil
		})
		return done, err
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- holds ----

func ghGrantHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "grant", Ref: "gh:" + request, Reason: "GitHub grant", Many: "%d GitHub grants", Until: untilOf(until)}
}
func ghStandingHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "standing", Ref: "ghstanding:" + request, Reason: "GitHub don't-ask-again rule", Many: "%d GitHub don't-ask-again rules", Until: untilOf(until)}
}

// ---- the proxy ----

func isGHProxyPath(r *http.Request) bool { return strings.HasPrefix(r.URL.EscapedPath(), "/gh/") }

// ghFail answers a refusal in GitHub's error shape, so gh and git print it.
func ghFail(w http.ResponseWriter, status int, code, msg string, needs string) {
	if needs != "" {
		w.Header().Set(api.HeaderGHNeeds, needs)
	}
	w.Header().Set(api.HeaderGHError, code)
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	body, _ := json.Marshal(map[string]string{"message": "aqmas " + code + ": " + msg, "documentation_url": ""})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}

func ghFailErr(w http.ResponseWriter, err error) {
	var ae *apiErr
	var rf *ghscope.Refusal
	switch {
	case errors.As(err, &rf):
		ghFail(w, rf.Status, rf.Code, rf.Message, "")
	case errors.As(err, &ae):
		ghFail(w, ae.status, ae.code, ae.msg, "")
	default:
		ghFail(w, http.StatusInternalServerError, "internal", "internal error", "")
	}
}

// ghStreams are calls whose bodies may be large (git packs, release assets; an attachment
// has its own, smaller limit).
func ghStreams(host, path string) bool {
	return host == "uploads.github.com" || host == "github.com" && (strings.HasSuffix(path, "/git-receive-pack") || strings.HasSuffix(path, "/git-upload-pack"))
}

func (s *Server) handleGHProxy(w http.ResponseWriter, r *http.Request) {
	h, err := s.hostFromTLS(r)
	if err != nil {
		ghFailErr(w, err)
		return
	}
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		ghFailErr(w, s.hostNotFound(ctx, h, errNotFound()))
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(GHProxyTimeout)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	// The path is judged and forwarded as the bytes the caller sent. Go rebuilds the escaped
	// path from the decoded one when the target holds a byte it would escape (a quote, "|",
	// "<", a raw byte above 0x7f): "%2F" would become "/" and the call another path.
	if target, _, _ := strings.Cut(r.RequestURI, "?"); target != r.URL.EscapedPath() {
		ghFail(w, http.StatusBadRequest, "bad_path", "character not allowed in path", "")
		return
	}
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/gh/")
	host, path, _ := strings.Cut(rest, "/")
	path = "/" + path
	if !slices.Contains(api.GitHubHosts, host) {
		ghFail(w, http.StatusBadRequest, "bad_path", "unknown GitHub host", "")
		return
	}
	// A GET or HEAD carries no body: GitHub would ignore one, or read it some other way.
	// Over HTTP/2 a body of unknown length has ContentLength -1: only an explicit 0 is no body.
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		ghFail(w, http.StatusBadRequest, "bad_request", "a GET or HEAD has no body", "")
		return
	}
	// Limits before any work: every call counts, refused ones too, and a host has at most
	// ghMaxConcurrent calls in flight.
	if ok, why := s.ghHostRate(h.ID); !ok {
		ghFail(w, http.StatusTooManyRequests, "rate_limited", why, "")
		return
	}
	release, ok := s.ghEnter(h.ID)
	if !ok {
		ghFail(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("at most %d GitHub calls at once from one host", ghMaxConcurrent), "")
		return
	}
	defer release()
	limit := int64(ghaccess.MaxSmallBodyBytes)
	switch {
	case host == ghscope.HostUploads && path == ghscope.AttachmentPath:
		limit = ghaccess.MaxAttachmentBodyBytes
	case ghStreams(host, path):
		limit = ghaccess.MaxStreamBodyBytes
	}
	if r.ContentLength > limit {
		ghFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body too large", "")
		return
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	gids := strings.Split(r.Header.Get(api.HeaderGHGrant), ",")
	if len(gids) > 8 {
		ghFail(w, http.StatusBadRequest, "bad_request", "at most 8 grants", "")
		return
	}
	peer := peerIP(r)
	now := s.now()
	// The grants this host offers, as they stand now.
	var grants []store.GHReq
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		for _, id := range gids {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			v, err := q.VisibleGHRequest(ctx, h.ID, peer, id, true, now)
			if err == nil && v.Status == "approved" && v.Until > now.UnixMilli() {
				grants = append(grants, v)
			}
		}
		return nil
	})
	if err != nil {
		ghFailErr(w, s.hostNotFound(ctx, h, err))
		return
	}
	if len(grants) == 0 {
		ghFail(w, http.StatusForbidden, "no_grant", "no live GitHub grant of this host was offered; run the command with aqmas gh", "")
		return
	}
	// The first grant's item answers for logins and node lookups; every offered grant must
	// be on that item (a host has one, normally).
	set := grants[0].Binding.Set
	login := grants[0].Binding.Login
	var prefix []byte
	complete := false
	if n := ghscope.Peek(host, r.Method, path, r.URL.RawQuery); n > 0 {
		buf := make([]byte, n+1)
		m, err := io.ReadFull(body, buf)
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF):
			complete = true
		case err != nil:
			ghFail(w, http.StatusBadRequest, "bad_request", "body unreadable or too large", "")
			return
		}
		prefix = buf[:m]
		if !complete {
			prefix = buf[:n]
		}
		// What was read goes upstream first, then the rest of the body.
		body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf[:m]), body), body}
	}
	// The broker's own lookups (node and repository IDs) spend the first offered grant's budget.
	need, err := ghscope.Classify(ctx, ghscope.Request{Host: host, Method: r.Method, Path: path, RawQuery: r.URL.RawQuery, Header: r.Header, Body: prefix, Complete: complete, Login: login}, ghResolver{s: s, set: set, grant: grants[0].Grant})
	if err != nil {
		var rf *ghscope.Refusal
		if errors.As(err, &rf) && rf.Status == http.StatusForbidden {
			s.ghAuditRefusal(ctx, h, grants[0], r.Method, host, path, rf.Message)
		}
		ghFailErr(w, err)
		return
	}
	var g *store.GHReq
	for i := range grants {
		if grants[i].Binding.Set == set && grants[i].Granted.Allows(need) {
			g = &grants[i]
			break
		}
	}
	if g == nil {
		missing := ghaccess.Missing(grants[0].Granted, need)
		if need.Write {
			s.ghAuditRefusal(ctx, h, grants[0], r.Method, host, path, "no grant covers "+missing)
		}
		ghFail(w, http.StatusForbidden, "no_grant", "the grant does not cover this call ("+need.Route+"); ask for a grant with "+missing, missing)
		return
	}
	if ok, why := s.ghGrantRate(h.ID, g.Grant, need.Write); !ok {
		ghFail(w, http.StatusTooManyRequests, "rate_limited", why, "")
		return
	}
	item, err := s.store.Q().GitHubItem(ctx, set)
	if err != nil {
		ghFailErr(w, err)
		return
	}
	useWorkflow := slices.Contains(g.Granted.Caps, ghaccess.CapWorkflows) && item.Workflow.Digest != ""
	tok, err := s.ghToken(ctx, set, useWorkflow)
	if err != nil {
		ghFailErr(w, err)
		return
	}
	scopes := item.Main.Scopes
	if useWorkflow {
		scopes = item.Workflow.Scopes
	}
	// A body the decision read is forwarded as the decision read it: the re-serialised JSON,
	// never the caller's bytes (GitHub and Go could read those differently).
	var upBody io.Reader = body
	switch {
	case need.Body != nil:
		upBody = bytes.NewReader(need.Body)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		upBody = http.NoBody // never a body upstream on a read, whatever the connection carried
	}
	query := r.URL.RawQuery
	if need.Query != nil {
		query = *need.Query // the query as the decision parsed it, rebuilt
	}
	up, err := http.NewRequestWithContext(ctx, r.Method, s.ghURL(host, path, query), upBody)
	if err != nil {
		ghFail(w, http.StatusBadRequest, "bad_path", "invalid call", "")
		return
	}
	up.ContentLength = r.ContentLength
	if upBody == http.NoBody {
		up.ContentLength = 0
	}
	// The listed request headers and nothing else: the plain ones as sent, Time-Zone and
	// GraphQL-Features only with values the list allows (the local proxy applies the same
	// rule, but a host can call this route without it).
	for _, k := range api.GHRequestHeaders {
		if v := api.GHForwardHeader(host, path, k, r.Header.Values(k)); len(v) > 0 {
			up.Header[k] = v
		}
	}
	if need.Body != nil {
		up.ContentLength = int64(len(need.Body))
		ct := "application/json"
		if mt, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.EqualFold(strings.TrimSpace(mt), "application/vnd.git-lfs+json") {
			ct = "application/vnd.git-lfs+json" // the LFS batch keeps its own JSON media type
		}
		up.Header.Set("Content-Type", ct)
		up.Header.Del("Content-Encoding")
	}
	if host == ghscope.HostUploads && path == ghscope.AttachmentPath {
		// The file's bytes and nothing GitHub could read as parameters (the catalogue refused
		// any other content type): the header as the decision read it, no parameters.
		up.Header.Set("Content-Type", "application/octet-stream")
		up.Header.Del("Content-Encoding")
	}
	if up.Header.Get("User-Agent") == "" {
		up.Header.Set("User-Agent", "aqmas")
	}
	if host == "github.com" {
		up.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(login+":"+tok)))
	} else {
		up.Header.Set("Authorization", "token "+tok)
	}
	tok = ""
	resp, err := s.gh.client.Do(up)
	up.Header.Del("Authorization")
	if err != nil {
		// A body of undeclared length that ran past its limit: the caller's fault, not GitHub's.
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			ghFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body too large", "")
			return
		}
		s.log.Warn("github proxy: upstream failed", "host", host, "method", r.Method, "error", err)
		ghFail(w, http.StatusBadGateway, "upstream", "GitHub could not be reached", "")
		return
	}
	defer resp.Body.Close()
	// Counted and audited as soon as GitHub has answered, before the answer is passed on: a
	// write GitHub accepted is on record even if the copy fails or the broker stops meanwhile.
	s.ghAfterCall(context.WithoutCancel(ctx), h, g, need, r.Method, host, resp.StatusCode)
	for k, v := range resp.Header {
		if strings.EqualFold(k, "Set-Cookie") || strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		w.Header()[k] = v
	}
	w.Header().Set(api.HeaderGHUsed, g.Grant)
	if warn := ghScopeWarning(resp, scopes); warn != "" {
		w.Header().Add(api.HeaderGHWarning, warn)
	}
	w.WriteHeader(resp.StatusCode)
	fw := &flushWriter{w: w, rc: rc}
	_, copyErr := io.Copy(fw, resp.Body)
	if copyErr != nil {
		s.log.Warn("github proxy: copying the answer failed", "host", host, "error", copyErr)
	}
}

type flushWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (f *flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		_ = f.rc.Flush()
	}
	return n, err
}

// ghMaxConcurrent bounds the proxied calls one host has in flight.
const ghMaxConcurrent = 16

// ghEnter admits one more call of a host in flight; release ends it.
func (s *Server) ghEnter(host int64) (release func(), ok bool) {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	if s.gh.inflight[host] >= ghMaxConcurrent {
		return nil, false
	}
	s.gh.inflight[host]++
	return func() {
		s.gh.mu.Lock()
		defer s.gh.mu.Unlock()
		if s.gh.inflight[host]--; s.gh.inflight[host] <= 0 {
			delete(s.gh.inflight, host)
		}
	}, true
}

// hostWindow is the host's current minute. Caller holds mu.
func (s *Server) hostWindow(host int64, now time.Time) *ghRate {
	r := s.gh.rate[host]
	if r == nil || now.Sub(r.start) >= time.Minute {
		r = &ghRate{start: now}
		s.gh.rate[host] = r
	}
	return r
}

// ghHostRate counts every call of a host before any work is done for it, refused ones too.
func (s *Server) ghHostRate(host int64) (bool, string) {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	r := s.hostWindow(host, time.Now())
	if r.calls >= ghaccess.MaxProxyPerMinute {
		return false, "too many GitHub calls a minute from this host"
	}
	r.calls++
	return true, ""
}

// ghSpend takes one call from a grant's hourly budget (the broker's own lookups included).
func (s *Server) ghSpend(grant string) (bool, string) {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	return s.spendLocked(grant, time.Now())
}

// ghGrantRate counts a call that is about to be forwarded: the host's writes a minute and
// the grant's hourly budget, so that no grant can spend the owner's own GitHub rate limit.
func (s *Server) ghGrantRate(host int64, grant string, write bool) (bool, string) {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	now := time.Now()
	r := s.hostWindow(host, now)
	if write && r.writes >= ghaccess.MaxWritesPerMinute {
		return false, "too many GitHub writes a minute from this host"
	}
	if ok, why := s.spendLocked(grant, now); !ok {
		return false, why
	}
	if write {
		r.writes++
	}
	return true, ""
}

// spendLocked: caller holds mu.
func (s *Server) spendLocked(grant string, now time.Time) (bool, string) {
	g := s.gh.grantRate[grant]
	if g == nil || now.Sub(g.start) >= time.Hour {
		if len(s.gh.grantRate) >= ghCacheMax {
			for k, v := range s.gh.grantRate {
				if now.Sub(v.start) >= time.Hour {
					delete(s.gh.grantRate, k)
				}
			}
		}
		g = &ghRate{start: now}
		s.gh.grantRate[grant] = g
	}
	if g.calls >= ghaccess.MaxCallsPerGrantHour {
		return false, fmt.Sprintf("this grant has made %d GitHub calls this hour (the owner's GitHub rate limit is shared); ask for a new grant later", g.calls)
	}
	g.calls++
	return true, ""
}

// ghCacheMax bounds each in-memory map (node and repository lookups, grant counters).
const ghCacheMax = 10000

// ghCachePut stores a lookup, evicting expired entries (and, if still full, half of the
// rest) so that a host cannot grow the broker's memory with distinct IDs. Caller holds mu.
func ghCachePut(m map[string]ghCached, key string, v ghCached) {
	if len(m) >= ghCacheMax {
		now := time.Now()
		for k, x := range m {
			if now.Sub(x.at) >= ghCacheTTL {
				delete(m, k)
			}
		}
		for k := range m {
			if len(m) < ghCacheMax/2 {
				break
			}
			delete(m, k)
		}
	}
	m[key] = v
}

// ghScopeImplied lists what a classic scope implies (GitHub's scope hierarchy).
var ghScopeImplied = map[string][]string{
	"repo":                  {"repo:status", "repo_deployment", "public_repo", "repo:invite", "security_events"},
	"admin:org":             {"write:org", "read:org", "manage_runners:org"},
	"write:org":             {"read:org"},
	"admin:repo_hook":       {"write:repo_hook", "read:repo_hook"},
	"write:repo_hook":       {"read:repo_hook"},
	"admin:public_key":      {"write:public_key", "read:public_key"},
	"write:public_key":      {"read:public_key"},
	"admin:gpg_key":         {"write:gpg_key", "read:gpg_key"},
	"write:gpg_key":         {"read:gpg_key"},
	"admin:ssh_signing_key": {"write:ssh_signing_key", "read:ssh_signing_key"},
	"write:ssh_signing_key": {"read:ssh_signing_key"},
	"user":                  {"read:user", "user:email", "user:follow"},
	"project":               {"read:project"},
	"write:packages":        {"read:packages"},
	"codespace":             {"codespace:secrets"},
	"admin:enterprise":      {"manage_runners:enterprise", "manage_billing:enterprise", "read:enterprise"},
}

// ghScopeWarning says which scope GitHub wanted when the token lacks every accepted one.
func ghScopeWarning(resp *http.Response, scopes []string) string {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
		return ""
	}
	accepted := strings.TrimSpace(resp.Header.Get("X-Accepted-OAuth-Scopes"))
	if accepted == "" {
		return ""
	}
	have := map[string]bool{}
	for _, sc := range scopes {
		have[sc] = true
		for _, x := range ghScopeImplied[sc] {
			have[x] = true
		}
	}
	var want []string
	for _, a := range strings.Split(accepted, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if have[a] {
			return ""
		}
		want = append(want, a)
	}
	if len(want) == 0 {
		return ""
	}
	return "the token lacks the scope GitHub asked for (" + strings.Join(want, " or ") + "): the owner can replace it with one that has it"
}

func (s *Server) ghAuditRefusal(ctx context.Context, h *store.Host, g store.GHReq, method, host, path, msg string) {
	bg := context.WithoutCancel(ctx)
	err := s.store.Tx(bg, func(q *store.Q) error {
		return q.Audit(bg, s.now(), "host:"+h.Name, "github_call_refused", "grant:"+g.Grant, auditLine(fmt.Sprintf("%s %s %s%s %s", g.Binding.Path, method, host, ghShortPath(path), msg)))
	})
	if err != nil {
		s.log.Warn("github proxy: audit failed", "error", err)
	}
}

func ghShortPath(p string) string {
	if len(p) > 200 {
		return p[:200] + "…"
	}
	return p
}

// ghAfterCall counts the call and audits a write.
func (s *Server) ghAfterCall(ctx context.Context, h *store.Host, g *store.GHReq, need ghaccess.Need, method, host string, status int) {
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.GHCount(ctx, g.Grant, need.Write); err != nil {
			return err
		}
		if !need.Write {
			return nil
		}
		detail := fmt.Sprintf("%s %s %s %s repositories=%s status=%d", g.Binding.Path, method, host, need.Route, strings.Join(need.Repositories, ","), status)
		if need.Detail != "" {
			detail += " " + need.Detail
		}
		return q.Audit(ctx, s.now(), "host:"+h.Name, "github_write", "grant:"+g.Grant, auditLine(detail))
	})
	if err != nil {
		s.log.Warn("github proxy: audit failed", "error", err)
		if need.Write {
			// A write GitHub answered that is not on record: the owner hears of it.
			s.ownerNotice("aqmas: GitHub", fmt.Sprintf("aqmas: %s made a GitHub write (%s %s %s, status %d) that could not be audited [ref %s]", h.Name, method, host, need.Route, status, ref(g.ID)), "/#/vault", "")
		}
	}
	if !need.Write {
		s.log.Info("github proxy read", "host", h.Name, "method", method, "route", need.Route, "status", status)
		return
	}
	if status < 300 && (strings.Contains(need.Route, "git-receive-pack") || strings.Contains(need.Route, "/merge") || slices.Contains(need.Caps, ghaccess.CapApprove)) {
		what := "pushed"
		switch {
		case strings.Contains(need.Route, "/merge"):
			what = "merged in"
		case slices.Contains(need.Caps, ghaccess.CapApprove):
			what = "approved a pull request in"
		}
		s.notify.Send("aqmas: "+h.Name, fmt.Sprintf("aqmas: %s %s %s %s [ref %s]", h.Name, what, strings.Join(need.Repositories, ","), need.Detail, ref(g.ID)), s.cfg.PublicBaseURL+"/")
	}
}

// ghToken opens the item's sealed record for one call.
func (s *Server) ghToken(ctx context.Context, set string, workflow bool) (string, error) {
	t, err := s.ghOpenTokens(ctx, set)
	if err != nil {
		return "", err
	}
	if workflow && t.Workflow != "" {
		return t.Workflow, nil
	}
	return t.Main, nil
}

// ghOpenTokens opens the item's sealed record (its bucket must be open: 423 otherwise).
func (s *Server) ghOpenTokens(ctx context.Context, set string) (ghTokens, error) {
	q := s.store.Q()
	scheme, public, rec, err := q.SignerKey(ctx, set)
	if err != nil || scheme != store.GitHubScheme {
		return ghTokens{}, errConflict("the GitHub item is gone")
	}
	row, err := s.setRow(ctx, q, "signer", set)
	if err != nil || !bytes.Equal(rec.Wrap, row.ID) {
		return ghTokens{}, errConflict("the GitHub item is not sealed to its bucket")
	}
	var tok ghTokens
	err = s.withBucket(row, func(b seal.Bucket, k *seal.Key) error {
		p, err := b.Open(k, seal.RoleSignerKey, signerFields(store.VaultTarget{SetID: set, Scheme: scheme, PublicKey: public}), rec.Payload)
		if err != nil {
			return errConflict("the GitHub item's record failed authentication")
		}
		defer clear(p)
		var sec signerSecret
		if err = json.Unmarshal(p, &sec); err != nil || sec.Scheme != store.GitHubScheme {
			return errConflict("the GitHub item's record failed authentication")
		}
		defer clear(sec.Private)
		var t ghTokens
		if err = json.Unmarshal(sec.Private, &t); err != nil || t.Main == "" {
			return errConflict("the GitHub item's record failed authentication")
		}
		tok = t
		return nil
	})
	return tok, err
}

// ghResolver resolves GraphQL node IDs and repository IDs with the item's main token,
// cached per item for ten minutes.
type ghResolver struct {
	s     *Server
	set   string
	grant string // whose hourly budget the lookups spend
}

// lookup is one call of aqmasd's own on api.github.com for this resolver, spending the grant's budget.
func (r ghResolver) lookup(ctx context.Context, method, path string, body []byte, out any) error {
	if ok, why := r.s.ghSpend(r.grant); !ok {
		return &ghscope.Refusal{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: why}
	}
	return r.s.ghAPI(ctx, r.set, method, path, body, out)
}

// OwnerByID maps an organisation's (org) or user's numeric ID to its lower-case login.
func (r ghResolver) OwnerByID(ctx context.Context, org bool, id int64) (string, error) {
	kind, path := "user", "/user/"+strconv.FormatInt(id, 10)
	if org {
		kind, path = "org", "/organizations/"+strconv.FormatInt(id, 10)
	}
	key := r.set + "|" + kind + ":" + strconv.FormatInt(id, 10)
	if v, ok := r.cached(r.s.gh.repos, key); ok {
		return v.Login, nil
	}
	var res struct {
		Login string `json:"login"`
	}
	if err := r.lookup(ctx, http.MethodGet, path, nil, &res); err != nil {
		return "", err
	}
	login := strings.ToLower(res.Login)
	if !ghaccess.ValidOwner(login) {
		return "", &ghscope.Refusal{Status: http.StatusForbidden, Code: "refused", Message: "the " + kind + " ID could not be resolved"}
	}
	r.put(r.s.gh.repos, key, ghscope.Node{Type: kind, Login: login})
	return login, nil
}

// Canonical is a repository's current owner/name: GitHub answers a renamed or transferred
// repository's old name with a redirect to /repositories/{id}, which is followed here.
func (r ghResolver) Canonical(ctx context.Context, name string) (string, error) {
	key := r.set + "|name:" + name
	if v, ok := r.cached(r.s.gh.repos, key); ok {
		return v.Repository, nil
	}
	var res struct {
		FullName string `json:"full_name"`
	}
	if err := r.lookup(ctx, http.MethodGet, "/repos/"+name, nil, &res); err != nil {
		return "", err
	}
	full := strings.ToLower(res.FullName)
	if !ghaccess.ValidName(full) {
		return "", &ghscope.Refusal{Status: http.StatusForbidden, Code: "refused", Message: "the repository could not be resolved"}
	}
	r.put(r.s.gh.repos, key, ghscope.Node{Type: "Repository", Repository: full})
	return full, nil
}

func (r ghResolver) cached(m map[string]ghCached, key string) (ghscope.Node, bool) {
	r.s.gh.mu.Lock()
	defer r.s.gh.mu.Unlock()
	if c, ok := m[key]; ok && time.Since(c.at) < ghCacheTTL {
		return c.node, true
	}
	return ghscope.Node{}, false
}

func (r ghResolver) put(m map[string]ghCached, key string, n ghscope.Node) {
	r.s.gh.mu.Lock()
	defer r.s.gh.mu.Unlock()
	ghCachePut(m, key, ghCached{node: n, at: time.Now()})
}

func (r ghResolver) Nodes(ctx context.Context, idsIn []string) (map[string]ghscope.Node, error) {
	out := map[string]ghscope.Node{}
	var missing []string
	now := time.Now()
	r.s.gh.mu.Lock()
	for _, id := range idsIn {
		if c, ok := r.s.gh.nodes[r.set+"|"+id]; ok && now.Sub(c.at) < ghCacheTTL {
			out[id] = c.node
		} else if !slices.Contains(missing, id) {
			missing = append(missing, id)
		}
	}
	r.s.gh.mu.Unlock()
	if len(missing) == 0 {
		return out, nil
	}
	if len(missing) > 100 {
		return nil, &ghscope.Refusal{Status: http.StatusForbidden, Code: "refused", Message: "too many node IDs in one call"}
	}
	body, _ := json.Marshal(map[string]any{"query": ghscope.NodesQuery, "variables": map[string]any{"ids": missing}})
	var raw json.RawMessage
	if err := r.lookup(ctx, http.MethodPost, "/graphql", body, &raw); err != nil {
		return nil, err
	}
	got, err := ghscope.ParseNodes(raw)
	if err != nil {
		return nil, &ghscope.Refusal{Status: http.StatusBadGateway, Code: "upstream", Message: "GitHub's answer about node IDs could not be read"}
	}
	r.s.gh.mu.Lock()
	defer r.s.gh.mu.Unlock()
	for id, node := range got {
		if !slices.Contains(missing, id) {
			continue
		}
		out[id] = node
		ghCachePut(r.s.gh.nodes, r.set+"|"+id, ghCached{node: node, at: now})
	}
	return out, nil
}

func (r ghResolver) RepoByID(ctx context.Context, id int64) (string, error) {
	key := r.set + "|" + strconv.FormatInt(id, 10)
	r.s.gh.mu.Lock()
	if c, ok := r.s.gh.repos[key]; ok && time.Since(c.at) < ghCacheTTL {
		r.s.gh.mu.Unlock()
		return c.node.Repository, nil
	}
	r.s.gh.mu.Unlock()
	var res struct {
		FullName string `json:"full_name"`
	}
	if err := r.lookup(ctx, http.MethodGet, "/repositories/"+strconv.FormatInt(id, 10), nil, &res); err != nil {
		return "", err
	}
	name := strings.ToLower(res.FullName)
	if !ghaccess.ValidName(name) {
		return "", &ghscope.Refusal{Status: http.StatusForbidden, Code: "refused", Message: "the repository ID could not be resolved"}
	}
	r.s.gh.mu.Lock()
	ghCachePut(r.s.gh.repos, key, ghCached{node: ghscope.Node{Type: "Repository", Repository: name}, at: time.Now()})
	r.s.gh.mu.Unlock()
	return name, nil
}

// ghAPI is a call of aqmasd's own on api.github.com with the item's main token.
func (s *Server) ghAPI(ctx context.Context, set, method, path string, body []byte, out any) error {
	tok, err := s.ghToken(ctx, set, false)
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.ghURL("api.github.com", path, ""), rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "aqmas")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.gh.client.Do(req)
	if err != nil {
		return &ghscope.Refusal{Status: http.StatusBadGateway, Code: "upstream", Message: "GitHub could not be reached to attribute the call"}
	}
	defer resp.Body.Close()
	// A renamed or transferred repository answers with a redirect to /repositories/{id} on the
	// same API host: aqmasd follows exactly that, once, for its own GET.
	if method == http.MethodGet && (resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect) {
		base := s.ghURL("api.github.com", "", "")
		if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, base+"/repositories/") && !strings.HasPrefix(path, "/repositories/") {
			next := strings.TrimPrefix(loc, base)
			if i := strings.IndexAny(next, "?#"); i >= 0 {
				next = next[:i]
			}
			return s.ghAPI(ctx, set, method, next, nil, out)
		}
	}
	if resp.StatusCode != http.StatusOK {
		return &ghscope.Refusal{Status: http.StatusForbidden, Code: "refused", Message: fmt.Sprintf("the call could not be attributed (GitHub answered %d to aqmas's lookup)", resp.StatusCode)}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}

// ghOK reports a URL has the form the upstream expects (used by tests).
func ghValidBase(u string) bool {
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "http" && (p.Hostname() == "127.0.0.1" || p.Hostname() == "::1" || p.Hostname() == "localhost")
}

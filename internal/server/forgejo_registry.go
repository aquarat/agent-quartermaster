package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/fjscope"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Forgejo's container registry through aqmas (docs/FORGEJO.md §6): ANY /fj/v2/{path} on the
// agent API, with a grant that has the registry capability and names the image's owner. The
// broker adds the bot's credential (doing the registry's token exchange itself) and streams
// bodies both ways: layers can be gigabytes, so nothing is held in memory. A call is checked
// when it starts; once started it runs to its end even if the grant expires meanwhile (the
// owner's Revoke cuts it). The bot's token, and the registry token made from it, never leave
// the bastion.

const (
	// fjRegHeaderTimeout bounds the wait for the registry's answer once a body is in.
	fjRegHeaderTimeout = 15 * time.Minute
	// fjRegIdle ends a call that moves no byte for this long.
	fjRegIdle = 5 * time.Minute
	// fjRegMaxCall bounds one call, however busy.
	fjRegMaxCall = 8 * time.Hour
	// fjRegMaxConcurrent bounds the registry calls one host has in flight.
	fjRegMaxConcurrent = 16
	// fjRegPerMinute bounds a host's registry calls a minute (a push makes a few per layer).
	fjRegPerMinute = 1200
	// fjRegRecheck is how often a call in flight checks that its grant was not taken back.
	fjRegRecheck = 15 * time.Second
	// fjRegAuthTTL bounds how long a registry token the broker obtained is reused.
	fjRegAuthTTL = 10 * time.Minute
)

type fjRegState struct {
	client   *http.Client
	mu       sync.Mutex
	auth     map[string]fjRegAuth                     // "set|digest|registry" → how to authenticate
	inflight map[string]map[uint64]context.CancelFunc // grant → calls in flight
	recheck  time.Duration                            // how often a call in flight looks at its grant again
	seq      uint64
	rate     map[int64]*ghRate // per host, per minute
	conc     map[int64]int     // per host, in flight
}

// fjRegAuth is how the broker authenticates to a registry: a bearer token from the registry's
// token endpoint, or (bearer "") HTTP Basic with the bot's login and token.
type fjRegAuth struct {
	bearer string
	until  time.Time
}

func isFJRegistryPath(r *http.Request) bool {
	p := r.URL.EscapedPath()
	return p == "/fj/v2" || strings.HasPrefix(p, "/fj/v2/")
}

// fjOrigin is scheme://host[:port] of a URL, lower case, without a default port; "" when it is
// not an https URL.
func fjOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, ":443")
	return "https://" + host
}

// fjRegistryBase is where the broker reaches an item's registry: the bounds' registry_url, else
// the base URL's origin (a registry lives at /v2 of its host, whatever the site's path).
func fjRegistryBase(item store.FJItem) string {
	if item.Bounds.RegistryURL != "" {
		return fjOrigin(item.Bounds.RegistryURL)
	}
	return fjOrigin(item.BaseURL)
}

// regFail answers in the registry's error shape, so docker and other clients print it.
func regFail(w http.ResponseWriter, status int, code, msg, needs string) {
	if needs != "" {
		w.Header().Set(api.HeaderFJNeeds, needs)
	}
	w.Header().Set(api.HeaderFJError, code)
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	oci := "UNAVAILABLE"
	switch status {
	case http.StatusForbidden:
		oci = "DENIED"
	case http.StatusUnauthorized:
		oci = "UNAUTHORIZED"
	case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge:
		oci = "UNSUPPORTED"
	case http.StatusNotFound:
		oci = "NAME_UNKNOWN"
	case http.StatusTooManyRequests:
		oci = "TOOMANYREQUESTS"
	}
	body, _ := json.Marshal(map[string]any{"errors": []map[string]string{{"code": oci, "message": "aqmas " + code + ": " + msg}}})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}

func regFailErr(w http.ResponseWriter, err error) {
	var ae *apiErr
	var rf *fjscope.Refusal
	switch {
	case errors.As(err, &rf):
		regFail(w, rf.Status, rf.Code, rf.Message, rf.Needs)
	case errors.As(err, &ae):
		regFail(w, ae.status, ae.code, ae.msg, "")
	default:
		regFail(w, http.StatusBadGateway, "upstream", err.Error(), "")
	}
}

// What of the caller's request goes upstream, and of the registry's answer comes back.
var (
	fjRegForward = []string{"Accept", "Content-Type", "Content-Range", "Range", "If-None-Match"}
	fjRegBack    = []string{"Content-Type", "Content-Length", "Content-Range", "Range", "Accept-Ranges", "Docker-Content-Digest", "Docker-Upload-Uuid", "Docker-Distribution-Api-Version", "Etag", "Last-Modified", "Oci-Subject", "Oci-Filters-Applied"}
)

// fjDeadlines keeps a long call's connection deadlines moving while bytes move: each read of
// the body and each write of the answer pushes both deadlines fjRegIdle ahead (never past
// hard). While the broker waits for the registry's answer (the body all read), pump keeps them
// alive: an expired read deadline would end the request's context.
type fjDeadlines struct {
	rc         *http.ResponseController
	hard       time.Time
	mu         sync.Mutex
	last       time.Time
	bodyDone   bool
	responding bool
	ended      bool
}

func (d *fjDeadlines) touch(force bool) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ended || !force && now.Sub(d.last) < time.Second {
		return
	}
	d.last = now
	t := now.Add(fjRegIdle)
	if t.After(d.hard) {
		t = d.hard
	}
	_ = d.rc.SetReadDeadline(t)
	_ = d.rc.SetWriteDeadline(t)
}

// end stops every later touch: the connection's deadlines are the server's again once the
// handler returns (a body read late by the transport must not move them).
func (d *fjDeadlines) cut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ended {
		return
	}
	d.ended = true
	past := time.Now().Add(-time.Second)
	_ = d.rc.SetReadDeadline(past)
	_ = d.rc.SetWriteDeadline(past)
}

func (d *fjDeadlines) end() {
	d.mu.Lock()
	d.ended = true
	d.mu.Unlock()
}

// pump refreshes the deadlines every few seconds while the body is in and the answer has not
// started, until ctx ends.
func (d *fjDeadlines) pump(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.mu.Lock()
			waiting := d.bodyDone && !d.responding
			d.mu.Unlock()
			if waiting {
				d.touch(true)
			}
		}
	}
}

func (d *fjDeadlines) set(body, responding bool) {
	d.mu.Lock()
	d.bodyDone = d.bodyDone || body
	d.responding = d.responding || responding
	d.mu.Unlock()
}

// fjProgressReader is the caller's body on its way upstream.
type fjProgressReader struct {
	r io.Reader
	d *fjDeadlines
	n int64
}

func (p *fjProgressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if n > 0 {
		p.d.touch(false)
	}
	if err != nil {
		p.d.set(true, false)
	}
	return n, err
}

// fjProgressWriter is the registry's answer on its way back.
type fjProgressWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
	d  *fjDeadlines
}

func (p *fjProgressWriter) Write(b []byte) (int, error) {
	p.d.touch(false)
	n, err := p.w.Write(b)
	if err == nil {
		_ = p.rc.Flush()
	}
	return n, err
}

func (s *Server) handleFJRegistry(w http.ResponseWriter, r *http.Request) {
	h, err := s.hostFromTLS(r)
	if err != nil {
		regFailErr(w, err)
		return
	}
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		regFailErr(w, s.hostNotFound(ctx, h, errNotFound()))
		return
	}
	rc := http.NewResponseController(w)
	dl := &fjDeadlines{rc: rc, hard: time.Now().Add(fjRegMaxCall)}
	dl.touch(true)
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/fj/v2")
	if path == "" {
		path = "/"
	}
	bodiless := r.Method == http.MethodGet || r.Method == http.MethodHead
	if bodiless && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		regFail(w, http.StatusBadRequest, "bad_request", "a GET or HEAD has no body", "")
		return
	}
	if ok, why := s.fjRegEnter(h.ID); !ok {
		regFail(w, http.StatusTooManyRequests, "rate_limited", why, "")
		return
	}
	defer s.fjRegLeave(h.ID)
	gid := strings.TrimSpace(r.Header.Get(api.HeaderFJGrant))
	peer := peerIP(r)
	now := s.now()
	var g store.FJReq
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if gid == "" {
			return errNotFound()
		}
		v, err := q.VisibleFJRequest(ctx, h.ID, peer, gid, true, now)
		if err != nil || v.Status != "approved" || v.Until <= now.UnixMilli() {
			return errNotFound()
		}
		g = v
		return nil
	})
	if err != nil {
		if ae := (*apiErr)(nil); errors.As(err, &ae) && ae.status == http.StatusNotFound {
			regFail(w, http.StatusForbidden, "no_grant", "no live Forgejo grant of this host was offered (it may have ended); use aqmas fj registry", "")
			return
		}
		regFailErr(w, s.hostNotFound(ctx, h, err))
		return
	}
	call, err := fjscope.ClassifyRegistry(r.Method, path, r.URL.RawQuery)
	if err != nil {
		var rf *fjscope.Refusal
		if errors.As(err, &rf) && rf.Status == http.StatusForbidden {
			s.fjAuditRefusal(ctx, h, g, r.Method, "/v2"+path, rf.Message)
		}
		regFailErr(w, err)
		return
	}
	need := call.Need
	if !g.Granted.Allows(need) {
		missing := fjaccess.Missing(g.Granted, need)
		if need.Write {
			s.fjAuditRefusal(ctx, h, g, r.Method, "/v2"+path, "no grant covers "+missing)
		}
		regFail(w, http.StatusForbidden, "no_grant", "the grant does not cover this call ("+need.Route+"); ask for a grant with "+missing, missing)
		return
	}
	query := call.Query
	if call.MountFrom != "" && !slices.Contains(g.Granted.Registry, call.MountFrom) {
		// A mount from an owner the grant does not reach: an ordinary upload instead.
		query = call.QueryNoMount
	}
	item, err := s.store.Q().ForgejoItem(ctx, g.Binding.Set)
	if err != nil {
		regFailErr(w, err)
		return
	}
	base := fjRegistryBase(item)
	if base == "" {
		regFail(w, http.StatusBadGateway, "upstream", "the item names no usable registry address", "")
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	pumped := make(chan struct{})
	defer func() {
		cancel()
		<-pumped
		dl.end()
	}()
	// Revoke cuts: the context ends the upstream call, and deadlines in the past end a read of
	// the caller's body that would otherwise wait for the next byte.
	cut := func() { dl.cut(); cancel() }
	defer s.fjRegTrack(g.Grant, cut)()
	go func() {
		defer close(pumped)
		watched := make(chan struct{})
		go func() {
			defer close(watched)
			s.fjRegWatch(ctx, h, g, cut)
		}()
		dl.pump(ctx)
		<-watched
	}()

	var upBody io.Reader = http.NoBody
	length := int64(0)
	if !bodiless && r.ContentLength != 0 {
		upBody, length = &fjProgressReader{r: r.Body, d: dl}, r.ContentLength
	} else {
		dl.set(true, false)
	}
	target := base + "/v2" + path
	if query != "" {
		target += "?" + query
	}
	authz, err := s.fjRegAuthorization(ctx, g.Binding.Set, item, base, false)
	if err != nil {
		s.log.Warn("forgejo registry: authenticating failed", "error", err)
		regFail(w, http.StatusBadGateway, "upstream", "the registry did not accept the bot's credential: "+err.Error(), "")
		return
	}
	resp, err := s.fjRegDo(ctx, r.Method, target, upBody, length, r.Header, authz)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		// The registry token may have ended: forget it; a call without a body is made again.
		s.fjRegForget(g.Binding.Set, item, base)
		if upBody == http.NoBody {
			resp.Body.Close()
			if authz, err = s.fjRegAuthorization(ctx, g.Binding.Set, item, base, true); err != nil {
				s.log.Warn("forgejo registry: authenticating failed", "error", err)
				regFail(w, http.StatusBadGateway, "upstream", "the registry did not accept the bot's credential: "+err.Error(), "")
				return
			}
			resp, err = s.fjRegDo(ctx, r.Method, target, http.NoBody, 0, r.Header, authz)
		}
	}
	authz = ""
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("forgejo registry: upstream failed", "method", r.Method, "route", need.Route, "error", err)
		}
		regFail(w, http.StatusBadGateway, "upstream", "the registry could not be reached or the transfer broke off", "")
		return
	}
	defer resp.Body.Close()
	s.fjRegAfterCall(context.WithoutCancel(ctx), h, &g, call, r.Method, resp.StatusCode)
	dl.set(true, true)
	dl.touch(true)
	for _, k := range fjRegBack {
		if v := resp.Header.Values(k); len(v) > 0 {
			w.Header()[k] = slices.Clone(v)
		}
	}
	origins := []string{base, fjOrigin(item.BaseURL)}
	if loc := resp.Header.Get("Location"); loc != "" {
		w.Header().Set("Location", fjRegLocal(loc, origins))
	}
	for _, l := range resp.Header.Values("Link") {
		w.Header().Add("Link", fjRegLink(l, origins))
	}
	w.Header().Set("X-Aqmas-Grant-Used", g.Grant)
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.CopyBuffer(&fjProgressWriter{w: w, rc: rc, d: dl}, resp.Body, make([]byte, 64<<10)); err != nil && ctx.Err() == nil {
		s.log.Warn("forgejo registry: copying the answer failed", "error", err)
	}
}

// fjRegLocal makes a registry's Location relative when it points at the registry itself (or
// the Forgejo site), so the client comes back through aqmas; any other address (a storage
// service's signed link for a blob) is passed on as it is.
func fjRegLocal(loc string, origins []string) string {
	if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
		return loc
	}
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	o := fjOrigin(loc)
	if o != "" && slices.Contains(origins, o) && strings.HasPrefix(u.EscapedPath(), "/v2/") {
		out := u.EscapedPath()
		if u.RawQuery != "" {
			out += "?" + u.RawQuery
		}
		return out
	}
	return loc
}

// fjRegLink rewrites the address inside a Link header (`<…>; rel="next"`) like fjRegLocal.
func fjRegLink(l string, origins []string) string {
	start, end := strings.Index(l, "<"), strings.Index(l, ">")
	if start < 0 || end < start {
		return l
	}
	return l[:start+1] + fjRegLocal(l[start+1:end], origins) + l[end:]
}

// fjRegDo makes one call to the registry with authz ("Bearer …" or "Basic …").
func (s *Server) fjRegDo(ctx context.Context, method, target string, body io.Reader, length int64, in http.Header, authz string) (*http.Response, error) {
	up, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	up.ContentLength = length
	if body == http.NoBody {
		up.ContentLength = 0
	}
	for _, k := range fjRegForward {
		if v := in.Values(k); len(v) > 0 {
			up.Header[k] = slices.Clone(v)
		}
	}
	up.Header.Set("User-Agent", "aqmas")
	up.Header.Set("Authorization", authz)
	resp, err := s.fj.reg.client.Do(up)
	up.Header.Del("Authorization")
	return resp, err
}

func (s *Server) fjRegKey(set string, item store.FJItem, base string) string {
	return set + "|" + item.Digest + "|" + base
}

func (s *Server) fjRegForget(set string, item store.FJItem, base string) {
	s.fj.reg.mu.Lock()
	delete(s.fj.reg.auth, s.fjRegKey(set, item, base))
	s.fj.reg.mu.Unlock()
}

// fjRegAuthorization is the Authorization header for a call to the registry: a registry token
// the broker obtained with the bot's credential (Forgejo's /v2/token, named by the
// WWW-Authenticate challenge of /v2/), or Basic with the bot's login and token when the
// registry asks for that. The item's bucket must be open (a live grant holds it).
func (s *Server) fjRegAuthorization(ctx context.Context, set string, item store.FJItem, base string, fresh bool) (string, error) {
	key := s.fjRegKey(set, item, base)
	if !fresh {
		s.fj.reg.mu.Lock()
		a, ok := s.fj.reg.auth[key]
		s.fj.reg.mu.Unlock()
		if ok && time.Now().Before(a.until) && a.bearer != "" {
			return "Bearer " + a.bearer, nil
		}
		if ok && time.Now().Before(a.until) {
			return s.fjRegBasic(ctx, set, item)
		}
	}
	a, err := s.fjRegLogin(ctx, set, item, base)
	if err != nil {
		return "", err
	}
	s.fj.reg.mu.Lock()
	if len(s.fj.reg.auth) >= ghCacheMax {
		clear(s.fj.reg.auth)
	}
	s.fj.reg.auth[key] = a
	s.fj.reg.mu.Unlock()
	if a.bearer != "" {
		return "Bearer " + a.bearer, nil
	}
	return s.fjRegBasic(ctx, set, item)
}

func (s *Server) fjRegBasic(ctx context.Context, set string, item store.FJItem) (string, error) {
	tok, err := s.fjToken(ctx, set)
	if err != nil {
		return "", err
	}
	out := "Basic " + base64.StdEncoding.EncodeToString([]byte(item.Login+":"+tok))
	tok = ""
	return out, nil
}

// fjRegLogin asks the registry how to authenticate (GET /v2/ without a credential) and, for a
// Bearer challenge, fetches a token from its realm, which must be the registry's own origin or
// the Forgejo site's: the bot's credential goes nowhere else.
func (s *Server) fjRegLogin(ctx context.Context, set string, item store.FJItem, base string) (fjRegAuth, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v2/", http.NoBody)
	if err != nil {
		return fjRegAuth{}, err
	}
	req.Header.Set("User-Agent", "aqmas")
	resp, err := s.fj.reg.client.Do(req)
	if err != nil {
		return fjRegAuth{}, errors.New("the registry could not be reached")
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	basic := fjRegAuth{until: time.Now().Add(fjRegAuthTTL)}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return basic, nil // open for reading: pushes still need the bot
	case resp.StatusCode != http.StatusUnauthorized:
		return fjRegAuth{}, fmt.Errorf("the registry answered %d at /v2/", resp.StatusCode)
	}
	scheme, params := parseChallenge(resp.Header.Get("WWW-Authenticate"))
	switch strings.ToLower(scheme) {
	case "basic":
		return basic, nil
	case "bearer":
	default:
		return fjRegAuth{}, errors.New("the registry asked for an authentication aqmas does not know")
	}
	realm := params["realm"]
	ro := fjOrigin(realm)
	if ro == "" || (ro != base && ro != fjOrigin(item.BaseURL)) {
		return fjRegAuth{}, errors.New("the registry's token service is on another site; aqmas sends the bot's credential only to the registry or the Forgejo site")
	}
	ru, err := url.Parse(realm)
	if err != nil || ru.Fragment != "" {
		return fjRegAuth{}, errors.New("the registry's token service address is not usable")
	}
	q := ru.Query()
	if v := params["service"]; v != "" {
		q.Set("service", v)
	}
	if v := params["scope"]; v != "" {
		q.Set("scope", v)
	}
	ru.RawQuery = q.Encode()
	basicHdr, err := s.fjRegBasic(ctx, set, item)
	if err != nil {
		return fjRegAuth{}, err
	}
	treq, err := http.NewRequestWithContext(ctx, http.MethodGet, ru.String(), http.NoBody)
	if err != nil {
		return fjRegAuth{}, err
	}
	treq.Header.Set("User-Agent", "aqmas")
	treq.Header.Set("Accept", "application/json")
	treq.Header.Set("Authorization", basicHdr)
	basicHdr = ""
	tresp, err := s.fj.reg.client.Do(treq)
	treq.Header.Del("Authorization")
	if err != nil {
		return fjRegAuth{}, errors.New("the registry's token service could not be reached")
	}
	defer tresp.Body.Close()
	if tresp.StatusCode != http.StatusOK {
		return fjRegAuth{}, fmt.Errorf("the registry's token service answered %d (does the bot's token have the package scope?)", tresp.StatusCode)
	}
	var tk struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(tresp.Body, 64<<10)).Decode(&tk); err != nil {
		return fjRegAuth{}, errors.New("the registry's token service answered something other than a token")
	}
	t := tk.Token
	if t == "" {
		t = tk.AccessToken
	}
	if t == "" || len(t) > 8192 || strings.ContainsFunc(t, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fjRegAuth{}, errors.New("the registry's token service answered something other than a token")
	}
	ttl := fjRegAuthTTL
	if tk.ExpiresIn > 0 {
		ttl = min(ttl, time.Duration(tk.ExpiresIn)*time.Second*3/4)
	}
	return fjRegAuth{bearer: t, until: time.Now().Add(ttl)}, nil
}

// parseChallenge parses one WWW-Authenticate challenge: its scheme and parameters (quoted or
// not); later challenges are ignored.
func parseChallenge(h string) (string, map[string]string) {
	h = strings.TrimSpace(h)
	scheme, rest, _ := strings.Cut(h, " ")
	params := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimLeft(v, " ")
		var val string
		if strings.HasPrefix(v, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(v) && v[i] != '"'; i++ {
				if v[i] == '\\' && i+1 < len(v) {
					i++
				}
				b.WriteByte(v[i])
			}
			val, rest = b.String(), ""
			if i+1 < len(v) {
				rest = v[i+1:]
			}
		} else {
			val, rest, _ = strings.Cut(v, ",")
			val = strings.TrimSpace(val)
			rest = "," + rest
		}
		if _, seen := params[k]; !seen {
			params[k] = val
		}
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, ",") {
			break
		}
		rest = strings.TrimSpace(rest[1:])
	}
	return scheme, params
}

// ---- limits, calls in flight, accounting ----

func (s *Server) fjRegEnter(host int64) (bool, string) {
	s.fj.reg.mu.Lock()
	defer s.fj.reg.mu.Unlock()
	now := time.Now()
	r := s.fj.reg.rate[host]
	if r == nil || now.Sub(r.start) >= time.Minute {
		r = &ghRate{start: now}
		s.fj.reg.rate[host] = r
	}
	if r.calls >= fjRegPerMinute {
		return false, "too many registry calls a minute from this host"
	}
	if s.fj.reg.conc[host] >= fjRegMaxConcurrent {
		return false, fmt.Sprintf("at most %d registry calls at once from one host", fjRegMaxConcurrent)
	}
	r.calls++
	s.fj.reg.conc[host]++
	return true, ""
}

func (s *Server) fjRegLeave(host int64) {
	s.fj.reg.mu.Lock()
	defer s.fj.reg.mu.Unlock()
	if s.fj.reg.conc[host]--; s.fj.reg.conc[host] <= 0 {
		delete(s.fj.reg.conc, host)
	}
}

// fjRegTrack records a call in flight under its grant; the returned func forgets it.
func (s *Server) fjRegTrack(grant string, cancel context.CancelFunc) func() {
	s.fj.reg.mu.Lock()
	defer s.fj.reg.mu.Unlock()
	s.fj.reg.seq++
	id := s.fj.reg.seq
	if s.fj.reg.inflight[grant] == nil {
		s.fj.reg.inflight[grant] = map[uint64]context.CancelFunc{}
	}
	s.fj.reg.inflight[grant][id] = cancel
	return func() {
		s.fj.reg.mu.Lock()
		defer s.fj.reg.mu.Unlock()
		delete(s.fj.reg.inflight[grant], id)
		if len(s.fj.reg.inflight[grant]) == 0 {
			delete(s.fj.reg.inflight, grant)
		}
	}
}

// fjRegWatch looks again every fj.reg.recheck while a call is in flight and cuts it when the
// owner has taken the grant back by any route: Revoke (also of the "don't ask again" rule that
// approved it, which fjRegCut does not reach, or in the moment between the call's check and
// its tracking), the host's enrolment revoked, its admission or the organisation's policy
// changed, the item changed or deleted. Only the grant's natural end and the host's own end
// (which sets until to that moment) let calls run on. A store error is not a cut.
func (s *Server) fjRegWatch(ctx context.Context, h *store.Host, g store.FJReq, cut func()) {
	t := time.NewTicker(s.fj.reg.recheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		held := true
		_ = s.store.Tx(ctx, func(q *store.Q) error {
			now := s.now()
			if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
				var ae *apiErr
				held = !errors.Is(err, store.ErrNotFound) && !(errors.As(err, &ae) && ae.status == http.StatusForbidden)
				return nil
			}
			v, err := q.FJRequest(ctx, g.ID, false)
			switch {
			case errors.Is(err, store.ErrNotFound):
				held = false
				return nil
			case err != nil:
				return nil
			case v.Status == "revoked" && v.Until > now.UnixMilli():
				held = false
				return nil
			}
			b, err := q.ForgejoBinding(ctx, h.ID, g.Binding.Path, now)
			if errors.Is(err, store.ErrNotFound) || err == nil && !reflect.DeepEqual(b, g.Binding) {
				held = false
			}
			return nil
		})
		if !held && ctx.Err() == nil {
			s.log.Info("forgejo registry: the grant was taken back; cutting a call in flight", "host", h.Name, "grant", g.Grant)
			cut()
			return
		}
	}
}

// fjRegCut ends a grant's registry calls in flight (the owner revoked it).
func (s *Server) fjRegCut(grant string) int {
	s.fj.reg.mu.Lock()
	defer s.fj.reg.mu.Unlock()
	n := 0
	for _, c := range s.fj.reg.inflight[grant] {
		c()
		n++
	}
	return n
}

// fjRegAfterCall counts the call; a manifest written or anything deleted is audited.
func (s *Server) fjRegAfterCall(ctx context.Context, h *store.Host, g *store.FJReq, call fjscope.RegistryCall, method string, status int) {
	need := call.Need
	audit := need.Write && (strings.Contains(need.Route, "/manifests/") || method == http.MethodDelete && !strings.Contains(need.Route, "/uploads/"))
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.FJCount(ctx, g.Grant, need.Write); err != nil {
			return err
		}
		if !audit {
			return nil
		}
		return q.Audit(ctx, s.now(), "host:"+h.Name, "forgejo_registry_write", "grant:"+g.Grant, auditLine(fmt.Sprintf("%s %s %s name=%s status=%d", g.Binding.Path, method, need.Route, call.Name, status)))
	})
	if err != nil {
		s.log.Warn("forgejo registry: audit failed", "error", err)
		if audit {
			s.ownerNotice("aqmas: Forgejo", fmt.Sprintf("aqmas: %s made a Forgejo registry write (%s %s %s, status %d) that could not be audited [ref %s]", h.Name, method, need.Route, call.Name, status, ref(g.ID)), "/#/vault", "")
		}
	}
	if !audit {
		s.log.Info("forgejo registry call", "host", h.Name, "method", method, "route", need.Route, "name", call.Name, "status", status)
	}
}

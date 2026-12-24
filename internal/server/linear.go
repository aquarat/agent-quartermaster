package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/linscope"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Linear through aqmas (docs/LINEAR.md): an item holds the owner's personal API key,
// restricted in Linear to the teams agents may reach; hosts ask for grants (a level and
// capabilities) and send GraphQL through POST /linear/graphql, which aqmasd classifies
// (internal/server/linscope), and forwards to Linear's one endpoint with the key. This file is
// the agent side; linear_vault.go the owner's.

// LinProxyTimeout bounds one proxied call.
const LinProxyTimeout = 2 * time.Minute

// linMaxConcurrent bounds the proxied calls one host has in flight.
const linMaxConcurrent = 8

// linProxyPath is the agent-API path of the Linear proxy.
const linProxyPath = "/linear/graphql"

type linState struct {
	client   *http.Client
	upstream string // api.LinearUpstream; a fake in tests and interop
	mu       sync.Mutex
	rate     map[int64]*ghRate     // per host, per minute
	budget   map[string]*linBudget // per grant, per hour
	// hour and capAudit are per host name, not per hosts row: an enrolment that replaces a host
	// takes its name (only one active host has it) and so its count too.
	hour     map[string]*linHour // per host, a rolling hour across all its grants and items
	capAudit map[string]*linAuditWindow
	inflight map[int64]int
	checkAt  map[string]time.Time // per item: the last "Check again"
}

type linBudget struct {
	start  time.Time
	calls  int
	points int
}

// linTestEndpoint is set by the interop build (linear_interop.go) from
// AQMASD_LINEAR_TEST_ENDPOINT.
var linTestEndpoint func() string

func (s *Server) setupLinear(o Options) {
	s.lin.upstream = api.LinearUpstream
	if o.LinearEndpoint != "" {
		s.lin.upstream = o.LinearEndpoint
	} else if linTestEndpoint != nil {
		if e := linTestEndpoint(); e != "" {
			s.lin.upstream = e
		}
	}
	c := o.LinearClient
	if c == nil {
		c = &http.Client{Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: time.Minute,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}}
	}
	// Never follow a redirect with the key.
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.lin.client = &cc
	s.lin.rate, s.lin.budget, s.lin.inflight, s.lin.checkAt = map[int64]*ghRate{}, map[string]*linBudget{}, map[int64]int{}, map[string]time.Time{}
	s.lin.hour, s.lin.capAudit = map[string]*linHour{}, map[string]*linAuditWindow{}
}

func linBindingEqual(a, b api.LinBinding) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func linAccessText(a linaccess.Access) string {
	return fmt.Sprintf("level=%s caps=%s", a.Level, strings.Join(a.Caps, ","))
}

func linGrantHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "grant", Ref: "lin:" + request, Reason: "Linear grant", Many: "%d Linear grants", Until: untilOf(until)}
}
func linStandingHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "standing", Ref: "linstanding:" + request, Reason: "Linear don't-ask-again rule", Many: "%d Linear don't-ask-again rules", Until: untilOf(until)}
}

// ---- agent routes ----

func (s *Server) linearAgentRoutes(m *http.ServeMux) {
	s.signRoute(m, "GET /v2/linear/item", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		return q.LinearBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
	})
	s.signRoute(m, "POST /v2/linear/requests", s.linRequest)
	m.Handle("GET /v2/linear/requests/{id}", s.requireHost(s.linRequestStatus))
	s.signRoute(m, "POST /v2/linear/requests/{id}/cancel", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleLinRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
		if err != nil {
			return nil, err
		}
		if err = q.LinCancel(ctx, v.ID); err != nil {
			return nil, errConflict("request no longer pending")
		}
		if err = q.Audit(ctx, s.now(), "host:"+h.Name, "linear_cancelled", "request:"+v.ID, v.Binding.Path); err != nil {
			return nil, err
		}
		v.Status = "cancelled"
		s.afterCommit(ctx, s.bcast.notify)
		return s.linView(v), nil
	})
	s.signRoute(m, "GET /v2/linear/grants", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		b, err := q.LinearBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
		if err != nil {
			return nil, err
		}
		rs, err := q.LinHostGrants(ctx, h.ID, b.Set, s.now())
		if err != nil {
			return nil, err
		}
		u := s.linHostUsage(h.Name)
		out := api.LinGrantList{Grants: []api.LinRequest{}, HostUsage: &u}
		for _, v := range rs {
			if v.Peer == peerIP(r) && linBindingEqual(v.Binding, b) {
				out.Grants = append(out.Grants, s.linView(v))
			}
		}
		return out, nil
	})
	s.signRoute(m, "POST /v2/linear/grants/{id}/end", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleLinRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), true, s.now())
		if err != nil {
			return nil, err
		}
		if err = q.EndLinGrant(ctx, v.ID, s.now()); err != nil {
			return nil, errConflict("grant no longer active")
		}
		if v.StandingUntil <= s.now().UnixMilli() {
			s.releaseAfter(ctx, "lin:"+v.ID)
		}
		s.afterCommit(ctx, s.bcast.notify)
		return api.OK{OK: true}, q.Audit(ctx, s.now(), "host:"+h.Name, "linear_end", "grant:"+v.Grant, v.Binding.Path)
	})
}

// linView is a grant request as its host sees it.
func (s *Server) linView(v store.LinReq) api.LinRequest {
	out := api.LinRequest{ID: v.ID, Ref: ref(v.ID), Status: v.Status, ApproveURL: s.approveURL(v.ID), CreatedAt: v.Created, ExpiresAt: v.Deadline,
		Path: v.Binding.Path, ViewerName: v.Binding.ViewerName, Level: v.Ask.Level, Caps: v.Ask.Caps, TTLSeconds: v.TTL}
	if out.Caps == nil {
		out.Caps = []string{}
	}
	if v.Status == "approved" {
		out.Grant = &api.LinGrant{ID: v.Grant, Until: v.Until, Level: v.Granted.Level, Caps: v.Granted.Caps, Standing: v.Rule != ""}
		if out.Grant.Caps == nil {
			out.Grant.Caps = []string{}
		}
		if v.Until <= s.now().UnixMilli() {
			out.Status = "expired"
		}
	}
	return out
}

// linRefuse answers a refusal and audits it after the rollback.
func (s *Server) linRefuse(ctx context.Context, h *store.Host, set, msg string, now time.Time) error {
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.onErr = func() {
			bg := context.WithoutCancel(ctx)
			if err := s.store.Tx(bg, func(q *store.Q) error {
				return q.Audit(bg, now, "host:"+h.Name, "linear_refused", "set:"+set, msg)
			}); err != nil {
				s.log.Warn("linear: audit of a refusal failed", "error", err)
			}
		}
	}
	return errForbidden(msg)
}

func (s *Server) linRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.LinRequestIn
	if err := signInput(ctx, &in); err != nil {
		return nil, err
	}
	now := s.now()
	if err := q.SweepLinear(ctx, now); err != nil {
		return nil, err
	}
	b, err := q.LinearBinding(ctx, h.ID, in.Binding.Path, now)
	if err != nil {
		return nil, err
	}
	if !linBindingEqual(b, in.Binding) {
		return nil, errConflict("revision changed: the item, its bounds or this host's admission changed; read it again")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || hasControl(in.Reason, false) {
		return nil, errBad("invalid reason" + textNote(in.Reason, false))
	}
	ask := linaccess.Access{Level: in.Level, Caps: linaccess.SortedSet(in.Caps)}
	if err := ask.Validate(); err != nil {
		return nil, errBad(err.Error())
	}
	ttl := in.TTLSeconds
	switch {
	case ttl == 0:
		ttl = b.Bounds.DefaultTTL
		if ask.HighRisk() {
			ttl = min(ttl, linaccess.HighRiskMaxSeconds)
		}
	case ttl < linaccess.MinTTLSeconds:
		return nil, errBad("the TTL is at least one minute")
	}
	var msg string
	if err := b.Bounds.Admits(ask); err != nil {
		msg = err.Error()
	} else if ttl > b.Bounds.MaxTTL {
		msg = fmt.Sprintf("the TTL is at most %d seconds for this item", b.Bounds.MaxTTL)
	} else if ask.HighRisk() && ttl > linaccess.HighRiskMaxSeconds {
		msg = "a grant with a high-risk capability lasts at most one hour"
	}
	if msg != "" {
		return nil, s.linRefuse(ctx, h, b.Set, b.Path+" "+msg, now)
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	if recent, err := q.LinRecent(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if recent >= linaccess.MaxRequestsPerHour {
		return nil, &apiErr{429, "rate_limited", "too many Linear requests this hour; a grant covers a run of commands"}
	}
	v := store.LinReq{Binding: b, ID: ids.New(), HostID: h.ID, Peer: peer, Reason: in.Reason, Ask: ask, TTL: ttl, Created: now.UnixMilli(), Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Status: "pending"}
	if rule, ok, err := s.linMatchRule(ctx, q, v, now); err != nil {
		return nil, err
	} else if ok {
		v.Status, v.Grant, v.Granted, v.GTTL, v.Until, v.Rule = "approved", ids.New(), ask, ttl, now.Add(secs(ttl)).UnixMilli(), rule.ID
		if err = q.NewLinRequest(ctx, v); err != nil {
			return nil, err
		}
		if err = q.Audit(ctx, now, "system", "linear_auto_approve", "request:"+v.ID, fmt.Sprintf("%s host=%s rule=%s ttl=%d address=%s %s", b.Path, h.Name, rule.ID, ttl, peer, linAccessText(ask))); err != nil {
			return nil, err
		}
		row, _ := s.setRow(ctx, q, "signer", b.Set)
		s.afterCommit(ctx, func() {
			s.seal.pool.hold(bucketSealID(row), linGrantHold(v.ID, time.UnixMilli(v.Until)))
			s.bcast.notify()
		})
		out := s.linView(v)
		out.Status, out.Grant = "pending", nil // the first poll finds it approved
		return out, nil
	}
	n, err := s.allPending(ctx, q, h.ID, now)
	if err != nil {
		return nil, err
	}
	if n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	if err = q.NewLinRequest(ctx, v); err != nil {
		return nil, err
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "linear_request", "request:"+v.ID, fmt.Sprintf("%s ttl=%d %s", b.Path, ttl, linAccessText(ask))); err != nil {
		return nil, err
	}
	s.afterCommit(ctx, func() {
		s.bcast.notify()
		s.announce(notice{Title: "aqmas: " + h.Name, Text: linNotice(h.Name, b, ask, v.ID), URL: s.cfg.PublicBaseURL + "/", ID: v.ID, Host: h.Name, Kind: pkLinear})
	})
	return s.linView(v), nil
}

func linNotice(host string, b api.LinBinding, a linaccess.Access, id string) string {
	text := fmt.Sprintf("aqmas: %s wants Linear %s as %s", host, a.Level, b.ViewerName)
	if len(a.Caps) > 0 {
		text += " + " + strings.Join(a.Caps, ", ")
	}
	if a.HighRisk() {
		text += " HIGH RISK"
	}
	return text + " [ref " + ref(id) + "]"
}

// linMatchRule finds a live "don't ask again" rule that approves v, with the bucket open.
func (s *Server) linMatchRule(ctx context.Context, q *store.Q, v store.LinReq, now time.Time) (store.LinReq, bool, error) {
	if v.Ask.HighRisk() || !s.sealServing() {
		return store.LinReq{}, false, nil
	}
	rules, err := q.LinRules(ctx, v.Binding.Set, now)
	if err != nil {
		return store.LinReq{}, false, err
	}
	for _, r := range rules {
		if r.HostID != v.HostID || r.Peer != v.Peer || !linBindingEqual(r.Binding, v.Binding) || !v.Ask.Within(r.Granted) || v.TTL > r.GTTL || r.Granted.HighRisk() {
			continue
		}
		row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
		if err != nil || !s.seal.pool.isOpen(bucketSealID(row)) {
			return store.LinReq{}, false, nil
		}
		return r, true, nil
	}
	return store.LinReq{}, false, nil
}

// linRequestStatus long-polls a grant request while it is pending.
func (s *Server) linRequestStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	var out api.LinRequest
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		var done bool
		err := s.store.Tx(ctx, func(q *store.Q) error {
			if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
				return err
			}
			if err := q.SweepLinear(ctx, s.now()); err != nil {
				return err
			}
			v, err := q.VisibleLinRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
			if err != nil {
				return err
			}
			out, done = s.linView(v), v.Status != "pending"
			out.OwnerNote = ownerNoteFor(ctx, q, noteLinear, out.ID, out.Status)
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

// ---- the key and calls the broker makes itself ----

type linKeyRecord struct {
	Key string `json:"key"`
}

func linDigest(key string) string {
	sum := sha256.Sum256([]byte("linear-key\x00" + key))
	return hex.EncodeToString(sum[:8])
}

// linKey opens the item's sealed record (its bucket must be open: 423 otherwise).
func (s *Server) linKey(ctx context.Context, set string) (string, error) {
	q := s.store.Q()
	scheme, public, rec, err := q.SignerKey(ctx, set)
	if err != nil || scheme != store.LinearScheme {
		return "", errConflict("the Linear item is gone")
	}
	row, err := s.setRow(ctx, q, "signer", set)
	if err != nil || !bytes.Equal(rec.Wrap, row.ID) {
		return "", errConflict("the Linear item is not sealed to its bucket")
	}
	var key string
	err = s.withBucket(row, func(b seal.Bucket, k *seal.Key) error {
		p, err := b.Open(k, seal.RoleSignerKey, signerFields(store.VaultTarget{SetID: set, Scheme: scheme, PublicKey: public}), rec.Payload)
		if err != nil {
			return errConflict("the Linear item's record failed authentication")
		}
		defer clear(p)
		var sec signerSecret
		if err = json.Unmarshal(p, &sec); err != nil || sec.Scheme != store.LinearScheme {
			return errConflict("the Linear item's record failed authentication")
		}
		defer clear(sec.Private)
		var t linKeyRecord
		if err = json.Unmarshal(sec.Private, &t); err != nil || t.Key == "" {
			return errConflict("the Linear item's record failed authentication")
		}
		key = t.Key
		return nil
	})
	return key, err
}

// linError is Linear's answer to a call the broker made itself.
type linError struct {
	Status  int // 0: no answer
	Auth    bool
	Message string
}

func (e *linError) Error() string {
	if e.Status == 0 {
		return "Linear could not be reached"
	}
	if e.Message == "" {
		return fmt.Sprintf("Linear answered %d", e.Status)
	}
	return fmt.Sprintf("Linear answered %d: %s", e.Status, e.Message)
}

// linGraphQL makes one GraphQL call with key; out receives the answer's data.
func (s *Server) linGraphQL(ctx context.Context, key, query string, out any) error {
	body, _ := json.Marshal(map[string]any{"query": query})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.lin.upstream, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aqmas")
	req.Header.Set("Authorization", key)
	resp, err := s.lin.client.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		return &linError{}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return &linError{Status: resp.StatusCode, Message: "the answer could not be read"}
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message    string `json:"message"`
			Extensions struct {
				Code string `json:"code"`
				Type string `json:"type"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(b, &env)
	if resp.StatusCode != http.StatusOK || len(env.Errors) > 0 {
		e := &linError{Status: resp.StatusCode, Auth: resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden}
		if len(env.Errors) > 0 {
			x := env.Errors[0]
			e.Message = x.Message
			code := strings.ToLower(x.Extensions.Code + " " + x.Extensions.Type)
			if strings.Contains(code, "authentication") || strings.Contains(code, "forbidden") {
				e.Auth = true
			}
		}
		if len(e.Message) > 300 {
			e.Message = e.Message[:300] + "…"
		}
		if hasControl(e.Message, false) {
			e.Message = ""
		}
		return e
	}
	if out != nil && json.Unmarshal(env.Data, out) != nil {
		return &linError{Status: resp.StatusCode, Message: "the answer is not the JSON expected"}
	}
	return nil
}

// ---- the proxy ----

func isLinProxyPath(r *http.Request) bool {
	return r.URL.EscapedPath() == linProxyPath
}

// linFail answers in GraphQL's error shape, so the linear CLI prints the message.
func linFail(w http.ResponseWriter, status int, code, msg, needs string) {
	if needs != "" {
		w.Header().Set(api.HeaderLinNeeds, needs)
	}
	w.Header().Set(api.HeaderLinError, code)
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	ext := map[string]any{"code": "AQMAS_" + strings.ToUpper(code)}
	if status == http.StatusTooManyRequests {
		ext["retry_after_seconds"] = 60
	}
	if needs != "" {
		ext["needs"] = needs
	}
	body, _ := json.Marshal(map[string]any{"errors": []any{map[string]any{"message": "aqmas " + code + ": " + msg, "extensions": ext}}})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}

// linFailRate answers a call refused by a rate: 429 rate_limited, with Retry-After and, in the
// error's extensions, when to retry (retry_after_seconds, retry_at) and which per-host cap
// refused it (limit). The message names the time to the minute, so the CLI, which prints each
// distinct refusal once, prints it at most once a minute.
func linFailRate(w http.ResponseWriter, e *linRateErr, now time.Time) {
	wait := 60
	ext := map[string]any{"code": "AQMAS_RATE_LIMITED"}
	if !e.retry.IsZero() {
		wait = max(1, int((e.retry.Sub(now)+time.Second-1)/time.Second))
		ext["retry_at"] = e.retry.UTC().Format(time.RFC3339)
	}
	ext["retry_after_seconds"] = wait
	if e.limit != "" {
		ext["limit"] = e.limit
	}
	body, _ := json.Marshal(map[string]any{"errors": []any{map[string]any{"message": "aqmas rate_limited: " + e.msg, "extensions": ext}}})
	w.Header().Set(api.HeaderLinError, "rate_limited")
	w.Header().Set("Retry-After", fmt.Sprint(wait))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	w.Write(body)
}

func linFailErr(w http.ResponseWriter, err error) {
	var ae *apiErr
	var rf *linscope.Refusal
	switch {
	case errors.As(err, &rf):
		linFail(w, rf.Status, rf.Code, rf.Message, "")
	case errors.As(err, &ae):
		linFail(w, ae.status, ae.code, ae.msg, "")
	default:
		linFail(w, http.StatusBadGateway, "upstream", err.Error(), "")
	}
}

// What of Linear's answer comes back: its type and the rate-limit and complexity headers.
func linBackHeader(k string) bool {
	k = http.CanonicalHeaderKey(k)
	return k == "Content-Type" || k == "Retry-After" || k == "X-Complexity" || strings.HasPrefix(k, "X-Ratelimit-")
}

func (s *Server) handleLinProxy(w http.ResponseWriter, r *http.Request) {
	h, err := s.hostFromTLS(r)
	if err != nil {
		linFailErr(w, err)
		return
	}
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		linFailErr(w, s.hostNotFound(ctx, h, errNotFound()))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		linFail(w, http.StatusMethodNotAllowed, "bad_request", "Linear's API takes POST", "")
		return
	}
	if r.URL.RawQuery != "" {
		linFail(w, http.StatusBadRequest, "bad_request", "GraphQL takes no query string here", "")
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(LinProxyTimeout)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	if ok, why := s.linHostRate(h.ID); !ok {
		linFail(w, http.StatusTooManyRequests, "rate_limited", why, "")
		return
	}
	release, ok := s.linEnter(h.ID)
	if !ok {
		linFail(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("at most %d Linear calls at once from one host", linMaxConcurrent), "")
		return
	}
	defer release()
	if r.ContentLength > linaccess.MaxBodyBytes {
		linFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body too large", "")
		return
	}
	whole, err := io.ReadAll(http.MaxBytesReader(w, r.Body, linaccess.MaxBodyBytes))
	if err != nil {
		linFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body unreadable or too large", "")
		return
	}
	gid := strings.TrimSpace(r.Header.Get(api.HeaderLinGrant))
	peer := peerIP(r)
	now := s.now()
	var g store.LinReq
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if gid == "" {
			return errNotFound()
		}
		v, err := q.VisibleLinRequest(ctx, h.ID, peer, gid, true, now)
		if err != nil || v.Status != "approved" || v.Until <= now.UnixMilli() {
			return errNotFound()
		}
		g = v
		return nil
	})
	if err != nil {
		if ae := (*apiErr)(nil); errors.As(err, &ae) && ae.status == http.StatusNotFound {
			linFail(w, http.StatusForbidden, "no_grant", "no live Linear grant of this host was offered; use aqmas linear", "")
			return
		}
		linFailErr(w, s.hostNotFound(ctx, h, err))
		return
	}
	if mt := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])); mt != "application/json" {
		linFail(w, http.StatusUnsupportedMediaType, "bad_request", "send the GraphQL request as application/json", "")
		return
	}
	need, err := linscope.Classify(whole)
	if err != nil {
		var rf *linscope.Refusal
		if errors.As(err, &rf) && rf.Status == http.StatusForbidden {
			s.linAuditRefusal(ctx, h, g, rf.Message)
		}
		linFailErr(w, err)
		return
	}
	if !g.Granted.Allows(need) {
		missing := linaccess.Missing(g.Granted, need)
		if need.Write {
			s.linAuditRefusal(ctx, h, g, need.Operation+": no grant covers "+missing)
		}
		linFail(w, http.StatusForbidden, "no_grant", "the grant does not cover this call ("+need.Operation+"); ask for a grant with "+missing, missing)
		return
	}
	if e := s.linGrantRate(h.ID, h.Name, g.Grant, need); e != nil {
		if e.limit != "" {
			s.linAuditCap(ctx, h, g, e)
		}
		linFailRate(w, e, s.now())
		return
	}
	key, err := s.linKey(ctx, g.Binding.Set)
	if err != nil {
		linFailErr(w, err)
		return
	}
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, s.lin.upstream, bytes.NewReader(need.Body))
	if err != nil {
		linFail(w, http.StatusBadRequest, "bad_request", "invalid call", "")
		return
	}
	up.ContentLength = int64(len(need.Body))
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("Accept", "application/json")
	up.Header.Set("User-Agent", "aqmas")
	up.Header.Set("Authorization", key)
	key = ""
	resp, err := s.lin.client.Do(up)
	up.Header.Del("Authorization")
	if err != nil {
		s.log.Warn("linear proxy: upstream failed", "error", err)
		s.linAfterCall(context.WithoutCancel(ctx), h, &g, need, 0)
		linFail(w, http.StatusBadGateway, "upstream", "Linear could not be reached", "")
		return
	}
	defer resp.Body.Close()
	s.linAfterCall(context.WithoutCancel(ctx), h, &g, need, resp.StatusCode)
	for k, v := range resp.Header {
		if linBackHeader(k) {
			w.Header()[http.CanonicalHeaderKey(k)] = slices.Clone(v)
		}
	}
	w.Header().Set("X-Aqmas-Grant-Used", g.Grant)
	if resp.ContentLength > linaccess.MaxResponseBytes {
		linFail(w, http.StatusBadGateway, "upstream", "Linear's answer is larger than aqmas passes on", "")
		return
	}
	w.WriteHeader(resp.StatusCode)
	fw := &flushWriter{w: w, rc: rc}
	if _, err := io.Copy(fw, io.LimitReader(resp.Body, linaccess.MaxResponseBytes)); err != nil {
		s.log.Warn("linear proxy: copying the answer failed", "error", err)
		return
	}
	if n, _ := resp.Body.Read(make([]byte, 1)); n > 0 {
		s.log.Warn("linear proxy: answer larger than the limit; connection aborted")
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) linAuditRefusal(ctx context.Context, h *store.Host, g store.LinReq, msg string) {
	bg := context.WithoutCancel(ctx)
	if err := s.store.Tx(bg, func(q *store.Q) error {
		return q.Audit(bg, s.now(), "host:"+h.Name, "linear_call_refused", "grant:"+g.Grant, auditLine(g.Binding.Path+" "+ghShortPath(msg)))
	}); err != nil {
		s.log.Warn("linear proxy: audit failed", "error", err)
	}
}

// linAfterCall counts the call and audits a write (status 0: Linear did not answer).
func (s *Server) linAfterCall(ctx context.Context, h *store.Host, g *store.LinReq, need linaccess.Need, status int) {
	writes := 0
	if need.Write {
		writes = need.Mutations
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.LinCount(ctx, g.Grant, writes); err != nil {
			return err
		}
		if !need.Write {
			return nil
		}
		return q.Audit(ctx, s.now(), "host:"+h.Name, "linear_call", "grant:"+g.Grant, auditLine(fmt.Sprintf("%s %s level=%s caps=%s status=%d", g.Binding.Path, ghShortPath(need.Operation), need.Level, strings.Join(need.Caps, ","), status)))
	})
	if err != nil {
		s.log.Warn("linear proxy: audit failed", "error", err)
		if need.Write {
			s.ownerNotice("aqmas: Linear", fmt.Sprintf("aqmas: %s made a Linear write (%s, status %d) that could not be audited [ref %s]", h.Name, ghShortPath(need.Operation), status, ref(g.ID)), "/#/vault", "")
		}
	}
	if !need.Write {
		s.log.Info("linear proxy read", "host", h.Name, "operation", need.Operation, "points", need.Points, "status", status)
	}
}

// ---- rates ----

func (s *Server) linEnter(host int64) (func(), bool) {
	s.lin.mu.Lock()
	defer s.lin.mu.Unlock()
	if s.lin.inflight[host] >= linMaxConcurrent {
		return nil, false
	}
	s.lin.inflight[host]++
	return func() {
		s.lin.mu.Lock()
		defer s.lin.mu.Unlock()
		if s.lin.inflight[host]--; s.lin.inflight[host] <= 0 {
			delete(s.lin.inflight, host)
		}
	}, true
}

func (s *Server) linWindow(host int64, now time.Time) *ghRate {
	r := s.lin.rate[host]
	if r == nil || now.Sub(r.start) >= time.Minute {
		r = &ghRate{start: now}
		s.lin.rate[host] = r
	}
	return r
}

// linHostRate counts a call before any work (refused calls count too).
func (s *Server) linHostRate(host int64) (bool, string) {
	s.lin.mu.Lock()
	defer s.lin.mu.Unlock()
	r := s.linWindow(host, time.Now())
	if r.calls >= linaccess.MaxProxyPerMinute {
		return false, "too many Linear calls a minute from this host"
	}
	r.calls++
	return true, ""
}

// linRateErr is a call a rate refused (429).
type linRateErr struct {
	msg   string
	retry time.Time // when to try again; zero: in a minute
	limit string    // the per-host cap that refused it ([linear] key), "" for the other rates
}

// linHour is what one host sent to Linear in the last hour, in one-minute steps, oldest first.
// It lives in memory, as the other rates do: a restart of aqmasd starts it again.
type linHour struct {
	steps []linStep
}

type linStep struct {
	at            time.Time // the start of the minute
	calls, points int
}

// prune drops the steps an hour old or more.
func (h *linHour) prune(now time.Time) {
	i := 0
	for i < len(h.steps) && !now.Before(h.steps[i].at.Add(time.Hour)) {
		i++
	}
	h.steps = h.steps[i:]
}

func (h *linHour) sum() (calls, points int) {
	for _, st := range h.steps {
		calls += st.calls
		points += st.points
	}
	return calls, points
}

func (h *linHour) add(now time.Time, points int) {
	at := now.Truncate(time.Minute)
	if n := len(h.steps); n > 0 && !at.After(h.steps[n-1].at) {
		h.steps[n-1].calls++
		h.steps[n-1].points += points
		return
	}
	h.steps = append(h.steps, linStep{at: at, calls: 1, points: points})
}

// retryAt is the first time a call of need points fits under both caps, as the oldest steps
// leave the hour.
func (h *linHour) retryAt(now time.Time, callCap, pointCap, need int) time.Time {
	calls, points := h.sum()
	for _, st := range h.steps {
		calls -= st.calls
		points -= st.points
		if calls < callCap && points+need <= pointCap {
			return st.at.Add(time.Hour)
		}
	}
	return now.Add(time.Hour) // not reached: need is at most the points cap
}

// linHostCaps are the [linear] per-host caps (defaults when the configuration was not
// validated, as in some tests).
func (s *Server) linHostCaps() (calls, points int) {
	calls, points = s.cfg.Linear.HostCallsPerHour, s.cfg.Linear.HostPointsPerHour
	if calls <= 0 {
		calls = linaccess.DefaultHostCallsPerHour
	}
	if points <= 0 {
		points = linaccess.DefaultHostPointsPerHour
	}
	return calls, points
}

// linHourOf is host's rolling hour, pruned (s.lin.mu held). nil: nothing in the last hour.
// Before it adds a host, it drops the hours and audit windows of hosts that have gone quiet,
// so the maps hold only hosts that called Linear in the last hour.
func (s *Server) linHourOf(host string, now time.Time, create bool) *linHour {
	h := s.lin.hour[host]
	if h != nil {
		h.prune(now)
		if len(h.steps) == 0 && !create {
			delete(s.lin.hour, host)
			return nil
		}
	}
	if h == nil && create {
		for k, x := range s.lin.hour {
			if x.prune(now); len(x.steps) == 0 {
				delete(s.lin.hour, k)
			}
		}
		for k, w := range s.lin.capAudit {
			if w.suppressed == 0 && now.Sub(w.start) >= time.Minute {
				delete(s.lin.capAudit, k)
			}
		}
		h = &linHour{}
		s.lin.hour[host] = h
	}
	return h
}

// linHostUsage is host's Linear use in the last hour and the caps, for the owner's page and
// `aqmas linear show`.
func (s *Server) linHostUsage(host string) api.LinHostUsage {
	callCap, pointCap := s.linHostCaps()
	u := api.LinHostUsage{CallsCap: callCap, PointsCap: pointCap}
	s.lin.mu.Lock()
	defer s.lin.mu.Unlock()
	if h := s.linHourOf(host, s.now(), false); h != nil {
		u.Calls, u.Points = h.sum()
	}
	return u
}

// linHostCapErr is the refusal of a call past a per-host cap.
func linHostCapErr(h *linHour, now time.Time, callCap, pointCap, need int) *linRateErr {
	calls, points := h.sum()
	retry := h.retryAt(now, callCap, pointCap, need)
	mins := max(1, int((retry.Sub(now)+time.Minute-1)/time.Minute))
	when := fmt.Sprintf("%s UTC (in about %d minutes)", retry.UTC().Format("15:04"), mins)
	if mins == 1 {
		when = retry.UTC().Format("15:04") + " UTC (in about a minute)"
	}
	if calls >= callCap {
		return &linRateErr{retry: retry, limit: "host_calls_per_hour", msg: fmt.Sprintf("this host has made %d Linear calls in the last hour, its cap of %d across all its grants and items (host_calls_per_hour in the broker's [linear] configuration); a new grant does not reset it. Calls are accepted again from %s", calls, callCap, when)}
	}
	// The call's own estimate is left out of the message (it would make every call's refusal
	// distinct, and the CLI prints each distinct one): the retry time already depends on it.
	return &linRateErr{retry: retry, limit: "host_points_per_hour", msg: fmt.Sprintf("this host's Linear calls in the last hour add up to %d estimated complexity points, and this call would pass its cap of %d across all its grants and items (host_points_per_hour in the broker's [linear] configuration); a new grant does not reset it. A call this size is accepted again from %s; smaller ones may pass sooner", points, pointCap, when)}
}

// linAuditWindow throttles the audit of one host's refusals at its hourly caps: a runaway loop
// is refused at up to MaxProxyPerMinute calls a minute, so only the first refusal of each minute
// is audited, with the number left unaudited before it (suppressed=N), as for workload checks.
type linAuditWindow struct {
	start      time.Time
	audited    bool
	suppressed int
}

func (s *Server) linAuditCap(ctx context.Context, h *store.Host, g store.LinReq, e *linRateErr) {
	now := s.now()
	s.lin.mu.Lock()
	w := s.lin.capAudit[h.Name]
	if w == nil {
		w = &linAuditWindow{start: now}
		s.lin.capAudit[h.Name] = w
	}
	if d := now.Sub(w.start); d >= time.Minute || d < 0 {
		w.start, w.audited = now, false
	}
	if w.audited {
		w.suppressed++
		s.lin.mu.Unlock()
		return
	}
	w.audited = true
	n := w.suppressed
	w.suppressed = 0
	s.lin.mu.Unlock()
	callCap, pointCap := s.linHostCaps()
	detail := fmt.Sprintf("%s %s: host_calls_per_hour=%d host_points_per_hour=%d retry_at=%s", g.Binding.Path, e.limit, callCap, pointCap, e.retry.UTC().Format(time.RFC3339))
	if n > 0 {
		detail += fmt.Sprintf(" suppressed=%d", n)
	}
	bg := context.WithoutCancel(ctx)
	if err := s.store.Tx(bg, func(q *store.Q) error {
		return q.Audit(bg, now, "host:"+h.Name, "linear_call_refused", "grant:"+g.Grant, detail)
	}); err != nil {
		s.log.Warn("linear proxy: audit failed", "error", err)
	}
}

// linGrantRate spends a call, its writes and its estimated points: from the host's rolling
// hour (all its grants and items, by name), its minute and the grant's hour.
func (s *Server) linGrantRate(host int64, name, grant string, need linaccess.Need) *linRateErr {
	s.lin.mu.Lock()
	defer s.lin.mu.Unlock()
	now := time.Now()
	r := s.linWindow(host, now)
	writes := 0
	if need.Write {
		writes = need.Mutations
	}
	// The host's hour first: no grant, new or old, resets it.
	at := s.now()
	callCap, pointCap := s.linHostCaps()
	hr := s.linHourOf(name, at, true)
	if calls, points := hr.sum(); calls >= callCap || points+need.Points > pointCap {
		return linHostCapErr(hr, at, callCap, pointCap, need.Points)
	}
	if writes > 0 && r.writes+writes > linaccess.MaxWritesPerMinute {
		return &linRateErr{msg: "too many Linear writes a minute from this host"}
	}
	b := s.lin.budget[grant]
	if b == nil || now.Sub(b.start) >= time.Hour {
		if len(s.lin.budget) >= ghCacheMax {
			for k, v := range s.lin.budget {
				if now.Sub(v.start) >= time.Hour {
					delete(s.lin.budget, k)
				}
			}
		}
		b = &linBudget{start: now}
		s.lin.budget[grant] = b
	}
	if b.calls >= linaccess.MaxCallsPerGrantHr {
		return &linRateErr{msg: fmt.Sprintf("this grant has made %d Linear calls this hour; ask for a new grant later", b.calls)}
	}
	if b.points+need.Points > linaccess.MaxPointsPerGrantHr {
		return &linRateErr{msg: "this grant has spent its share of Linear's complexity budget this hour"}
	}
	b.calls++
	b.points += need.Points
	r.writes += writes
	hr.add(at, need.Points)
	return nil
}

// linShort cuts s to n characters.
func linShort(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

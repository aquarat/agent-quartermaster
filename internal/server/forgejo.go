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
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/fjscope"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Forgejo through aqmas (docs/FORGEJO.md): an item holds a bot account's token; hosts ask for
// grants (the GitHub shape) and call the API through ANY /fj/api/v1/{path}, or ask to file an
// issue with its exact text. This file is the agent side; forgejo_vault.go the owner's.

// FJProxyTimeout bounds one proxied call.
const FJProxyTimeout = 10 * time.Minute

// fjMaxConcurrent bounds the proxied calls one host has in flight.
const fjMaxConcurrent = 16

type fjState struct {
	client    *http.Client
	mu        sync.Mutex
	canonical map[string]fjCached // "set|owner/name" → current owner/name
	byID      map[string]fjCached // "set|repo|id" or "set|team|id" → name
	rate      map[int64]*ghRate   // per host, per minute
	grantRate map[string]*ghRate  // per grant, per hour
	inflight  map[int64]int
	reg       fjRegState // the container registry (forgejo_registry.go)
}

type fjCached struct {
	name string
	at   time.Time
}

func (s *Server) setupForgejo(o Options) {
	c := o.ForgejoClient
	reg := o.ForgejoClient
	if c == nil {
		// The base URL is the owner's (signed), but a session alone can ask for a check: never
		// connect to this machine's own loopback, link-local or unspecified addresses.
		d := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
				return errors.New("Forgejo is not reached at a loopback, link-local or unspecified address")
			}
			return nil
		}}
		c = &http.Client{Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           d.DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 2 * time.Minute,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}}
		// The registry's: a registry may take minutes to answer once a large layer is in
		// (it checks the digest); bodies stream, so there is no overall timeout.
		reg = &http.Client{Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           d.DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: fjRegHeaderTimeout,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}}
	}
	// Never follow a redirect with the token: the caller gets the 3xx.
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.fj.client = &cc
	rcc := *reg
	rcc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.fj.reg.client = &rcc
	s.fj.reg.auth, s.fj.reg.inflight, s.fj.reg.rate, s.fj.reg.conc = map[string]fjRegAuth{}, map[string]map[uint64]context.CancelFunc{}, map[int64]*ghRate{}, map[int64]int{}
	s.fj.reg.recheck = fjRegRecheck
	s.fj.canonical, s.fj.byID, s.fj.rate, s.fj.grantRate, s.fj.inflight = map[string]fjCached{}, map[string]fjCached{}, map[int64]*ghRate{}, map[string]*ghRate{}, map[int64]int{}
}

func fjBindingEqual(a, b api.FJBinding) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// fjBindingCurrent reports whether a binding a host sent (in) is the item's current one (cur).
// A client older than the registry (docs/FORGEJO.md §6) drops the bounds' registry_url when
// it decodes the binding and so sends it back without one: that still matches, since any
// bounds change also moves the item's revision, which the comparison keeps.
func fjBindingCurrent(cur, in api.FJBinding) bool {
	if fjBindingEqual(cur, in) {
		return true
	}
	if in.Bounds.RegistryURL != "" || cur.Bounds.RegistryURL == "" {
		return false
	}
	cur.Bounds.RegistryURL = ""
	return fjBindingEqual(cur, in)
}

func fjAccessText(a fjaccess.Access) string {
	s := fmt.Sprintf("level=%s repositories=%s caps=%s", a.Level, strings.Join(a.Repositories, ","), strings.Join(a.Caps, ","))
	if len(a.Registry) > 0 {
		s += " registry=" + strings.Join(a.Registry, ",")
	}
	return s
}

func fjGrantHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "grant", Ref: "fj:" + request, Reason: "Forgejo grant", Many: "%d Forgejo grants", Until: untilOf(until)}
}
func fjStandingHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "standing", Ref: "fjstanding:" + request, Reason: "Forgejo don't-ask-again rule", Many: "%d Forgejo don't-ask-again rules", Until: untilOf(until)}
}

// fjIssueHold keeps the bucket open while an approved issue is filed (moments).
func fjIssueHold(request string, now time.Time) bucketHold {
	return bucketHold{Kind: "grant", Ref: "fjissue:" + request, Reason: "filing a Forgejo issue", Many: "filing %d Forgejo issues", Until: untilOf(now.Add(2 * time.Minute))}
}

// ---- agent routes ----

func (s *Server) forgejoAgentRoutes(m *http.ServeMux) {
	s.signRoute(m, "GET /v2/forgejo/item", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		return q.ForgejoBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
	})
	s.signRoute(m, "POST /v2/forgejo/requests", s.fjRequest)
	m.Handle("GET /v2/forgejo/requests/{id}", s.requireHost(s.fjRequestStatus))
	s.signRoute(m, "POST /v2/forgejo/requests/{id}/cancel", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleFJRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
		if err != nil {
			return nil, err
		}
		if err = q.FJCancel(ctx, v.ID); err != nil {
			return nil, errConflict("request no longer pending")
		}
		if err = q.Audit(ctx, s.now(), "host:"+h.Name, "forgejo_cancelled", "request:"+v.ID, v.Binding.Path); err != nil {
			return nil, err
		}
		v.Status = "cancelled"
		s.afterCommit(ctx, s.bcast.notify)
		return s.fjView(v), nil
	})
	s.signRoute(m, "GET /v2/forgejo/grants", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		b, err := q.ForgejoBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
		if err != nil {
			return nil, err
		}
		rs, err := q.FJHostGrants(ctx, h.ID, b.Set, s.now())
		if err != nil {
			return nil, err
		}
		out := api.FJGrantList{Grants: []api.FJRequest{}}
		for _, v := range rs {
			if v.Peer == peerIP(r) && fjBindingEqual(v.Binding, b) {
				out.Grants = append(out.Grants, s.fjView(v))
			}
		}
		return out, nil
	})
	s.signRoute(m, "POST /v2/forgejo/grants/{id}/end", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleFJRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), true, s.now())
		if err != nil {
			return nil, err
		}
		if err = q.EndFJGrant(ctx, v.ID, s.now()); err != nil {
			return nil, errConflict("grant no longer active")
		}
		if v.StandingUntil <= s.now().UnixMilli() {
			s.releaseAfter(ctx, "fj:"+v.ID)
		}
		s.afterCommit(ctx, s.bcast.notify)
		return api.OK{OK: true}, q.Audit(ctx, s.now(), "host:"+h.Name, "forgejo_end", "grant:"+v.Grant, v.Binding.Path)
	})
	s.signRoute(m, "POST /v2/forgejo/issues", s.fjIssueRequest)
	m.Handle("GET /v2/forgejo/issues/{id}", s.requireHost(s.fjIssueStatus))
	s.signRoute(m, "POST /v2/forgejo/issues/{id}/cancel", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleFJIssue(ctx, h.ID, peerIP(r), r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		if err = q.FJIssueCancel(ctx, v.ID); err != nil {
			return nil, errConflict("request no longer pending")
		}
		if err = q.Audit(ctx, s.now(), "host:"+h.Name, "forgejo_issue_cancelled", "request:"+v.ID, v.Binding.Path+" "+v.Issue.Repository); err != nil {
			return nil, err
		}
		v.Status = "cancelled"
		s.afterCommit(ctx, s.bcast.notify)
		return s.fjIssueView(v), nil
	})
}

// fjView is a grant request as its host sees it.
func (s *Server) fjView(v store.FJReq) api.FJRequest {
	out := api.FJRequest{ID: v.ID, Ref: ref(v.ID), Status: v.Status, ApproveURL: s.approveURL(v.ID), CreatedAt: v.Created, ExpiresAt: v.Deadline,
		Path: v.Binding.Path, Login: v.Binding.Login, Repositories: v.Ask.Repositories, Level: v.Ask.Level, Caps: v.Ask.Caps, Registry: v.Ask.Registry, TTLSeconds: v.TTL}
	if v.Status == "approved" {
		out.Grant = &api.FJGrant{ID: v.Grant, Until: v.Until, Repositories: v.Granted.Repositories, Level: v.Granted.Level, Caps: v.Granted.Caps, Registry: v.Granted.Registry, Standing: v.Rule != ""}
		if v.Until <= s.now().UnixMilli() {
			out.Status = "expired"
		}
	}
	return out
}

func fjAsk(in api.FJRequestIn) fjaccess.Access {
	a := fjaccess.Access{Level: in.Level, Repositories: []string{}, Caps: fjaccess.SortedSet(in.Caps)}
	for _, r := range in.Repositories {
		a.Repositories = append(a.Repositories, fjaccess.Normalise(r))
	}
	a.Repositories = fjaccess.SortedSet(a.Repositories)
	if len(in.Registry) > 0 {
		for _, o := range in.Registry {
			a.Registry = append(a.Registry, strings.ToLower(strings.TrimSpace(o)))
		}
		a.Registry = fjaccess.SortedSet(a.Registry)
	}
	return a
}

// fjRefuse answers a refusal and audits it after the rollback.
func (s *Server) fjRefuse(ctx context.Context, h *store.Host, set, msg string, now time.Time) error {
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.onErr = func() {
			bg := context.WithoutCancel(ctx)
			if err := s.store.Tx(bg, func(q *store.Q) error {
				return q.Audit(bg, now, "host:"+h.Name, "forgejo_refused", "set:"+set, msg)
			}); err != nil {
				s.log.Warn("forgejo: audit of a refusal failed", "error", err)
			}
		}
	}
	return errForbidden(msg)
}

func (s *Server) fjRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.FJRequestIn
	if err := signInput(ctx, &in); err != nil {
		return nil, err
	}
	now := s.now()
	if err := q.SweepForgejo(ctx, now); err != nil {
		return nil, err
	}
	b, err := q.ForgejoBinding(ctx, h.ID, in.Binding.Path, now)
	if err != nil {
		return nil, err
	}
	if !fjBindingCurrent(b, in.Binding) {
		return nil, errConflict("revision changed: the item, its bounds or this host's admission changed; read it again")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || hasControl(in.Reason, false) {
		return nil, errBad("invalid reason" + textNote(in.Reason, false))
	}
	ask := fjAsk(in)
	ttl := in.TTLSeconds
	switch {
	case ttl == 0:
		ttl = b.Bounds.DefaultTTL
		if ask.HighRisk() {
			ttl = min(ttl, fjaccess.HighRiskMaxSeconds)
		}
	case ttl < fjaccess.MinTTLSeconds:
		return nil, errBad("the TTL is at least one minute")
	}
	if err := ask.Validate(b.Bounds.Wildcards); err != nil {
		if strings.Contains(err.Error(), "wildcards") {
			return nil, s.fjRefuse(ctx, h, b.Set, b.Path+" "+err.Error(), now)
		}
		return nil, errBad(err.Error())
	}
	var msg string
	if err := b.Bounds.Admits(ask); err != nil {
		msg = err.Error()
	} else if ttl > b.Bounds.MaxTTL {
		msg = fmt.Sprintf("the TTL is at most %d seconds for this item", b.Bounds.MaxTTL)
	} else if ask.HighRisk() && ttl > fjaccess.HighRiskMaxSeconds {
		msg = "a grant with a high-risk capability lasts at most one hour"
	}
	if msg != "" {
		return nil, s.fjRefuse(ctx, h, b.Set, b.Path+" "+msg, now)
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	if recent, err := q.FJRecent(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if recent >= fjaccess.MaxRequestsPerHour {
		return nil, &apiErr{429, "rate_limited", "too many Forgejo requests this hour; a grant covers a run of commands"}
	}
	v := store.FJReq{Binding: b, ID: ids.New(), HostID: h.ID, Peer: peer, Reason: in.Reason, Ask: ask, TTL: ttl, Created: now.UnixMilli(), Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Status: "pending"}
	if rule, ok, err := s.fjMatchRule(ctx, q, v, now); err != nil {
		return nil, err
	} else if ok {
		v.Status, v.Grant, v.Granted, v.GTTL, v.Until, v.Rule = "approved", ids.New(), ask, ttl, now.Add(secs(ttl)).UnixMilli(), rule.ID
		if err = q.NewFJRequest(ctx, v); err != nil {
			return nil, err
		}
		if err = q.Audit(ctx, now, "system", "forgejo_auto_approve", "request:"+v.ID, fmt.Sprintf("%s host=%s rule=%s ttl=%d address=%s %s", b.Path, h.Name, rule.ID, ttl, peer, fjAccessText(ask))); err != nil {
			return nil, err
		}
		row, _ := s.setRow(ctx, q, "signer", b.Set)
		s.afterCommit(ctx, func() {
			s.seal.pool.hold(bucketSealID(row), fjGrantHold(v.ID, time.UnixMilli(v.Until)))
			s.bcast.notify()
		})
		out := s.fjView(v)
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
	if err = q.NewFJRequest(ctx, v); err != nil {
		return nil, err
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "forgejo_request", "request:"+v.ID, fmt.Sprintf("%s ttl=%d %s", b.Path, ttl, fjAccessText(ask))); err != nil {
		return nil, err
	}
	s.afterCommit(ctx, func() {
		s.bcast.notify()
		s.announce(notice{Title: "aqmas: " + h.Name, Text: fjNotice(h.Name, ask, v.ID), URL: s.cfg.PublicBaseURL + "/", ID: v.ID, Host: h.Name, Kind: pkForgejo})
	})
	return s.fjView(v), nil
}

func fjNotice(host string, a fjaccess.Access, id string) string {
	what := "nothing"
	if len(a.Repositories) > 0 {
		what = a.Repositories[0]
		if len(a.Repositories) > 1 {
			what += fmt.Sprintf(" (+%d)", len(a.Repositories)-1)
		}
	}
	if len(a.Repositories) == 0 && len(a.Registry) > 0 {
		what = "the registry of " + strings.Join(a.Registry, ", ")
	}
	text := fmt.Sprintf("aqmas: %s wants Forgejo %s on %s", host, a.Level, what)
	if len(a.Caps) > 0 {
		text += " + " + strings.Join(a.Caps, ", ")
	}
	if a.HighRisk() {
		text += " HIGH RISK"
	}
	return text + " [ref " + ref(id) + "]"
}

// fjMatchRule finds a live "don't ask again" rule that approves v, with the bucket open.
func (s *Server) fjMatchRule(ctx context.Context, q *store.Q, v store.FJReq, now time.Time) (store.FJReq, bool, error) {
	if v.Ask.HighRisk() || !s.sealServing() {
		return store.FJReq{}, false, nil
	}
	rules, err := q.FJRules(ctx, v.Binding.Set, now)
	if err != nil {
		return store.FJReq{}, false, err
	}
	for _, r := range rules {
		if r.HostID != v.HostID || r.Peer != v.Peer || !fjBindingEqual(r.Binding, v.Binding) || !v.Ask.Within(r.Granted) || v.TTL > r.GTTL || r.Granted.HighRisk() {
			continue
		}
		row, err := s.setRow(ctx, q, "signer", v.Binding.Set)
		if err != nil || !s.seal.pool.isOpen(bucketSealID(row)) {
			return store.FJReq{}, false, nil
		}
		return r, true, nil
	}
	return store.FJReq{}, false, nil
}

// fjRequestStatus long-polls a grant request while it is pending.
func (s *Server) fjRequestStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	var out api.FJRequest
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		var done bool
		err := s.store.Tx(ctx, func(q *store.Q) error {
			if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
				return err
			}
			if err := q.SweepForgejo(ctx, s.now()); err != nil {
				return err
			}
			v, err := q.VisibleFJRequest(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
			if err != nil {
				return err
			}
			out, done = s.fjView(v), v.Status != "pending"
			out.OwnerNote = ownerNoteFor(ctx, q, noteForgejo, out.ID, out.Status)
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

// ---- issues filed with their exact text ----

func (s *Server) fjIssueView(v store.FJIssueReq) api.FJIssue {
	labels := v.Issue.Labels
	if labels == nil {
		labels = []string{}
	}
	out := api.FJIssue{ID: v.ID, Ref: ref(v.ID), Status: v.Status, ApproveURL: s.approveURL(v.ID), CreatedAt: v.Created, ExpiresAt: v.Deadline,
		Path: v.Binding.Path, Repository: v.Issue.Repository, Title: v.Issue.Title, Labels: labels}
	switch v.Status {
	case "filed":
		out.Number, out.URL = v.Number, v.URL
	case "failed":
		out.Error = v.Error
	}
	return out
}

func (s *Server) fjIssueRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.FJIssueIn
	if err := signInput(ctx, &in); err != nil {
		return nil, err
	}
	now := s.now()
	if err := q.SweepForgejo(ctx, now); err != nil {
		return nil, err
	}
	b, err := q.ForgejoBinding(ctx, h.ID, in.Binding.Path, now)
	if err != nil {
		return nil, err
	}
	if !fjBindingCurrent(b, in.Binding) {
		return nil, errConflict("revision changed: the item, its bounds or this host's admission changed; read it again")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || hasControl(in.Reason, false) {
		return nil, errBad("invalid reason" + textNote(in.Reason, false))
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	id := ids.New()
	labels := in.Labels
	if labels == nil {
		labels = []string{}
	}
	issue := fjaccess.Issue{Repository: fjaccess.Normalise(in.Repository), Title: in.Title, Body: strings.ReplaceAll(in.Body, "\r\n", "\n") + fjaccess.Footer(h.Name, ref(id)), Labels: fjaccess.SortedSet(labels)}
	if len(labels) != len(issue.Labels) {
		return nil, errBad("labels must be distinct")
	}
	if err := issue.Validate(); err != nil {
		return nil, errBad(err.Error())
	}
	switch {
	case !b.Bounds.Issues:
		return nil, s.fjRefuse(ctx, h, b.Set, b.Path+" issues are off for this item", now)
	case !b.Bounds.Covers(issue.Repository):
		return nil, s.fjRefuse(ctx, h, b.Set, b.Path+" "+issue.Repository+" is not among the repositories this item allows", now)
	}
	if recent, err := q.FJIssuesRecent(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if recent >= fjaccess.MaxIssuesHour {
		return nil, &apiErr{429, "rate_limited", fmt.Sprintf("at most %d issues an hour from one host", fjaccess.MaxIssuesHour)}
	}
	n, err := s.allPending(ctx, q, h.ID, now)
	if err != nil {
		return nil, err
	}
	if n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	v := store.FJIssueReq{Binding: b, ID: id, HostID: h.ID, Peer: peer, Reason: in.Reason, Issue: issue, Created: now.UnixMilli(), Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Status: "pending"}
	if err = q.NewFJIssue(ctx, v); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(issue.Body))
	if err = q.Audit(ctx, now, "host:"+h.Name, "forgejo_issue_request", "request:"+v.ID, fmt.Sprintf("%s %s title=%q body_sha256=%s labels=%s", b.Path, issue.Repository, issue.Title, hex.EncodeToString(sum[:]), strings.Join(issue.Labels, ","))); err != nil {
		return nil, err
	}
	s.afterCommit(ctx, func() {
		s.bcast.notify()
		s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s wants to file an issue in %s: %q [ref %s]", h.Name, issue.Repository, fjShort(issue.Title, 80), ref(v.ID)), URL: s.cfg.PublicBaseURL + "/", ID: v.ID, Host: h.Name, Kind: pkForgejoIss})
	})
	return s.fjIssueView(v), nil
}

// fjIssueStatus long-polls an issue request until it is filed, failed or ended.
func (s *Server) fjIssueStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	var out api.FJIssue
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		var done bool
		err := s.store.Tx(ctx, func(q *store.Q) error {
			if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
				return err
			}
			if err := q.SweepForgejo(ctx, s.now()); err != nil {
				return err
			}
			v, err := q.VisibleFJIssue(ctx, h.ID, peerIP(r), r.PathValue("id"))
			if err != nil {
				return err
			}
			out, done = s.fjIssueView(v), v.Status != "pending" && v.Status != "approved"
			out.OwnerNote = ownerNoteFor(ctx, q, noteForgejoIssue, out.ID, out.Status)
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

// fileFJIssue files an approved issue with the bot's token (its bucket is held open for
// it) and records the outcome; it never returns an error for Forgejo's refusal: that is
// the outcome "failed".
func (s *Server) fileFJIssue(ctx context.Context, id string) api.FJIssue {
	// The owner's page going away must not cut filing short (a created issue recorded as
	// failed would be filed again).
	ctx = context.WithoutCancel(ctx)
	q := s.store.Q()
	v, err := q.FJIssue(ctx, id)
	if err != nil || v.Status != "approved" {
		return api.FJIssue{ID: id, Status: "failed", Error: "the issue request changed"}
	}
	defer s.seal.pool.release("fjissue:" + id)
	number, link, failure := s.fjPostIssue(ctx, v)
	bg := context.WithoutCancel(ctx)
	if err := s.store.Tx(bg, func(q *store.Q) error {
		if err := q.FiledFJIssue(bg, id, number, link, failure); err != nil {
			return err
		}
		if number == 0 {
			return q.Audit(bg, s.now(), "system", "forgejo_issue_failed", "request:"+id, fmt.Sprintf("%s %s %s", v.Binding.Path, v.Issue.Repository, failure))
		}
		return q.Audit(bg, s.now(), "system", "forgejo_issue_filed", "request:"+id, fmt.Sprintf("%s %s#%d %s", v.Binding.Path, v.Issue.Repository, number, link))
	}); err != nil {
		s.log.Warn("forgejo: recording a filed issue failed", "request", id, "error", err)
	}
	s.bcast.notify()
	v.Status, v.Number, v.URL, v.Error = "filed", number, link, failure
	if number == 0 {
		v.Status = "failed"
	}
	return s.fjIssueView(v)
}

// fjPostIssue resolves the labels and creates the issue: its number and URL, or why not.
func (s *Server) fjPostIssue(ctx context.Context, v store.FJIssueReq) (int64, string, string) {
	o, n, _ := strings.Cut(v.Issue.Repository, "/")
	base := "/repos/" + url.PathEscape(o) + "/" + url.PathEscape(n)
	var labelIDs []int64
	if len(v.Issue.Labels) > 0 {
		have := map[string]int64{}
		for page := 1; page <= 20; page++ {
			var ls []struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			}
			if err := s.fjAPI(ctx, v.Binding.Set, http.MethodGet, base+"/labels?limit=50&page="+strconv.Itoa(page), nil, &ls); err != nil {
				return 0, "", "the repository's labels could not be read: " + err.Error()
			}
			for _, l := range ls {
				have[l.Name] = l.ID
			}
			if len(ls) < 50 {
				break
			}
		}
		for _, l := range v.Issue.Labels {
			id, ok := have[l]
			if !ok {
				return 0, "", fmt.Sprintf("the repository has no label %q", l)
			}
			labelIDs = append(labelIDs, id)
		}
	}
	body := map[string]any{"title": v.Issue.Title, "body": v.Issue.Body}
	if len(labelIDs) > 0 {
		body["labels"] = labelIDs
	}
	b, _ := json.Marshal(body)
	var out struct {
		Number  int64  `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := s.fjAPI(ctx, v.Binding.Set, http.MethodPost, base+"/issues", b, &out); err != nil {
		// No answer: Forgejo may have created it all the same. Look for the footer's Ref.
		var fe *fjError
		if errors.As(err, &fe) && fe.Status == 0 {
			if n, link, ok := s.fjFindFiled(ctx, v, base); ok {
				return n, link, ""
			}
		}
		return 0, "", err.Error()
	}
	if out.Number <= 0 {
		return 0, "", "Forgejo did not say which issue it created"
	}
	return out.Number, out.HTMLURL, ""
}

// ---- the token and calls the broker makes itself ----

type fjTokenRecord struct {
	Token string `json:"token"`
}

func fjDigest(tok string) string {
	sum := sha256.Sum256([]byte("forgejo-token\x00" + tok))
	return hex.EncodeToString(sum[:8])
}

// fjToken opens the item's sealed record (its bucket must be open: 423 otherwise).
func (s *Server) fjToken(ctx context.Context, set string) (string, error) {
	q := s.store.Q()
	scheme, public, rec, err := q.SignerKey(ctx, set)
	if err != nil || scheme != store.ForgejoScheme {
		return "", errConflict("the Forgejo item is gone")
	}
	row, err := s.setRow(ctx, q, "signer", set)
	if err != nil || !bytes.Equal(rec.Wrap, row.ID) {
		return "", errConflict("the Forgejo item is not sealed to its bucket")
	}
	var tok string
	err = s.withBucket(row, func(b seal.Bucket, k *seal.Key) error {
		p, err := b.Open(k, seal.RoleSignerKey, signerFields(store.VaultTarget{SetID: set, Scheme: scheme, PublicKey: public}), rec.Payload)
		if err != nil {
			return errConflict("the Forgejo item's record failed authentication")
		}
		defer clear(p)
		var sec signerSecret
		if err = json.Unmarshal(p, &sec); err != nil || sec.Scheme != store.ForgejoScheme {
			return errConflict("the Forgejo item's record failed authentication")
		}
		defer clear(sec.Private)
		var t fjTokenRecord
		if err = json.Unmarshal(sec.Private, &t); err != nil || t.Token == "" {
			return errConflict("the Forgejo item's record failed authentication")
		}
		tok = t.Token
		return nil
	})
	return tok, err
}

// fjError is Forgejo's answer to a call the broker made: its status and message.
type fjError struct {
	Status  int
	Message string
}

func (e *fjError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("Forgejo answered %d", e.Status)
	}
	return fmt.Sprintf("Forgejo answered %d: %s", e.Status, e.Message)
}

// fjDo makes one call to {base}/api/v1{path} with tok; out receives a 2xx JSON answer.
func (s *Server) fjDo(ctx context.Context, base, tok, method, path string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+"/api/v1"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aqmas")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		req.Header.Set("Authorization", "token "+tok)
	}
	resp, err := s.fj.client.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		return &fjError{Status: 0, Message: "Forgejo could not be reached"}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return &fjError{Status: resp.StatusCode, Message: "the answer could not be read"}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &m)
		msg := m.Message
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if hasControl(msg, false) {
			msg = ""
		}
		return &fjError{Status: resp.StatusCode, Message: msg}
	}
	if out != nil && json.Unmarshal(b, out) != nil {
		return &fjError{Status: resp.StatusCode, Message: "the answer is not the JSON expected"}
	}
	return nil
}

// fjAPI makes a call with an item's token (its bucket must be open).
func (s *Server) fjAPI(ctx context.Context, set, method, path string, body []byte, out any) error {
	item, err := s.store.Q().ForgejoItem(ctx, set)
	if err != nil {
		return err
	}
	tok, err := s.fjToken(ctx, set)
	if err != nil {
		return err
	}
	defer func() { tok = "" }()
	return s.fjDo(ctx, item.BaseURL, tok, method, path, body, out)
}

// fjResolver answers fjscope's lookups with the item's token, cached for a minute.
type fjResolver struct {
	s     *Server
	set   string
	grant string
	// allow is the grant's access: a repository it does not cover is refused before any
	// lookup, so a host cannot learn which repositories the bot can see.
	allow fjaccess.Access
}

const fjCacheTTL = time.Minute

func (r fjResolver) cached(m map[string]fjCached, key string) (string, bool) {
	r.s.fj.mu.Lock()
	defer r.s.fj.mu.Unlock()
	c, ok := m[key]
	if !ok || time.Since(c.at) >= fjCacheTTL {
		return "", false
	}
	return c.name, true
}

func (r fjResolver) put(m map[string]fjCached, key, name string) {
	r.s.fj.mu.Lock()
	defer r.s.fj.mu.Unlock()
	if len(m) >= ghCacheMax {
		for k := range m {
			delete(m, k)
			if len(m) < ghCacheMax/2 {
				break
			}
		}
	}
	m[key] = fjCached{name: name, at: time.Now()}
}

// spend takes one lookup from the grant's budget.
func (r fjResolver) spend() error {
	r.s.fj.mu.Lock()
	defer r.s.fj.mu.Unlock()
	if ok, why := r.s.fjSpendLocked(r.grant, time.Now()); !ok {
		return &fjscope.Refusal{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: why}
	}
	return nil
}

func (r fjResolver) Canonical(ctx context.Context, name string) (string, error) {
	if !slices.ContainsFunc(r.allow.Repositories, func(p string) bool { return fjaccess.Match(p, name) }) {
		return "", &fjscope.Refusal{Status: http.StatusForbidden, Code: "no_grant", Message: "the grant does not cover " + name + "; ask for a grant with --repo " + name, Needs: "--repo " + name}
	}
	key := r.set + "|" + name
	if v, ok := r.cached(r.s.fj.canonical, key); ok {
		return v, nil
	}
	if err := r.spend(); err != nil {
		return "", err
	}
	o, n, _ := strings.Cut(name, "/")
	var out struct {
		FullName string `json:"full_name"`
	}
	if err := r.s.fjAPI(ctx, r.set, http.MethodGet, "/repos/"+url.PathEscape(o)+"/"+url.PathEscape(n), nil, &out); err != nil {
		return "", err
	}
	full := strings.ToLower(out.FullName)
	if !fjaccess.ValidName(full) {
		return "", errors.New("no such repository")
	}
	r.put(r.s.fj.canonical, key, full)
	return full, nil
}

// errFJNotByID is the answer for an ID that stands for a repository or an organisation the
// grant does not cover: the same as for an ID Forgejo does not know, so that a host cannot
// learn by ID the names of what the bot can see.
var errFJNotByID = errors.New("no such ID, or not covered by the grant")

// coversOwner reports whether the grant names a repository of this owner.
func (r fjResolver) coversOwner(owner string) bool {
	return slices.ContainsFunc(r.allow.Repositories, func(p string) bool {
		po, _, _ := strings.Cut(p, "/")
		return po == owner || p == "*/*"
	})
}

func (r fjResolver) RepoByID(ctx context.Context, id int64) (string, error) {
	full, err := r.repoByID(ctx, id)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(r.allow.Repositories, func(p string) bool { return fjaccess.Match(p, full) }) {
		return "", errFJNotByID
	}
	return full, nil
}

func (r fjResolver) repoByID(ctx context.Context, id int64) (string, error) {
	key := r.set + "|repo|" + strconv.FormatInt(id, 10)
	if v, ok := r.cached(r.s.fj.byID, key); ok {
		return v, nil
	}
	if err := r.spend(); err != nil {
		return "", err
	}
	var out struct {
		FullName string `json:"full_name"`
	}
	if err := r.s.fjAPI(ctx, r.set, http.MethodGet, "/repositories/"+strconv.FormatInt(id, 10), nil, &out); err != nil {
		return "", err
	}
	full := strings.ToLower(out.FullName)
	if !fjaccess.ValidName(full) {
		return "", errors.New("no such repository")
	}
	r.put(r.s.fj.byID, key, full)
	return full, nil
}

func (r fjResolver) TeamOrg(ctx context.Context, id int64) (string, error) {
	org, err := r.teamOrg(ctx, id)
	if err != nil {
		return "", err
	}
	if !r.coversOwner(org) {
		return "", errFJNotByID
	}
	return org, nil
}

func (r fjResolver) teamOrg(ctx context.Context, id int64) (string, error) {
	key := r.set + "|team|" + strconv.FormatInt(id, 10)
	if v, ok := r.cached(r.s.fj.byID, key); ok {
		return v, nil
	}
	if err := r.spend(); err != nil {
		return "", err
	}
	var out struct {
		Organization *struct {
			Name     string `json:"name"`
			Username string `json:"username"`
		} `json:"organization"`
	}
	if err := r.s.fjAPI(ctx, r.set, http.MethodGet, "/teams/"+strconv.FormatInt(id, 10), nil, &out); err != nil {
		return "", err
	}
	if out.Organization == nil {
		return "", errors.New("the team names no organisation")
	}
	org := strings.ToLower(out.Organization.Username)
	if org == "" {
		org = strings.ToLower(out.Organization.Name)
	}
	if !fjaccess.ValidOwner(org) {
		return "", errors.New("the team names no organisation")
	}
	r.put(r.s.fj.byID, key, org)
	return org, nil
}

// fjPullFilesMax and fjPullPagesMax bound what PullFiles reads of one pull request.
const (
	fjPullFilesMax = 1000
	fjPullPagesMax = 100
)

// PullFiles lists a pull request's changed paths (and old names of renames), at most
// fjPullFilesMax files. It reads on until a page comes back empty: a Forgejo set to smaller
// pages than the 50 asked for answers with shorter ones, so a short page is not the last.
func (r fjResolver) PullFiles(ctx context.Context, name string, n int64) ([]string, error) {
	o, rn, _ := strings.Cut(name, "/")
	var out []string
	for page, count := 1, 0; page <= fjPullPagesMax && count <= fjPullFilesMax; page++ {
		if err := r.spend(); err != nil {
			return nil, err
		}
		var files []struct {
			Filename         string `json:"filename"`
			PreviousFilename string `json:"previous_filename"`
		}
		if err := r.s.fjAPI(ctx, r.set, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls/%d/files?limit=50&page=%d", url.PathEscape(o), url.PathEscape(rn), n, page), nil, &files); err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return out, nil
		}
		count += len(files)
		for _, f := range files {
			out = append(out, f.Filename)
			if f.PreviousFilename != "" {
				out = append(out, f.PreviousFilename)
			}
		}
	}
	return nil, fmt.Errorf("the pull request changes more than %d files, or its list did not end within %d pages", fjPullFilesMax, fjPullPagesMax)
}

// RefExists asks Forgejo for the branch or tag by its exact name. It is not cached: branches
// and tags come and go, and the answer decides what a new branch, tag or release starts from.
func (r fjResolver) RefExists(ctx context.Context, name, ref string) (bool, error) {
	kind, short, ok := "branches", "", false
	if short, ok = strings.CutPrefix(ref, "refs/heads/"); !ok {
		if short, ok = strings.CutPrefix(ref, "refs/tags/"); !ok {
			return false, errors.New("not the full name of a branch or tag")
		}
		kind = "tags"
	}
	if err := r.spend(); err != nil {
		return false, err
	}
	o, rn, _ := strings.Cut(name, "/")
	segs := strings.Split(short, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	var out struct {
		Name string `json:"name"`
	}
	err := r.s.fjAPI(ctx, r.set, http.MethodGet, "/repos/"+url.PathEscape(o)+"/"+url.PathEscape(rn)+"/"+kind+"/"+strings.Join(segs, "/"), nil, &out)
	if fe := (*fjError)(nil); errors.As(err, &fe) && fe.Status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return out.Name == short, nil
}

// ---- the proxy ----

func isFJProxyPath(r *http.Request) bool {
	return strings.HasPrefix(r.URL.EscapedPath(), "/fj/api/v1/")
}

func fjFail(w http.ResponseWriter, status int, code, msg, needs string) {
	if needs != "" {
		w.Header().Set(api.HeaderFJNeeds, needs)
	}
	w.Header().Set(api.HeaderFJError, code)
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	body, _ := json.Marshal(map[string]string{"message": "aqmas " + code + ": " + msg})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body)
}

func fjFailErr(w http.ResponseWriter, err error) {
	var ae *apiErr
	var rf *fjscope.Refusal
	var fe *fjError
	switch {
	case errors.As(err, &rf):
		fjFail(w, rf.Status, rf.Code, rf.Message, rf.Needs)
	case errors.As(err, &ae):
		fjFail(w, ae.status, ae.code, ae.msg, "")
	case errors.As(err, &fe):
		// A lookup the broker made (a repository's current name) failed: say so plainly.
		status := http.StatusBadGateway
		if fe.Status == http.StatusNotFound {
			status = http.StatusNotFound
		}
		fjFail(w, status, "lookup", "checking the call needed a lookup Forgejo refused: "+fe.Error(), "")
	default:
		fjFail(w, http.StatusBadGateway, "lookup", "checking the call failed: "+err.Error(), "")
	}
}

// What of the caller's request goes upstream, and of Forgejo's answer comes back.
var (
	fjForward = []string{"Accept", "Content-Type", "If-None-Match", "If-Modified-Since", "Range"}
	fjBack    = []string{"Content-Type", "Content-Disposition", "Content-Length", "Link", "X-Total-Count", "Location", "Etag", "Last-Modified", "Content-Range", "Accept-Ranges"}
)

func (s *Server) handleFJProxy(w http.ResponseWriter, r *http.Request) {
	h, err := s.hostFromTLS(r)
	if err != nil {
		fjFailErr(w, err)
		return
	}
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		fjFailErr(w, s.hostNotFound(ctx, h, errNotFound()))
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(FJProxyTimeout)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/fj/api/v1")
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		fjFail(w, http.StatusBadRequest, "bad_request", "a GET or HEAD has no body", "")
		return
	}
	if ok, why := s.fjHostRate(h.ID); !ok {
		fjFail(w, http.StatusTooManyRequests, "rate_limited", why, "")
		return
	}
	release, ok := s.fjEnter(h.ID)
	if !ok {
		fjFail(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("at most %d Forgejo calls at once from one host", fjMaxConcurrent), "")
		return
	}
	defer release()
	if r.ContentLength > fjaccess.MaxBodyBytes {
		fjFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body too large", "")
		return
	}
	body := http.MaxBytesReader(w, r.Body, fjaccess.MaxBodyBytes)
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
			fjFail(w, http.StatusForbidden, "no_grant", "no live Forgejo grant of this host was offered; use aqmas fj", "")
			return
		}
		fjFailErr(w, s.hostNotFound(ctx, h, err))
		return
	}
	var whole []byte
	if fjscope.NeedsBody(r.Method, path) {
		whole, err = io.ReadAll(body)
		if err != nil {
			fjFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body unreadable or too large", "")
			return
		}
		body = io.NopCloser(bytes.NewReader(whole))
	}
	need, err := fjscope.Classify(ctx, fjscope.Request{Method: r.Method, Path: path, RawQuery: r.URL.RawQuery, Body: whole, Login: strings.ToLower(g.Binding.Login)}, fjResolver{s: s, set: g.Binding.Set, grant: g.Grant, allow: g.Granted})
	if err != nil {
		var rf *fjscope.Refusal
		if errors.As(err, &rf) && rf.Status == http.StatusForbidden {
			s.fjAuditRefusal(ctx, h, g, r.Method, path, rf.Message)
		}
		fjFailErr(w, err)
		return
	}
	// Forgejo reads a token or "sudo" from a form or multipart body too (and the multipart
	// parts of an upload as form fields): no form body is forwarded, and multipart only to an
	// attachment upload whose only part is the file.
	if need.Body == nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch {
		case mt == "application/x-www-form-urlencoded":
			fjFail(w, http.StatusUnsupportedMediaType, "bad_request", "form bodies are not forwarded; send JSON", "")
			return
		case strings.HasPrefix(mt, "multipart/"):
			if !strings.HasSuffix(need.Route, "/assets") {
				fjFail(w, http.StatusUnsupportedMediaType, "bad_request", "a multipart body goes only to an attachment upload", "")
				return
			}
			b, err := io.ReadAll(body)
			if err != nil {
				fjFail(w, http.StatusRequestEntityTooLarge, "bad_request", "body unreadable or too large", "")
				return
			}
			if !fjOnlyAttachment(b, params["boundary"]) {
				fjFail(w, http.StatusBadRequest, "bad_request", "an attachment upload has one part, named attachment", "")
				return
			}
			body = io.NopCloser(bytes.NewReader(b))
		}
	}
	if !g.Granted.Allows(need) {
		missing := fjaccess.Missing(g.Granted, need)
		if need.Write {
			s.fjAuditRefusal(ctx, h, g, r.Method, path, "no grant covers "+missing)
		}
		fjFail(w, http.StatusForbidden, "no_grant", "the grant does not cover this call ("+need.Route+"); ask for a grant with "+missing, missing)
		return
	}
	if ok, why := s.fjGrantRate(h.ID, g.Grant, need.Write); !ok {
		fjFail(w, http.StatusTooManyRequests, "rate_limited", why, "")
		return
	}
	item, err := s.store.Q().ForgejoItem(ctx, g.Binding.Set)
	if err != nil {
		fjFailErr(w, err)
		return
	}
	tok, err := s.fjToken(ctx, g.Binding.Set)
	if err != nil {
		fjFailErr(w, err)
		return
	}
	var upBody io.Reader = body
	switch {
	case need.Body != nil:
		upBody = bytes.NewReader(need.Body)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		upBody = http.NoBody
	}
	target := strings.TrimSuffix(item.BaseURL, "/") + "/api/v1" + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	up, err := http.NewRequestWithContext(ctx, r.Method, target, upBody)
	if err != nil {
		fjFail(w, http.StatusBadRequest, "bad_path", "invalid call", "")
		return
	}
	up.ContentLength = r.ContentLength
	if upBody == http.NoBody {
		up.ContentLength = 0
	}
	for _, k := range fjForward {
		if v := r.Header.Values(k); len(v) > 0 {
			up.Header[k] = slices.Clone(v)
		}
	}
	if need.Body != nil {
		up.ContentLength = int64(len(need.Body))
		up.Header.Set("Content-Type", "application/json")
	}
	up.Header.Set("User-Agent", "aqmas")
	up.Header.Set("Authorization", "token "+tok)
	tok = ""
	resp, err := s.fj.client.Do(up)
	up.Header.Del("Authorization")
	if err != nil {
		s.log.Warn("forgejo proxy: upstream failed", "method", r.Method, "error", err)
		fjFail(w, http.StatusBadGateway, "upstream", "Forgejo could not be reached", "")
		return
	}
	defer resp.Body.Close()
	s.fjAfterCall(context.WithoutCancel(ctx), h, &g, need, r.Method, resp.StatusCode)
	for _, k := range fjBack {
		if v := resp.Header.Values(k); len(v) > 0 {
			w.Header()[k] = slices.Clone(v)
		}
	}
	w.Header().Set("X-Aqmas-Grant-Used", g.Grant)
	if resp.ContentLength > fjaccess.MaxResponseBytes {
		w.Header().Del("Content-Length")
		fjFail(w, http.StatusBadGateway, "upstream", "Forgejo's answer is larger than aqmas passes on", "")
		return
	}
	w.WriteHeader(resp.StatusCode)
	fw := &flushWriter{w: w, rc: rc}
	if _, err := io.Copy(fw, io.LimitReader(resp.Body, fjaccess.MaxResponseBytes)); err != nil {
		s.log.Warn("forgejo proxy: copying the answer failed", "error", err)
		return
	}
	// More than aqmas passes on: break the connection rather than end the answer as if it
	// were whole.
	if n, _ := resp.Body.Read(make([]byte, 1)); n > 0 {
		s.log.Warn("forgejo proxy: answer larger than the limit; connection aborted")
		panic(http.ErrAbortHandler)
	}
}

// fjOnlyAttachment reports whether a multipart body has exactly one part, the form file
// "attachment".
func fjOnlyAttachment(b []byte, boundary string) bool {
	if boundary == "" {
		return false
	}
	mr := multipart.NewReader(bytes.NewReader(b), boundary)
	n := 0
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return n == 1
		}
		if err != nil || p.FormName() != "attachment" {
			return false
		}
		n++
	}
}

func (s *Server) fjAuditRefusal(ctx context.Context, h *store.Host, g store.FJReq, method, path, msg string) {
	bg := context.WithoutCancel(ctx)
	if err := s.store.Tx(bg, func(q *store.Q) error {
		return q.Audit(bg, s.now(), "host:"+h.Name, "forgejo_call_refused", "grant:"+g.Grant, auditLine(fmt.Sprintf("%s %s %s %s", g.Binding.Path, method, ghShortPath(path), msg)))
	}); err != nil {
		s.log.Warn("forgejo proxy: audit failed", "error", err)
	}
}

// fjAfterCall counts the call and audits a write.
func (s *Server) fjAfterCall(ctx context.Context, h *store.Host, g *store.FJReq, need fjaccess.Need, method string, status int) {
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.FJCount(ctx, g.Grant, need.Write); err != nil {
			return err
		}
		if !need.Write {
			return nil
		}
		return q.Audit(ctx, s.now(), "host:"+h.Name, "forgejo_write", "grant:"+g.Grant, auditLine(fmt.Sprintf("%s %s %s repositories=%s status=%d", g.Binding.Path, method, need.Route, strings.Join(need.Repositories, ","), status)))
	})
	if err != nil {
		s.log.Warn("forgejo proxy: audit failed", "error", err)
		if need.Write {
			s.ownerNotice("aqmas: Forgejo", fmt.Sprintf("aqmas: %s made a Forgejo write (%s %s, status %d) that could not be audited [ref %s]", h.Name, method, need.Route, status, ref(g.ID)), "/#/vault", "")
		}
	}
	if !need.Write {
		s.log.Info("forgejo proxy read", "host", h.Name, "method", method, "route", need.Route, "status", status)
	}
}

// ---- rates (the GitHub proxy's, kept apart) ----

func (s *Server) fjEnter(host int64) (func(), bool) {
	s.fj.mu.Lock()
	defer s.fj.mu.Unlock()
	if s.fj.inflight[host] >= fjMaxConcurrent {
		return nil, false
	}
	s.fj.inflight[host]++
	return func() {
		s.fj.mu.Lock()
		defer s.fj.mu.Unlock()
		if s.fj.inflight[host]--; s.fj.inflight[host] <= 0 {
			delete(s.fj.inflight, host)
		}
	}, true
}

func (s *Server) fjWindow(host int64, now time.Time) *ghRate {
	r := s.fj.rate[host]
	if r == nil || now.Sub(r.start) >= time.Minute {
		r = &ghRate{start: now}
		s.fj.rate[host] = r
	}
	return r
}

func (s *Server) fjHostRate(host int64) (bool, string) {
	s.fj.mu.Lock()
	defer s.fj.mu.Unlock()
	r := s.fjWindow(host, time.Now())
	if r.calls >= fjaccess.MaxProxyPerMinute {
		return false, "too many Forgejo calls a minute from this host"
	}
	r.calls++
	return true, ""
}

func (s *Server) fjGrantRate(host int64, grant string, write bool) (bool, string) {
	s.fj.mu.Lock()
	defer s.fj.mu.Unlock()
	now := time.Now()
	r := s.fjWindow(host, now)
	if write && r.writes >= fjaccess.MaxWritesPerMinute {
		return false, "too many Forgejo writes a minute from this host"
	}
	if ok, why := s.fjSpendLocked(grant, now); !ok {
		return false, why
	}
	if write {
		r.writes++
	}
	return true, ""
}

// fjSpendLocked: caller holds fj.mu.
func (s *Server) fjSpendLocked(grant string, now time.Time) (bool, string) {
	g := s.fj.grantRate[grant]
	if g == nil || now.Sub(g.start) >= time.Hour {
		if len(s.fj.grantRate) >= ghCacheMax {
			for k, v := range s.fj.grantRate {
				if now.Sub(v.start) >= time.Hour {
					delete(s.fj.grantRate, k)
				}
			}
		}
		g = &ghRate{start: now}
		s.fj.grantRate[grant] = g
	}
	if g.calls >= fjaccess.MaxCallsPerGrantHr {
		return false, fmt.Sprintf("this grant has made %d Forgejo calls this hour; ask for a new grant later", g.calls)
	}
	g.calls++
	return true, ""
}

// fjShort cuts s to n characters for a notification.
func fjShort(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// fjFindFiled looks for an issue this request already created (its footer names the Ref), after
// a call that got no answer.
func (s *Server) fjFindFiled(ctx context.Context, v store.FJIssueReq, base string) (int64, string, bool) {
	var found []struct {
		Number  int64  `json:"number"`
		Body    string `json:"body"`
		HTMLURL string `json:"html_url"`
	}
	q := url.Values{"type": {"issues"}, "state": {"all"}, "q": {"Ref " + ref(v.ID)}, "limit": {"10"}}
	if err := s.fjAPI(ctx, v.Binding.Set, http.MethodGet, base+"/issues?"+q.Encode(), nil, &found); err != nil {
		return 0, "", false
	}
	for _, f := range found {
		if f.Body == v.Issue.Body && f.Number > 0 {
			return f.Number, f.HTMLURL, true
		}
	}
	return 0, "", false
}

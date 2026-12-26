package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/treepath"
)

// aqmas's own data tree (docs/TREE.md, decision 261215-150000-02): agents ask to read a
// branch (fleet, hosts, catalogue, approvals, audit) or propose a batch of narrowing writes to
// settings; the owner decides each on a card with a passkey. Reads stop at the organisation
// boundary and never include a secret (treeread.go); writes are an allowlist of narrowing
// changes applied through the canonical actions that already make them (treewrite.go).
//
// Nothing here creates, extends or consults a host grant or a standing approval of another
// kind. A read grant is its own row; its "don't ask again" rule (reads only, at most a day,
// chosen by the owner on the card) is on the same row and approves only later reads.

const noteTree = "tree" // owner_notes kind

// treeCallsPerMinute is how many reads, read requests and write proposals one host may make
// in a minute. Each is audited and may scan the audit log, inside the store's one writer.
const treeCallsPerMinute = 60

// treeState is what the tree keeps in memory.
type treeState struct {
	mu sync.Mutex
	// armed are the "don't ask again" rules (by request ID) the owner's tap armed in this
	// process. As every other kind of rule (docs/BUCKETS.md §5), a rule approves nothing
	// after a restart or Close all until the owner taps again: until then the next matching
	// request is an ordinary card.
	armed map[string]bool
	calls map[int64]*treeWindow // tree calls per host in the current minute
}

type treeWindow struct {
	start time.Time
	n     int
}

func (st *treeState) arm(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.armed == nil {
		st.armed = map[string]bool{}
	}
	st.armed[id] = true
}

func (st *treeState) isArmed(id string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.armed[id]
}

// disarmAll pauses every rule (Close all).
func (st *treeState) disarmAll() {
	st.mu.Lock()
	defer st.mu.Unlock()
	clear(st.armed)
}

// allow counts one tree call of a host and reports whether it is within the rate.
func (st *treeState) allow(host int64, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.calls == nil {
		st.calls = map[int64]*treeWindow{}
	}
	w := st.calls[host]
	if w == nil || now.Sub(w.start) >= time.Minute || now.Before(w.start) {
		if len(st.calls) > 4096 {
			for k, x := range st.calls {
				if now.Sub(x.start) >= time.Minute {
					delete(st.calls, k)
				}
			}
		}
		w = &treeWindow{start: now}
		st.calls[host] = w
	}
	if w.n >= treeCallsPerMinute {
		return false
	}
	w.n++
	return true
}

func (s *Server) treeRateLimited(w http.ResponseWriter, r *http.Request, h *store.Host) bool {
	if s.tree.allow(h.ID, s.now()) {
		return false
	}
	s.writeErr(w, r, &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, fmt.Sprintf("at most %d tree reads, read requests and proposals a minute from one host: wait a minute", treeCallsPerMinute)})
	return true
}

func (s *Server) treeOn() bool { return s.store.Q().Scoped() && !s.maintenance }

func (s *Server) treeAgentRoutes(m *http.ServeMux) {
	m.Handle("GET /v2/tree", s.requireAdmitted(s.treeGet))
	m.Handle("POST /v2/tree/requests", s.requireAdmitted(s.treeReadRequest))
	m.Handle("POST /v2/tree/writes", s.requireAdmitted(s.treeWriteRequest))
	m.Handle("GET /v2/tree/requests", s.requireAdmitted(s.treeList))
	m.Handle("GET /v2/tree/requests/{id}", s.requireAdmitted(s.treeStatus))
	m.Handle("POST /v2/tree/requests/{id}/cancel", s.requireAdmitted(s.treeCancel))
	m.Handle("POST /v2/tree/requests/{id}/end", s.requireAdmitted(s.treeEnd))
}

func (s *Server) treeOwnerRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/tree", s.requireSession(s.treeView))
	m.Handle("POST /api/ui/tree/challenge", s.requireSession(s.treeChallenge))
	m.Handle("POST /api/ui/tree/decide", s.requireSession(s.treeDecide))
	m.Handle("POST /api/ui/tree/revoke", s.requireSession(s.treeRevoke))
}

// treeReason checks an agent's reason: required, one paragraph of text.
func treeReason(s string) error {
	if len(s) > MaxReasonLen || strings.TrimSpace(s) == "" || !utf8.ValidString(s) || hasControl(s, false) {
		return errBad("reason must be 1 to 500 bytes of text on one line" + textNote(s, false))
	}
	return nil
}

// treeRuleMax is the longest "don't ask again" the owner may give a host's reads.
func (s *Server) treeRuleMax(class string) int {
	return min(api.TreeMaxRuleSeconds, s.ruleMaxSeconds(), s.cfg.TTL.ForHost(class).MaxStandingHours*3600)
}

// treeReadMax is the longest read grant a host may ask for.
func (s *Server) treeReadMax(class string) int {
	return min(api.TreeMaxReadSeconds, max(s.cfg.TTL.ForHost(class).MaxSeconds, s.cfg.TTL.MinSeconds))
}

func (s *Server) treeOut(t store.TreeReq, now time.Time) api.TreeRequest {
	out := t.R
	out.Ref = ref(out.ID)
	if out.Status == api.StatusPending && now.UnixMilli() >= out.Expires {
		out.Status = api.StatusExpired
	}
	out.ApproveURL = s.approveURL(out.ID)
	out.RulePaused = out.Kind == api.TreeRead && out.Status == api.StatusApproved && out.StandingUntil > now.UnixMilli() && !s.tree.isArmed(out.ID)
	return out
}

// ---- reads ----

// treeGet is GET /v2/tree?path=P[&before=ID&limit=N]: the subtree at P, if a live read grant
// of this host, for calls from this address, covers P. Each read is audited.
func (s *Server) treeGet(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	p, err := treepath.Parse(r.URL.Query().Get("path"))
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	if s.treeRateLimited(w, r, h) {
		return
	}
	var ao treeAuditOpts
	if v := r.URL.Query().Get("before"); v != "" {
		if ao.before, err = strconv.ParseInt(v, 10, 64); err != nil || ao.before <= 0 {
			s.writeErr(w, r, errBad("before is an audit entry id"))
			return
		}
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		if ao.limit, err = strconv.Atoi(v); err != nil || ao.limit <= 0 || ao.limit > api.TreeAuditMax {
			s.writeErr(w, r, errBad(fmt.Sprintf("limit is 1 to %d", api.TreeAuditMax)))
			return
		}
	}
	ctx := r.Context()
	var out api.TreeGet
	err = s.store.Tx(ctx, func(q *store.Q) error {
		now := s.now()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		grants, err := q.TreeGrants(ctx, h.ID, peerIP(r), now)
		if err != nil {
			return err
		}
		grant := ""
		for _, g := range grants {
			if gp, err := treepath.Parse(g.R.Path); err == nil && gp.Covers(p) {
				grant = g.R.ID
				break
			}
		}
		if grant == "" {
			// Answered before anything is looked up: the same whether or not P exists.
			return &apiErr{http.StatusForbidden, "no_grant", "no live read grant of this host covers " + p.String() + ": ask with aqmas tree request " + p.String() + " --why \"...\""}
		}
		sc, err := s.treeScopeOf(ctx, q, h)
		if err != nil {
			return err
		}
		n, err := s.treeNodeAt(ctx, q, sc, p, ao)
		if err != nil {
			return err
		}
		if n == nil {
			return errNotFound()
		}
		if c := treeCount(n); c > api.TreeMaxNodes {
			return errConflict(fmt.Sprintf("%s has %d nodes, more than one read returns: read a narrower path", p, c))
		}
		out = api.TreeGet{Path: p.String(), Grant: grant, Node: n}
		return q.Audit(ctx, now, "host:"+h.Name, "tree_read", "tree:"+grant, "path="+p.String()+" from="+peerIP(r))
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// treeReadRequest is POST /v2/tree/requests: ask to read one branch. A live "don't ask
// again" rule of this host, from this address, on a branch that covers it and for at least
// this long, approves it at once (one live grant per rule and path, a bounded number per
// rule); otherwise the owner gets a card.
func (s *Server) treeReadRequest(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	var in api.TreeReadIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	p, err := treepath.Parse(in.Path)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	if err := treeReason(in.Reason); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if s.treeRateLimited(w, r, h) {
		return
	}
	ttl := in.TTLSeconds
	if ttl == 0 {
		ttl = api.TreeDefaultSeconds
	}
	if hi := s.treeReadMax(h.Class); ttl < s.cfg.TTL.MinSeconds || ttl > hi {
		s.writeErr(w, r, errBad(fmt.Sprintf("ttl_seconds is %d to %d", s.cfg.TTL.MinSeconds, hi)))
		return
	}
	peer := peerIP(r)
	if peer == "" {
		s.writeErr(w, r, errBad("missing source address"))
		return
	}
	ctx := r.Context()
	var out store.TreeReq
	err = s.store.Tx(ctx, func(q *store.Q) error {
		now := s.now()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if err := q.EnsureTree(ctx); err != nil {
			return err
		}
		if err := q.SweepTree(ctx, now); err != nil {
			return err
		}
		sc, err := s.treeScopeOf(ctx, q, h)
		if err != nil {
			return err
		}
		if n, err := s.treeNodeAt(ctx, q, sc, p, treeAuditOpts{limit: 1}); err != nil {
			return err
		} else if n == nil {
			return errNotFound()
		}
		out = store.TreeReq{HostID: h.ID, R: api.TreeRequest{ID: ids.New(), Kind: api.TreeRead, Status: api.StatusPending, Host: h.Name, Enrollment: h.EnrollmentID, Address: peer,
			Reason: in.Reason, Created: now.UnixMilli(), Expires: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Path: p.String(), TTLSeconds: ttl}}
		rules, err := q.TreeRules(ctx, h.ID, peer, now)
		if err != nil {
			return err
		}
		var full error // a rule that would approve it holds as many live grants as one may
		for _, rule := range rules {
			rp, err := treepath.Parse(rule.R.Path)
			if err != nil || !rp.Covers(p) || ttl > rule.R.GrantSeconds || !s.tree.isArmed(rule.R.ID) {
				continue // a rule not armed in this process (a restart, Close all) asks the owner
			}
			// A rule holds one live grant per path: a repeat of the request renews the grant
			// the rule approved for this path (or is answered with it, when it already lasts
			// at least as long) instead of adding a row. And it holds at most
			// api.TreeMaxRuleGrants at once, so the host cannot fill the owner's list.
			issued, err := q.TreeRuleGrants(ctx, h.ID, rule.R.ID, now)
			if err != nil {
				return err
			}
			if i := slices.IndexFunc(issued, func(g store.TreeReq) bool { return g.R.Path == p.String() }); i >= 0 {
				if out = issued[i]; out.R.Until >= now.UnixMilli()+int64(ttl)*1000 {
					return nil
				}
				if err := q.RenewTreeGrant(ctx, out.R.ID, ttl, now); err != nil {
					return err
				}
				if out, err = q.TreeRequestByID(ctx, out.R.ID); err != nil {
					return err
				}
				return q.Audit(ctx, now, "system", "tree_auto_approve", "tree:"+out.R.ID, fmt.Sprintf("path=%s host=%s rule=%s ttl=%d from=%s renewed=1", out.R.Path, h.Name, rule.R.ID, ttl, peer))
			}
			if len(issued) >= api.TreeMaxRuleGrants {
				full = &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, fmt.Sprintf("the \"don't ask again\" rule %s holds %d live read grants, the most one rule holds: read under one of them (aqmas tree show lists them), end one with aqmas tree end ID, or wait for one to lapse", rule.R.ID, len(issued))}
				continue // another rule of the host may still approve it
			}
			x := &out.R
			x.Status, x.Decided, x.GrantSeconds, x.Until, x.Rule = api.StatusApproved, now.UnixMilli(), ttl, now.UnixMilli()+int64(ttl)*1000, rule.R.ID
			if err := q.NewTreeRequest(ctx, out); err != nil {
				return err
			}
			return q.Audit(ctx, now, "system", "tree_auto_approve", "tree:"+x.ID, fmt.Sprintf("path=%s host=%s rule=%s ttl=%d from=%s", x.Path, h.Name, rule.R.ID, ttl, peer))
		}
		if full != nil {
			return full
		}
		n, err := s.allPending(ctx, q, h.ID, now)
		if err != nil {
			return err
		}
		m, err := q.TreePendingOf(ctx, h.ID, now)
		if err != nil {
			return err
		}
		if n+m >= MaxPendingPerHost {
			return &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "too many pending requests from this host"}
		}
		if err := q.NewTreeRequest(ctx, out); err != nil {
			return err
		}
		return q.Audit(ctx, now, "host:"+h.Name, "tree_read_request", "tree:"+out.R.ID, fmt.Sprintf("path=%s ttl=%d from=%s reason=%s", p, ttl, peer, wlText(in.Reason)))
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	s.bcast.notify()
	if out.R.Status == api.StatusPending {
		s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s wants to read %s [ref %s]", h.Name, out.R.Path, ref(out.R.ID)),
			URL: s.approveURL(out.R.ID), ID: out.R.ID, Host: h.Name, Kind: pkTreeRead})
	}
	writeJSON(w, http.StatusCreated, s.treeOut(out, s.now()))
}

// ---- writes ----

// treeWriteRequest is POST /v2/tree/writes: propose a batch of narrowing writes. Every path
// is checked against the allowlist, the direction and the value it replaces before the owner
// is asked; there is never a "don't ask again" for writes.
func (s *Server) treeWriteRequest(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	var in api.TreeWriteIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if err := treeReason(in.Reason); err != nil {
		s.writeErr(w, r, err)
		return
	}
	peer := peerIP(r)
	if peer == "" {
		s.writeErr(w, r, errBad("missing source address"))
		return
	}
	// A proposal is checked against the current values, so it counts in the host's tree rate
	// like a read.
	if s.treeRateLimited(w, r, h) {
		return
	}
	ctx := r.Context()
	var out store.TreeReq
	var refused *apiErr // the proposal's own checks said no: audited below
	err := s.store.Tx(ctx, func(q *store.Q) error {
		refused = nil
		now := s.now()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if err := q.EnsureTree(ctx); err != nil {
			return err
		}
		if err := q.SweepTree(ctx, now); err != nil {
			return err
		}
		sc, err := s.treeScopeOf(ctx, q, h)
		if err != nil {
			return err
		}
		// A refusal names a setting's current value only where a live read grant of this
		// host, from this address, covers its path.
		grants, err := q.TreeGrants(ctx, h.ID, peer, now)
		if err != nil {
			return err
		}
		sees := func(p treepath.Path) bool {
			return slices.ContainsFunc(grants, func(g store.TreeReq) bool {
				gp, err := treepath.Parse(g.R.Path)
				return err == nil && gp.Covers(p)
			})
		}
		changes, err := s.treeProposal(ctx, q, sc, in.Writes, sees)
		if err != nil {
			errors.As(err, &refused)
			return err
		}
		n, err := s.allPending(ctx, q, h.ID, now)
		if err != nil {
			return err
		}
		m, err := q.TreePendingOf(ctx, h.ID, now)
		if err != nil {
			return err
		}
		if n+m >= MaxPendingPerHost {
			return &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "too many pending requests from this host"}
		}
		out = store.TreeReq{HostID: h.ID, R: api.TreeRequest{ID: ids.New(), Kind: api.TreeWrite, Status: api.StatusPending, Host: h.Name, Enrollment: h.EnrollmentID, Address: peer,
			Reason: in.Reason, Created: now.UnixMilli(), Expires: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Writes: changes}}
		if err := q.NewTreeRequest(ctx, out); err != nil {
			return err
		}
		return q.Audit(ctx, now, "host:"+h.Name, "tree_write_request", "tree:"+out.R.ID, fmt.Sprintf("%s from=%s reason=%s", treeChangesText(changes), peer, wlText(in.Reason)))
	})
	if err != nil {
		if refused != nil {
			s.treeAuditRefusal(ctx, h, peer, in.Writes, refused)
		}
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	s.bcast.notify()
	what := out.R.Writes[0].Path
	if len(out.R.Writes) > 1 {
		what += fmt.Sprintf(" (+%d)", len(out.R.Writes)-1)
	}
	s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s wants to CHANGE %s [ref %s]", h.Name, what, ref(out.R.ID)),
		URL: s.approveURL(out.R.ID), ID: out.R.ID, Host: h.Name, Kind: pkTreeWrite})
	writeJSON(w, http.StatusCreated, s.treeOut(out, s.now()))
}

// treeAuditRefusal records a write proposal that was refused before a card. Whether a
// proposal is refused depends on the current values (it does not narrow them, the value given
// as old is not the current one, the setting is already as asked), so refusals alone tell a
// host something about settings it holds no read grant for: each is on record, and the
// tree's rate bounds how many there are. The proposal's own
// transaction is rolled back, so the entry is written in one of its own. It names the paths
// (those that are paths) and the answer, never text the host wrote.
func (s *Server) treeAuditRefusal(ctx context.Context, h *store.Host, peer string, in []api.TreeWriteItem, refused *apiErr) {
	paths := []string{}
	for _, item := range in[:min(len(in), api.TreeMaxWrites)] {
		if p, err := treepath.Parse(item.Path); err == nil {
			paths = append(paths, p.String())
		}
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		return q.Audit(ctx, s.now(), "host:"+h.Name, "tree_write_refused", "host:"+h.Name,
			fmt.Sprintf("status=%d code=%s writes=%d paths=%s from=%s", refused.status, refused.code, len(in), strings.Join(paths, ","), peer))
	})
	if err != nil {
		s.log.Warn("tree: recording a refused proposal failed", "error", err)
	}
}

// ---- a host's own requests ----

func (s *Server) treeOwn(ctx context.Context, q *store.Q, h *store.Host, id string) (store.TreeReq, error) {
	t, err := q.TreeRequestByID(ctx, id)
	if err != nil || t.HostID != h.ID {
		return store.TreeReq{}, errNotFound() // another host's request is indistinguishable from a missing one
	}
	return t, nil
}

// treeStatus is GET /v2/tree/requests/{id}[?wait=].
func (s *Server) treeStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	var out api.TreeRequest
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		t, err := s.treeOwn(ctx, q, h, r.PathValue("id"))
		if err != nil {
			return false, err
		}
		out = s.treeOut(t, s.now())
		out.OwnerNote = ownerNoteFor(ctx, q, noteTree, out.ID, out.Status)
		return out.Status != api.StatusPending, nil
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// treeList is GET /v2/tree/requests: this host's pending requests and live read grants.
func (s *Server) treeList(w http.ResponseWriter, r *http.Request, h *store.Host) {
	out := api.TreeRequests{Requests: []api.TreeRequest{}}
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	now := s.now()
	ts, err := s.store.Q().TreeOfHost(r.Context(), h.ID, now)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	for _, t := range ts {
		out.Requests = append(out.Requests, s.treeOut(t, now))
	}
	writeJSON(w, http.StatusOK, out)
}

// treeCancel is POST /v2/tree/requests/{id}/cancel: withdraw a pending request.
func (s *Server) treeCancel(w http.ResponseWriter, r *http.Request, h *store.Host) {
	s.treeOwnChange(w, r, h, func(ctx context.Context, q *store.Q, t store.TreeReq, now time.Time) error {
		if err := q.CancelTreeRequest(ctx, t.R.ID, h.ID, now); err != nil {
			return errConflict("the request is no longer pending")
		}
		return q.Audit(ctx, now, "host:"+h.Name, "tree_cancel", "tree:"+t.R.ID, "")
	})
}

// treeEnd is POST /v2/tree/requests/{id}/end: end this host's own read grant and its rule now,
// and with a rule the grants it approved. It only takes access away, so it needs no tap.
func (s *Server) treeEnd(w http.ResponseWriter, r *http.Request, h *store.Host) {
	s.treeOwnChange(w, r, h, func(ctx context.Context, q *store.Q, t store.TreeReq, now time.Time) error {
		issued, err := q.EndTreeGrant(ctx, t.R.ID, h.ID, "ended by the host", now)
		if err != nil {
			return errConflict("nothing live to end (not approved, or already ended)")
		}
		return q.Audit(ctx, now, "host:"+h.Name, "tree_end", "tree:"+t.R.ID, fmt.Sprintf("path=%s rule_grants_ended=%d", t.R.Path, issued))
	})
}

func (s *Server) treeOwnChange(w http.ResponseWriter, r *http.Request, h *store.Host, f func(context.Context, *store.Q, store.TreeReq, time.Time) error) {
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	var out api.TreeRequest
	err := s.store.Tx(ctx, func(q *store.Q) error {
		now := s.now()
		t, err := s.treeOwn(ctx, q, h, r.PathValue("id"))
		if err != nil {
			return err
		}
		if err := f(ctx, q, t, now); err != nil {
			return err
		}
		if t, err = q.TreeRequestByID(ctx, t.R.ID); err != nil {
			return err
		}
		out = s.treeOut(t, now)
		return nil
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	s.bcast.notify()
	writeJSON(w, http.StatusOK, out)
}

// ---- owner side ----

// treeOwner checks that the session is the owner's. The tree's page lists every host's
// requests and read grants across organisations, prepares their decisions and ends any grant,
// so a person who approves for one organisation gets none of it. (A decision itself was the
// owner's already: treeDecide.)
func (s *Server) treeOwner(ctx context.Context, sess string) error {
	_, err := s.wlSessionDecider(ctx, s.store.Q(), sess, "")
	return err
}

// treeView is GET /api/ui/tree. A session that is not the owner's gets the empty view, as on
// a broker without the tree.
func (s *Server) treeView(w http.ResponseWriter, r *http.Request, sess string) {
	out := api.TreeView{Pending: []api.TreeRequest{}, Live: []api.TreeRequest{}, MaxRuleSeconds: s.treeRuleMax(api.ClassAgent)}
	ctx := r.Context()
	if !s.treeOn() || s.treeOwner(ctx, sess) != nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	q := s.store.Q()
	now := s.now()
	pending, err := q.TreePending(ctx, now)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	live, err := q.TreeLive(ctx, now)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	for _, t := range pending {
		out.Pending = append(out.Pending, s.treeOut(t, now))
	}
	for _, t := range live {
		out.Live = append(out.Live, s.treeOut(t, now))
	}
	writeJSON(w, http.StatusOK, out)
}

// treeDecision re-derives, from the store, the record a decision signs, and checks that it can
// still be applied: pending and unexpired, the host's enrolment live, the owner's choice of
// lengths within what was asked and the ceilings, and for a write that every value and
// revision is still the one proposed (a treeStale error otherwise).
func (s *Server) treeDecision(ctx context.Context, q *store.Q, action, id string, ttl, standing int) (string, store.TreeReq, error) {
	now := s.now()
	t, err := q.TreeRequestByID(ctx, id)
	if err != nil {
		return "", t, errNotFound()
	}
	read := canon.IsTreeRead(action)
	if t.R.Kind != map[bool]string{true: api.TreeRead, false: api.TreeWrite}[read] {
		return "", t, errBad("that action is for the other kind of request")
	}
	if t.R.Status != api.StatusPending || now.UnixMilli() >= t.R.Expires {
		return "", t, errConflict("this is no longer waiting for a decision (decided, withdrawn or lapsed): reload")
	}
	h, err := q.GetHost(ctx, t.HostID)
	if err != nil {
		return "", t, err
	}
	approve := action == canon.TreeReadApprove || action == canon.TreeWriteApprove
	if approve && (h.RevokedAt != nil || !now.Before(h.NotAfter) || h.EnrollmentID != t.R.Enrollment) {
		return "", t, errConflict("the host's enrolment ended: deny this request")
	}
	if read {
		if !approve {
			ttl, standing = t.R.TTLSeconds, 0
		}
		if ttl <= 0 || ttl > t.R.TTLSeconds {
			return "", t, errBad(fmt.Sprintf("the grant lasts 1 to %d seconds (what the host asked for)", t.R.TTLSeconds))
		}
		if standing < 0 || standing > s.treeRuleMax(h.Class) || !s.standingWithinCeiling(standing) {
			return "", t, errBad(fmt.Sprintf("\"don't ask again\" lasts at most %d seconds", s.treeRuleMax(h.Class)))
		}
		if standing > 0 && standing < ttl {
			return "", t, errBad("\"don't ask again\" lasts at least as long as the grant")
		}
		params, err := canon.TreeParams(api.TreeReadRecord{Address: t.R.Address, Enrollment: t.R.Enrollment, Host: t.R.Host, Path: t.R.Path, Request: t.R.ID, StandingSeconds: standing, TTLSeconds: ttl})
		return params, t, err
	}
	if ttl != 0 || standing != 0 {
		return "", t, errBad("a write batch takes no duration and no \"don't ask again\"")
	}
	if approve {
		sc, err := s.treeScopeOf(ctx, q, h)
		if err != nil {
			return "", t, err
		}
		if err := s.treeCAS(ctx, q, sc, t.R.Writes); err != nil {
			return "", t, err
		}
	}
	params, err := canon.TreeParams(api.TreeWriteRecord{Address: t.R.Address, Enrollment: t.R.Enrollment, Host: t.R.Host, Request: t.R.ID, Writes: t.R.Writes})
	return params, t, err
}

// treeMarkStale records that a batch can no longer apply, so the agent hears why.
func (s *Server) treeMarkStale(ctx context.Context, id string, stale *treeStale) {
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.DecideTreeWrite(ctx, id, api.StatusStale, stale.msg, 0, s.now()); err != nil {
			return nil // already decided
		}
		return q.Audit(ctx, s.now(), "system", "tree_write_stale", "tree:"+id, stale.msg)
	})
	if err != nil {
		s.log.Warn("tree: recording a stale batch failed", "error", err)
	}
	s.bcast.notify()
}

// treeChallenge is POST /api/ui/tree/challenge {action, id, ttl_seconds?, standing_seconds?}.
func (s *Server) treeChallenge(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.TreeChallengeIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	switch in.Action {
	case canon.TreeReadApprove, canon.TreeReadDeny, canon.TreeWriteApprove, canon.TreeWriteDeny:
	default:
		s.writeErr(w, r, errBad("unknown tree action"))
		return
	}
	ctx := r.Context()
	if err := s.treeOwner(ctx, sess); err != nil {
		s.writeErr(w, r, err)
		return
	}
	params, _, err := s.treeDecision(ctx, s.store.Q(), in.Action, in.ID, in.TTLSeconds, in.StandingSeconds)
	var stale *treeStale
	if errors.As(err, &stale) {
		s.treeMarkStale(ctx, in.ID, stale)
		s.writeErr(w, r, errConflict(stale.msg+": nothing was changed; the agent has to read again and propose again"))
		return
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	now := s.now()
	text, err := canon.Build(canon.Action{Object: canon.ObjectTree, Action: in.Action, ID: in.ID, Params: params}, canon.NewNonce(), now)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	o, err := s.loadOwner(ctx)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	opts, err := s.requestOptions(o, canon.Challenge(text))
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	c := &store.Challenge{ID: ids.New(), Purpose: "action", ObjectType: canon.ObjectTree, ObjectID: in.ID, Canonical: text,
		SessionHash: sess, CreatedAt: now, ExpiresAt: now.Add(ChallengeTTL)}
	if err := s.store.Q().InsertChallenge(ctx, c); err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ChallengeResponse{ChallengeID: c.ID, Canonical: text, PublicKey: opts})
}

// treeDecide is POST /api/ui/tree/decide {challenge_id, assertion, note?}.
func (s *Server) treeDecide(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if _, err := cleanOwnerNote(in.Note); err != nil { // before the tap is spent
		s.writeErr(w, r, err)
		return
	}
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	if in.Open != nil {
		s.writeErr(w, r, errBad("a tree decision opens no bucket"))
		return
	}
	ctx := r.Context()
	sg, pk, settle, err := s.verifyAction(ctx, sess, canon.ObjectTree, "", in.ChallengeID, in.Assertion, nil)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	settle(false)
	action, id := sg.Action.Action, sg.ID
	approve := action == canon.TreeReadApprove || action == canon.TreeWriteApprove
	ttl, standing := 0, 0
	if canon.IsTreeRead(action) {
		var rec api.TreeReadRecord
		if err := json.Unmarshal([]byte(sg.Params), &rec); err != nil {
			s.writeErr(w, r, errBad("invalid tree decision"))
			return
		}
		ttl, standing = rec.TTLSeconds, rec.StandingSeconds
	}
	var out store.TreeReq
	var summary string
	var after []func() // what an applied batch does once it has committed
	err = s.store.Tx(ctx, func(q *store.Q) error {
		after = nil
		now := s.now()
		if s.seal != nil {
			if err := s.sealOwner(ctx, q, sess, pk); err != nil {
				return err
			}
		} else if _, err := q.GlobalOwner(ctx, sess, pk, now); err != nil {
			return errForbidden("owner session and credential required")
		}
		params, t, err := s.treeDecision(ctx, q, action, id, ttl, standing)
		if err != nil {
			return err
		}
		if params != sg.Params {
			return errConflict("what you signed is no longer what waits for a decision: reload and review again")
		}
		if err := s.noteTx(ctx, q, noteTree, id, in.Note, !approve); err != nil {
			return err
		}
		detail := fmt.Sprintf("signer=%d nonce=%s params=%s", pk, sg.Nonce, sg.Params)
		verb := map[bool]string{true: "approve", false: "deny"}[approve]
		if t.R.Kind == api.TreeRead {
			standingUntil := int64(0)
			if approve && standing > 0 {
				standingUntil = now.UnixMilli() + int64(standing)*1000
			}
			if err := q.DecideTreeRead(ctx, id, approve, ttl, standingUntil, pk, now); err != nil {
				return conflictOr(err, "decision no longer available")
			}
			summary = fmt.Sprintf("%s reading %s by %s", verb, t.R.Path, t.R.Host)
			if approve {
				summary += " for " + (time.Duration(ttl) * time.Second).String()
				if standing > 0 {
					summary += fmt.Sprintf(", don't ask again for %s", time.Duration(standing)*time.Second)
				}
			}
			if err := q.Audit(ctx, now, "owner", "tree_read_"+verb, "tree:"+id, detail); err != nil {
				return err
			}
		} else {
			status := api.StatusDenied
			if approve {
				var err error
				if after, err = s.treeApply(ctx, q, sess, pk, sg, t); err != nil {
					return err
				}
				status = api.StatusApplied
			}
			if err := q.DecideTreeWrite(ctx, id, status, "", pk, now); err != nil {
				return conflictOr(err, "decision no longer available")
			}
			summary = fmt.Sprintf("%s changes by %s: %s", verb, t.R.Host, treeChangesText(t.R.Writes))
			if err := q.Audit(ctx, now, "owner", "tree_write_"+verb, "tree:"+id, detail); err != nil {
				return err
			}
		}
		out, err = q.TreeRequestByID(ctx, id)
		return err
	})
	var stale *treeStale
	if errors.As(err, &stale) {
		s.treeMarkStale(ctx, id, stale)
		s.writeErr(w, r, errConflict(stale.msg+": nothing was changed"))
		return
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if out.R.Status == api.StatusApplied {
		for _, f := range after {
			f() // Close all, and deleting revoked Cloudflare tokens upstream: only once committed
		}
		s.reconcileHolds(ctx) // a policy replacement, a revocation or a lower limit ends rules and releases: their holds go
	}
	if out.R.Kind == api.TreeRead && out.R.Status == api.StatusApproved && out.R.StandingUntil > 0 {
		s.tree.arm(out.R.ID) // the owner's tap arms the rule in this process
	}
	s.bcast.notify()
	s.notify.Send("aqmas: "+summary, "aqmas: "+summary+" [ref "+ref(id)+"]", s.cfg.PublicBaseURL)
	writeJSON(w, http.StatusOK, s.treeOut(out, s.now()))
}

// treeRevoke is POST /api/ui/tree/revoke {id}: end a read grant and its rule, and with a rule
// every live grant it approved; for a grant a rule approved, that rule as well. It only takes
// access away, so the owner's session is enough.
func (s *Server) treeRevoke(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.TreeRevokeIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.treeOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	if err := s.treeOwner(ctx, sess); err != nil {
		s.writeErr(w, r, err)
		return
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		now := s.now()
		issued, err := q.EndTreeGrant(ctx, in.ID, 0, "revoked by the owner", now)
		if err != nil {
			return conflictOr(err, "nothing live to revoke (already ended, or unknown): reload")
		}
		detail := fmt.Sprintf("by=owner session rule_grants_ended=%d", issued)
		// The owner ended a grant that a rule approved: the rule ends too, and the other
		// grants it approved, or the host's next request would bring the grant back without a
		// card. The grant the rule came with is the owner's own approval and stays.
		if t, err := q.TreeRequestByID(ctx, in.ID); err != nil {
			return err
		} else if t.R.Rule != "" {
			n, err := q.EndTreeRule(ctx, t.R.Rule, "revoked by the owner", now)
			if err != nil {
				return err
			}
			detail = fmt.Sprintf("by=owner session rule_ended=%s rule_grants_ended=%d", t.R.Rule, n)
		}
		return q.Audit(ctx, now, "owner", "tree_revoke", "tree:"+in.ID, detail)
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.bcast.notify()
	s.treeView(w, r, sess)
}

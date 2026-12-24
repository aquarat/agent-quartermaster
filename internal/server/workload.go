package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/workload"
)

// Workload grants (docs/WORKLOADS.md, decision 261213-235700-01). A launcher principal on an
// enrolled host binds each fresh workload (one job's run) to a proof key it keeps outside the
// job and asks for grants for it; the owner approves each grant with a passkey; a resource
// principal checks every use online with a single-use proof signed by the workload's key.
// Principals authenticate with the host's client certificate *and* their own key, and nothing
// here consults or creates a host grant, a standing approval or a "don't ask again" rule.

const (
	wlPrincipalTTL        = time.Hour   // how long a principal proposal waits for the owner
	wlGrantTTL            = ProposalTTL // how long a grant request waits for the owner
	WorkloadMaxTTLSeconds = 24 * 3600   // the longest grant a ceiling may allow (8 h until 0.24.0)
	WorkloadMinTTLSeconds = 60
	WorkloadMaxUses       = 100000 // the most uses a ceiling may allow per grant
	// WorkloadMaxAutoSeconds is the longest an automatic approval stays on after the owner's tap
	// by default: the owner's "don't ask again for up to 24 hours" (decision 261215-160000-01).
	// [ttl] auto_approval_hours changes it, as for every policy automatic approval (decision
	// 261217-120000-01).
	WorkloadMaxAutoSeconds = 24 * 3600
	// WorkloadMaxAutoPerHour bounds the hourly cap the owner may sign for automatic grants.
	WorkloadMaxAutoPerHour     = 600
	wlPendingPrincipalsPerHost = 5
	wlPendingGrantsPerLauncher = 10
	wlActivePerLauncher        = 1000
	wlMaxList                  = 32
	wlMaxLabel                 = 128
	noteWorkload               = "workload"
)

// wlDenyAuditPerMinute is how many check refusals of one resource principal are audited a
// minute. Refusals cost nothing to provoke: any job that reaches the resource can send it
// garbage, or a captured proof again, as fast as it likes, and the resource asks aqmasd about
// each. Past the limit a refusal is still answered but only counted, and the next audited
// one says how many were not (suppressed=N). Uses (workload_use) are always audited; their
// number is bounded by the grants' budgets.
const wlDenyAuditPerMinute = 60

type wlState struct {
	mu     sync.Mutex
	denied map[string]*wlDenyWindow // by resource principal ID (owner-approved: few)
}

type wlDenyWindow struct {
	start      time.Time
	audited    int
	suppressed int
}

// denyAudit reports whether a refusal for this resource principal is audited now and, if so,
// how many refusals were not audited before it.
func (st *wlState) denyAudit(resource string, now time.Time) (bool, int) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.denied == nil {
		st.denied = map[string]*wlDenyWindow{}
	}
	w := st.denied[resource]
	if w == nil {
		w = &wlDenyWindow{start: now}
		st.denied[resource] = w
	}
	if d := now.Sub(w.start); d >= time.Minute || d < 0 {
		w.start, w.audited = now, 0
	}
	if w.audited >= wlDenyAuditPerMinute {
		w.suppressed++
		return false, 0
	}
	w.audited++
	n := w.suppressed
	w.suppressed = 0
	return true, n
}

// wlToken is an audience, resource, operation or project: what a resource service names
// things by. Compared exactly.
var wlToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)

func (s *Server) workloadAgentRoutes(m *http.ServeMux) {
	m.Handle("POST /v2/workload/principals", s.requireHost(s.wlPropose))
	m.Handle("GET /v2/workload/principals/{id}", s.requireHost(s.wlPrincipalStatus))
	m.Handle("POST /v2/workloads", s.wlCall(api.WorkloadLauncher, s.wlCreate))
	m.Handle("GET /v2/workloads", s.requireHost(s.wlList))
	m.Handle("POST /v2/workloads/{id}/grants", s.wlCall(api.WorkloadLauncher, s.wlGrantRequest))
	m.Handle("POST /v2/workloads/{id}/end", s.wlCall(api.WorkloadLauncher, s.wlEnd))
	m.Handle("GET /v2/workload-grants/{id}", s.requireHost(s.wlGrantStatus))
	m.Handle("POST /v2/workload/check", s.wlCall(api.WorkloadResource, s.wlCheck))
}

func (s *Server) workloadRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/workloads", s.requireSession(s.wlView))
	m.Handle("POST /api/ui/workloads/challenge", s.requireSession(s.wlChallenge))
	m.Handle("POST /api/ui/workloads/decide", s.requireSession(s.wlDecide))
	m.Handle("POST /api/ui/workloads/revoke", s.requireSession(s.wlRevoke))
}

func (s *Server) workloadsOn() bool { return s.store.Q().Scoped() && !s.maintenance }

// wlBody reads the whole body (it is signed) and puts it back.
func wlBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return nil, errBad("body too large or unreadable")
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, nil
}

// strictBody decodes exactly one JSON value with no unknown fields.
func strictBody(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil || d.More() {
		return errBad("invalid JSON body")
	}
	return nil
}

var errWLAuth = errUnauth("workload principal authentication failed")

// wlAuth authenticates a principal's call: the host's certificate (requireHost), the
// principal active, of this role and bound to this very enrolment, its signature over the
// call, the time within a minute, and the nonce never seen (recorded in a transaction of its
// own, so a call that fails later cannot be replayed either).
func (s *Server) wlAuth(ctx context.Context, r *http.Request, h *store.Host, role string, body []byte, read bool) (store.WLPrincipal, workload.CallAuth, error) {
	var p store.WLPrincipal
	a, err := workload.ParseCallAuth(r.Header.Get(api.HeaderWorkloadAuth))
	if err != nil || a.ID == workload.NewID {
		return p, a, errWLAuth
	}
	now := s.now()
	if !workload.Fresh(a.TS, now) {
		return p, a, errUnauth("the call's time is more than a minute from the broker's clock")
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.EnsureWorkloads(ctx); err != nil {
			return err
		}
		if !read {
			if err := q.SweepWorkloads(ctx, now); err != nil {
				return err
			}
		}
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		x, err := q.WLPrincipalByID(ctx, a.ID)
		if errors.Is(err, store.ErrNotFound) {
			return errWLAuth
		}
		if err != nil {
			return err
		}
		if x.P.Status != api.WorkloadActive || x.P.Role != role || x.Host != h.ID {
			return errWLAuth
		}
		pub, err := workload.PublicKey(x.PublicKey)
		if err != nil || !workload.Verify(pub, workload.CallMessage(a.ID, r.Method, r.URL.RequestURI(), a.TS, a.Nonce, workload.BodySHA256(body)), a.Sig) {
			return errWLAuth
		}
		if err := q.UseNonce(ctx, "call:"+a.ID, a.Nonce, time.Unix(a.TS, 0).Add(workload.NonceRetention)); err != nil {
			if store.IsConflict(err) {
				return errUnauth("this call was made before (its nonce is spent)")
			}
			return err
		}
		p = x
		return nil
	})
	return p, a, err
}

// wlRefusal is a handler's refusal whose transaction still commits (its audit entry).
type wlRefusal struct{ err error }

func (e *wlRefusal) Error() string { return e.err.Error() }

type wlHandler func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host, p store.WLPrincipal, a workload.CallAuth, body []byte) (any, func(), error)

// wlCall serves a principal's write: authentication, then the handler in one immediate
// transaction, then what has to happen after the commit (notices).
func (s *Server) wlCall(role string, f wlHandler) http.Handler {
	return s.requireHost(func(w http.ResponseWriter, r *http.Request, h *store.Host) {
		if !s.workloadsOn() {
			s.writeErr(w, r, errNotFound())
			return
		}
		body, err := wlBody(w, r)
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		ctx := r.Context()
		p, a, err := s.wlAuth(ctx, r, h, role, body, false)
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		var out any
		var after func()
		var refused *wlRefusal
		err = s.store.Tx(ctx, func(q *store.Q) error {
			// The principal and its host again, in this transaction: a revocation that
			// committed after the authentication's own transaction stops this call too.
			if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
				return err
			}
			if x, err := q.WLPrincipalByID(ctx, p.P.ID); err != nil || x.P.Status != api.WorkloadActive || x.Host != h.ID {
				return errWLAuth
			}
			var err error
			out, after, err = f(ctx, q, r, h, p, a, body)
			if errors.As(err, &refused) {
				return nil // keep what the handler audited, then answer the refusal
			}
			return err
		})
		if err == nil && refused != nil {
			err = refused.err
		}
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		if after != nil {
			after()
		}
		writeJSON(w, http.StatusOK, out)
	})
}

// ---- validation ----

func wlReason(s string) error {
	if len(s) > MaxReasonLen || strings.TrimSpace(s) == "" || !utf8.ValidString(s) || hasControl(s, false) {
		return errBad("a reason is required: one line of 1 to 500 characters saying what it is for" + textNote(s, false))
	}
	return nil
}

// normCeiling checks a proposed ceiling and puts every list in its canonical order.
func normCeiling(c *api.WorkloadCeiling) error {
	for _, l := range []struct {
		name string
		list *[]string
		ok   func(string) bool
	}{
		{"audiences", &c.Audiences, wlToken.MatchString},
		{"operations", &c.Operations, wlToken.MatchString},
		{"organisations", &c.Organisations, config.ValidName},
		{"projects", &c.Projects, wlToken.MatchString},
		{"resources", &c.Resources, wlToken.MatchString},
	} {
		v := slices.Clone(*l.list)
		if len(v) == 0 || len(v) > wlMaxList {
			return errBad(fmt.Sprintf("a ceiling lists 1 to %d %s", wlMaxList, l.name))
		}
		for _, x := range v {
			if !l.ok(x) {
				return errBad(fmt.Sprintf("invalid name in the ceiling's %s: %q", l.name, x))
			}
		}
		slices.Sort(v)
		*l.list = slices.Compact(v)
	}
	if c.MaxTTLSeconds < WorkloadMinTTLSeconds || c.MaxTTLSeconds > WorkloadMaxTTLSeconds {
		return errBad(fmt.Sprintf("a ceiling's max_ttl_seconds is %d to %d", WorkloadMinTTLSeconds, WorkloadMaxTTLSeconds))
	}
	if c.MaxUses < 1 || c.MaxUses > WorkloadMaxUses {
		return errBad(fmt.Sprintf("a ceiling's max_uses is 1 to %d", WorkloadMaxUses))
	}
	return nil
}

// normAutomatic checks the subset of a launcher's ceiling the owner chose to make automatic:
// every list non-empty and inside the ceiling's (put in canonical order), the limits within the
// ceiling's, the hourly cap and the duration within the broker's.
func normAutomatic(a *api.WorkloadAutomatic, c *api.WorkloadCeiling, maxAuto int) error {
	if c == nil {
		return errBad("only a launcher can be made automatic")
	}
	for _, l := range []struct {
		name    string
		list    *[]string
		ceiling []string
	}{
		{"audiences", &a.Audiences, c.Audiences},
		{"operations", &a.Operations, c.Operations},
		{"organisations", &a.Organisations, c.Organisations},
		{"projects", &a.Projects, c.Projects},
		{"resources", &a.Resources, c.Resources},
	} {
		v := slices.Clone(*l.list)
		if len(v) == 0 || len(v) > wlMaxList {
			return errBad(fmt.Sprintf("an automatic approval lists 1 to %d %s", wlMaxList, l.name))
		}
		for _, x := range v {
			if !slices.Contains(l.ceiling, x) {
				return errBad(fmt.Sprintf("the automatic %s must be in the launcher's ceiling: %q is not", l.name, x))
			}
		}
		slices.Sort(v)
		*l.list = slices.Compact(v)
	}
	if a.MaxTTLSeconds < WorkloadMinTTLSeconds || a.MaxTTLSeconds > c.MaxTTLSeconds {
		return errBad(fmt.Sprintf("an automatic grant lasts %d to %d seconds (the ceiling's longest)", WorkloadMinTTLSeconds, c.MaxTTLSeconds))
	}
	if a.MaxUses < 1 || a.MaxUses > c.MaxUses {
		return errBad(fmt.Sprintf("an automatic grant has 1 to %d uses (the ceiling's most)", c.MaxUses))
	}
	if a.MaxGrantsPerHour < 1 || a.MaxGrantsPerHour > WorkloadMaxAutoPerHour {
		return errBad(fmt.Sprintf("the hourly cap on automatic grants is 1 to %d", WorkloadMaxAutoPerHour))
	}
	if a.DurationSeconds < WorkloadMinTTLSeconds || a.DurationSeconds > maxAuto {
		return errBad(fmt.Sprintf("an automatic approval stays on %d seconds to %d hours", WorkloadMinTTLSeconds, maxAuto/3600))
	}
	return nil
}

// wlAutoFits reports whether a grant request lies inside an automatic subset.
func wlAutoFits(a api.WorkloadAutomatic, org, project string, in api.WorkloadGrantIn) bool {
	return slices.Contains(a.Organisations, org) && slices.Contains(a.Projects, project) && slices.Contains(a.Audiences, in.Audience) &&
		slices.Contains(a.Resources, in.Resource) && slices.Contains(a.Operations, in.Operation) &&
		in.TTLSeconds >= WorkloadMinTTLSeconds && in.TTLSeconds <= a.MaxTTLSeconds && in.MaxUses >= 1 && in.MaxUses <= a.MaxUses
}

// wlKeyFree reports whether a public key was never bound to a principal or a workload.
func wlKeyFree(ctx context.Context, q *store.Q, key string) (bool, error) {
	if _, err := q.WLPrincipalByKey(ctx, key); err == nil {
		return false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	used, err := q.WLProofKeyUsed(ctx, key)
	return !used, err
}

// ---- principals (agent API) ----

// wlPropose is POST /v2/workload/principals: the host proposes a launcher or a resource,
// signed under the ID "new" with the proposed key (proof of possession).
func (s *Server) wlPropose(w http.ResponseWriter, r *http.Request, h *store.Host) {
	out, err := s.wlProposeErr(r, h, w)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) wlProposeErr(r *http.Request, h *store.Host, w http.ResponseWriter) (api.WorkloadPrincipal, error) {
	var out api.WorkloadPrincipal
	if !s.workloadsOn() {
		return out, errNotFound()
	}
	body, err := wlBody(w, r)
	if err != nil {
		return out, err
	}
	var in api.WorkloadPrincipalIn
	if err := strictBody(body, &in); err != nil {
		return out, err
	}
	a, err := workload.ParseCallAuth(r.Header.Get(api.HeaderWorkloadAuth))
	if err != nil || a.ID != workload.NewID {
		return out, errUnauth("a proposal is signed under the ID \"new\" with the proposed key")
	}
	now := s.now()
	if !workload.Fresh(a.TS, now) {
		return out, errUnauth("the call's time is more than a minute from the broker's clock")
	}
	pub, err := workload.PublicKey(in.PublicKey)
	if err != nil {
		return out, errBad("public_key is a raw Ed25519 key in unpadded base64url")
	}
	if !workload.Verify(pub, workload.CallMessage(a.ID, r.Method, r.URL.RequestURI(), a.TS, a.Nonce, workload.BodySHA256(body)), a.Sig) {
		return out, errUnauth("the proposal is not signed by the proposed key")
	}
	if !config.ValidName(in.Name) {
		return out, errBad("a principal's name is 1 to 63 lowercase letters, digits and hyphens")
	}
	if err := wlReason(in.Reason); err != nil {
		return out, err
	}
	switch in.Role {
	case api.WorkloadLauncher:
		if in.Ceiling == nil || in.Audience != "" {
			return out, errBad("a launcher has a ceiling and no audience")
		}
		if err := normCeiling(in.Ceiling); err != nil {
			return out, err
		}
	case api.WorkloadResource:
		if in.Ceiling != nil || !wlToken.MatchString(in.Audience) {
			return out, errBad("a resource has an audience (its name for itself) and no ceiling")
		}
	default:
		return out, errBad("role is launcher or resource")
	}
	peer := peerIP(r)
	ctx := r.Context()
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.EnsureWorkloads(ctx); err != nil {
			return err
		}
		if err := q.SweepWorkloads(ctx, now); err != nil {
			return err
		}
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if err := q.UseNonce(ctx, "call:new:"+in.PublicKey, a.Nonce, time.Unix(a.TS, 0).Add(workload.NonceRetention)); err != nil {
			if store.IsConflict(err) {
				return errUnauth("this call was made before (its nonce is spent)")
			}
			return err
		}
		if free, err := wlKeyFree(ctx, q, in.PublicKey); err != nil {
			return err
		} else if !free {
			return errConflict("this key was proposed or used before: make a new key for every principal")
		}
		if n, err := q.PendingWLPrincipals(ctx, h.ID, now); err != nil {
			return err
		} else if n >= wlPendingPrincipalsPerHost {
			return &apiErr{429, "rate_limited", "too many principal proposals wait for the owner"}
		}
		id := ids.New()
		out = api.WorkloadPrincipal{ID: id, Ref: ref(id), Role: in.Role, Name: in.Name, Host: h.Name, Enrollment: h.EnrollmentID, Address: peer,
			KeyFingerprint: workload.Fingerprint(pub), Ceiling: in.Ceiling, Audience: in.Audience, Reason: in.Reason,
			Status: api.StatusPending, Created: now.UnixMilli(), Expires: now.Add(wlPrincipalTTL).UnixMilli()}
		// The owner's card must be able to sign it: a proposal the card cannot carry would wait
		// for a decision nobody can make.
		if params, err := canon.WorkloadParams(wlPrincipalRecord(store.WLPrincipal{P: out})); err != nil {
			return err
		} else if len(params) > canon.WorkloadParamsMax {
			return errBad(fmt.Sprintf("the ceiling is too long for the owner's approval card (%d bytes of at most %d): list fewer or shorter names", len(params), canon.WorkloadParamsMax))
		}
		if err := q.NewWLPrincipal(ctx, store.WLPrincipal{P: out, Host: h.ID, PublicKey: in.PublicKey}); err != nil {
			return conflictOr(err, "a principal of that role and name exists or waits for the owner: choose another name, or ask the owner to revoke it")
		}
		return q.Audit(ctx, now, "host:"+h.Name, "workload_principal_propose", "workload_principal:"+id, wlPrincipalDetail(out)+" reason="+wlText(in.Reason)+" from="+peer)
	})
	if err != nil {
		return api.WorkloadPrincipal{}, err
	}
	s.bcast.notify()
	s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s proposes a workload %s %s [ref %s]", h.Name, out.Role, out.Name, out.Ref),
		URL: s.approveURL(out.ID), ID: out.ID, Host: h.Name, Kind: pkWLPrincipal})
	return out, nil
}

// wlPrincipalStatus is GET /v2/workload/principals/{id}[?wait=]: a host reads its own
// proposals and principals (the client certificate is enough: it reveals nothing the host
// did not send).
func (s *Server) wlPrincipalStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	var out api.WorkloadPrincipal
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return false, err
		}
		x, err := q.WLPrincipalByID(ctx, r.PathValue("id"))
		if err != nil || x.Host != h.ID {
			return false, errNotFound()
		}
		out = x.P
		if out.Status == api.StatusPending && s.now().UnixMilli() >= out.Expires {
			out.Status = api.StatusExpired
		}
		out.OwnerNote = ownerNoteFor(ctx, q, noteWorkload, out.ID, out.Status)
		if err := wlWithAutomatic(ctx, q, &out, s.now()); err != nil {
			return false, err
		}
		return out.Status != api.StatusPending, nil
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- workloads and grants (launcher) ----

var errCeiling = errForbidden("outside this launcher's ceiling, or its host is not admitted to the organisation")

// wlCreate is POST /v2/workloads.
func (s *Server) wlCreate(ctx context.Context, q *store.Q, r *http.Request, h *store.Host, p store.WLPrincipal, a workload.CallAuth, body []byte) (any, func(), error) {
	var in api.WorkloadIn
	if err := strictBody(body, &in); err != nil {
		return nil, nil, err
	}
	c := p.P.Ceiling
	if len(in.Label) > wlMaxLabel || !utf8.ValidString(in.Label) || hasControl(in.Label, false) {
		return nil, nil, errBad(fmt.Sprintf("a label is at most %d bytes of one line (it is shown, never trusted)", wlMaxLabel) + textNote(in.Label, false))
	}
	pub, err := workload.PublicKey(in.ProofKey)
	if err != nil {
		return nil, nil, errBad("proof_key is a raw Ed25519 key in unpadded base64url")
	}
	pop, err := workload.ParseSignature(in.ProofPoP)
	if err != nil || !workload.Verify(pub, workload.BindMessage(p.P.ID, in.ProofKey, a.Nonce), pop) {
		return nil, nil, errBad("proof_pop is not the proof key's signature over this call")
	}
	if c == nil || !slices.Contains(c.Organisations, in.Organisation) || !slices.Contains(c.Projects, in.Project) {
		return nil, nil, errCeiling
	}
	if ok, err := q.AdmittedTo(ctx, h.ID, in.Organisation); err != nil {
		return nil, nil, err
	} else if !ok {
		return nil, nil, errCeiling
	}
	_, orgID, err := q.OrgSlug(ctx, in.Organisation)
	if err != nil {
		return nil, nil, err
	}
	if n, err := q.ActiveWLWorkloadsOf(ctx, p.P.ID); err != nil {
		return nil, nil, err
	} else if n >= wlActivePerLauncher {
		return nil, nil, &apiErr{429, "rate_limited", "this launcher has too many workloads that have not ended: end finished ones"}
	}
	if free, err := wlKeyFree(ctx, q, in.ProofKey); err != nil {
		return nil, nil, err
	} else if !free {
		return nil, nil, errConflict("this proof key was used before: make a fresh key for every workload")
	}
	now := s.now()
	id := ids.New()
	x := store.WLWorkload{W: api.Workload{ID: id, Ref: ref(id), Launcher: p.P.Name, LauncherID: p.P.ID, Host: h.Name, Organisation: in.Organisation, Project: in.Project,
		Label: in.Label, ProofKeyFingerprint: workload.Fingerprint(pub), Status: api.WorkloadActive, Created: now.UnixMilli()}, OrgID: orgID, ProofKey: in.ProofKey}
	if err := q.NewWLWorkload(ctx, x); err != nil {
		return nil, nil, conflictOr(err, "this proof key was used before: make a fresh key for every workload")
	}
	err = q.Audit(ctx, now, "launcher:"+p.P.Name, "workload_create", "workload:"+id,
		fmt.Sprintf("launcher=%s host=%s org=%s project=%s proof_key=%s label=%s", p.P.ID, h.Name, in.Organisation, in.Project, x.W.ProofKeyFingerprint, wlText(in.Label)))
	return x.W, nil, err
}

// wlOwnWorkload loads a workload of this launcher (another's is not found).
func wlOwnWorkload(ctx context.Context, q *store.Q, p store.WLPrincipal, id string) (store.WLWorkload, error) {
	x, err := q.WLWorkloadByID(ctx, id)
	if err != nil || x.W.LauncherID != p.P.ID {
		return x, errNotFound()
	}
	return x, nil
}

// wlGrantFits checks a grant against its launcher's ceiling and its host's admission now.
func wlGrantFits(ctx context.Context, q *store.Q, c *api.WorkloadCeiling, host int64, orgID, org, project, audience, resource, op string, ttl, uses int) error {
	if c == nil || !slices.Contains(c.Organisations, org) || !slices.Contains(c.Projects, project) || !slices.Contains(c.Audiences, audience) ||
		!slices.Contains(c.Resources, resource) || !slices.Contains(c.Operations, op) || ttl < WorkloadMinTTLSeconds || ttl > c.MaxTTLSeconds || uses < 1 || uses > c.MaxUses {
		return errCeiling
	}
	if ok, err := q.AdmittedTo(ctx, host, org); err != nil {
		return err
	} else if !ok {
		return errCeiling
	}
	if _, id, err := q.OrgSlug(ctx, org); err != nil {
		return err
	} else if id != orgID {
		return errCeiling
	}
	return nil
}

// wlGrantRequest is POST /v2/workloads/{id}/grants: a card for the owner.
func (s *Server) wlGrantRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host, p store.WLPrincipal, _ workload.CallAuth, body []byte) (any, func(), error) {
	x, err := wlOwnWorkload(ctx, q, p, r.PathValue("id"))
	if err != nil {
		return nil, nil, err
	}
	if x.W.Ended != 0 {
		return nil, nil, errConflict("the workload has ended: a new run is a new workload")
	}
	var in api.WorkloadGrantIn
	if err := strictBody(body, &in); err != nil {
		return nil, nil, err
	}
	if err := wlReason(in.Reason); err != nil {
		return nil, nil, err
	}
	if err := wlGrantFits(ctx, q, p.P.Ceiling, h.ID, x.OrgID, x.W.Organisation, x.W.Project, in.Audience, in.Resource, in.Operation, in.TTLSeconds, in.MaxUses); err != nil {
		if ae, ok := err.(*apiErr); ok && ae == errCeiling {
			if err := q.Audit(ctx, s.now(), "launcher:"+p.P.Name, "workload_grant_refused", "workload:"+x.W.ID,
				fmt.Sprintf("audience=%s resource=%s operation=%s ttl=%d max_uses=%d", wlText(in.Audience), wlText(in.Resource), wlText(in.Operation), in.TTLSeconds, in.MaxUses)); err != nil {
				return nil, nil, err
			}
			return nil, nil, &wlRefusal{err}
		}
		return nil, nil, err
	}
	now := s.now()
	// Automatic approval (decision 261215-160000-01): a request inside the subset of the
	// ceiling the owner signed as automatic, while it is on and under its hourly cap, is
	// approved now without a tap. Everything else, including a request over the cap, waits
	// for a person as before.
	var auto *store.WLAutomatic
	autoNote := ""
	if a, err := q.LiveWLAutomatic(ctx, p.P.ID, now); err == nil {
		if wlAutoFits(a.State.Subset, x.W.Organisation, x.W.Project, in) {
			if a.State.GrantsLastHour < a.State.Subset.MaxGrantsPerHour {
				auto = &a
			} else {
				autoNote = " automatic=over_hourly_cap"
			}
		} else {
			autoNote = " automatic=outside_subset"
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, nil, err
	}
	if auto == nil {
		if n, err := q.PendingWLGrants(ctx, p.P.ID, now); err != nil {
			return nil, nil, err
		} else if n >= wlPendingGrantsPerLauncher {
			return nil, nil, &apiErr{429, "rate_limited", "too many grant requests of this launcher wait for the owner"}
		}
	}
	id := ids.New()
	g := api.WorkloadGrant{ID: id, Workload: x.W.ID, Address: peerIP(r), Audience: in.Audience, Resource: in.Resource, Operation: in.Operation,
		TTLSeconds: in.TTLSeconds, MaxUses: in.MaxUses, Reason: in.Reason, Created: now.UnixMilli(), Deadline: now.Add(wlGrantTTL).UnixMilli()}
	if err := q.NewWLGrant(ctx, g); err != nil {
		return nil, nil, err
	}
	if auto != nil {
		if err := q.AutoApproveWLGrant(ctx, id, auto.State.ID, p.P.ID, now); err != nil {
			return nil, nil, err
		}
	}
	full, err := q.WLGrantByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	out := full.G
	if auto != nil {
		// Audited and announced as a decision, naming the automatic approval and who signed it.
		if err := q.Audit(ctx, now, "launcher:"+p.P.Name, "workload_grant_auto", "workload_grant:"+id,
			wlGrantDetail(out)+" reason="+wlText(in.Reason)+fmt.Sprintf(" automatic=%s signed_by=%s use_in_hour=%d/%d not_after=%s",
				auto.State.ID, auto.SignedBy, auto.State.GrantsLastHour+1, auto.State.Subset.MaxGrantsPerHour, wlTime(out.NotAfter))); err != nil {
			return nil, nil, err
		}
		summary := fmt.Sprintf("automatically allowed %s %s on %s for a workload of %s (launcher %s), %d uses, ttl %ds", in.Operation, in.Resource, in.Audience, h.Name, p.P.Name, in.MaxUses, in.TTLSeconds)
		return out, func() {
			s.bcast.notify()
			s.notify.Send("aqmas: "+summary, "aqmas: "+summary+" [ref "+ref(id)+"]", s.cfg.PublicBaseURL)
		}, nil
	}
	out.ApproveURL = s.approveURL(id)
	if err := q.Audit(ctx, now, "launcher:"+p.P.Name, "workload_grant_request", "workload_grant:"+id, wlGrantDetail(out)+" reason="+wlText(in.Reason)+autoNote); err != nil {
		return nil, nil, err
	}
	after := func() {
		s.bcast.notify()
		s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s (launcher %s) wants %s %s on %s for a workload [ref %s]", h.Name, p.P.Name, in.Operation, in.Resource, in.Audience, ref(id)),
			URL: s.approveURL(id), ID: id, Host: h.Name, Kind: pkWLGrant})
	}
	return out, after, nil
}

// wlWithAutomatic adds a launcher's automatic approval, while it is on, to its principal.
func wlWithAutomatic(ctx context.Context, q *store.Q, p *api.WorkloadPrincipal, now time.Time) error {
	if p.Role != api.WorkloadLauncher || p.Status != api.WorkloadActive {
		return nil
	}
	a, err := q.LiveWLAutomatic(ctx, p.ID, now)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	p.Automatic = &a.State
	return nil
}

// wlList is GET /v2/workloads (launcher-signed): the launcher, its workloads that have not
// ended and their grant requests and grants in force.
func (s *Server) wlList(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	p, _, err := s.wlAuth(ctx, r, h, api.WorkloadLauncher, nil, true)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	q := s.store.Q()
	now := s.now()
	out := api.WorkloadList{Principal: p.P, Workloads: []api.Workload{}, Grants: []api.WorkloadGrant{}}
	err = wlWithAutomatic(ctx, q, &out.Principal, now)
	if err == nil {
		var ws []store.WLWorkload
		if ws, err = q.ActiveWLWorkloadsOfLauncher(ctx, p.P.ID); err == nil {
			for _, x := range ws {
				out.Workloads = append(out.Workloads, x.W)
			}
			var gs []store.WLGrant
			if gs, err = q.LiveWLGrantsOf(ctx, p.P.ID, now); err == nil {
				for _, g := range gs {
					out.Grants = append(out.Grants, g.G)
				}
			}
		}
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// wlEnd is POST /v2/workloads/{id}/end: the workload and every grant it holds end now.
func (s *Server) wlEnd(ctx context.Context, q *store.Q, r *http.Request, _ *store.Host, p store.WLPrincipal, _ workload.CallAuth, _ []byte) (any, func(), error) {
	x, err := wlOwnWorkload(ctx, q, p, r.PathValue("id"))
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if x.W.Ended == 0 {
		if err := q.EndWLWorkload(ctx, x.W.ID, "ended by its launcher", now); err != nil {
			return nil, nil, err
		}
		if err := q.Audit(ctx, now, "launcher:"+p.P.Name, "workload_end", "workload:"+x.W.ID, "by=launcher"); err != nil {
			return nil, nil, err
		}
	}
	x, err = wlOwnWorkload(ctx, q, p, x.W.ID)
	return x.W, s.bcast.notify, err
}

// wlGrantStatus is GET /v2/workload-grants/{id}[?wait=] (launcher-signed).
func (s *Server) wlGrantStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	p, _, err := s.wlAuth(ctx, r, h, api.WorkloadLauncher, nil, true)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	var out api.WorkloadGrant
	err = s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		g, err := q.WLGrantByID(ctx, r.PathValue("id"))
		if err != nil || g.G.LauncherID != p.P.ID {
			return false, errNotFound()
		}
		out = g.G
		now := s.now().UnixMilli()
		if out.Status == api.StatusPending && now >= out.Deadline {
			out.Status = api.StatusExpired
		}
		out.OwnerNote = ownerNoteFor(ctx, q, noteWorkload, out.ID, out.Status)
		return out.Status != api.StatusPending, nil
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- the check (resource) ----

// wlCheck is POST /v2/workload/check. A denial is an answer (200, allow false), committed with
// its audit entry; any error means "no decision", which a resource must treat as a refusal.
func (s *Server) wlCheck(ctx context.Context, q *store.Q, _ *http.Request, _ *store.Host, p store.WLPrincipal, _ workload.CallAuth, body []byte) (any, func(), error) {
	var in api.WorkloadCheckIn
	if err := strictBody(body, &in); err != nil {
		return nil, nil, err
	}
	// A request without a proof (or with garbage) is an ordinary refusal; a resource that
	// cannot say what it is serving gets no answer.
	if !wlToken.MatchString(in.Resource) || !wlToken.MatchString(in.Operation) || !workload.ValidBodySHA256(in.BodySHA256) {
		return nil, nil, errBad("a check names the resource, the operation and the body's lowercase hex SHA-256")
	}
	now := s.now()
	actor := "resource:" + p.P.Name
	deny := func(reason string, g *store.WLGrant) (any, func(), error) {
		object, detail := "workload_check", "reason="+reason+" audience="+p.P.Audience+" resource="+in.Resource+" operation="+in.Operation
		if g != nil {
			object = "workload_grant:" + g.G.ID
			detail += " workload=" + g.G.Workload + " launcher=" + g.G.Launcher
		}
		if ok, suppressed := s.wl.denyAudit(p.P.ID, now); ok {
			if suppressed > 0 {
				detail += fmt.Sprintf(" suppressed=%d", suppressed)
			}
			if err := q.Audit(ctx, now, actor, "workload_check_denied", object, detail); err != nil {
				return nil, nil, err
			}
		}
		return api.WorkloadCheck{Allow: false, Reason: reason}, nil, nil
	}
	c, payload, sig, err := workload.ParseProof(in.Proof)
	if err != nil {
		return deny(api.CheckInvalidProof, nil)
	}
	g, err := q.WLGrantByID(ctx, c.Grant)
	if errors.Is(err, store.ErrNotFound) {
		return deny(api.CheckInvalidProof, nil)
	} else if err != nil {
		return nil, nil, err
	}
	pub, err := workload.PublicKey(g.ProofKey)
	if err != nil || !workload.Verify(pub, workload.ProofMessage(payload), sig) {
		return deny(api.CheckInvalidProof, &g)
	}
	if !workload.Fresh(c.IssuedAt, now) {
		return deny(api.CheckStaleProof, &g)
	}
	// Another resource's proof is refused before its jti is spent, so a resource cannot use
	// up a proof meant for another.
	if c.Audience != p.P.Audience || g.G.Audience != p.P.Audience {
		return deny(api.CheckWrongAudience, &g)
	}
	// So is a proof presented with another request than the one it was made for: whoever saw
	// the proof (not the body) cannot burn it by sending it with a body of their own.
	if c.Resource != in.Resource || c.Op != in.Operation || c.BodySHA != in.BodySHA256 || g.G.Resource != in.Resource || g.G.Operation != in.Operation {
		return deny(api.CheckOutOfScope, &g)
	}
	if err := q.UseNonce(ctx, "proof:"+g.G.Workload, c.JTI, time.Unix(c.IssuedAt, 0).Add(workload.NonceRetention)); err != nil {
		if store.IsConflict(err) {
			return deny(api.CheckReplay, &g)
		}
		return nil, nil, err
	}
	switch g.G.Status {
	case api.StatusApproved:
		if now.UnixMilli() >= g.G.NotAfter {
			return deny(api.CheckExpired, &g)
		}
	case api.StatusRevoked:
		return deny(api.CheckRevoked, &g)
	default:
		return deny(api.CheckNotApproved, &g)
	}
	// Everything the grant hangs on, now: its workload, its launcher and the launcher's host.
	x, err := q.WLWorkloadByID(ctx, g.G.Workload)
	if err != nil {
		return nil, nil, err
	}
	l, err := q.WLPrincipalByID(ctx, g.G.LauncherID)
	if err != nil {
		return nil, nil, err
	}
	host, err := q.GetHost(ctx, g.Host)
	if err != nil {
		return nil, nil, err
	}
	if x.W.Ended != 0 || l.P.Status != api.WorkloadActive || host.RevokedAt != nil || !now.Before(host.NotAfter) {
		return deny(api.CheckRevoked, &g)
	}
	if ok, err := q.AdmittedTo(ctx, g.Host, g.G.Organisation); err != nil {
		return nil, nil, err
	} else if !ok {
		return deny(api.CheckNotAdmitted, &g)
	}
	if _, id, err := q.OrgSlug(ctx, g.G.Organisation); err != nil {
		return nil, nil, err
	} else if id != g.OrgID {
		return deny(api.CheckNotAdmitted, &g)
	}
	if err := q.SpendWLGrant(ctx, g.G.ID, now); err != nil {
		if store.IsConflict(err) {
			return deny(api.CheckExhausted, &g)
		}
		return nil, nil, err
	}
	uses := g.G.Uses + 1
	if err := q.Audit(ctx, now, actor, "workload_use", "workload_grant:"+g.G.ID,
		fmt.Sprintf("workload=%s launcher=%s host=%s org=%s project=%s audience=%s resource=%s operation=%s use=%d/%d body_sha256=%s not_after=%s",
			g.G.Workload, g.G.Launcher, g.G.Host, g.G.Organisation, g.G.Project, g.G.Audience, g.G.Resource, g.G.Operation, uses, g.G.MaxUses, in.BodySHA256, wlTime(g.G.NotAfter))); err != nil {
		return nil, nil, err
	}
	return api.WorkloadCheck{Allow: true, Grant: g.G.ID, Workload: g.G.Workload, Launcher: g.G.Launcher, Organisation: g.G.Organisation, Project: g.G.Project,
		Resource: g.G.Resource, Operation: g.G.Operation, NotAfter: g.G.NotAfter, Uses: uses, MaxUses: g.G.MaxUses}, nil, nil
}

// ---- audit text ----

// wlText is free text a host sent, for an audit entry: one line, quoted, at most 200 bytes.
func wlText(s string) string {
	s = sanitizeLine(strings.ToValidUTF8(s, "?"), 200)
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return strconv.Quote(s)
}

func wlTime(msec int64) string { return time.UnixMilli(msec).UTC().Format(time.RFC3339) }

func wlPrincipalDetail(p api.WorkloadPrincipal) string {
	d := fmt.Sprintf("role=%s name=%s host=%s enrollment=%s key=%s", p.Role, p.Name, p.Host, p.Enrollment, p.KeyFingerprint)
	if c := p.Ceiling; c != nil {
		d += fmt.Sprintf(" organisations=%s projects=%s audiences=%s resources=%s operations=%s max_ttl=%d max_uses=%d",
			strings.Join(c.Organisations, ","), strings.Join(c.Projects, ","), strings.Join(c.Audiences, ","), strings.Join(c.Resources, ","), strings.Join(c.Operations, ","), c.MaxTTLSeconds, c.MaxUses)
	} else {
		d += " audience=" + p.Audience
	}
	return d
}

func wlGrantDetail(g api.WorkloadGrant) string {
	return fmt.Sprintf("workload=%s launcher=%s host=%s org=%s project=%s audience=%s resource=%s operation=%s ttl=%d max_uses=%d proof_key=%s label=%s",
		g.Workload, g.Launcher, g.Host, g.Organisation, g.Project, g.Audience, g.Resource, g.Operation, g.TTLSeconds, g.MaxUses, g.ProofKeyFingerprint, wlText(g.Label))
}

// ---- owner side ----

func wlPrincipalRecord(x store.WLPrincipal) api.WorkloadPrincipalRecord {
	p := x.P
	return api.WorkloadPrincipalRecord{Address: p.Address, Audience: p.Audience, Ceiling: p.Ceiling, Enrollment: p.Enrollment, Host: p.Host, Key: p.KeyFingerprint, Name: p.Name, Principal: p.ID, Role: p.Role}
}

func wlGrantRecord(x store.WLGrant) api.WorkloadGrantRecord {
	g := x.G
	return api.WorkloadGrantRecord{Audience: g.Audience, Enrollment: g.Enrollment, Grant: g.ID, Host: g.Host, Launcher: g.Launcher, LauncherID: g.LauncherID, LauncherKey: g.LauncherKey,
		MaxUses: g.MaxUses, Operation: g.Operation, OrgID: g.OrgID, Organisation: g.Organisation, Project: g.Project, ProofKey: g.ProofKeyFingerprint, Resource: g.Resource,
		TTLSeconds: g.TTLSeconds, Workload: g.Workload}
}

func wlAutomaticRecord(x store.WLPrincipal, a api.WorkloadAutomatic) api.WorkloadAutomaticRecord {
	p := x.P
	return api.WorkloadAutomaticRecord{Automatic: a, Enrollment: p.Enrollment, Host: p.Host, Key: p.KeyFingerprint, Name: p.Name, Principal: p.ID}
}

// wlDecider says who may make a workload decision or revocation (decision 261215-160000-01):
// the global owner, always; for a grant or a workload (orgID set), also a person who approves
// for its organisation (org_approvers, as for every other scoped decision). Principals and
// automatic approvals span organisations and stay the owner's. pk is the passkey that signed,
// or for a session-only revocation the session's own. It answers "owner" or "org-approver".
func (s *Server) wlDecider(ctx context.Context, q *store.Q, sess string, pk int64, orgID string) (string, error) {
	if v, _ := ctx.Value(verifiedSignerKey{}).(*verifiedIdentity); v != nil && v.row != 0 {
		if v.row != pk || q.SameSigner(ctx, pk, v.raw) != nil {
			return "", errForbidden("actual signing credential no longer enrolled")
		}
	}
	now := s.now()
	who := ""
	if _, err := q.GlobalOwner(ctx, sess, pk, now); err == nil {
		who = "owner"
	} else if orgID != "" && q.OrgApprover(ctx, orgID, sess, pk, now) == nil {
		who = "org-approver"
	} else if orgID != "" {
		return "", errForbidden("only the owner or an approver of this organisation decides this")
	} else {
		return "", errForbidden("owner session and credential required")
	}
	if s.seal != nil {
		if ok, err := q.SessionValid(ctx, sess, accessSub(ctx), now); err != nil || !ok {
			return "", errForbidden("session no longer valid")
		}
	}
	return who, nil
}

// wlSessionDecider is wlDecider for the session's own passkey (reads and revocations).
func (s *Server) wlSessionDecider(ctx context.Context, q *store.Q, sess, orgID string) (string, error) {
	pk, err := q.SessionPasskeyID(ctx, sess)
	if err != nil {
		return "", errForbidden("owner session required")
	}
	return s.wlDecider(ctx, q, sess, pk, orgID)
}

// wlView is GET /api/ui/workloads. The owner sees everything; a person who approves for some
// organisations sees the grants and workloads of those and no principals.
func (s *Server) wlView(w http.ResponseWriter, r *http.Request, sess string) {
	out := api.WorkloadView{Principals: []api.WorkloadPrincipal{}, Grants: []api.WorkloadGrant{}, Workloads: []api.Workload{}, Projects: map[string][]string{}}
	if !s.workloadsOn() {
		writeJSON(w, http.StatusOK, out)
		return
	}
	ctx := r.Context()
	q := s.store.Q()
	now := s.now()
	var orgs map[string]bool
	if _, err := s.wlSessionDecider(ctx, q, sess, ""); err == nil {
		out.Owner = true
	} else if orgs, err = q.ApproverOrgs(ctx, sess, now); err != nil {
		s.writeErr(w, r, err)
		return
	}
	shown := func(org string) bool { return out.Owner || orgs[org] }
	err := func() error {
		if out.Owner {
			ps, err := q.LiveWLPrincipals(ctx, now)
			if err != nil {
				return err
			}
			for _, p := range ps {
				if err := wlWithAutomatic(ctx, q, &p.P, now); err != nil {
					return err
				}
				out.Principals = append(out.Principals, p.P)
			}
		}
		gs, err := q.LiveWLGrants(ctx, now)
		if err != nil {
			return err
		}
		for _, g := range gs {
			if shown(g.OrgID) {
				out.Grants = append(out.Grants, g.G)
			}
		}
		ws, err := q.ActiveWLWorkloads(ctx)
		if err != nil {
			return err
		}
		for _, x := range ws {
			if shown(x.OrgID) {
				out.Workloads = append(out.Workloads, x.W)
			}
		}
		if out.Owner {
			out.Projects, err = q.ProjectTags(ctx)
		}
		return err
	}()
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// wlDecision re-derives the record a decision signs from the store, and checks that it can
// still be applied: pending and unexpired, and for a grant's approval everything the grant
// would hang on (the launcher active, the workload running, the ceiling and the admission);
// for a launcher's approval, that each project of its ceiling is a tag on a live Vault item of
// its organisations; for automatic-on, the launcher active and auto (the owner's choice)
// inside its ceiling. orgID is a grant's organisation (empty for the other actions), set
// whenever the grant was found, so that the caller can say who may decide before saying why
// it cannot be decided.
func (s *Server) wlDecision(ctx context.Context, q *store.Q, action, id string, auto *api.WorkloadAutomatic) (params, orgID string, err error) {
	now := s.now()
	gone := errConflict("this is no longer waiting for a decision (decided, withdrawn or lapsed): reload")
	hostLive := func(host int64) error {
		h, err := q.GetHost(ctx, host)
		if err != nil {
			return err
		}
		if h.RevokedAt != nil || !now.Before(h.NotAfter) {
			return errConflict("the host's enrolment ended")
		}
		return nil
	}
	switch {
	case canon.IsWorkloadPrincipal(action):
		x, err := q.WLPrincipalByID(ctx, id)
		if err != nil {
			return "", "", errNotFound()
		}
		if x.P.Status != api.StatusPending || now.UnixMilli() >= x.P.Expires {
			return "", "", gone
		}
		if action == canon.WorkloadPrincipalApprove {
			if err := hostLive(x.Host); err != nil {
				return "", "", errConflict("the host's enrolment ended: deny this proposal")
			}
			if c := x.P.Ceiling; c != nil {
				// Projects are tags on Vault items: they name, they grant nothing.
				for _, p := range c.Projects {
					if ok, err := q.ProjectTagged(ctx, p, c.Organisations); err != nil {
						return "", "", err
					} else if !ok {
						return "", "", errConflict(fmt.Sprintf("project %q is not a tag on any Vault item of %s: tag an item with it in the Vault first, or refuse this proposal", p, strings.Join(c.Organisations, ", ")))
					}
				}
			}
		}
		params, err = canon.WorkloadParams(wlPrincipalRecord(x))
		return params, "", err
	case action == canon.WorkloadAutomaticOn:
		x, err := q.WLPrincipalByID(ctx, id)
		if err != nil {
			return "", "", errNotFound()
		}
		if x.P.Role != api.WorkloadLauncher || x.P.Status != api.WorkloadActive {
			return "", "", errConflict("only an active launcher can be made automatic: reload")
		}
		if err := hostLive(x.Host); err != nil {
			return "", "", err
		}
		if auto == nil {
			return "", "", errBad("automatic-on needs the automatic subset")
		}
		a := *auto
		if err := normAutomatic(&a, x.P.Ceiling, s.cfg.TTL.AutoApprovalSeconds()); err != nil {
			return "", "", err
		}
		params, err = canon.WorkloadParams(wlAutomaticRecord(x, a))
		return params, "", err
	}
	x, err := q.WLGrantByID(ctx, id)
	if err != nil {
		return "", "", errNotFound()
	}
	if x.G.Status != api.StatusPending || now.UnixMilli() >= x.G.Deadline {
		return "", x.OrgID, gone
	}
	if action == canon.WorkloadGrantApprove {
		l, err := q.WLPrincipalByID(ctx, x.G.LauncherID)
		if err != nil {
			return "", x.OrgID, err
		}
		w, err := q.WLWorkloadByID(ctx, x.G.Workload)
		if err != nil {
			return "", x.OrgID, err
		}
		if l.P.Status != api.WorkloadActive || w.W.Ended != 0 {
			return "", x.OrgID, errConflict("the launcher was revoked or the workload ended: deny this request")
		}
		g := x.G
		if err := wlGrantFits(ctx, q, l.P.Ceiling, x.Host, x.OrgID, g.Organisation, g.Project, g.Audience, g.Resource, g.Operation, g.TTLSeconds, g.MaxUses); err != nil {
			return "", x.OrgID, errConflict("the grant no longer fits the launcher's ceiling or its host's admission: deny this request")
		}
	}
	params, err = canon.WorkloadParams(wlGrantRecord(x))
	return params, x.OrgID, err
}

// wlChallenge is POST /api/ui/workloads/challenge {action, id, automatic?}.
func (s *Server) wlChallenge(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.WorkloadChallengeIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	switch in.Action {
	case canon.WorkloadPrincipalApprove, canon.WorkloadPrincipalDeny, canon.WorkloadGrantApprove, canon.WorkloadGrantDeny, canon.WorkloadAutomaticOn:
	default:
		s.writeErr(w, r, errBad("unknown workload action"))
		return
	}
	if (in.Automatic != nil) != (in.Action == canon.WorkloadAutomaticOn) {
		s.writeErr(w, r, errBad("automatic goes with automatic-on, and only there"))
		return
	}
	ctx := r.Context()
	q := s.store.Q()
	params, orgID, err := s.wlDecision(ctx, q, in.Action, in.ID, in.Automatic)
	// Who may decide, before anything is signed and before saying why it cannot be.
	if _, aerr := s.wlSessionDecider(ctx, q, sess, orgID); aerr != nil {
		err = aerr
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	now := s.now()
	text, err := canon.Build(canon.Action{Object: canon.ObjectWorkload, Action: in.Action, ID: in.ID, Params: params}, canon.NewNonce(), now)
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
	c := &store.Challenge{ID: ids.New(), Purpose: "action", ObjectType: canon.ObjectWorkload, ObjectID: in.ID, Canonical: text,
		SessionHash: sess, CreatedAt: now, ExpiresAt: now.Add(ChallengeTTL)}
	if err := q.InsertChallenge(ctx, c); err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ChallengeResponse{ChallengeID: c.ID, Canonical: text, PublicKey: opts})
}

// wlDecide is POST /api/ui/workloads/decide {challenge_id, assertion, note?}.
func (s *Server) wlDecide(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if _, err := cleanOwnerNote(in.Note); err != nil { // before the tap is spent
		s.writeErr(w, r, err)
		return
	}
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	sg, pk, settle, err := s.verifyAction(ctx, sess, canon.ObjectWorkload, "", in.ChallengeID, in.Assertion, in.Open)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	settle(false)
	action, id := sg.Action.Action, sg.ID
	approve := action == canon.WorkloadPrincipalApprove || action == canon.WorkloadGrantApprove
	if action == canon.WorkloadAutomaticOn && in.Note != "" {
		s.writeErr(w, r, errBad("a reason goes only with a refusal"))
		return
	}
	var out any
	var summary string
	err = s.store.Tx(ctx, func(q *store.Q) error {
		now := s.now()
		var auto *api.WorkloadAutomatic
		if action == canon.WorkloadAutomaticOn {
			var rec api.WorkloadAutomaticRecord
			if err := json.Unmarshal([]byte(sg.Params), &rec); err != nil {
				return errBad("invalid automatic record")
			}
			auto = &rec.Automatic
		}
		params, orgID, err := s.wlDecision(ctx, q, action, id, auto)
		who, aerr := s.wlDecider(ctx, q, sess, pk, orgID)
		if aerr != nil {
			return aerr
		}
		if err != nil {
			return err
		}
		if params != sg.Params {
			return errConflict("what you signed is no longer what waits for a decision: reload and review again")
		}
		if action != canon.WorkloadAutomaticOn {
			if err := s.noteTx(ctx, q, noteWorkload, id, in.Note, !approve); err != nil {
				return err
			}
		}
		detail := fmt.Sprintf("signer=%d as=%s nonce=%s params=%s", pk, who, sg.Nonce, sg.Params)
		switch {
		case action == canon.WorkloadAutomaticOn:
			// A database a 0.23.0 broker made has no automatic-approval tables until the next
			// principal call; the owner's tap must not depend on one.
			if err := q.EnsureWorkloads(ctx); err != nil {
				return err
			}
			if err := q.SetWLAutomatic(ctx, ids.New(), id, *auto, pk, who, now); err != nil {
				return err
			}
			x, err := q.WLPrincipalByID(ctx, id)
			if err != nil {
				return err
			}
			if err := wlWithAutomatic(ctx, q, &x.P, now); err != nil {
				return err
			}
			out = x.P
			summary = fmt.Sprintf("made some grants of workload launcher %s on %s automatic for %ds (at most %d an hour)", x.P.Name, x.P.Host, auto.DurationSeconds, auto.MaxGrantsPerHour)
			return q.Audit(ctx, now, "owner", "workload_automatic_on", "workload_principal:"+id, detail+" until="+wlTime(now.UnixMilli()+int64(auto.DurationSeconds)*1000))
		case canon.IsWorkloadPrincipal(action):
			status := api.WorkloadActive
			if !approve {
				status = api.StatusDenied
			}
			if err := q.DecideWLPrincipal(ctx, id, status, pk, now); err != nil {
				return conflictOr(err, "decision no longer available")
			}
			x, err := q.WLPrincipalByID(ctx, id)
			if err != nil {
				return err
			}
			out = x.P
			summary = fmt.Sprintf("%s workload %s %s of %s", map[bool]string{true: "approve", false: "deny"}[approve], x.P.Role, x.P.Name, x.P.Host)
			return q.Audit(ctx, now, "owner", "workload_"+strings.ReplaceAll(action, "-", "_"), "workload_principal:"+id, detail)
		}
		if err := q.DecideWLGrant(ctx, id, approve, pk, now); err != nil {
			return conflictOr(err, "decision no longer available")
		}
		x, err := q.WLGrantByID(ctx, id)
		if err != nil {
			return err
		}
		out = x.G
		summary = fmt.Sprintf("%s workload grant %s %s on %s for %s (launcher %s on %s), %d uses, ttl %ds", map[bool]string{true: "approve", false: "deny"}[approve],
			x.G.Operation, x.G.Resource, x.G.Audience, x.G.Workload, x.G.Launcher, x.G.Host, x.G.MaxUses, x.G.TTLSeconds)
		if approve {
			detail += " not_after=" + wlTime(x.G.NotAfter)
		}
		return q.Audit(ctx, now, who, "workload_"+strings.ReplaceAll(action, "-", "_"), "workload_grant:"+id, detail)
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.bcast.notify()
	s.notify.Send("aqmas: "+summary, "aqmas: "+summary+" [ref "+ref(id)+"]", s.cfg.PublicBaseURL)
	writeJSON(w, http.StatusOK, out)
}

// wlRevokeQ ends a workload grant, a workload (and its grants), a principal, or a launcher's
// automatic approval inside the caller's transaction, for the owner or (grants and
// workloads) the organisation's approver whose session this is. how says how it was decided
// ("session", or the tree batch that carried it); it returns what ended, in words.
func (s *Server) wlRevokeQ(ctx context.Context, q *store.Q, sess, what, id, how string) (string, error) {
	if err := q.EnsureWorkloads(ctx); err != nil {
		return "", err
	}
	now := s.now()
	nothing := errConflict("nothing live to revoke (already ended, or unknown): reload")
	orgID := ""
	switch what {
	case "grant":
		g, err := q.WLGrantByID(ctx, id)
		if err != nil {
			return "", nothing
		}
		orgID = g.OrgID
	case "workload":
		x, err := q.WLWorkloadByID(ctx, id)
		if err != nil {
			return "", nothing
		}
		orgID = x.OrgID
	case "principal", "automatic":
	default:
		return "", errBad("what is grant, workload, principal or automatic")
	}
	who, err := s.wlSessionDecider(ctx, q, sess, orgID)
	if err != nil {
		return "", err
	}
	action, object, words := "workload_revoke", "", ""
	switch what {
	case "grant":
		err = q.RevokeWLGrant(ctx, id, "revoked by the "+map[bool]string{true: "owner", false: "organisation's approver"}[who == "owner"], now)
		words, object = "workload grant "+ref(id), "workload_grant:"+id
	case "workload":
		err = q.EndWLWorkload(ctx, id, "ended by the "+map[bool]string{true: "owner", false: "organisation's approver"}[who == "owner"], now)
		words, object = "workload "+ref(id)+" and its grants", "workload:"+id
	case "principal":
		err = q.RevokeWLPrincipal(ctx, id, now)
		words, object = "workload principal "+ref(id), "workload_principal:"+id
	case "automatic":
		var on bool
		if on, err = q.EndWLAutomatic(ctx, id, "turned off by the owner", now); err == nil && !on {
			err = store.ErrConflict
		}
		action, words, object = "workload_automatic_off", "the automatic approval of workload launcher "+ref(id), "workload_principal:"+id
	}
	if err != nil {
		return "", conflictOr(err, "nothing live to revoke (already ended, or unknown): reload")
	}
	return words, q.Audit(ctx, now, who, action, object, "by="+who+" "+how)
}

// wlRevoke is POST /api/ui/workloads/revoke {what, id}: it only takes access away, so the
// session is enough (as turning fleet upgrades off). A grant or a workload may be ended by the
// owner or an approver of its organisation; a principal, and a launcher's automatic approval
// (what "automatic", id the launcher's), only by the owner.
func (s *Server) wlRevoke(w http.ResponseWriter, r *http.Request, sess string) {
	var in api.WorkloadRevokeIn
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !s.workloadsOn() {
		s.writeErr(w, r, errNotFound())
		return
	}
	ctx := r.Context()
	var what string
	err := s.store.Tx(ctx, func(q *store.Q) error {
		var err error
		what, err = s.wlRevokeQ(ctx, q, sess, in.What, in.ID, "session")
		return err
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.bcast.notify()
	s.notify.Send("aqmas: revoked "+what, "aqmas: revoked "+what, s.cfg.PublicBaseURL)
	s.wlView(w, r, sess)
}

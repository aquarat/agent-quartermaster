package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Organisation requests (docs/API.md "Organisation requests"): any enrolled host, admitted
// anywhere or not, may ask to be admitted to an organisation or propose a new one. The
// owner decides on a card: admitting to an organisation that exists is the ordinary signed
// org_host:admit; creating one and admitting the host is one tap over org_request:create;
// a denial is org_request:deny. Nothing the host sends here tells it whether an
// organisation exists: every submission gets the same pending answer, except for what the
// host may know anyway (its own admissions, its own pending requests, its own cap).

// OrgRequestTTL is how long an organisation request waits for the owner (as a proposal).
const OrgRequestTTL = ProposalTTL

// OrgRequestsPerHour is how many organisation requests one host may make in an hour, whatever
// became of them: every request notifies the owner, and withdrawing one frees its pending
// slot, so the pending cap alone does not bound the notifications. It counts the host's own
// history only, so it tells the host nothing about any organisation.
const OrgRequestsPerHour = 10

func (s *Server) orgAgentRoutes(m *http.ServeMux) {
	route := func(pattern string, f func(context.Context, *store.Q, *http.Request, *store.Host) (any, error)) {
		m.Handle(pattern, s.requireHost(func(w http.ResponseWriter, r *http.Request, h *store.Host) {
			// No network read inside BEGIN IMMEDIATE.
			if r.Method == http.MethodPost {
				b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
				if err != nil {
					s.writeErr(w, r, errBad("body too large or unreadable"))
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(b))
			}
			ctx := r.Context()
			var out any
			call := &signCall{}
			err := s.store.Tx(ctx, func(q *store.Q) error {
				if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
					return err
				}
				if !q.Scoped() {
					return errNotFound()
				}
				if _, err := q.SweepOrgRequests(ctx, s.now()); err != nil {
					return err
				}
				var err error
				out, err = f(context.WithValue(ctx, signCallKey{}, call), q, r, h)
				return err
			})
			if err != nil {
				s.writeErr(w, r, err)
				return
			}
			if call.after != nil {
				call.after()
			}
			writeJSON(w, 200, out)
		}))
	}
	// A read: no write transaction and no sweep (the sweeper persists expiry).
	m.Handle("GET /v2/orgs", s.requireHost(func(w http.ResponseWriter, r *http.Request, h *store.Host) {
		ctx := r.Context()
		q := s.store.Q()
		err := requireActiveIdentity(ctx, q, h.ID)
		if err == nil && !q.Scoped() {
			err = errNotFound()
		}
		var out any
		if err == nil {
			out, err = s.hostOrgs(ctx, q, r, h)
		}
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		writeJSON(w, 200, out)
	}))
	route("POST /v2/org-requests", s.orgRequest)
	m.Handle("GET /v2/org-requests/{id}", s.requireHost(s.orgRequestPoll))
	route("POST /v2/org-requests/{id}/cancel", s.orgRequestCancel)
}

// hostOrgs is GET /v2/orgs: the organisations this host is admitted to and, only while the
// owner lets hosts see organisation names, the slug and title of every other one that is not
// archived. The audience is every live enrolled host, admitted anywhere or not (a revoked
// host is refused before this; an expired certificate never gets here). Nothing else about
// another organisation is shown, and no other route changes with the switch.
func (s *Server) hostOrgs(ctx context.Context, q *store.Q, _ *http.Request, h *store.Host) (any, error) {
	orgs, err := q.HostOrgs(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	// Whether each admitted organisation can store values yet (its scope key).
	for i := range orgs {
		_, id, err := q.OrgSlug(ctx, orgs[i].Slug)
		if err != nil {
			return nil, err
		}
		if orgs[i].Scope, err = s.scopeState(ctx, q, id); err != nil {
			return nil, err
		}
	}
	set, err := q.OrgRequestSettings(ctx)
	if err != nil || !set.HostsSeeNames {
		return api.HostOrgs{Orgs: orgs, OthersHidden: true}, err
	}
	others, err := q.OtherOrgs(ctx, h.ID)
	return api.HostOrgs{Orgs: append(orgs, others...), OthersHidden: false}, err
}

// orgRequest is POST /v2/org-requests.
func (s *Server) orgRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.OrgRequestBody
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !config.ValidName(in.Slug) {
		return nil, errBad("an organisation name is 1 to 63 lowercase letters, digits and hyphens, starting with a letter or digit")
	}
	title := in.Title
	if !in.Create && title != "" {
		return nil, errBad("a title goes with a proposal of a new organisation (create)")
	}
	if in.Create && title == "" {
		title = in.Slug
	}
	if in.Create && (!catalogueTitle.MatchString(title) || strings.TrimSpace(title) != title) {
		return nil, errBad("a title is 1 to 64 letters, digits, spaces, dots, underscores and hyphens")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || !utf8.ValidString(in.Reason) || hasControl(in.Reason, false) {
		return nil, errBad("a reason is required: one line of 1 to 500 characters saying what the organisation is for")
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	if err := q.EnsureOrgRequests(ctx); err != nil {
		return nil, err
	}
	now := s.now()
	// The two answers about the host itself: what it is admitted to it can list anyway, and
	// what it already asked it knows.
	if admitted, err := q.AdmittedTo(ctx, h.ID, in.Slug); err != nil {
		return nil, err
	} else if admitted {
		return nil, errConflict("this host is already admitted to that organisation (aqmas org ls lists it)")
	}
	if dup, err := q.PendingOrgRequestFor(ctx, h.ID, in.Slug, now); err != nil {
		return nil, err
	} else if dup {
		return nil, errConflict("this host already asked about that organisation: wait for the owner's decision")
	}
	if n, err := q.OrgRequestsSince(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if n >= OrgRequestsPerHour {
		return nil, &apiErr{429, "rate_limited", fmt.Sprintf("this host made %d organisation requests in the last hour: wait for the owner's decisions, or ask the owner directly", OrgRequestsPerHour)}
	}
	if n, err := s.allPending(ctx, q, h.ID, now); err != nil {
		return nil, err
	} else if n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	id := ids.New()
	out := api.OrgRequest{ID: id, Ref: ref(id), Host: h.Name, Address: peer, Slug: in.Slug, Title: title, Reason: in.Reason, Create: in.Create,
		Status: api.OrgRequestPending, Created: now.UnixMilli(), Expires: now.Add(OrgRequestTTL).UnixMilli()}
	if !in.Create {
		out.Title = ""
	}
	if err := q.NewOrgRequest(ctx, h.ID, out); err != nil {
		return nil, err
	}
	if err := q.Audit(ctx, now, "host:"+h.Name, "org_request", "org_request:"+id, fmt.Sprintf("slug=%s create=%t title=%s from=%s", in.Slug, in.Create, out.Title, peer)); err != nil {
		return nil, err
	}
	// Only after commit: the page refreshes and the owner is told (host and slug only).
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		what := "asks to join the organisation " + in.Slug
		if in.Create {
			what = "proposes a new organisation " + in.Slug
		}
		c.after = func() {
			s.bcast.notify()
			s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s %s [ref %s]", h.Name, what, ref(id)), URL: s.cfg.PublicBaseURL + "/",
				ID: id, Host: h.Name, Kind: pkOrgRequest})
		}
	}
	return out, nil
}

// visibleOrgRequest is a request as its own host sees it, from the address it was made
// from; anything else is not found.
func (s *Server) visibleOrgRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (store.OrgRequestRow, error) {
	x, err := q.OrgRequest(ctx, r.PathValue("id"))
	if err != nil || x.Host != h.ID || x.R.Address != peerIP(r) {
		return x, errNotFound()
	}
	return x, nil
}

// orgRequestCancel is POST /v2/org-requests/{id}/cancel.
func (s *Server) orgRequestCancel(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	x, err := s.visibleOrgRequest(ctx, q, r, h)
	if err != nil {
		return nil, err
	}
	if err = q.EndOrgRequest(ctx, x.R.ID, api.OrgRequestCancelled, "", false, s.now()); err != nil {
		return nil, conflictOr(err, "request no longer pending")
	}
	x.R.Status = api.OrgRequestCancelled
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = s.bcast.notify
	}
	return x.R, q.Audit(ctx, s.now(), "host:"+h.Name, "org_request_cancel", "org_request:"+x.R.ID, "slug="+x.R.Slug)
}

// orgRequestPoll is GET /v2/org-requests/{id}[?wait=SECONDS]: it returns as soon as the
// request is no longer pending, like GET /v2/env/proposals/{id}. Readable after it ended,
// also by a host whose admissions changed meanwhile.
func (s *Server) orgRequestPoll(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if !s.store.Q().Scoped() {
		s.writeErr(w, r, errNotFound())
		return
	}
	// Reads only: expiry is applied in memory here; the sweeper persists it.
	var out api.OrgRequest
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return false, err
		}
		x, err := s.visibleOrgRequest(ctx, q, r, h)
		if err != nil {
			return false, err
		}
		out = x.R
		if out.Status == api.OrgRequestPending && s.now().UnixMilli() >= out.Expires {
			out.Status = api.OrgRequestExpired
		}
		out.OwnerNote = ownerNoteFor(ctx, q, noteOrgRequest, out.ID, out.Status)
		return out.Status != api.OrgRequestPending, nil
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

// ---- owner side ----

// ownerOrgRequests is GET /api/ui/org-requests: the pending requests, oldest first, each
// with the host row an admission would sign and whether an archived organisation holds the
// slug. Whether an active organisation has it the page reads from the catalogue.
func (s *Server) ownerOrgRequests(w http.ResponseWriter, r *http.Request, sess string) {
	ctx := r.Context()
	out := api.OwnerOrgRequests{Requests: []api.OwnerOrgRequest{}}
	if !s.store.Q().Scoped() || s.maintenance {
		writeJSON(w, 200, out)
		return
	}
	// A read: no write transaction (as GET /api/ui/state).
	err := func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		if _, err := s.ownerCatalogue(ctx, q, sess, pk); err != nil {
			return err
		}
		if out.Settings, err = q.OrgRequestSettings(ctx); err != nil {
			return err
		}
		now := s.now()
		rows, err := q.PendingOrgRequests(ctx, now)
		if err != nil {
			return err
		}
		for _, x := range rows {
			o := api.OwnerOrgRequest{OrgRequest: x.R}
			if hn, err := q.OrgRequestHost(ctx, x.Host, now); err == nil {
				o.HostNode = &hn
			} else if !isNotFound(err) {
				return err
			}
			st, _, err := q.OrgSlug(ctx, x.R.Slug)
			if err != nil {
				return err
			}
			o.Archived = st == "archived"
			out.Requests = append(out.Requests, o)
		}
		return nil
	}(s.store.Q())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

// conflictOr is a 409 with msg for a write that found the row gone, taken or changed (a
// uniqueness constraint, no row updated); any other error stays what it is (500).
func conflictOr(err error, msg string) error {
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) || strings.Contains(err.Error(), "UNIQUE constraint") {
		return errConflict(msg)
	}
	return err
}

// titleSkeleton is a title as it reads: case and separators (space . _ -) ignored, and the
// usual ASCII look-alikes folded (I, l, 1, i; O, 0; rn and m; vv and w; 5 and S). Titles are
// ASCII by their rule, so this covers what a title can hold.
func titleSkeleton(t string) string {
	t = strings.ToLower(t)
	t = strings.NewReplacer(" ", "", ".", "", "_", "", "-", "", "rn", "m", "vv", "w").Replace(t)
	return strings.Map(func(r rune) rune {
		switch r {
		case '1', 'i':
			return 'l'
		case '0':
			return 'o'
		case '5':
			return 's'
		}
		return r
	}, t)
}

// orgRequestChallenge checks a proposed org_request decision before the owner is asked to tap.
func (s *Server) orgRequestChallenge(ctx context.Context, sess, id string, in api.ChallengeRequest) (canon.Action, error) {
	a := canon.Action{Object: canon.ObjectOrgRequest, Action: in.Action, ID: id, Plan: in.Plan}
	if in.Action != "create" && in.Action != canon.ActionDeny || in.TTLSeconds != 0 || in.StandingHours != 0 || in.StandingSeconds != 0 || in.Nickname != "" || in.Indefinite || in.StandingIndefinite || in.CloseBuckets != nil {
		return a, errBad("invalid organisation request decision")
	}
	if !s.store.Q().Scoped() || s.maintenance {
		return a, errNotFound()
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		_, _, err = s.orgRequestCheck(ctx, q, sess, pk, in.Action, id, in.Plan)
		return err
	})
	return a, err
}

// orgRequestCheck re-derives a decision from the store: the request is still pending and
// unexpired, the plan names exactly it (and the signing owner), and for create the host row
// is live and unchanged, and the slug, the ID and the title are still free.
func (s *Server) orgRequestCheck(ctx context.Context, q *store.Q, sess string, pk int64, action, id, plan string) (store.OrgRequestRow, *api.OrgRequestCreatePlan, error) {
	cat, err := s.ownerCatalogue(ctx, q, sess, pk)
	if err != nil {
		return store.OrgRequestRow{}, nil, err
	}
	x, err := q.OrgRequest(ctx, id)
	if err != nil {
		return x, nil, errNotFound()
	}
	now := s.now()
	if x.R.Status != api.OrgRequestPending || now.UnixMilli() >= x.R.Expires {
		return x, nil, errConflict("this request is no longer waiting (decided, withdrawn, expired or its host's enrolment ended)")
	}
	stale := errConflict("the request or the catalogue changed; reload and review again")
	if action == canon.ActionDeny {
		var p api.OrgRequestDenyPlan
		if json.Unmarshal([]byte(plan), &p) != nil || p.Owner != cat.OwnerID || p.Request != x.R.Record() {
			return x, nil, stale
		}
		return x, nil, nil
	}
	var p api.OrgRequestCreatePlan
	if json.Unmarshal([]byte(plan), &p) != nil || p.Owner != cat.OwnerID || p.Request != x.R.Record() {
		return x, nil, stale
	}
	hn, err := q.OrgRequestHost(ctx, x.Host, now)
	if err != nil {
		return x, nil, errConflict("the host's enrolment ended or was replaced: deny this request")
	}
	if p.Host != hn || p.Generation != 1 || p.Auto == nil || len(p.Auto) != 0 || p.ResultRevision != 1 {
		return x, nil, stale
	}
	if !catalogueID.MatchString(p.Org.ID) || p.Org.Slug != x.R.Slug || p.Org.Revision != 0 || !catalogueTitle.MatchString(p.Org.Title) || strings.TrimSpace(p.Org.Title) != p.Org.Title {
		return x, nil, stale
	}
	pol := p.Policy
	if pol.Default < s.cfg.TTL.MinSeconds || pol.Default > pol.Soft || pol.Soft > 315360000 || pol.StandingDefault < 0 || pol.StandingDefault > pol.StandingSoft || pol.StandingSoft > 315360000 {
		return x, nil, errBad("invalid policy duration")
	}
	if pol.StandingIndefinite {
		return x, nil, errStandingIndefinite
	}
	switch st, _, err := q.OrgSlug(ctx, x.R.Slug); {
	case err != nil:
		return x, nil, err
	case st == "active":
		return x, nil, errConflict("an organisation named " + x.R.Slug + " exists now: admit the host to it instead")
	case st == "archived":
		return x, nil, errConflict("an archived organisation has the name " + x.R.Slug + ": it cannot be created again")
	}
	if free, err := q.OrgIDFree(ctx, p.Org.ID); err != nil {
		return x, nil, err
	} else if !free {
		return x, nil, stale
	}
	// A title is what cards show first: one that reads like another organisation's would
	// make that organisation's cards ambiguous.
	titles, err := q.OrgTitles(ctx)
	if err != nil {
		return x, nil, err
	}
	for _, t := range titles {
		if titleSkeleton(t) == titleSkeleton(p.Org.Title) {
			return x, nil, errConflict("another organisation is titled " + t + ", which reads the same: choose another title")
		}
	}
	return x, &p, nil
}

// orgRequestApply applies a signed org_request decision in one immediate transaction.
func (s *Server) orgRequestApply(ctx context.Context, sess string, pk int64, sg canon.Signed, scope *orgScopeApply) error {
	if sg.V != 2 || sg.Object != canon.ObjectOrgRequest {
		return errBad("invalid organisation request signature")
	}
	if k := orgScopePlan(sg.Action); (k != nil) != (scope != nil) {
		// A plan that creates the scope key is applied only with the tap that made its KEK.
		return errConflict("stale approval; review again")
	}
	if scope != nil {
		// Scope creation and passkey wraps are serialised with rekeys.
		s.seal.scopeMu.Lock()
		defer s.seal.scopeMu.Unlock()
	}
	err := s.orgRequestTx(ctx, sess, pk, sg, scope)
	if err == nil && s.seal != nil {
		// Decided (created, admitted or denied): no key staged for it, in any session, has a
		// use any more (a keyless fallback, another tab).
		s.seal.orgScopes.dropRequest(sg.ID)
	}
	return err
}

func (s *Server) orgRequestTx(ctx context.Context, sess string, pk int64, sg canon.Signed, scope *orgScopeApply) error {
	return s.store.Tx(ctx, func(q *store.Q) error {
		x, p, err := s.orgRequestCheck(ctx, q, sess, pk, sg.Action.Action, sg.ID, sg.Plan)
		if err != nil {
			return err
		}
		now := s.now()
		if sg.Action.Action == canon.ActionDeny {
			if err := q.EndOrgRequest(ctx, x.R.ID, api.OrgRequestDenied, "", false, now); err != nil {
				return conflictOr(err, "decision no longer available")
			}
			return q.Audit(ctx, now, "owner", "org_request_deny", "org_request:"+x.R.ID, fmt.Sprintf("signer=%d nonce=%s slug=%s create=%t host=%s", pk, sg.Nonce, x.R.Slug, x.R.Create, x.R.Host))
		}
		// Exactly what organisation:create and org_host:admit write, in one transaction.
		org := api.CatalogueChange{Owner: p.Owner, Org: p.Org, Policy: &p.Policy, ResultRevision: p.ResultRevision}
		if err := q.WriteCatalogue(ctx, "organisation", "create", org, now); err != nil {
			return conflictOr(err, "an organisation with that name or ID exists now")
		}
		host := p.Host
		admit := api.CatalogueChange{Owner: p.Owner, Org: api.CatalogueNode{ID: p.Org.ID, Slug: p.Org.Slug, Title: p.Org.Title, Revision: p.ResultRevision}, Host: &host, ResultRevision: p.Generation}
		if err := q.WriteCatalogue(ctx, "org_host", "admit", admit, now); err != nil {
			return conflictOr(err, "the host's admission changed meanwhile")
		}
		if err := q.EndOrgRequest(ctx, x.R.ID, api.OrgRequestApproved, p.Org.ID, true, now); err != nil {
			return conflictOr(err, "decision no longer available")
		}
		if scope != nil {
			if err := s.checkOrgScopeStage(sess, scope.stage, x.R.ID, p.Org.ID, p.ScopeKey); err != nil {
				return err
			}
			if !bytes.Equal(scope.stage.cred, scope.signer) {
				return errForbidden("another passkey signed than the one the key was prepared for")
			}
			if err := s.writeOrgScope(ctx, q, scope.stage, pk, scope.kek); err != nil {
				return err
			}
		}
		if err := q.MarkPolicySchema(ctx); err != nil {
			return err
		}
		return q.Audit(ctx, now, "owner", "org_request_create", "org_request:"+x.R.ID, fmt.Sprintf("signer=%d nonce=%s change=%s", pk, sg.Nonce, sg.Plan))
	})
}

// orgRequestSettingsCheck re-derives a settings replacement: the signing owner, old is what
// is stored and the revision is the next one (409 otherwise), the new default policy fits the
// configured minimum, and something changes.
func (s *Server) orgRequestSettingsCheck(ctx context.Context, q *store.Q, sess string, pk int64, plan string) (api.OrgRequestSettingsPlan, error) {
	var p api.OrgRequestSettingsPlan
	cat, err := s.ownerCatalogue(ctx, q, sess, pk)
	if err != nil {
		return p, err
	}
	cur, err := q.OrgRequestSettings(ctx)
	if err != nil {
		return p, err
	}
	if json.Unmarshal([]byte(plan), &p) != nil || p.Owner != cat.OwnerID || !reflect.DeepEqual(p.Old, cur.OrgRequestSettings) || p.ResultRevision != cur.Revision+1 {
		return p, errConflict("the settings changed since this page read them; reload and review again")
	}
	if reflect.DeepEqual(p.Old, p.New) {
		return p, errBad("nothing changes")
	}
	if d := p.New.DefaultPolicy; d != nil && d.Default < s.cfg.TTL.MinSeconds {
		return p, errBad("invalid policy duration")
	}
	if d := p.New.DefaultPolicy; d != nil && d.StandingIndefinite {
		return p, errStandingIndefinite
	}
	return p, nil
}

func (s *Server) orgRequestSettingsChallenge(ctx context.Context, sess, id string, in api.ChallengeRequest) (canon.Action, error) {
	a := canon.Action{Object: canon.ObjectOrgRequestSettings, Action: in.Action, ID: id, Plan: in.Plan}
	if in.Action != "replace" || id != canon.OrgRequestSettingsID || in.TTLSeconds != 0 || in.StandingHours != 0 || in.StandingSeconds != 0 || in.Nickname != "" || in.Indefinite || in.StandingIndefinite || in.CloseBuckets != nil {
		return a, errBad("invalid organisation request settings")
	}
	if !s.store.Q().Scoped() || s.maintenance {
		return a, errNotFound()
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		_, err = s.orgRequestSettingsCheck(ctx, q, sess, pk, in.Plan)
		return err
	})
	return a, err
}

func (s *Server) orgRequestSettingsApply(ctx context.Context, sess string, pk int64, sg canon.Signed) error {
	if sg.V != 2 || sg.Object != canon.ObjectOrgRequestSettings {
		return errBad("invalid organisation request settings signature")
	}
	return s.store.Tx(ctx, func(q *store.Q) error {
		p, err := s.orgRequestSettingsCheck(ctx, q, sess, pk, sg.Plan)
		if err != nil {
			return err
		}
		if err := q.PutOrgRequestSettings(ctx, p.ResultRevision, p.New); err != nil {
			return errConflict("the settings changed meanwhile; reload and review again")
		}
		return q.Audit(ctx, s.now(), "owner", "org_request_settings", "org_request_settings:"+canon.OrgRequestSettingsID,
			fmt.Sprintf("signer=%d nonce=%s revision=%d %s", pk, sg.Nonce, p.ResultRevision, settingsWords(p.Old, p.New)))
	})
}

// settingsWords says what a settings replacement changes, old -> new, in words.
func settingsWords(old, new api.OrgRequestSettings) string {
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	pol := func(p *api.DurationPolicy) string {
		if p == nil {
			return "none (the Create organisation defaults)"
		}
		w := fmt.Sprintf("grants %ds..%ds indefinite=%t, auto-approval %ds..%ds indefinite=%t, listing %s, get %s", p.Default, p.Soft, p.Indefinite, p.StandingDefault, p.StandingSoft, p.StandingIndefinite, onOff(p.Discovery), onOff(!p.DenyGet))
		return w
	}
	return fmt.Sprintf("hosts see organisation names: %s -> %s; default policy for proposed organisations: %s -> %s", onOff(old.HostsSeeNames), onOff(new.HostsSeeNames), pol(old.DefaultPolicy), pol(new.DefaultPolicy))
}

// resolveOrgRequests is part of an org_host:admit: the host's pending requests about that
// organisation are answered by it, whichever card or page the owner admitted it from.
func (s *Server) resolveOrgRequests(ctx context.Context, q *store.Q, c api.CatalogueChange, pk int64, nonce string, now time.Time) error {
	done, err := q.ResolveOrgRequests(ctx, c.Host.ID, c.Org.ID, now)
	if err != nil {
		return err
	}
	for _, id := range done {
		if err := q.Audit(ctx, now, "owner", "org_request_admit", "org_request:"+id, fmt.Sprintf("signer=%d nonce=%s organisation=%s host=%s generation=%d", pk, nonce, c.Org.Slug, c.Host.Name, c.ResultRevision)); err != nil {
			return err
		}
	}
	return nil
}

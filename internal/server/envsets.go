package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
)

func (s *Server) envAgentRoutes(m *http.ServeMux) {
	// routePre runs pre (parsing and checks that need no store) before the write transaction:
	// nothing a host sends is compiled or checked while SQLite's write lock is held.
	routePre := func(pattern string, secret bool, pre func(*http.Request) (*http.Request, error), f func(context.Context, *store.Q, *http.Request, *store.Host) (any, error)) {
		m.Handle(pattern, s.requireHost(func(w http.ResponseWriter, r *http.Request, h *store.Host) {
			if err := s.bucketsReady(); err != nil {
				s.writeErr(w, r, s.hostNotFound(r.Context(), h, err))
				return
			}
			// No network read inside BEGIN IMMEDIATE.
			if r.Method == http.MethodPost {
				limit := int64(maxBody)
				if secret { // the routes that carry values (upload, proposals, collect)
					limit = envset.MaxUploadBody
				}
				b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
				if err != nil {
					s.writeErr(w, r, errBad("body too large or unreadable"))
					return
				}
				defer clear(b)
				r.Body = io.NopCloser(bytes.NewReader(b))
			}
			if pre != nil {
				var err error
				if r, err = pre(r); err != nil {
					s.writeErr(w, r, err)
					return
				}
			}
			ctx := r.Context()
			var out any
			call := &signCall{}
			err := s.store.Tx(ctx, func(q *store.Q) error {
				if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
					return err
				}
				if err := q.SweepEnv(ctx, s.now()); err != nil {
					return err
				}
				var err error
				out, err = f(context.WithValue(ctx, signCallKey{}, call), q, r, h)
				return err
			})
			if err != nil {
				s.writeErr(w, r, s.hostNotFound(ctx, h, err))
				return
			}
			if call.after != nil {
				call.after()
			}
			if secret {
				w.Header().Set("Cache-Control", "no-store")
			}
			writeJSON(w, 200, out)
		}))
	}
	route := func(pattern string, secret bool, f func(context.Context, *store.Q, *http.Request, *store.Host) (any, error)) {
		routePre(pattern, secret, nil, f)
	}
	route("GET /v2/env/set", false, func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		if r.URL.Query().Get("create") == "1" {
			return s.envBase(ctx, q, h.ID, r.URL.Query().Get("path"))
		}
		b, err := q.EnvBinding(ctx, h.ID, r.URL.Query().Get("path"), s.now())
		if err != nil {
			return nil, err
		}
		// Beside the binding, not in it: the binding is what requests and cards sign.
		d, err := s.revisionDelivery(ctx, q, b.Set, b.Revision)
		if err != nil {
			return nil, err
		}
		files, err := s.revisionFiles(ctx, q, b.Set, b.Revision)
		return envSetView{b, &d, files}, err
	})
	route("POST /v2/env/upload", true, s.envUpload)
	route("POST /v2/env/proposals", true, s.envPropose)
	m.Handle("GET /v2/env/proposals/{id}", s.requireHost(s.envProposalPoll))
	route("POST /v2/env/proposals/{id}/cancel", false, s.envProposalCancel)
	route("POST /v2/env/requests", false, s.envRequest)
	routePre("POST /v2/env/groups", false, s.envGroupParse, s.envGroupRequest)
	route("GET /v2/env/groups/{id}", false, s.envGroupPoll)
	route("POST /v2/env/groups/{id}/cancel", false, s.envGroupCancel)
	route("GET /v2/env/requests/{id}", false, func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleEnvRelease(ctx, h.ID, peerIP(r), r.PathValue("id"), false, s.now())
		if err == nil {
			v.OwnerNote = ownerNoteFor(ctx, q, noteEnv, v.ID, v.Status)
		}
		return v, err
	})
	route("POST /v2/env/requests/{id}/cancel", false, s.envEnd)
	route("GET /v2/env/grants/{id}", false, func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		return q.VisibleEnvRelease(ctx, h.ID, peerIP(r), r.PathValue("id"), true, s.now())
	})
	route("POST /v2/env/grants/{id}/checkin", false, s.envEnd)
	route("POST /v2/grants/{id}/collect", true, s.envCollect)
	s.describeAgentRoutes(m, route)
}

// envSetView is GET /v2/env/set: the Binding and, since 0.15.0, what `aqmas checkout
// --file` can do with its revision (docs/API.md "Checkout files").
type envSetView struct {
	envset.Binding
	FileDelivery *envset.FileDelivery `json:"file_delivery,omitempty"`
	// Files (0.19.0) are the revision's keys that are files: released only with --files.
	Files []string `json:"files,omitempty"`
}

func (s *Server) envUpload(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in envset.Upload
	if err := decodeN(r, &in, envset.MaxUploadBody); err != nil {
		return nil, err
	}
	x, err := q.EnvTicket(ctx, h.ID, ids.Hash(in.Ticket), s.now())
	if err != nil {
		return nil, err
	}
	b, err := q.EnvBinding(ctx, h.ID, x.D.Path, s.now())
	if err != nil || b.Class != "owner-device" || !reflect.DeepEqual(b, x.D.Binding) || x.D.Operation != in.Edit.Op {
		return nil, errNotFound()
	}
	defer func() {
		for i := range in.Edit.Entries {
			in.Edit.Entries[i].Value = ""
		}
	}()
	commit, err := in.Edit.Commit(b)
	if err != nil || commit != in.Commitment {
		return nil, errBad("invalid edit commitment")
	}
	x.D.Commitment = commit
	x.D.Changes, err = in.Edit.Changes(b.Names)
	if err != nil {
		return nil, errBad(err.Error())
	}
	// The plaintext is here and the commitment checked: seal each entry to the
	// set's bucket now (no bucket is opened); an unset carries its name only.
	row, err := s.ensureSetBucket(ctx, q, "env-set", b.Set, b.Org)
	if err != nil {
		return nil, err
	}
	var recs []envRecord
	if in.Edit.Op == "unset" {
		recs = []envRecord{{N: in.Edit.Entries[0].Name}}
	} else if recs, err = s.sealEntries(s.sealBucket(row), b.Set, in.Edit.Entries); err != nil {
		return nil, err
	}
	payload, err := recordsJSON(recs)
	if err != nil {
		return nil, err
	}
	blob, err := strictB64(x.D.ID, 32)
	if err != nil || len(blob) != 32 {
		return nil, errBad("invalid draft id")
	}
	if err = q.UploadEnv(ctx, x.D, ids.Hash(in.Ticket), store.CipherRecord{Blob: blob, Payload: payload, Wrap: row.ID}); err != nil {
		return nil, err
	}
	return x.D, q.Audit(ctx, s.now(), "host:"+h.Name, "env_draft_upload", "draft:"+x.D.ID, "set="+b.Set+" commitment="+commit)
}
func (s *Server) envRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in struct {
		Binding      envset.Binding
		Mode, Reason string
		TTL          int `json:"ttl_seconds"`
		// NameRules is 2 from a CLI that delivers every deliverable name (0.13.0);
		// an older CLI sends nothing and refuses, after collecting the values, any
		// name outside the 0.12 rule.
		NameRules int `json:"name_rules"`
		// FileQuote: `aqmas checkout --file --quote` (0.15.0) writes FileQuote values
		// single-quoted. An older CLI sends nothing and writes bare values only.
		FileQuote bool `json:"file_quote"`
		// Only (0.19.0) names the keys to release (sorted); absent: all of them.
		// Files (0.19.0): the CLI delivers file entries as files (--files). An older
		// CLI sends neither and is refused a release that would include a file.
		Only  []string `json:"only"`
		Files bool     `json:"files"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	b, err := q.EnvBinding(ctx, h.ID, in.Binding.Path, s.now())
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(b, in.Binding) || b.Revision == 0 || len(b.Names) == 0 {
		return nil, errConflict("revision changed or empty")
	}
	if in.NameRules < 2 && slices.ContainsFunc(b.Names, func(n string) bool { return !envset.LegacyName(n) || !envset.Deliverable(n) }) {
		// Refused before the owner is asked: such a CLI would collect the values
		// (using up the release) and then refuse them, or not expect some to be withheld.
		return nil, &apiErr{409, "upgrade_required", "this set holds names that this aqmas version does not deliver (its name rules are older than 0.13.0): upgrade aqmas on this host, then ask again"}
	}
	if err := envset.CheckOnly(in.Only, b.Names); err != nil {
		return nil, errBad(err.Error())
	}
	delivers := envset.Released(b.Names, in.Only)
	if !slices.ContainsFunc(delivers, envset.Deliverable) {
		return nil, errConflict("every name this would release is blocked, so nothing would be delivered: the owner can rename or drop them in the Vault")
	}
	allFiles, err := s.revisionFiles(ctx, q, b.Set, b.Revision)
	if err != nil {
		return nil, err
	}
	files := envset.Released(allFiles, in.Only)
	if len(files) == 0 {
		files = nil
	}
	if len(files) > 0 && !in.Files {
		// Refused before the owner is asked: a file is delivered only as a file, and a
		// CLI older than 0.19.0 would deliver it as an environment value.
		return nil, &apiErr{409, "needs_files", fmt.Sprintf("%s %s stored as files: add --files to get them as files (aqmas 0.19.0 or later), or --only to leave them out", strings.Join(files, ", "), map[bool]string{true: "is", false: "are"}[len(files) == 1])}
	}
	if in.Mode == "get" {
		// `aqmas get`: one secret's value (or, with only, one key of a set), printed by
		// the requesting process.
		if secret, err := q.IsSecret(ctx, b.Set); err != nil {
			return nil, err
		} else if len(delivers) != 1 || in.Only == nil && (!secret || len(b.Names) != 1) {
			return nil, errBad("aqmas get delivers a single secret, or one key of a set with --only NAME; this is an env set: use aqmas run (or make it a secret in the Vault)")
		}
		if _, deny, err := q.OrgFlags(ctx, b.Org, b.PolicyRevision); err != nil {
			return nil, err
		} else if deny {
			return nil, errForbidden("the owner has turned off aqmas get for this organisation: use aqmas run PATH --why ... -- COMMAND")
		}
	} else if in.Mode != "process" && in.Mode != "file" && in.Mode != "shell" {
		return nil, errBad("invalid delivery mode or reason")
	} else if in.Mode == "file" {
		// A value a checkout file cannot carry is refused before the owner is asked: after
		// the tap the CLI would collect it (using up the release) and then refuse it. Names
		// whose class was never recorded (sealed before 0.15.0) are still checked only then.
		d, err := s.revisionDelivery(ctx, q, b.Set, b.Revision)
		if err != nil {
			return nil, err
		}
		d = d.Without(slices.DeleteFunc(slices.Clone(b.Names), func(n string) bool { return slices.Contains(delivers, n) }))
		var fr *envset.FileRefusal
		if err = d.Refusal(in.FileQuote); errors.As(err, &fr) {
			fr.Broker = true // the asking CLI may predate --quote
			code := "needs_process_delivery"
			if !fr.Process {
				code = "needs_quote"
			}
			return nil, &apiErr{409, code, err.Error()}
		}
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || hasControl(in.Reason, false) {
		return nil, errBad("invalid delivery mode or reason" + textNote(in.Reason, false))
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = b.Default
	}
	if ttl == -1 {
		if !b.Forever {
			return nil, errBad("indefinite not offered")
		}
	} else if ttl < 1 {
		return nil, errBad("invalid duration")
	} else {
		ttl = min(ttl, maxFinite)
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	now := s.now()
	n, err := s.allPending(ctx, q, h.ID, now)
	if err != nil {
		return nil, err
	}
	out := envset.Release{Binding: b, ID: ids.New(), Mode: in.Mode, Peer: peer, Reason: in.Reason, TTL: ttl, Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Status: "pending", Only: in.Only, Files: files}
	// A "don't ask again" rule approves without a tap. The pending limit is
	// about cards waiting for the owner, so it is checked only without one.
	st, err := s.envStandingFor(ctx, q, h.ID, out)
	if err != nil {
		return nil, err
	}
	if st != nil {
		// A rule replaces the owner's tap, not every limit: a host cannot pile up
		// releases nobody collects, nor loop on approvals.
		waiting, recent, err := q.EnvStandingLoad(ctx, st.ID, now, now.Add(secs(s.cfg.TTL.PendingExpirySeconds)-time.Hour))
		if err != nil {
			return nil, err
		}
		if waiting >= MaxStandingUncollected {
			return nil, &apiErr{429, "rate_limited", fmt.Sprintf("%d releases approved without a tap are still waiting to be collected: collect them or let them expire before asking again", waiting)}
		}
		if recent >= MaxStandingPerHour {
			return nil, &apiErr{429, "rate_limited", fmt.Sprintf("this don't-ask-again rule has approved %d releases in the last hour, its limit: wait, or ask the owner", recent)}
		}
	}
	if st == nil && n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	if err = q.NewEnvRelease(ctx, h.ID, out); err != nil {
		return nil, err
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "env_request", "request:"+out.ID, b.Path+" mode="+out.Mode+releaseShape(out)); err != nil {
		return out, err
	}
	if st == nil {
		// Only after commit: the page refreshes and the owner is told.
		if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
			c.after = func() {
				s.bcast.notify()
				s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s wants the values of %s (%s)%s [ref %s]", h.Name, b.Path, out.Mode, releaseShape(out), ref(out.ID)), URL: s.cfg.PublicBaseURL + "/",
					ID: out.ID, Host: h.Name, Kind: pkEnvRelease})
			}
		}
		// Last: it wraps the hook set above (shadow vetting, docs/LLM-VETTING.md).
		s.vetAfter(ctx, "env-release", out.ID)
		return out, nil
	}
	// Never longer than the owner signed: a longer request gets the signed TTL.
	ttl = min(ttl, st.MaxTTL)
	until := now.Add(secs(ttl)).UnixMilli()
	if err = q.ApproveEnvBy(ctx, out.ID, ids.New(), st.ID, ttl, until); err != nil {
		return nil, err
	}
	if err = q.UseEnvStanding(ctx, st.ID, now); err != nil {
		return nil, err
	}
	// The release has its own hold until it is collected, as after a tap.
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		row, hold := st.row, s.envHold(out.ID, until)
		c.after = func() { s.seal.pool.hold(bucketSealID(row), hold); s.bcast.notify() }
	}
	// The answer is "pending" as for every new release (every CLI expects that
	// of a request it just made); its first poll finds it approved.
	s.vetAfter(ctx, "env-release", out.ID)
	return out, q.Audit(ctx, now, "system", "env_auto_approve", "request:"+out.ID, fmt.Sprintf("%s revision=%d mode=%s standing=%s host=%s ttl=%d from=%s", b.Path, b.Revision, out.Mode, st.ID, h.Name, ttl, peer))
}

// releaseShape is " only=A,B files=C" for a release that uses them ("" otherwise): names
// only, for notices and the audit log.
func releaseShape(r envset.Release) string {
	out := ""
	if r.Only != nil {
		out += " only=" + strings.Join(r.Only, ",")
	}
	if r.Files != nil {
		out += " files=" + strings.Join(r.Files, ",")
	}
	return out
}

// Limits on what one "don't ask again" rule issues without a tap.
const (
	MaxStandingUncollected = 4
	MaxStandingPerHour     = 60
)

type envRule struct {
	envset.Standing
	row store.BucketRow
}

// envStandingFor finds the "don't ask again" rule that approves r, or nil:
// same enrolment and observed address, same delivery mode, the exact binding
// the owner approved (set, revision and key names, admission, policy), a
// finite TTL (the release is capped at the signed one), and the set's bucket
// open (a rule issues without a tap only while its bucket is open, like every
// standing rule).
func (s *Server) envStandingFor(ctx context.Context, q *store.Q, host int64, r envset.Release) (*envRule, error) {
	rules, err := q.ActiveEnvStanding(ctx, host, r.Set, s.now())
	if err != nil || len(rules) == 0 {
		return nil, err
	}
	row, err := q.BucketByRef(ctx, "env-set", r.Set)
	if err != nil || !s.seal.pool.isOpen(bucketSealID(row)) {
		return nil, nil
	}
	if limit, err := q.StandingCap(ctx, r.Set); err != nil || limit == 0 {
		return nil, err
	}
	for _, st := range rules {
		if st.Mode == r.Mode && st.Peer == r.Peer && r.TTL > 0 && reflect.DeepEqual(st.Binding, r.Binding) && onlyCovers(st.Only, r.Only) {
			return &envRule{st, row}, nil
		}
	}
	return nil, nil
}

// onlyCovers reports whether a rule made with only list rule releases everything a request
// with only list asked asks for: a rule for every key covers any request, a rule for some
// keys only requests for some of those.
func onlyCovers(rule, asked []string) bool {
	if rule == nil {
		return true
	}
	return asked != nil && !slices.ContainsFunc(asked, func(n string) bool { return !slices.Contains(rule, n) })
}

// revokeUnder finishes ending rules: the releases they approved that are not
// collected yet are revoked, and the rules' and those releases' holds dropped.
func (s *Server) revokeUnder(ctx context.Context, q *store.Q, rules ...string) error {
	released, err := q.RevokeEnvUnder(ctx, rules...)
	if err != nil {
		return err
	}
	refs := make([]string, 0, len(rules)+len(released))
	for _, r := range rules {
		refs = append(refs, "envstanding:"+r)
	}
	for _, id := range released {
		refs = append(refs, "env:"+id)
	}
	s.seal.pool.release(refs...)
	return nil
}

func envStandingHold(st envset.Standing) bucketHold {
	return bucketHold{Kind: "standing", Ref: "envstanding:" + st.ID, Reason: "don't-ask-again rule for " + st.Host, Many: "%d don't-ask-again rules", Until: time.UnixMilli(st.Expires).UTC()}
}

// envRearmHold is the hold of a live rule that an approval's tap re-arms.
func envRearmHold(st envset.Standing) bucketHold {
	h := envStandingHold(st)
	h.Reason, h.Many = "re-arms don't-ask-again rule for "+st.Host, "re-arms %d don't-ask-again rules"
	return h
}
func (s *Server) envEnd(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	grant := strings.HasSuffix(r.URL.Path, "/checkin")
	v, err := q.VisibleEnvRelease(ctx, h.ID, peerIP(r), r.PathValue("id"), grant, s.now())
	if err != nil {
		return nil, err
	}
	status := "cancelled"
	if grant {
		status = "revoked"
	}
	if err = q.DecideEnv(ctx, v.ID, status, "", 0, 0); err != nil {
		return nil, errConflict("release no longer active")
	}
	s.releaseAfter(ctx, "env:"+v.ID)
	return api.OK{OK: true}, q.Audit(ctx, s.now(), "host:"+h.Name, "env_"+status, "request:"+v.ID, v.Path)
}

// releaseAfter drops holds once the caller's transaction has committed.
func (s *Server) releaseAfter(ctx context.Context, refs ...string) {
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil && s.sealServing() {
		prev := c.after
		c.after = func() {
			if prev != nil {
				prev()
			}
			s.seal.pool.release(refs...)
		}
	}
}
func (s *Server) envCollect(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	v, err := q.VisibleEnvRelease(ctx, h.ID, peerIP(r), r.PathValue("id"), true, s.now())
	if err != nil {
		return nil, err
	}
	if v.Status != "approved" || v.Consumed {
		return nil, errConflict("grant expired, revoked or already collected")
	}
	all, err := s.values(ctx, q, v.Binding)
	if err != nil {
		return nil, err
	}
	// Exactly what the owner approved: the keys in only (all without it), and a file
	// only if the release says it is one (the revision is the one bound, so this holds
	// unless the database was edited; then nothing is delivered).
	all = slices.DeleteFunc(all, func(e envset.Entry) bool { return v.Only != nil && !slices.Contains(v.Only, e.Name) })
	if !slices.Equal(envset.FileNames(all), v.Files) {
		clear(all)
		return nil, errConflict("the release does not match the set's files")
	}
	// A blocked name is never delivered, whatever approved the release (a tap or a
	// "don't ask again" rule): it is withheld until the owner renames or drops it.
	entries, withheld := []envset.Entry{}, []string{}
	for _, e := range all {
		if envset.Deliverable(e.Name) {
			entries = append(entries, e)
		} else {
			withheld = append(withheld, e.Name)
			e.Value = ""
		}
	}
	clear(all)
	if err = q.ConsumeEnv(ctx, v.Grant, s.now()); err != nil {
		return nil, errConflict("grant no longer collectible")
	}
	v.Consumed = true
	s.releaseAfter(ctx, "env:"+v.ID)
	detail := fmt.Sprintf("%s revision=%d enrollment=%s%s", v.Path, v.Revision, v.Enrollment, releaseShape(v))
	if len(withheld) > 0 {
		detail += " withheld=" + strings.Join(withheld, ",")
	}
	return envset.Collection{Release: v, Entries: entries, Withheld: withheld}, q.Audit(ctx, s.now(), "host:"+h.Name, "env_collect_"+v.Mode, "grant:"+v.Grant, detail)
}

func (s *Server) envWebRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "POST /api/ui/seal/env/ticket", s.envTicket)
	for path, fn := range map[string]capHandler{"GET /api/ui/seal/env/state": s.envState, "POST /api/ui/seal/env/challenge": s.envChallenge, "POST /api/ui/seal/env/finish": s.envFinish,
		"POST /api/ui/seal/env/group/challenge": s.envGroupChallenge, "POST /api/ui/seal/env/group/finish": s.envGroupFinish} {
		s.sealedEndpoint(m, path, fn)
	}
}
func (s *Server) envTicket(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct{ Path, Operation, Enrollment string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !envset.ValidPath(in.Path) || in.Operation != "import" && in.Operation != "put" && in.Operation != "unset" {
		return nil, errBad("invalid upload scope")
	}
	id := seal.RandomID()
	ticket := ids.Secret(32)
	var draft envset.Draft
	err := s.store.Tx(ctx, func(q *store.Q) error {
		row, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		if err = s.sealOwner(ctx, q, sess, row); err != nil {
			return err
		}
		host, err := q.EnvHost(ctx, in.Enrollment)
		if err != nil {
			return err
		}
		b, err := q.EnvBinding(ctx, host, in.Path, s.now())
		if err != nil || b.Class != "owner-device" {
			return errNotFound()
		}
		if secret, err := q.IsSecret(ctx, b.Set); err != nil {
			return err
		} else if secret {
			return errBad("a secret is replaced in the Vault, not from the CLI")
		}
		draft = envset.Draft{Binding: b, ID: encodeID(id[:]), Operation: in.Operation, Expires: s.now().Add(5 * time.Minute).UnixMilli()}
		return q.NewEnvTicket(ctx, sess, host, draft, ids.Hash(ticket))
	})
	return map[string]any{"ticket": ticket, "draft": draft}, err
}
func (s *Server) envState(ctx context.Context, r *http.Request, sess string) (any, error) {
	var drafts []envset.Draft
	var releases []envset.Release
	var standing []envset.Standing
	var proposals []envset.Proposal
	var groups []envset.Group
	caps := map[string]int{}
	files := map[string]envset.FileDelivery{}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		if err = s.sealOwner(ctx, q, sess, pk); err != nil {
			return err
		}
		if err = q.SweepEnv(ctx, s.now()); err != nil {
			return err
		}
		drafts, err = q.Drafts(ctx, sess, s.now())
		if err != nil {
			return err
		}
		if releases, err = q.OwnerEnvReleases(ctx); err != nil {
			return err
		}
		if standing, err = q.ActiveEnvStanding(ctx, 0, "", s.now()); err != nil {
			return err
		}
		if proposals, err = q.PendingEnvProposals(ctx, s.now()); err != nil {
			return err
		}
		if groups, err = q.PendingEnvGroups(ctx, s.now()); err != nil {
			return err
		}
		for _, g := range groups {
			for _, b := range g.Members {
				if caps[b.Set], err = q.StandingCap(ctx, b.Set); err != nil {
					return err
				}
			}
		}
		// What each waiting card may offer: its set's "longest don't-ask-again".
		for _, r := range releases {
			if caps[r.Set], err = q.StandingCap(ctx, r.Set); err != nil {
				return err
			}
		}
		files, err = s.cardDelivery(ctx, q, sess, drafts, releases, proposals, groups)
		return err
	})
	// A card offers no more than the broker accepts: the set's limit, within the configured
	// ceiling (a limit set before [ttl] rule_max_hours was lowered may be longer).
	for set, c := range caps {
		caps[set] = min(c, s.ruleMaxSeconds())
	}
	return map[string]any{"drafts": drafts, "releases": releases, "standing": standing, "standing_caps": caps, "proposals": proposals, "groups": groups, "file_delivery": files}, err
}

// cardDelivery is what `aqmas checkout --file` could do with what each card is about, by
// card ID: a release's revision (without withheld names), and the values a proposal or a
// staged draft sends (the names as sent; a rename at review keeps the value's class), and
// each member of a multi-set request under "GROUP/SET".
func (s *Server) cardDelivery(ctx context.Context, q *store.Q, sess string, drafts []envset.Draft, releases []envset.Release, proposals []envset.Proposal, groups []envset.Group) (map[string]envset.FileDelivery, error) {
	out := map[string]envset.FileDelivery{}
	for _, g := range groups {
		for _, b := range g.Members {
			d, err := s.revisionDelivery(ctx, q, b.Set, b.Revision)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out[g.ID+"/"+b.Set] = d
		}
	}
	sent := func(id, op string, payload []byte) error {
		if op == "unset" {
			return nil
		}
		recs, err := parseRecords(payload, true)
		if err != nil {
			return err
		}
		out[id] = fileDelivery(recs)
		return nil
	}
	for _, r := range releases {
		d, err := s.revisionDelivery(ctx, q, r.Set, r.Revision)
		if errors.Is(err, store.ErrNotFound) {
			continue // a revision the card cannot be approved for any more
		}
		if err != nil {
			return nil, err
		}
		out[r.ID] = d
	}
	for _, p := range proposals {
		x, err := q.EnvProposal(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		if err = sent(p.ID, p.Operation, x.Record.Payload); err != nil {
			return nil, err
		}
	}
	for _, d := range drafts {
		x, err := q.EnvDraft(ctx, sess, d.ID, s.now())
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err = sent(d.ID, d.Operation, x.Record.Payload); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type envChoice struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	TTL    int    `json:"ttl_seconds"`
	// Standing ("don't ask again for ...") rides an approval; it is in the
	// signed text only when chosen, so an approval without it reads as before.
	Standing int `json:"standing_seconds,omitempty"`
	// Drop and Rename (0.13.0) are the owner's choices on the names a proposal or a draft
	// sends (envset.Review). A commit always signs them, empty or not, with the outcome
	// they give (result_changes, result_names, result_withheld); no other decision takes
	// them. Flat keys and arrays only: the page checks the canonical with a key list.
	Drop   []string    `json:"drop,omitempty"`
	Rename [][2]string `json:"rename,omitempty"`
}

// review is the choice's envset.Review, never nil.
func (in envChoice) review() envset.Review {
	rv := envset.Review{Drop: in.Drop, Rename: []envset.Rename{}}
	if rv.Drop == nil {
		rv.Drop = []string{}
	}
	for _, r := range in.Rename {
		rv.Rename = append(rv.Rename, envset.Rename{From: r[0], To: r[1]})
	}
	return rv
}

// renamePairs is a review's renames as the signed text has them: [from, to] pairs.
func renamePairs(rs []envset.Rename) [][2]string {
	out := [][2]string{}
	for _, r := range rs {
		out = append(out, [2]string{r.From, r.To})
	}
	return out
}

// committing reports a decision that writes a revision from a proposal or a draft.
func (in envChoice) committing() bool { return in.Action == "proposal-commit" || in.Action == "commit" }

// envOutcome is what a commit with the owner's review does to the set (envset.Resolve),
// checked against the store as it is now. Only for committing decisions.
func (s *Server) envOutcome(ctx context.Context, q *store.Q, sess string, in envChoice) (envset.Outcome, error) {
	if in.Action == "proposal-commit" {
		x, err := q.EnvProposal(ctx, in.ID)
		if err != nil {
			return envset.Outcome{}, err
		}
		p, err := s.planCommit(ctx, q, x, in.review())
		return p.out, err
	}
	x, err := q.EnvDraft(ctx, sess, in.ID, s.now())
	if err != nil {
		return envset.Outcome{}, err
	}
	p, err := s.planDraft(ctx, q, x, in.review())
	return p.out, err
}

func (s *Server) envReview(ctx context.Context, q *store.Q, sess string, pk int64, in envChoice) (string, error) {
	if err := s.sealOwner(ctx, q, sess, pk); err != nil {
		return "", err
	}
	if err := q.SweepEnv(ctx, s.now()); err != nil {
		return "", err
	}
	if in.Standing != 0 && in.Action != "approve" {
		return "", errBad("unexpected standing duration")
	}
	if !in.committing() && len(in.Drop)+len(in.Rename) > 0 {
		return "", errBad("only a commit drops or renames names")
	}
	switch in.Action {
	case "standing-revoke":
		st, err := q.EnvStanding(ctx, in.ID, s.now())
		if err != nil {
			return "", errConflict("that rule has ended; reload")
		}
		if err = q.IsOrgOwner(ctx, st.Org, sess, pk, s.now()); err != nil {
			return "", errForbidden("organisation approval required")
		}
		if in.TTL != 0 {
			return "", errBad("unexpected duration")
		}
		st.Uses = 0 // a use between review and tap does not change what is signed
		return reviewJSON(st)
	case "proposal-commit", "proposal-discard":
		return s.reviewProposal(ctx, q, sess, pk, in)
	case "commit", "discard":
		x, err := q.EnvDraft(ctx, sess, in.ID, s.now())
		if err != nil {
			return "", err
		}
		if in.Action == "commit" {
			b, err := q.EnvBinding(ctx, x.Host, x.D.Path, s.now())
			if err != nil || b.Class != "owner-device" || !reflect.DeepEqual(b, x.D.Binding) {
				return "", errConflict("draft base revision or admission changed")
			}
		}
		return reviewJSON(x.D)
	case "approve", "deny", "revoke":
		v, host, err := q.EnvRelease(ctx, in.ID, false)
		if err != nil {
			return "", err
		}
		if err = q.IsOrgOwner(ctx, v.Org, sess, pk, s.now()); err != nil {
			return "", errForbidden("organisation approval required")
		}
		if in.Action == "revoke" && v.Status != "approved" || in.Action != "revoke" && v.Status != "pending" {
			return "", errConflict("decision no longer available")
		}
		if in.Action == "approve" {
			b, err := q.EnvBinding(ctx, host, v.Path, s.now())
			if err != nil || !reflect.DeepEqual(b, v.Binding) {
				return "", errConflict("admission or revision changed")
			}
			if in.TTL == -1 {
				if !b.Forever || v.TTL != -1 {
					return "", errBad("indefinite not available")
				}
			} else if in.TTL <= 0 || in.TTL > maxFinite || v.TTL > 0 && in.TTL > v.TTL {
				return "", errBad("duration exceeds request")
			}
			if in.Standing != 0 {
				limit, err := q.StandingCap(ctx, v.Set)
				if err != nil {
					return "", err
				}
				if in.Standing < 60 || in.Standing > limit || !s.standingWithinCeiling(in.Standing) || in.TTL <= 0 {
					return "", errBad("don't-ask-again is off for this set, or longer than its limit")
				}
			}
		} else if in.TTL != 0 {
			return "", errBad("unexpected duration")
		}
		v.Reason = ""
		return reviewJSON(v)
	default:
		return "", errBad("unknown env decision")
	}
}
func (s *Server) envChallenge(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in envChoice
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var meta string
	var outcome envset.Outcome
	var needs []bucketNeed
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		if meta, err = s.envReview(ctx, q, sess, pk, in); err != nil {
			return err
		}
		if in.committing() {
			// Everything the commit checks, with the owner's review, before the tap.
			if outcome, err = s.envOutcome(ctx, q, sess, in); err != nil {
				return err
			}
		}
		if in.Action == "approve" {
			needs, err = s.envApproveNeeds(ctx, q, in)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	text, _ := s.envText(in, meta, outcome)
	return s.beginTap(ctx, sess, "env", in.Action, text, needs, nil)
}

// envApproveNeeds: the set's bucket stays open until the release is collected, revoked or
// ten minutes pass (§5), and the tap re-arms the set's rules that were waiting for it.
func (s *Server) envApproveNeeds(ctx context.Context, q *store.Q, in envChoice) ([]bucketNeed, error) {
	v, _, err := q.EnvRelease(ctx, in.ID, false)
	if err != nil {
		return nil, err
	}
	row, err := s.setRow(ctx, q, "env-set", v.Set)
	if err != nil {
		return nil, err
	}
	until := int64(0)
	if in.TTL > 0 {
		until = s.now().Add(secs(in.TTL)).UnixMilli()
	}
	holds := []bucketHold{s.envHold(in.ID, until)}
	if in.Standing > 0 {
		holds = append(holds, envStandingHold(envset.Standing{ID: in.ID, Binding: v.Binding, Expires: s.now().Add(secs(in.Standing)).UnixMilli()}))
	}
	rules, err := q.ActiveEnvStanding(ctx, 0, v.Set, s.now())
	if err != nil {
		return nil, err
	}
	for _, st := range rules {
		holds = append(holds, envRearmHold(st))
	}
	return []bucketNeed{s.need(row, holds...)}, nil
}

// envText is the signed text of an env decision (v3 review object "env").
func (s *Server) envText(in envChoice, meta string, outcome envset.Outcome) (string, error) {
	m := s.reviewFields("env", in.Action, in.ID)
	m["metadata"], m["ttl_seconds"] = meta, in.TTL
	if in.committing() {
		m["drop"], m["rename"] = in.review().Drop, renamePairs(in.review().Rename)
		m["result_changes"], m["result_names"], m["result_withheld"] = outcome.Changes, outcome.Names, outcome.Withheld
	}
	if in.Standing > 0 {
		m["standing_seconds"] = in.Standing
	}
	return reviewJSON(m)
}
func (s *Server) envFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := cleanOwnerNote(in.Note); err != nil { // before the tap is spent
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "env", in)
	if err != nil {
		return nil, err
	}
	defer func() { settle(err == nil) }()
	var m struct {
		envChoice
		Metadata     string
		Epoch        seal.ID
		Installation seal.ID
		Changes      *string  `json:"result_changes"`
		Names        []string `json:"result_names"`
		Withheld     []string `json:"result_withheld"`
	}
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Epoch != s.seal.opens.Epoch() || m.Installation != s.seal.installation {
		err = errBad("invalid env decision")
		return nil, err
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		meta, err := s.envReview(ctx, q, sess, pk, m.envChoice)
		if err != nil || meta != m.Metadata {
			return errConflict("env proposal changed; review again")
		}
		if m.committing() {
			// The signed outcome is the one the commit gives now.
			got, err := s.envOutcome(ctx, q, sess, m.envChoice)
			if err != nil || m.Changes == nil || got.Changes != *m.Changes || !slices.Equal(got.Names, m.Names) || !slices.Equal(got.Withheld, m.Withheld) {
				return errConflict("env proposal changed; review again")
			}
		} else if m.Changes != nil || m.Names != nil || m.Withheld != nil {
			return errBad("invalid env decision")
		}
		// The owner's reason for refusing a release or a proposal an agent made.
		noteKind := map[string]string{"deny": noteEnv, "proposal-discard": noteEnvProposal}[m.Action]
		if err := s.noteTx(ctx, q, noteKind, m.ID, in.Note, noteKind != ""); err != nil {
			return err
		}
		switch m.Action {
		case "proposal-commit":
			if err = s.commitProposal(ctx, q, m.ID, m.review()); err == nil {
				// Proposals to create what this one just created end now, not
				// at the next sweep: their hosts are waiting.
				err = q.SweepEnv(ctx, s.now())
			}
		case "proposal-discard":
			if err = q.EndEnvProposal(ctx, m.ID, "discarded", 0); err != nil {
				err = errConflict("decision no longer available")
			}
		case "discard":
			err = q.DeleteEnvDraft(ctx, m.ID, sess)
		case "commit":
			x, err2 := q.EnvDraft(ctx, sess, m.ID, s.now())
			if err2 != nil {
				return err2
			}
			err = s.commitDraft(ctx, q, x, m.review())
		case "approve":
			until := untilRevoked
			if m.TTL > 0 {
				until = s.now().Add(secs(m.TTL))
			}
			if err = q.DecideEnv(ctx, m.ID, "approved", ids.New(), m.TTL, until.UnixMilli()); err == nil && m.Standing > 0 {
				v, host, err2 := q.EnvRelease(ctx, m.ID, false)
				if err2 != nil {
					return err2
				}
				now := s.now()
				err = q.NewEnvStanding(ctx, host, envset.Standing{Binding: v.Binding, ID: v.ID, Mode: v.Mode, Peer: v.Peer, MaxTTL: m.TTL, Created: now.UnixMilli(), Expires: now.Add(secs(m.Standing)).UnixMilli(), Only: v.Only})
			}
		case "standing-revoke":
			var n int
			if n, err = q.RevokeEnvStanding(ctx, s.now(), m.ID); err == nil && n == 0 {
				err = errConflict("that rule has ended; reload")
			}
			if err == nil {
				// What the rule issued and nobody collected ends with it.
				err = s.revokeUnder(ctx, q, m.ID)
			}
		case "deny":
			err = q.DecideEnv(ctx, m.ID, "denied", "", 0, 0)
		case "revoke":
			// Revoking a release also ends the rule its approval created and
			// the rule that approved it, as revoking a grant does.
			by, err2 := q.EnvReleaseStanding(ctx, m.ID)
			if err2 != nil {
				return err2
			}
			if err = q.DecideEnv(ctx, m.ID, "revoked", "", 0, 0); err == nil {
				_, err = q.RevokeEnvStanding(ctx, s.now(), m.ID, by)
			}
			if err == nil {
				s.seal.pool.release("env:" + m.ID)
				err = s.revokeUnder(ctx, q, m.ID, by)
			}
		}
		if err != nil {
			return err
		}
		return q.Audit(ctx, s.now(), "owner", "env_"+strings.ReplaceAll(m.Action, "-", "_"), "env:"+m.ID, fmt.Sprintf("passkey=%d canonical=%s", pk, c.Canonical))
	})
	if err == nil {
		s.bcast.notify()
		s.notify.Send("aqmas: env decision", "Applied "+m.Action+" [ref "+ref(m.ID)+"]", s.cfg.PublicBaseURL+"/")
	}
	return api.OK{OK: true}, err
}

func (s *Server) allPending(ctx context.Context, q *store.Q, host int64, now time.Time) (int, error) {
	n, err := q.CountPendingRequests(ctx, host, now)
	if q.Scoped() && err == nil {
		// Organisation requests (orgrequests.go) count with everything else.
		o, err := q.OrgRequestsPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		n += o
		// So do SSH target proposals (targetproposals.go).
		t, err := q.TargetProposalsPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		n += t
	}
	if s.seal != nil && err == nil {
		e, err := q.EnvPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		g, err := q.SignPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		p, err := q.EnvProposalsPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		gr, err := q.EnvGroupsPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		p += gr
		d, err := q.DescribePending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		gh, err := q.GHPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		fj, err := q.FJPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		lin, err := q.LinPending(ctx, host, now)
		if err != nil {
			return 0, err
		}
		del, err := q.ItemDeletionsPending(ctx, host, now)
		return n + e + g + p + d + gh + fj + lin + del, err
	}
	return n, err
}

// commitDraft merges a CLI draft into the next revision without opening the
// bucket: the draft's entries were sealed at upload (where the commitment was
// checked against the plaintext); unchanged entries keep their ciphertext.
func (s *Server) commitDraft(ctx context.Context, q *store.Q, x store.StagedEnv, rv envset.Review) error {
	p, err := s.planDraft(ctx, q, x, rv)
	if err != nil {
		return err
	}
	return s.writeRevision(ctx, q, x.D.Binding, p.row, p.recs)
}

// draftPlan is a draft commit that would succeed now, with the owner's review applied.
type draftPlan struct {
	row  store.BucketRow
	recs []envRecord
	out  envset.Outcome
}

// planDraft runs every check of a draft commit without writing (the review before the
// tap and the commit both use it): the sealed records are the reviewed edit, the review
// leaves every kept name deliverable (envset.Resolve), and the result fits an env set.
func (s *Server) planDraft(ctx context.Context, q *store.Q, x store.StagedEnv, rv envset.Review) (draftPlan, error) {
	var p draftPlan
	var err error
	if p.row, err = s.setRow(ctx, q, "env-set", x.D.Set); err != nil {
		return p, err
	}
	if !bytes.Equal(x.Record.Wrap, p.row.ID) {
		return p, errConflict("the draft was sealed to another key; upload it again")
	}
	if secret, err := q.IsSecret(ctx, x.D.Set); err != nil {
		return p, err
	} else if secret {
		return p, errConflict("a secret is replaced in the Vault, not from the CLI")
	}
	unset := x.D.Operation == "unset"
	recs, err := parseRecords(x.Record.Payload, !unset)
	if err != nil {
		return p, err
	}
	if (x.D.Operation == "put" || unset) && len(recs) != 1 {
		return p, errConflict("edit commitment or manifest mismatch")
	}
	names := make([]envset.Entry, len(recs))
	for i, r := range recs {
		names[i] = envset.Entry{Name: r.N}
	}
	changes, err := envset.Edit{Op: x.D.Operation, Entries: names}.Changes(x.D.Names)
	if err != nil || changes != x.D.Changes {
		return p, errConflict("edit commitment or manifest mismatch")
	}
	if p.out, err = envset.Resolve(x.D.Operation, recordNames(recs), x.D.Names, rv); err != nil {
		return p, errBad(err.Error())
	}
	old, _, err := s.revisionRecords(ctx, q, x.D.Binding)
	if err != nil {
		return p, err
	}
	p.recs = mergeRecords(old, x.D.Operation, applyReview(recs, rv), nil)
	if err = checkRecordLimits(p.recs); err != nil {
		return p, err
	}
	if !slices.Equal(recordNames(p.recs), p.out.Names) {
		return p, errConflict("edit commitment or manifest mismatch")
	}
	return p, nil
}

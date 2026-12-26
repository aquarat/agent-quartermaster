package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Descriptions on Vault items (docs/API.md "Descriptions on Vault items"; decision
// 261205-093808-01 items 10 and 11). A description says what an item is for. It decides
// nothing: no code path here or anywhere else reads one to resolve, route, approve or limit
// anything, and the vetting input has no field for it. The owner writes one with a tap over
// a v3 Vault text (`describe`); a host admitted to the item's organisation may propose one,
// which the owner accepts (possibly edited) or discards with a tap. Hosts read descriptions
// only where the organisation lets hosts list what they can ask for, marked untrusted.

const (
	// describeTTL is how long a proposal waits for the owner (as an env proposal).
	describeTTL = ProposalTTL
	// describePerHour is how many proposals one host may make in an hour.
	describePerHour = 10
)

const pkDescribeProposal = "describe-proposal"

func init() { pendingWords[pkDescribeProposal] = "to describe an item" }

// descMap is a description as signed metadata: keys sorted at every level (reviewJSON sorts
// map keys, not struct fields).
func descMap(d describe.Description) map[string]any {
	facts := make([]map[string]any, len(d.Facts))
	for i, f := range d.Facts {
		facts[i] = map[string]any{"label": f.Label, "value": f.Value}
	}
	return map[string]any{"facts": facts, "text": d.Text, "url": d.URL}
}

// describeReview is what the owner signs for one of the three describe actions.
type describeReview struct {
	Target      store.VaultTarget
	Path        string
	Old         describe.Description
	OldRevision int
	// A proposal's: who proposed it and what.
	Host, Enrollment, Address string
	Proposed                  describe.Description
	// What is written (describe, describe-accept).
	New describe.Description
}

// metadata is the signed metadata of action (docs/API.md "Vault actions").
func (r describeReview) metadata(action string) (string, error) {
	m := targetFields(r.Target)
	m["path"], m["old"], m["old_revision"] = r.Path, descMap(r.Old.Normal()), r.OldRevision
	switch action {
	case "describe":
		m["new"], m["result_revision"] = descMap(r.New.Normal()), r.OldRevision+1
	case "describe-accept", "describe-discard":
		m["host"], m["enrollment"], m["address"], m["proposed"] = r.Host, r.Enrollment, r.Address, descMap(r.Proposed.Normal())
		if action == "describe-accept" {
			m["new"], m["edited"], m["result_revision"] = descMap(r.New.Normal()), !describe.Equal(r.New.Normal(), r.Proposed.Normal()), r.OldRevision+1
		}
	default:
		return "", errBad("unknown describe action")
	}
	return reviewJSON(m)
}

func current(t store.DescribeTarget) describe.Item {
	if t.Description == nil {
		return describe.Item{Description: describe.Description{}.Normal()}
	}
	return *t.Description
}

// forHost is a description as hosts see it.
func forHost(d *describe.Item) *describe.ForHost {
	if d == nil || d.Revision == 0 {
		return nil
	}
	return &describe.ForHost{Untrusted: true, Description: d.Description.Normal(), Revision: d.Revision}
}

// reviewDescribe validates one describe choice against the store and returns the review
// (vaultReview signs its metadata). owner checks the organisation's approver.
func (s *Server) reviewDescribe(ctx context.Context, q *store.Q, owner func(string) error, c vaultChoice) (describeReview, error) {
	var r describeReview
	chosen := describe.Description{Text: c.Text, URL: c.URL, Facts: c.Facts}.Normal()
	switch c.Action {
	case "describe":
		t, err := q.DescribeTarget(ctx, c.ID)
		if err != nil {
			return r, err
		}
		if err = owner(t.OrgID); err != nil {
			return r, err
		}
		cur := current(t)
		if c.DescriptionRevision == nil {
			return r, errBad("name the description revision you are changing")
		}
		if *c.DescriptionRevision != cur.Revision {
			return r, errConflict("the description changed since you opened it; reload and edit again")
		}
		if p := chosen.Problem(); p != "" {
			return r, errBad(p)
		}
		if describe.Equal(chosen, cur.Description.Normal()) {
			return r, errBad("the description is unchanged")
		}
		return describeReview{Target: t.VaultTarget, Path: t.Path, Old: cur.Description, OldRevision: cur.Revision, New: chosen}, nil
	case "describe-accept", "describe-discard":
		x, err := q.DescribeProposal(ctx, c.ID)
		if err != nil {
			return r, err
		}
		now := s.now()
		if x.P.Status != "pending" || now.UnixMilli() >= x.P.Expires {
			return r, errConflict("decision no longer available")
		}
		t, err := q.DescribeTarget(ctx, x.SetID)
		if err != nil {
			return r, errConflict(describe.EndRemoved + ": reload")
		}
		if err = owner(t.OrgID); err != nil {
			return r, err
		}
		cur := current(t)
		r = describeReview{Target: t.VaultTarget, Path: t.Path, Old: cur.Description, OldRevision: cur.Revision, Host: x.P.Host, Enrollment: x.Enrollment, Address: x.P.Address, Proposed: x.P.Sent.Apply(cur.Description)}
		if c.Action == "describe-discard" {
			if c.Text != "" || c.URL != "" || len(c.Facts) > 0 {
				return r, errBad("a discard takes no description")
			}
			return r, nil
		}
		if cur.Revision != x.P.BaseRevision {
			return r, errConflict(describe.EndChanged + ": discard it")
		}
		if ok, err := q.HostInOrg(ctx, x.HostID, t.OrgID, now); err != nil {
			return r, err
		} else if !ok {
			return r, errConflict(describe.EndAdmission + ": discard it")
		}
		if p := chosen.Problem(); p != "" {
			return r, errBad(p)
		}
		if describe.Equal(chosen, cur.Description.Normal()) {
			return r, errBad("that is the current description: discard the proposal instead")
		}
		r.New = chosen
		return r, nil
	}
	return r, errBad("unknown describe action")
}

// applyDescribe applies a describe action the owner signed (the caller has compared the
// metadata it re-derived with the signed one). It returns the result and what the audit row
// and the notification say.
func (s *Server) applyDescribe(ctx context.Context, q *store.Q, pk int64, action, id string, r describeReview, now time.Time) (out any, auditAction, auditObject, detail, note string, err error) {
	rev := r.OldRevision + 1
	var ended []string
	switch action {
	case "describe":
		if ended, err = q.WriteDescription(ctx, r.Target.SetID, rev, r.New, store.DescriptionAuthor{}, now); err != nil {
			return
		}
		auditAction, auditObject = "vault_describe", "set:"+r.Target.SetID
		detail, note = fmt.Sprintf("%s kind=%s revision=%d", r.Path, r.Target.Kind, rev), fmt.Sprintf("Described %s", r.Path)
	case "describe-accept":
		edited := !describe.Equal(r.New.Normal(), r.Proposed.Normal())
		if err = q.EndDescribeProposal(ctx, id, "accepted", "", rev, edited); err != nil {
			err = errConflict("decision no longer available")
			return
		}
		if ended, err = q.WriteDescription(ctx, r.Target.SetID, rev, r.New, store.DescriptionAuthor{Host: r.Host, Enrollment: r.Enrollment, Proposal: id, Edited: edited}, now); err != nil {
			return
		}
		auditAction, auditObject = "vault_describe", "set:"+r.Target.SetID
		detail = fmt.Sprintf("%s kind=%s revision=%d host=%s proposal=%s edited=%t", r.Path, r.Target.Kind, rev, r.Host, id, edited)
		note = fmt.Sprintf("Accepted %s's description of %s", r.Host, r.Path)
	case "describe-discard":
		if err = q.EndDescribeProposal(ctx, id, "discarded", "", 0, false); err != nil {
			err = errConflict("decision no longer available")
			return
		}
		auditAction, auditObject = "describe_discarded", "describe:"+id
		detail, note = fmt.Sprintf("%s host=%s", r.Path, r.Host), fmt.Sprintf("Discarded %s's description of %s", r.Host, r.Path)
		return okResult(), auditAction, auditObject, detail, note, nil
	default:
		err = errBad("unknown describe action")
		return
	}
	for _, e := range ended {
		if err = q.Audit(ctx, now, "system", "describe_proposal_expire", "describe:"+e, r.Path+" note="+describe.EndChanged); err != nil {
			return
		}
	}
	return map[string]any{"ok": true, "revision": rev}, auditAction, auditObject, detail, note, nil
}

func okResult() any { return map[string]any{"ok": true} }

// describeOwnerProposal is a pending proposal as the owner's page lists it.
type describeOwnerProposal struct {
	describe.Proposal
	OrgID      string `json:"org_id"`
	OrgTitle   string `json:"org_title"`
	SetID      string `json:"set_id"`
	Enrollment string `json:"enrollment"`
	// Proposed is the complete description the proposal asks for (the current one with the
	// parts sent); Problem, when not empty, is why it fails today's rules (a stored part
	// written before them): the owner edits it before accepting.
	Proposed    describe.Description `json:"proposed"`
	Problem     string               `json:"problem"`
	Old         describe.Description `json:"old"`
	OldRevision int                  `json:"old_revision"`
}

// describeOwnerState is what the Vault state adds: every item with its description, and the
// pending proposals, newest first.
func (s *Server) describeOwnerState(ctx context.Context, q *store.Q) ([]store.DescribeTarget, []describeOwnerProposal, error) {
	now := s.now()
	if err := q.SweepDescribe(ctx, now); err != nil {
		return nil, nil, err
	}
	items, err := q.DescribeTargets(ctx)
	if err != nil {
		return nil, nil, err
	}
	bySet := map[string]store.DescribeTarget{}
	for _, t := range items {
		bySet[t.SetID] = t
	}
	pending, err := q.PendingDescribeProposals(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	out := []describeOwnerProposal{}
	for _, x := range pending {
		t, ok := bySet[x.SetID]
		if !ok {
			continue
		}
		cur := current(t)
		x.P.Kind, x.P.Path, x.P.Title = t.Kind, t.Path, t.SetTitle
		proposed := x.P.Sent.Apply(cur.Description)
		out = append(out, describeOwnerProposal{Proposal: x.P, OrgID: t.OrgID, OrgTitle: t.OrgTitle, SetID: t.SetID, Enrollment: x.Enrollment, Proposed: proposed, Problem: proposed.Problem(), Old: cur.Description.Normal(), OldRevision: cur.Revision})
	}
	return items, out, nil
}

// ---- host API ----

func (s *Server) describeAgentRoutes(m *http.ServeMux, route func(string, bool, func(context.Context, *store.Q, *http.Request, *store.Host) (any, error))) {
	route("GET /v2/describe", false, s.describeShow)
	route("POST /v2/describe/proposals", false, s.describePropose)
	m.Handle("GET /v2/describe/proposals/{id}", s.requireHost(s.describePoll))
	route("POST /v2/describe/proposals/{id}/cancel", false, s.describeCancel)
}

// hostTarget resolves an exact path for an admitted host (not_found otherwise).
func (s *Server) hostDescribeTarget(ctx context.Context, q *store.Q, host int64, path string) (store.DescribeTarget, bool, error) {
	if !envset.ValidPath(path) {
		return store.DescribeTarget{}, false, errNotFound()
	}
	p := strings.Split(path, "/")
	return q.HostDescribeTarget(ctx, host, p[0], p[1], p[2], s.now())
}

// describeShow is GET /v2/describe?path=P: only where the organisation lets hosts list.
func (s *Server) describeShow(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	t, listing, err := s.hostDescribeTarget(ctx, q, h.ID, r.URL.Query().Get("path"))
	if err != nil {
		return nil, err
	}
	if !listing {
		return nil, errNotFound()
	}
	if ok, err := s.listable(ctx, q, t); err != nil || !ok {
		return nil, errNotFound()
	}
	return describe.Show{Path: t.Path, Kind: t.Kind, Title: t.SetTitle, Description: forHost(t.Description)}, nil
}

// listable: the host catalogue lists the item (listing on assumed): an SSH target that is
// configured and not held, Cloudflare while it serves, an application item with something
// to ask for. --show answers for exactly those.
func (s *Server) listable(ctx context.Context, q *store.Q, t store.DescribeTarget) (bool, error) {
	// A Cloudflare item outside the personal organisation: listed while it is served, as
	// the host catalogue and aqmas cf items list it (a held item answers only "held" there).
	if ok, err := q.IsCFItem(ctx, t.SetID); err != nil {
		return false, err
	} else if ok {
		x := s.cfItems().bySet[t.SetID]
		return x != nil && x.Held == "" && x.rt != nil, nil
	}
	switch t.Kind {
	case "ssh-target":
		x, ok := s.cfg.Target(t.SetSlug)
		return ok && !s.heldTarget(x.Name), nil
	case "cloudflare-proxy", "cloudflare-mint":
		return s.cfr().conf.Enabled && s.cfHeldErr() == nil, nil
	}
	d, err := q.HostSetDetail(ctx, t.SetID)
	if err != nil || !d.OK {
		return false, err
	}
	if t.Kind == "github" {
		if _, err := q.GitHubItem(ctx, t.SetID); err != nil {
			return false, nil
		}
	}
	return true, nil
}

// describeHidden is why a host's proposal is refused for a character plain text may not hold
// ("" when it holds none): the text may have line feeds, a fact's label and value are one
// line each. The owner's own edits keep the rule the page checks with them
// (describe.Description.Problem); a host's text is what reaches a card unread.
func describeHidden(sent describe.Parts) string {
	if sent.Text != nil {
		if p := textProblem(*sent.Text, true); p != "" {
			return "text: " + p
		}
	}
	if sent.Facts != nil {
		for _, f := range *sent.Facts {
			if p := textProblem(f.Label, false); p != "" {
				return "fact label: " + p
			}
			if p := textProblem(f.Value, false); p != "" {
				return "fact value: " + p
			}
		}
	}
	return ""
}

// describePropose is POST /v2/describe/proposals.
func (s *Server) describePropose(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in describe.ProposalRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || !utf8.ValidString(in.Reason) || hasControl(in.Reason, false) {
		return nil, errBad("a reason is required: one line of 1 to 500 characters saying why" + textNote(in.Reason, false))
	}
	sent := in.Parts()
	if sent.None() {
		return nil, errBad("propose at least one part: text, url or facts")
	}
	// Only what the host sent is checked: a stored part that fails today's rules is the
	// owner's to fix on the card, and nothing here may depend on the current description
	// where the host may not read it.
	if p := sent.Problem(); p != "" {
		return nil, errBad(p)
	}
	if p := describeHidden(sent); p != "" {
		return nil, errBad(p)
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	now := s.now()
	if err := q.SweepDescribe(ctx, now); err != nil {
		return nil, err
	}
	t, listing, err := s.hostDescribeTarget(ctx, q, h.ID, in.Path)
	if err != nil {
		return nil, err
	}
	cur := current(t)
	// A host's newer proposal for the item replaces its own earlier one.
	replaced, err := q.ReplaceDescribeProposals(ctx, h.ID, t.SetID)
	if err != nil {
		return nil, err
	}
	if n, err := s.allPending(ctx, q, h.ID, now); err != nil {
		return nil, err
	} else if n >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	if n, err := q.DescribeProposedSince(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if n >= describePerHour {
		return nil, &apiErr{429, "rate_limited", "at most ten description proposals an hour"}
	}
	// "Changes nothing" only where the host may read the description anyway; with listing
	// off a no-op waits like any proposal (the owner discards it), so no answer says
	// anything about the current description.
	if listing && describe.Equal(sent.Apply(cur.Description), cur.Description.Normal()) {
		return nil, errBad("the proposal changes nothing")
	}
	enrollment, err := q.HostEnrollment(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	x := store.StagedDescribe{HostID: h.ID, SetID: t.SetID, OrgID: t.OrgID, Enrollment: enrollment, P: describe.Proposal{
		ID: id, Ref: ref(id), Path: t.Path, Title: t.SetTitle, Kind: t.Kind, Host: h.Name, Address: peer, Reason: in.Reason,
		Sent: sent, BaseRevision: cur.Revision, Status: "pending", Created: now.UnixMilli(), Expires: now.Add(describeTTL).UnixMilli(),
	}}
	if err = q.NewDescribeProposal(ctx, x); err != nil {
		return nil, err
	}
	for _, old := range replaced {
		if err = q.Audit(ctx, now, "system", "describe_proposal_expire", "describe:"+old, t.Path+" host="+h.Name+" note="+describe.EndReplaced); err != nil {
			return nil, err
		}
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "describe_proposed", "describe:"+id, fmt.Sprintf("%s base_revision=%d from=%s", t.Path, cur.Revision, peer)); err != nil {
		return nil, err
	}
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		path := t.Path
		c.after = func() {
			s.bcast.notify()
			s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s wants to describe %s [ref %s]", h.Name, path, ref(id)), URL: s.cfg.PublicBaseURL + "/",
				ID: id, Host: h.Name, Kind: pkDescribeProposal})
		}
	}
	// Never vetted: a description is not given to an LLM vetter.
	view := hostProposal{Proposal: x.P}
	if listing {
		rev := x.P.BaseRevision
		view.BaseRevision = &rev
	} else {
		view.Proposal.BaseRevision = 0
	}
	return view, nil
}

// hostProposal is a proposal as its host is answered: where its organisation does not let
// hosts list, nothing in it says whether the item has a description or that it changed
// (no base revision, a neutral end note). The owner's view is complete.
type hostProposal struct {
	describe.Proposal
	BaseRevision *int `json:"base_revision,omitempty"`
}

// describeEndedWords is the end note a host without listing gets for a proposal that ended
// because the description changed.
const describeEndedWords = "ended"

func (s *Server) hostProposalView(ctx context.Context, q *store.Q, host int64, p describe.Proposal) hostProposal {
	listing := false
	if _, l, err := s.hostDescribeTarget(ctx, q, host, p.Path); err == nil {
		listing = l
	}
	out := hostProposal{Proposal: p}
	if listing {
		rev := p.BaseRevision
		out.BaseRevision = &rev
		return out
	}
	out.Proposal.BaseRevision = 0
	if out.EndNote == describe.EndChanged {
		out.EndNote = describeEndedWords
	}
	return out
}

// visibleDescribe is a proposal as its own host sees it, from the address it was made from.
func (s *Server) visibleDescribe(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (store.StagedDescribe, error) {
	x, err := q.DescribeProposal(ctx, r.PathValue("id"))
	if err != nil || x.HostID != h.ID || x.P.Address != peerIP(r) {
		return x, errNotFound()
	}
	return x, nil
}

// describeCancel is POST /v2/describe/proposals/{id}/cancel.
func (s *Server) describeCancel(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	x, err := s.visibleDescribe(ctx, q, r, h)
	if err != nil {
		return nil, err
	}
	if err = q.EndDescribeProposal(ctx, x.P.ID, "cancelled", "", 0, false); err != nil {
		return nil, errConflict("proposal no longer pending")
	}
	x.P.Status = "cancelled"
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = s.bcast.notify
	}
	return s.hostProposalView(ctx, q, h.ID, x.P), q.Audit(ctx, s.now(), "host:"+h.Name, "describe_proposal_cancel", "describe:"+x.P.ID, x.P.Path)
}

// describePoll is GET /v2/describe/proposals/{id}[?wait=SECONDS]: reads only, like the env
// proposal poll; a pending proposal past its expiry is answered as expired at once.
func (s *Server) describePoll(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	var out describe.Proposal
	var view hostProposal
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return false, err
		}
		x, err := s.visibleDescribe(ctx, q, r, h)
		if err != nil {
			return false, err
		}
		out = x.P
		if out.Status == "pending" && s.now().UnixMilli() >= out.Expires {
			out.Status, out.EndNote = "expired", describe.EndTimeout
		}
		out.OwnerNote = ownerNoteFor(ctx, q, noteDescribe, out.ID, out.Status)
		view = s.hostProposalView(ctx, q, h.ID, out)
		return out.Status != "pending", nil
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, 200, view)
}

// ---- batch ----

// isDescribeItem: a batch item that is a v3 vault describe-accept review.
func isDescribeItem(text string) bool {
	var m struct {
		V      int    `json:"v"`
		Object string `json:"object"`
		Action string `json:"action"`
	}
	return json.Unmarshal([]byte(text), &m) == nil && m.V == 3 && m.Object == "vault" && m.Action == "describe-accept"
}

// describeBatchItem is a proposal accepted as proposed, as a Batch carries it: the same v3
// vault text its own card would sign, the organisation and the item.
func (s *Server) describeBatchItem(ctx context.Context, q *store.Q, sess string, pk int64, c ordinaryChoice) (string, string, string, error) {
	if c.Action != "describe-accept" || c.TTL != 0 {
		return "", "", "", errBad("a description proposal is accepted in a batch as proposed")
	}
	x, proposed, err := s.proposedNow(ctx, q, c.ID)
	if err != nil {
		return "", "", "", err
	}
	meta, _, err := s.vaultReview(ctx, q, sess, pk, vaultChoice{Action: c.Action, ID: c.ID, Text: proposed.Text, URL: proposed.URL, Facts: proposed.Facts}, false)
	if err != nil {
		return "", "", "", err
	}
	m := s.reviewFields("vault", c.Action, c.ID)
	m["metadata"] = meta
	text, err := reviewJSON(m)
	return text, x.OrgID, x.SetID, err
}

// proposedNow is a proposal and the complete description it asks for over the item's
// current one.
func (s *Server) proposedNow(ctx context.Context, q *store.Q, id string) (store.StagedDescribe, describe.Description, error) {
	x, err := q.DescribeProposal(ctx, id)
	if err != nil {
		return x, describe.Description{}, err
	}
	cur, err := q.CurrentDescription(ctx, x.SetID)
	return x, x.P.Sent.Apply(cur.Description), err
}

// applyDescribeBatch applies one signed describe-accept item of a batch after checking it is
// exactly what the store gives now (but for nonce and time).
func (s *Server) applyDescribeBatch(ctx context.Context, q *store.Q, sess string, pk int64, text, who string) (string, string, error) {
	var m struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(text), &m) != nil {
		return "", "", errBad("invalid batch member")
	}
	want, org, _, err := s.describeBatchItem(ctx, q, sess, pk, ordinaryChoice{ID: m.ID, Action: "describe-accept"})
	if err != nil {
		return "", "", err
	}
	if !sameReview(want, text) {
		return "", "", errConflict("description proposal changed; review again")
	}
	_, proposed, err := s.proposedNow(ctx, q, m.ID)
	if err != nil {
		return "", "", err
	}
	c := vaultChoice{Action: "describe-accept", ID: m.ID, Text: proposed.Text, URL: proposed.URL, Facts: proposed.Facts}
	r, err := s.reviewDescribe(ctx, q, func(string) error { return nil }, c)
	if err != nil {
		return "", "", err
	}
	now := s.now()
	_, action, object, detail, _, err := s.applyDescribe(ctx, q, pk, "describe-accept", m.ID, r, now)
	if err != nil {
		return "", "", err
	}
	return m.ID, org, q.Audit(ctx, now, "owner", action, object, fmt.Sprintf("passkey=%d nonce=%s %s %s canonical=%s", pk, canonNonce(text), detail, who, text))
}

// convertDescription keeps an env set's description when it becomes a secret: a note or
// link that differs from what the description already says becomes its next revision (the
// facts kept); otherwise the secret's note columns take the description's.
func (s *Server) convertDescription(ctx context.Context, q *store.Q, set, note, link string, now time.Time) error {
	cur, err := q.CurrentDescription(ctx, set)
	if err != nil {
		return err
	}
	if (note != "" || link != "") && (describe.Note(cur.Text) != note || cur.URL != link) {
		d := describe.Description{Text: note, URL: link, Facts: cur.Facts}
		if describe.Note(cur.Text) == note {
			d.Text = cur.Text
		}
		ended, err := q.WriteDescription(ctx, set, cur.Revision+1, d, store.DescriptionAuthor{}, now)
		if err != nil {
			return err
		}
		for _, e := range ended {
			if err = q.Audit(ctx, now, "system", "describe_proposal_expire", "describe:"+e, "set:"+set+" note="+describe.EndChanged); err != nil {
				return err
			}
		}
		return nil
	}
	if cur.Revision > 0 {
		return q.SyncSecretNote(ctx, set, describe.Note(cur.Text), cur.URL)
	}
	return nil
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Multi-set env releases (docs/API.md "Multi-set env releases", decision
// 261202-003000-01-env-groups): one request names several env sets of one organisation by
// exact paths, globs or a regex; the owner sees every match on one card and approves
// the ones ticked with one tap, which opens the union of their buckets. Each approved
// set becomes an ordinary release (collected once, audited, revocable on its own).
//
// No existence oracle: while the organisation's listing is off, the host learns which
// sets matched (or whether any did) only from the owner's decision. Errors that depend on
// what exists are given to the host only while listing is on; otherwise the card shows
// them to the owner, who denies.

// deliverableAs is why a set's revision cannot be released in a mode, or nil: nothing in it
// is deliverable at all, or (a file checkout) #6's per-revision FileDelivery says a file
// cannot carry a value, or needs --quote the host did not ask for. Names whose class was
// never recorded (sealed before 0.15.0) are checked after the approval, as for one set.
// The one place that decides it for every member, before the card.
func (s *Server) deliverableAs(ctx context.Context, q *store.Q, b envset.Binding, mode string, quote bool) (error, error) {
	if b.Revision == 0 || len(b.Names) == 0 || !slices.ContainsFunc(b.Names, envset.Deliverable) {
		return errors.New("nothing in it is delivered"), nil
	}
	if files, err := s.revisionFiles(ctx, q, b.Set, b.Revision); err != nil {
		return nil, err
	} else if len(files) > 0 {
		// Not yet (decision 261208-130000-01): release a set holding files on its own.
		return &holdsFiles{files}, nil
	}
	if mode != "file" {
		return nil, nil
	}
	d, err := s.revisionDelivery(ctx, q, b.Set, b.Revision)
	if err != nil {
		return nil, err
	}
	return d.Refusal(quote), nil
}

// holdsFiles is deliverableAs's answer for a set holding file entries.
type holdsFiles struct{ files []string }

func (h *holdsFiles) Error() string {
	return "it holds files (" + strings.Join(h.files, ", ") + "): release it on its own with aqmas run or checkout --files"
}

// groupModes are the delivery modes a multi-set request may ask for (not `get`, which
// prints one secret).
var groupModes = []string{"process", "file", "shell"}

// groupParsed is a multi-set request checked and its selectors compiled before the write
// transaction (envGroupParse); the handler only matches paths against it.
type groupParsed struct {
	in envset.GroupRequest
	m  *envset.Matcher
}

type groupParsedKey struct{}

func (s *Server) envGroupParse(r *http.Request) (*http.Request, error) {
	var in envset.GroupRequest
	if err := decode(r, &in); err != nil {
		return r, err
	}
	m, err := in.Selectors.Matcher()
	if err != nil {
		return r, errBad(err.Error())
	}
	if !slices.Contains(groupModes, in.Mode) || in.NameRules < 2 {
		return r, errBad("a multi-set release is for run, checkout or checkout-shell")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || hasControl(in.Reason, false) {
		return r, errBad("a reason is required: one line of 1 to 500 characters" + textNote(in.Reason, false))
	}
	return r.WithContext(context.WithValue(r.Context(), groupParsedKey{}, &groupParsed{in, m})), nil
}

func (s *Server) envGroupRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	parsed, _ := ctx.Value(groupParsedKey{}).(*groupParsed)
	if parsed == nil {
		return nil, errBad("invalid request")
	}
	in, match, org := parsed.in, parsed.m, parsed.m.Org
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	now := s.now()
	// Admission first, exactly as a single path: an organisation this host may not see
	// answers not_found (or not_admitted), whatever the selectors name.
	base, err := q.EnvBase(ctx, h.ID, org, "", now)
	if err != nil {
		return nil, err
	}
	_, listed, err := orgListing(ctx, q, base.Org, base.PolicyRevision)
	if err != nil {
		return nil, err
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = base.Default
	}
	if ttl == -1 {
		if !base.Forever {
			return nil, errBad("indefinite not offered")
		}
	} else if ttl < 1 {
		return nil, errBad("invalid duration")
	} else {
		ttl = min(ttl, maxFinite)
	}
	// The pending limit first: a host at its limit cannot make the broker scan again and again.
	pending, err := s.allPending(ctx, q, h.ID, now)
	if err != nil {
		return nil, err
	}
	if pending >= MaxPendingPerHost {
		return nil, &apiErr{429, "rate_limited", "too many pending requests"}
	}
	paths, err := q.OrgEnvPaths(ctx, h.ID, org, now)
	if err != nil {
		return nil, err
	}
	members, undeliverable := []envset.Binding{}, []string{}
	for _, p := range paths {
		if len(members) > envset.MaxGroupSets {
			break // over the limit: nothing more to learn
		}
		if !match.Match(p) {
			continue
		}
		b, err := q.EnvBinding(ctx, h.ID, p, now)
		if isStoreNotFound(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		why, err := s.deliverableAs(ctx, q, b, in.Mode, in.FileQuote)
		if err != nil {
			return nil, err
		}
		var fr *envset.FileRefusal
		switch {
		case why == nil:
			members = append(members, b)
		case errors.As(why, &fr):
			if listed {
				// As for one set: refused before the owner is asked (the host may list it).
				fr.Broker = true
				code := "needs_process_delivery"
				if !fr.Process {
					code = "needs_quote"
				}
				return nil, &apiErr{409, code, b.Path + ": " + why.Error()}
			}
			// Not a member (it could not be delivered); the owner's card names it.
			undeliverable = append(undeliverable, b.Path)
		case errors.As(why, new(*holdsFiles)):
			if listed {
				return nil, &apiErr{409, "needs_files", b.Path + ": " + why.Error()}
			}
			undeliverable = append(undeliverable, b.Path)
		}
	}
	over := len(members) > envset.MaxGroupSets
	clash := []string{}
	if in.Mode != "file" && !over {
		clash = envset.Clashes(members)
	}
	if listed {
		// The host can list these anyway: say at once what would only waste a tap.
		switch {
		case len(members) == 0:
			return nil, errBad("the selectors match no env set this host may ask for")
		case over:
			return nil, errBad(fmt.Sprintf("the selectors match more than %d sets, the most one request releases", envset.MaxGroupSets))
		case len(clash) > 0:
			return nil, errConflict("aqmas run puts every set into one environment, and these key names are in more than one of them: " + clashWords(clash, members))
		}
	}
	if over {
		members = []envset.Binding{}
	}
	id := ids.New()
	g := envset.Group{ID: id, Ref: ref(id), Org: org, Host: h.Name, Enrollment: base.Enrollment, Peer: peer, Selectors: normSelectors(in.Selectors), Mode: in.Mode, Reason: in.Reason, TTL: ttl,
		Members: members, Over: over, Clash: clash, Undeliverable: undeliverable, Listed: listed, Status: "pending", Created: now.UnixMilli(), Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Releases: []envset.Release{}}
	memberIDs := make([]string, len(members))
	for i := range members {
		memberIDs[i] = ids.New()
	}
	if err = q.NewEnvGroup(ctx, h.ID, base.Org, g, memberIDs); err != nil {
		return nil, err
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "env_group_request", "env-group:"+id, fmt.Sprintf("org=%s mode=%s selectors=%s matched=%d from=%s", org, in.Mode, selectorWords(g.Selectors), len(members), peer)); err != nil {
		return nil, err
	}
	// Every member has a "don't ask again" rule that covers it: approved without a tap,
	// as each set alone would be. Anything less is one card for the whole request.
	if auto, err := s.envGroupStanding(ctx, q, h, g, memberIDs); err != nil {
		return nil, err
	} else if auto {
		return s.hostGroup(ctx, q, id)
	}
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = func() {
			s.bcast.notify()
			s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s wants the values of several sets of %s (%s) [ref %s]", h.Name, org, in.Mode, ref(id)), URL: s.approveURL(id),
				ID: id, Host: h.Name, Kind: pkEnvRelease})
		}
	}
	return s.hostGroup(ctx, q, id)
}

// orgListing is the organisation's switches at a policy revision: (deny_get, discovery).
func orgListing(ctx context.Context, q *store.Q, org string, rev int) (bool, bool, error) {
	discovery, denyGet, err := q.OrgFlags(ctx, org, rev)
	return denyGet, discovery, err
}

func normSelectors(s envset.Selectors) envset.Selectors {
	if s.Paths == nil {
		s.Paths = []string{}
	}
	if s.Globs == nil {
		s.Globs = []string{}
	}
	return s
}

func selectorWords(s envset.Selectors) string {
	parts := append(slices.Clone(s.Paths), s.Globs...)
	if s.Regex != "" {
		parts = append(parts, "regex:"+s.Regex)
	}
	return strings.Join(parts, ",")
}

// clashWords names each clashing key with the sets that hold it.
func clashWords(clash []string, members []envset.Binding) string {
	var out []string
	for _, n := range clash {
		var in []string
		for _, b := range members {
			if slices.Contains(b.Names, n) {
				in = append(in, b.Path)
			}
		}
		out = append(out, n+" ("+strings.Join(in, ", ")+")")
	}
	return strings.Join(out, "; ")
}

// envGroupStanding approves a group without a tap when every member has a matching
// "don't ask again" rule (and each rule's limits allow another release).
func (s *Server) envGroupStanding(ctx context.Context, q *store.Q, h *store.Host, g envset.Group, memberIDs []string) (bool, error) {
	if len(g.Members) == 0 || g.TTL <= 0 || len(g.Clash) > 0 {
		return false, nil
	}
	now := s.now()
	rules := make([]*envRule, len(g.Members))
	for i, b := range g.Members {
		st, err := s.envStandingFor(ctx, q, h.ID, envset.Release{Binding: b, Mode: g.Mode, Peer: g.Peer, TTL: g.TTL})
		if err != nil || st == nil {
			return false, err
		}
		waiting, recent, err := q.EnvStandingLoad(ctx, st.ID, now, now.Add(secs(s.cfg.TTL.PendingExpirySeconds)-time.Hour))
		if err != nil {
			return false, err
		}
		if waiting >= MaxStandingUncollected || recent >= MaxStandingPerHour {
			return false, nil
		}
		rules[i] = st
	}
	var holds []func()
	for i, b := range g.Members {
		st := rules[i]
		ttl := min(g.TTL, st.MaxTTL)
		until := now.Add(secs(ttl)).UnixMilli()
		r := envset.Release{Binding: b, ID: memberIDs[i], Mode: g.Mode, Peer: g.Peer, Reason: g.Reason, TTL: ttl, Deadline: g.Deadline, Status: "pending"}
		if err := q.NewEnvRelease(ctx, h.ID, r); err != nil {
			return false, err
		}
		if err := q.ApproveEnvBy(ctx, r.ID, ids.New(), st.ID, ttl, until); err != nil {
			return false, err
		}
		if err := q.UseEnvStanding(ctx, st.ID, now); err != nil {
			return false, err
		}
		if err := q.Audit(ctx, now, "system", "env_auto_approve", "request:"+r.ID, fmt.Sprintf("%s revision=%d mode=%s standing=%s host=%s ttl=%d from=%s group=%s", b.Path, b.Revision, g.Mode, st.ID, h.Name, ttl, g.Peer, g.ID)); err != nil {
			return false, err
		}
		row, hold := st.row, s.envHold(r.ID, until)
		holds = append(holds, func() { s.seal.pool.hold(bucketSealID(row), hold) })
	}
	if err := q.EndEnvGroup(ctx, g.ID, "approved", memberIDs, now); err != nil {
		return false, err
	}
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = func() {
			for _, f := range holds {
				f()
			}
			s.bcast.notify()
		}
	}
	return true, nil
}

// hostGroup is a group as its host sees it: members only while the organisation's
// listing is on; after an approval the releases of the approved sets.
func (s *Server) hostGroup(ctx context.Context, q *store.Q, id string) (envset.Group, error) {
	x, err := q.EnvGroup(ctx, id)
	if err != nil {
		return envset.Group{}, err
	}
	g := x.G
	if g.Status == "pending" && s.now().UnixMilli() >= g.Deadline {
		g.Status = "expired"
	}
	g.OwnerNote = ownerNoteFor(ctx, q, noteEnvGroup, g.ID, g.Status)
	if !g.Listed {
		g.Members, g.Clash, g.Over, g.Undeliverable = []envset.Binding{}, []string{}, false, []string{}
	}
	g.Releases = []envset.Release{}
	for _, rid := range x.Releases {
		r, _, err := q.EnvRelease(ctx, rid, false)
		if err != nil {
			return g, err
		}
		g.Releases = append(g.Releases, r)
	}
	return g, nil
}

func (s *Server) visibleGroup(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (store.StoredGroup, error) {
	x, err := q.EnvGroup(ctx, r.PathValue("id"))
	if err != nil || x.Host != h.ID || x.G.Peer != peerIP(r) {
		return x, errNotFound()
	}
	return x, nil
}

func (s *Server) envGroupPoll(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	x, err := s.visibleGroup(ctx, q, r, h)
	if err != nil {
		return nil, err
	}
	return s.hostGroup(ctx, q, x.G.ID)
}

func (s *Server) envGroupCancel(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	x, err := s.visibleGroup(ctx, q, r, h)
	if err != nil {
		return nil, err
	}
	if err = q.EndEnvGroup(ctx, x.G.ID, "cancelled", nil, s.now()); err != nil {
		return nil, errConflict("request no longer pending")
	}
	if c, _ := ctx.Value(signCallKey{}).(*signCall); c != nil {
		c.after = s.bcast.notify
	}
	return api.OK{OK: true}, q.Audit(ctx, s.now(), "host:"+h.Name, "env_group_cancel", "env-group:"+x.G.ID, x.G.Org)
}

// ---- owner side ----

// groupChoice is the owner's decision on a group: the members approved (set IDs, in the
// members' order), the duration and an optional "don't ask again" for each of them.
type groupChoice struct {
	ID       string   `json:"id"`
	Action   string   `json:"action"`
	Sets     []string `json:"sets"`
	TTL      int      `json:"ttl_seconds"`
	Standing int      `json:"standing_seconds,omitempty"`
}

// groupReview checks a decision against the store as it is now and returns the signed
// metadata (the group as made, its reason blank) and the members approved.
func (s *Server) groupReview(ctx context.Context, q *store.Q, sess string, pk int64, in groupChoice) (string, store.StoredGroup, []int, error) {
	var none store.StoredGroup
	if err := s.sealOwner(ctx, q, sess, pk); err != nil {
		return "", none, nil, err
	}
	x, err := q.EnvGroup(ctx, in.ID)
	if err != nil {
		return "", none, nil, err
	}
	if err = q.IsOrgOwner(ctx, x.OrgID, sess, pk, s.now()); err != nil {
		return "", none, nil, errForbidden("organisation approval required")
	}
	if x.G.Status != "pending" || s.now().UnixMilli() >= x.G.Deadline {
		return "", none, nil, errConflict("decision no longer available")
	}
	var picked []int
	switch in.Action {
	case "deny":
		if in.TTL != 0 || in.Standing != 0 || len(in.Sets) != 0 {
			return "", none, nil, errBad("a denial takes no sets, duration or standing choice")
		}
	case "approve":
		if len(in.Sets) == 0 {
			return "", none, nil, errBad("approve at least one set, or deny")
		}
		last := -1
		for _, id := range in.Sets {
			i := slices.IndexFunc(x.G.Members, func(b envset.Binding) bool { return b.Set == id })
			if i <= last {
				return "", none, nil, errBad("sets must be members, each once, in the card's order")
			}
			last = i
			picked = append(picked, i)
			b, err := q.EnvBinding(ctx, x.Host, x.G.Members[i].Path, s.now())
			if err != nil || !reflect.DeepEqual(b, x.G.Members[i]) {
				return "", none, nil, errConflict(x.G.Members[i].Path + " changed since it was asked for (revision, admission or policy): deny, and have the host ask again")
			}
		}
		var chosen []envset.Binding
		for _, i := range picked {
			chosen = append(chosen, x.G.Members[i])
		}
		if x.G.Mode != "file" && len(envset.Clashes(chosen)) > 0 {
			return "", none, nil, errBad("these sets share key names (" + clashWords(envset.Clashes(chosen), chosen) + "): aqmas run would refuse them together; untick one")
		}
		if in.TTL == -1 {
			if x.G.TTL != -1 || slices.ContainsFunc(chosen, func(b envset.Binding) bool { return !b.Forever }) {
				return "", none, nil, errBad("indefinite not available")
			}
		} else if in.TTL <= 0 || in.TTL > maxFinite || x.G.TTL > 0 && in.TTL > x.G.TTL {
			return "", none, nil, errBad("duration exceeds request")
		}
		if in.Standing != 0 {
			if in.Standing < 60 || !s.standingWithinCeiling(in.Standing) || in.TTL <= 0 {
				return "", none, nil, errBad("don't-ask-again goes with a timed approval")
			}
			for _, b := range chosen {
				if limit, err := q.StandingCap(ctx, b.Set); err != nil {
					return "", none, nil, err
				} else if in.Standing > limit {
					return "", none, nil, errBad("don't-ask-again is off for " + b.Path + ", or longer than its limit")
				}
			}
		}
	default:
		return "", none, nil, errBad("unknown decision")
	}
	g := x.G
	g.Reason, g.Releases = "", []envset.Release{}
	meta, err := reviewJSON(g)
	return meta, x, picked, err
}

func (s *Server) groupText(in groupChoice, meta string) (string, error) {
	return groupCanonical(s.reviewFields("env-group", in.Action, in.ID), in, meta)
}

// groupCanonical completes a v3 review object for a group decision (the vectors call it with
// fixed ceremony fields).
func groupCanonical(m map[string]any, in groupChoice, meta string) (string, error) {
	sets := in.Sets
	if sets == nil {
		sets = []string{}
	}
	m["metadata"], m["sets"], m["ttl_seconds"] = meta, sets, in.TTL
	if in.Standing > 0 {
		m["standing_seconds"] = in.Standing
	}
	return reviewJSON(m)
}

func (s *Server) envGroupChallenge(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in groupChoice
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	var meta string
	var needs []bucketNeed
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		var x store.StoredGroup
		var picked []int
		if meta, x, picked, err = s.groupReview(ctx, q, sess, pk, in); err != nil {
			return err
		}
		needs, err = s.groupNeeds(ctx, q, x, picked, in)
		return err
	})
	if err != nil {
		return nil, err
	}
	text, err := s.groupText(in, meta)
	if err != nil {
		return nil, err
	}
	// The union of the approved sets' buckets: one organisation, so one scope.
	return s.beginTap(ctx, sess, "env-group", in.Action, text, needs, nil)
}

// groupNeeds are the approved members' buckets, each held until its release is collected
// (and by the new rules, and re-arming the set's live rules), as one release's approval.
func (s *Server) groupNeeds(ctx context.Context, q *store.Q, x store.StoredGroup, picked []int, in groupChoice) ([]bucketNeed, error) {
	var needs []bucketNeed
	for _, i := range picked {
		b := x.G.Members[i]
		row, err := s.setRow(ctx, q, "env-set", b.Set)
		if err != nil {
			return nil, err
		}
		until := int64(0)
		if in.TTL > 0 {
			until = s.now().Add(secs(in.TTL)).UnixMilli()
		}
		holds := []bucketHold{s.envHold(x.MemberIDs[i], until)}
		if in.Standing > 0 {
			holds = append(holds, envStandingHold(envset.Standing{ID: x.MemberIDs[i], Binding: b, Expires: s.now().Add(secs(in.Standing)).UnixMilli()}))
		}
		rules, err := q.ActiveEnvStanding(ctx, 0, b.Set, s.now())
		if err != nil {
			return nil, err
		}
		for _, st := range rules {
			holds = append(holds, envRearmHold(st))
		}
		needs = append(needs, s.need(row, holds...))
	}
	return needs, nil
}

func (s *Server) envGroupFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := cleanOwnerNote(in.Note); err != nil { // before the tap is spent
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "env-group", in)
	if err != nil {
		return nil, err
	}
	defer func() { settle(err == nil) }()
	var m struct {
		groupChoice
		Metadata     string
		Epoch        seal.ID
		Installation seal.ID
	}
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Epoch != s.seal.opens.Epoch() || m.Installation != s.seal.installation {
		err = errBad("invalid env decision")
		return nil, err
	}
	var count int
	err = s.store.Tx(ctx, func(q *store.Q) error {
		meta, x, picked, err := s.groupReview(ctx, q, sess, pk, m.groupChoice)
		if err != nil || meta != m.Metadata {
			if err == nil {
				err = errConflict("the request changed; review again")
			}
			return err
		}
		if want, err := s.groupText(m.groupChoice, meta); err != nil || !sameReview(want, c.Canonical) {
			return errConflict("the request changed; review again")
		}
		now := s.now()
		if err := s.noteTx(ctx, q, noteEnvGroup, x.G.ID, in.Note, m.Action == "deny"); err != nil {
			return err
		}
		if m.Action == "deny" {
			if err := q.EndEnvGroup(ctx, x.G.ID, "denied", nil, now); err != nil {
				return errConflict("decision no longer available")
			}
			return q.Audit(ctx, now, "owner", "env_group_deny", "env-group:"+x.G.ID, fmt.Sprintf("passkey=%d canonical=%s", pk, c.Canonical))
		}
		until := untilRevoked
		if m.TTL > 0 {
			until = now.Add(secs(m.TTL))
		}
		var made []string
		for _, i := range picked {
			b := x.G.Members[i]
			rid := x.MemberIDs[i]
			// The host's reason stays with each release, as for one set.
			rel := envset.Release{Binding: b, ID: rid, Mode: x.G.Mode, Peer: x.G.Peer, Reason: x.G.Reason, TTL: x.G.TTL, Deadline: x.G.Deadline, Status: "pending"}
			if err := q.NewEnvRelease(ctx, x.Host, rel); err != nil {
				return err
			}
			if err := q.DecideEnv(ctx, rid, "approved", ids.New(), m.TTL, until.UnixMilli()); err != nil {
				return err
			}
			if m.Standing > 0 {
				if err := q.NewEnvStanding(ctx, x.Host, envset.Standing{Binding: b, ID: rid, Mode: x.G.Mode, Peer: x.G.Peer, MaxTTL: m.TTL, Created: now.UnixMilli(), Expires: now.Add(secs(m.Standing)).UnixMilli()}); err != nil {
					return err
				}
			}
			if err := q.Audit(ctx, now, "owner", "env_approve", "env:"+rid, fmt.Sprintf("group=%s %s revision=%d", x.G.ID, b.Path, b.Revision)); err != nil {
				return err
			}
			made = append(made, rid)
		}
		count = len(made)
		if err := q.EndEnvGroup(ctx, x.G.ID, "approved", made, now); err != nil {
			return errConflict("decision no longer available")
		}
		return q.Audit(ctx, now, "owner", "env_group_approve", "env-group:"+x.G.ID, fmt.Sprintf("passkey=%d canonical=%s", pk, c.Canonical))
	})
	if err == nil {
		s.bcast.notify()
		what := "Denied"
		if m.Action == "approve" {
			what = fmt.Sprintf("Approved %d set(s) of", count)
		}
		s.notify.Send("aqmas: env decision", fmt.Sprintf("%s a multi-set release [ref %s]", what, ref(m.ID)), s.cfg.PublicBaseURL+"/")
	}
	return api.OK{OK: true}, err
}

// sameReview compares two review texts but for their nonce and time.
func sameReview(a, b string) bool {
	var x, y map[string]any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	for _, k := range []string{"nonce", "issued_at"} {
		delete(x, k)
		delete(y, k)
	}
	return reflect.DeepEqual(x, y)
}

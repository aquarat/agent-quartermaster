package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/treepath"
)

// The write side of aqmas's data tree (docs/TREE.md, Stage 1). An agent proposes a batch of
// path=value writes; the owner approves the batch with one passkey tap, all or none. Four
// rules keep that honest:
//
//  1. Allowlist. A path is writable only if it matches treeWritables; anything else is refused
//     before a card, with the reason when it is on the never-writable list (treeNever).
//  2. Narrowing only. Stage 1 accepts a write only in the direction that takes access away:
//     a number lower, a switch off (or deny_get on), fleet upgrades off. Raising a limit,
//     turning anything on, and every "don't ask again" rule are never writable by agents.
//  3. One path, one action. Each writable path maps to exactly one canonical action aqmas
//     already performs (fleet:off, org_policy:replace), and the write goes through that
//     action's own validation and apply code (fleetOffQ; canon.Parse and catalogueApplyQ).
//  4. Compare and swap. Each change carries the value and the revision it was proposed
//     against; the owner's card shows them, the signature covers them, and the broker applies
//     nothing unless every one of them is still current when the owner taps.

// Directions a writable path may move in.
const (
	treeLower = "lower" // a whole number, strictly lower, not below zero
	treeOff   = "off"   // a switch from true to false
	treeOn    = "on"    // a switch from false to true (it takes access away: deny_get)
	treeWord  = "word:" // a fixed word, from any other
)

// treePolicyNarrowing are the organisation policy fields a write may narrow, and how.
var treePolicyNarrowing = map[string]string{
	"default_seconds": treeLower, "soft_cap_seconds": treeLower, "standing_default_seconds": treeLower, "standing_soft_cap_seconds": treeLower,
	"indefinite": treeOff, "standing_indefinite": treeOff, "deny_get": treeOn,
}

// treeRuleFields are a rule's switches; each may only be turned off.
var treeRuleFields = []string{"auto", "standing", "relax_proxy_duration"}

type treeWritable struct {
	pattern string
	dir     string
	action  string
}

// treeWritables is the Stage 1 allowlist.
var treeWritables = func() []treeWritable {
	w := []treeWritable{{"fleet/autoupgrade", treeWord + api.FleetOff, canon.TreeActionFleetOff}}
	for f, dir := range treePolicyNarrowing {
		w = append(w, treeWritable{"catalogue/*/policy/" + f, dir, canon.TreeActionOrgPolicy})
	}
	for _, f := range treeRuleFields {
		w = append(w, treeWritable{"catalogue/*/rules/*/*/" + f, treeOff, canon.TreeActionOrgPolicy}, treeWritable{"catalogue/*/rules/*/*/scopes/*/" + f, treeOff, canon.TreeActionOrgPolicy})
	}
	return w
}()

// treeNever are branches no agent may ever write, with the reason given when one is asked
// for. Everything not in treeWritables is refused anyway; these say why.
var treeNever = []struct{ prefix, why string }{
	{"approvals", "grants and \"don't ask again\" rules are the owner's decisions: an agent never creates, extends or changes one"},
	{"audit", "the audit log is history"},
	{"hosts", "a host's identity and admissions are the owner's decisions (removing an admission is not writable yet)"},
	{"fleet/hosts", "what a host reports about itself is read-only (it changes on the host)"},
	{"fleet/autoupgrade/version", "the version follows the bastion's verified release when the owner turns fleet upgrades on"},
	{"catalogue/*/services", "items are created and changed in the Vault"},
	{"catalogue/*/title", "organisations are not renamed through the tree"},
	{"catalogue/*/revision", "revisions are counted by the broker"},
	{"catalogue/*/policy/discovery", "turning listing off is not writable yet"},
}

// treeWritableFor finds the writable entry for p, or why p is not writable.
func treeWritableFor(p treepath.Path) (treeWritable, error) {
	for _, w := range treeWritables {
		if p.Match(w.pattern) {
			return w, nil
		}
	}
	for _, n := range treeNever {
		np := strings.Split(n.prefix, "/")
		if len(np) <= len(p) && p[:len(np)].Match(n.prefix) {
			return treeWritable{}, errForbidden(p.String() + " is not writable: " + n.why)
		}
	}
	return treeWritable{}, errForbidden(p.String() + " is not writable by agents (docs/TREE.md lists what is)")
}

// treeNarrows checks that old → new moves in the writable's direction.
func treeNarrows(w treeWritable, path string, old, nw []byte) error {
	refuse := func(what string) error {
		return errForbidden(fmt.Sprintf("%s: agents may only %s (it is %s now)", path, what, old))
	}
	switch {
	case w.dir == treeLower:
		o, err1 := strconv.ParseInt(string(old), 10, 64)
		n, err2 := strconv.ParseInt(string(nw), 10, 64)
		if err1 != nil || err2 != nil {
			return errBad(path + " takes a whole number")
		}
		if n < 0 || n >= o {
			return refuse("lower it")
		}
	case w.dir == treeOff:
		if string(nw) != "false" {
			return refuse("turn it off (false)")
		}
		if string(old) != "true" {
			return errConflict(path + " is off already")
		}
	case w.dir == treeOn:
		if string(nw) != "true" {
			return refuse("turn it on (true), which takes access away")
		}
		if string(old) != "false" {
			return errConflict(path + " is on already")
		}
	case strings.HasPrefix(w.dir, treeWord):
		want := `"` + strings.TrimPrefix(w.dir, treeWord) + `"`
		if string(nw) != want {
			return refuse("set it to " + want)
		}
		if string(old) == want {
			return errConflict(path + " is " + want + " already")
		}
	default:
		return errForbidden(path + " is not writable")
	}
	return nil
}

// treeRevisionPath is the leaf whose revision a change is proposed against.
func treeRevisionPath(p treepath.Path, action string) treepath.Path {
	if action == canon.TreeActionFleetOff {
		return treepath.Path{"fleet", "autoupgrade", "revision"}
	}
	return treepath.Path{"catalogue", p[1], "revision"}
}

// treeCurrent reads the canonical value at p and the revision it belongs to, as the host sees
// them now. A node the host cannot see is "not found", as one that does not exist.
func (s *Server) treeCurrent(ctx context.Context, q *store.Q, sc *treeScope, p treepath.Path, action string) ([]byte, int, error) {
	n, err := s.treeNodeAt(ctx, q, sc, p, treeAuditOpts{})
	if err != nil {
		return nil, 0, err
	}
	if n == nil || n.Value == nil || !n.Writable {
		return nil, 0, errNotFound()
	}
	raw, err := json.Marshal(n.Value)
	if err != nil {
		return nil, 0, err
	}
	v, err := treepath.Value(raw)
	if err != nil {
		return nil, 0, errConflict(p.String() + " holds no value a write can replace")
	}
	r, err := s.treeNodeAt(ctx, q, sc, treeRevisionPath(p, action), treeAuditOpts{})
	if err != nil {
		return nil, 0, err
	}
	rev, ok := 0, false
	if r != nil {
		rev, ok = r.Value.(int)
	}
	if !ok {
		return nil, 0, errNotFound()
	}
	return v, rev, nil
}

// treeProposal checks a proposed batch and returns its changes, each with the value and the
// revision it replaces. Nothing is written.
func (s *Server) treeProposal(ctx context.Context, q *store.Q, sc *treeScope, in []api.TreeWriteItem) ([]api.TreeChange, error) {
	if len(in) == 0 || len(in) > api.TreeMaxWrites {
		return nil, errBad(fmt.Sprintf("a batch has 1 to %d writes", api.TreeMaxWrites))
	}
	out := []api.TreeChange{}
	seen := map[string]bool{}
	for _, item := range in {
		p, err := treepath.Parse(item.Path)
		if err != nil {
			return nil, errBad(err.Error())
		}
		if seen[p.String()] {
			return nil, errBad(p.String() + " is written twice")
		}
		seen[p.String()] = true
		w, err := treeWritableFor(p)
		if err != nil {
			return nil, err
		}
		nw, err := treepath.Value(item.Value)
		if err != nil {
			return nil, errBad(p.String() + ": " + err.Error())
		}
		old, rev, err := s.treeCurrent(ctx, q, sc, p, w.action)
		if err != nil {
			return nil, err
		}
		if len(item.Old) > 0 {
			if o, err := treepath.Value(item.Old); err != nil || !bytes.Equal(o, old) {
				return nil, errConflict(fmt.Sprintf("%s is %s now, not %s: read it again", p, old, item.Old))
			}
		}
		if err := treeNarrows(w, p.String(), old, nw); err != nil {
			return nil, err
		}
		out = append(out, api.TreeChange{Action: w.action, New: nw, Old: old, Path: p.String(), Revision: rev})
	}
	// Each organisation's policy after the batch must still be a policy (the apply checks
	// it again with the action's own validation; this answers before a card).
	for org, pol := range s.treePolicies(sc, out) {
		if pol.Default < s.cfg.TTL.MinSeconds || pol.Default > pol.Soft || pol.StandingDefault > pol.StandingSoft {
			return nil, errBad(fmt.Sprintf("catalogue/%s/policy: after these writes the default must stay between %d seconds and the soft cap, and the standing default at most the standing soft cap; lower the default too", org, s.cfg.TTL.MinSeconds))
		}
	}
	slices.SortFunc(out, func(a, b api.TreeChange) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// treePolicies is each touched organisation's policy with the batch's policy writes applied.
func (s *Server) treePolicies(sc *treeScope, cs []api.TreeChange) map[string]api.DurationPolicy {
	out := map[string]api.DurationPolicy{}
	for _, c := range cs {
		p, _ := treepath.Parse(c.Path)
		if c.Action != canon.TreeActionOrgPolicy || len(p) != 4 || p[2] != "policy" {
			continue
		}
		pol, ok := out[p[1]]
		if !ok {
			for _, o := range sc.orgs {
				if o.Slug == p[1] {
					pol = o.Policy
				}
			}
		}
		setPolicyField(&pol, p[3], c.New)
		out[p[1]] = pol
	}
	return out
}

func setPolicyField(p *api.DurationPolicy, field string, v json.RawMessage) bool {
	n, _ := strconv.Atoi(string(v))
	b := string(v) == "true"
	switch field {
	case "default_seconds":
		p.Default = n
	case "soft_cap_seconds":
		p.Soft = n
	case "standing_default_seconds":
		p.StandingDefault = n
	case "standing_soft_cap_seconds":
		p.StandingSoft = n
	case "indefinite":
		p.Indefinite = b
	case "standing_indefinite":
		p.StandingIndefinite = b
	case "deny_get":
		p.DenyGet = b
	default:
		return false
	}
	return true
}

// treeStale is a batch that can no longer apply as the owner saw it.
type treeStale struct{ msg string }

func (e *treeStale) Error() string { return e.msg }

// treeCAS checks that every change's value and revision are still current for the host.
func (s *Server) treeCAS(ctx context.Context, q *store.Q, sc *treeScope, cs []api.TreeChange) error {
	for _, c := range cs {
		p, err := treepath.Parse(c.Path)
		if err != nil {
			return &treeStale{"invalid path " + c.Path}
		}
		w, err := treeWritableFor(p)
		if err != nil || w.action != c.Action {
			return &treeStale{c.Path + " is not writable any more"}
		}
		old, rev, err := s.treeCurrent(ctx, q, sc, p, c.Action)
		if err != nil {
			return &treeStale{c.Path + " is no longer there for this host"}
		}
		if !bytes.Equal(old, c.Old) || rev != c.Revision {
			return &treeStale{fmt.Sprintf("%s changed since it was proposed (it is %s at revision %d, the card showed %s at revision %d)", c.Path, old, rev, c.Old, c.Revision)}
		}
		if err := treeNarrows(w, c.Path, old, c.New); err != nil {
			return &treeStale{err.Error()}
		}
	}
	return nil
}

// treeInnerNonce derives an inner action's nonce from the batch signature's: each inner
// canonical text is bound to the one the owner signed.
func treeInnerNonce(outer string, i int) string {
	h := sha256.Sum256([]byte(outer + "/" + strconv.Itoa(i)))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// treeApply applies an approved batch inside the caller's transaction, all or none. The
// caller has checked the signature, the owner and that the signed record is the stored one.
func (s *Server) treeApply(ctx context.Context, q *store.Q, sess string, pk int64, sg canon.Signed, t store.TreeReq) error {
	h, err := q.GetHost(ctx, t.HostID)
	if err != nil {
		return err
	}
	sc, err := s.treeScopeOf(ctx, q, h)
	if err != nil {
		return err
	}
	if err := s.treeCAS(ctx, q, sc, t.R.Writes); err != nil {
		return err
	}
	via := "tree:" + t.R.ID
	byOrg := map[string][]api.TreeChange{}
	var orgs []string
	for _, c := range t.R.Writes {
		switch c.Action {
		case canon.TreeActionFleetOff:
			if !s.fleetOn {
				return &treeStale{"fleet upgrades are not available in this mode"}
			}
			if err := s.fleetOffQ(ctx, q, c.Revision, fmt.Sprintf("automatic fleet CLI upgrades stopped (%s, signer=%d nonce=%s)", via, pk, sg.Nonce)); err != nil {
				return &treeStale{err.Error()}
			}
		case canon.TreeActionOrgPolicy:
			p, _ := treepath.Parse(c.Path)
			if _, ok := byOrg[p[1]]; !ok {
				orgs = append(orgs, p[1])
			}
			byOrg[p[1]] = append(byOrg[p[1]], c)
		default:
			return &treeStale{"unknown action " + c.Action}
		}
	}
	slices.Sort(orgs)
	for i, slug := range orgs {
		if err := s.treeApplyPolicy(ctx, q, sess, pk, slug, byOrg[slug], treeInnerNonce(sg.Nonce, i), via); err != nil {
			return err
		}
	}
	return nil
}

// treeApplyPolicy turns one organisation's policy writes into the one org_policy:replace they
// amount to (the policy and rules as they are now, with these fields changed), and applies it
// through the action's own path: the canonical text is built and parsed (its shape checks),
// then catalogueApplyQ checks it against the catalogue (validateChange) and writes it.
func (s *Server) treeApplyPolicy(ctx context.Context, q *store.Q, sess string, pk int64, slug string, cs []api.TreeChange, nonce, via string) error {
	cat, err := s.ownerCatalogue(ctx, q, sess, pk)
	if err != nil {
		return err
	}
	var org *api.CatalogueOrg
	for i := range cat.Orgs {
		if cat.Orgs[i].Slug == slug {
			org = &cat.Orgs[i]
		}
	}
	if org == nil {
		return &treeStale{"catalogue/" + slug + " is no longer there"}
	}
	pol := org.Policy
	// A rule never lasts "until revoked" since issue #23, whatever an organisation made before
	// it stores: the replacement turns the old switch off, as the page's form does with every
	// policy it signs (the broker refuses one that offers it). It removes nothing: no rule
	// "until revoked" is made or kept whatever the switch says.
	pol.StandingIndefinite = false
	rules := slices.Clone(org.Rules)
	if rules == nil {
		rules = []api.CatalogueRule{}
	}
	sets := map[[2]string]string{}
	for _, v := range org.Services {
		for _, x := range v.Sets {
			sets[[2]string{v.Slug, x.Slug}] = x.ID
		}
	}
	for _, c := range cs {
		p, _ := treepath.Parse(c.Path)
		switch {
		case len(p) == 4 && p[2] == "policy":
			if !setPolicyField(&pol, p[3], c.New) {
				return &treeStale{c.Path + " is not a policy field"}
			}
		case len(p) == 6 && p[2] == "rules" || len(p) == 8 && p[2] == "rules" && p[5] == "scopes":
			set, ok := sets[[2]string{p[3], p[4]}]
			scope, field := "", p[5]
			if len(p) == 8 {
				scope, field = p[6], p[7]
			}
			i := slices.IndexFunc(rules, func(r api.CatalogueRule) bool { return r.Set == set && r.Scope == scope })
			if !ok || i < 0 || string(c.New) != "false" {
				return &treeStale{c.Path + " is no longer a rule"}
			}
			switch field {
			case "auto":
				rules[i].Auto = false
			case "standing":
				rules[i].Standing = false
			case "relax_proxy_duration":
				rules[i].Relax = false
			default:
				return &treeStale{c.Path + " is not a rule switch"}
			}
		default:
			return &treeStale{c.Path + " is not an organisation policy path"}
		}
	}
	old, oldRules := org.Policy, org.Rules
	if oldRules == nil {
		oldRules = []api.CatalogueRule{}
	}
	change := api.CatalogueChange{Owner: cat.OwnerID, Org: org.CatalogueNode, OldPolicy: &old, Policy: &pol, OldRules: &oldRules, Rules: &rules, ResultRevision: org.Revision + 1}
	plan, err := json.Marshal(change)
	if err != nil {
		return err
	}
	text, err := canon.Build(canon.Action{Object: "org_policy", Action: "replace", ID: org.ID, Plan: string(plan)}, nonce, s.now())
	if err != nil {
		return errBad("the policy change is not valid: " + err.Error())
	}
	inner, err := canon.Parse(text)
	if err != nil {
		return err
	}
	return s.catalogueApplyQ(ctx, q, sess, pk, inner, change, via)
}

// treeChangesText is a batch for an audit entry or a notice: path old→new, one per change.
func treeChangesText(cs []api.TreeChange) string {
	parts := []string{}
	for _, c := range cs {
		parts = append(parts, fmt.Sprintf("%s %s->%s (rev %d, %s)", c.Path, c.Old, c.New, c.Revision, c.Action))
	}
	return strings.Join(parts, "; ")
}

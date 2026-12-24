package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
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
//     a number lower, a switch off (or deny_get, a revocation, Close all on), fleet upgrades
//     off. Raising a limit, turning anything on, and every "don't ask again" rule are never
//     writable by agents. The one exception gives nothing either: creating an empty service
//     or env set, which holds nothing until the owner commits a value.
//  3. One path, one action. Each writable path maps to exactly one canonical action aqmas
//     already performs (canon.TreeActions), and the write goes through that action's own
//     validation and apply code: the code behind the owner's own page.
//  4. Compare and swap. Each change carries the value and the revision it was proposed
//     against; the owner's card shows them, the signature covers them, and the broker applies
//     nothing unless every one of them is still current when the owner taps.

// Directions a writable path may move in.
const (
	treeLower  = "lower"  // a whole number, strictly lower, not below the writable's floor
	treeOff    = "off"    // a switch from true to false
	treeOn     = "on"     // a switch from false to true (it takes access away: deny_get, revoked, close-all)
	treeWord   = "word:"  // a fixed word, from any other
	treeCreate = "create" // from nothing (null) to the new item's title, which is its name
)

// treeBoundsAction stands for the bounds action of the item's kind: vault:github-bounds or
// vault:forgejo-bounds (treeCurrent resolves it).
const treeBoundsAction = "bounds"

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
	floor   int // treeLower: the lowest value
	step    int // treeLower: a multiple of this (0: any)
	// rev is the leaf holding the revision a change is proposed against; nil: none (0).
	rev func(treepath.Path) treepath.Path
}

func treeFleetRev(treepath.Path) treepath.Path {
	return treepath.Path{"fleet", "autoupgrade", "revision"}
}
func treeOrgRev(p treepath.Path) treepath.Path { return treepath.Path{"catalogue", p[1], "revision"} }
func treeWindowRev(p treepath.Path) treepath.Path {
	return treepath.Path{"catalogue", p[1], "windows", "revision"}
}
func treeSetRev(p treepath.Path) treepath.Path {
	return treepath.Path{"catalogue", p[1], "services", p[3], p[4], "revision"}
}

// treeWritables is the Stage 1 allowlist.
var treeWritables = func() []treeWritable {
	w := []treeWritable{{pattern: "fleet/autoupgrade", dir: treeWord + api.FleetOff, action: canon.TreeActionFleetOff, rev: treeFleetRev}}
	for f, dir := range treePolicyNarrowing {
		w = append(w, treeWritable{pattern: "catalogue/*/policy/" + f, dir: dir, action: canon.TreeActionOrgPolicy, rev: treeOrgRev})
	}
	for _, f := range treeRuleFields {
		w = append(w, treeWritable{pattern: "catalogue/*/rules/*/*/" + f, dir: treeOff, action: canon.TreeActionOrgPolicy, rev: treeOrgRev},
			treeWritable{pattern: "catalogue/*/rules/*/*/scopes/*/" + f, dir: treeOff, action: canon.TreeActionOrgPolicy, rev: treeOrgRev})
	}
	const item = "catalogue/*/services/*/*/"
	w = append(w,
		treeWritable{pattern: "catalogue/*/vault/allow_reveal", dir: treeOff, action: canon.TreeActionAllowReveal, rev: treeOrgRev},
		treeWritable{pattern: "catalogue/*/windows/enabled", dir: treeOff, action: canon.TreeActionWindows, rev: treeWindowRev},
		treeWritable{pattern: "catalogue/*/windows/max_seconds", dir: treeLower, floor: 300, action: canon.TreeActionWindows, rev: treeWindowRev},
		treeWritable{pattern: "catalogue/*/windows/idle_seconds", dir: treeLower, floor: 15, action: canon.TreeActionWindows, rev: treeWindowRev},
		treeWritable{pattern: "catalogue/*/services/*/title", dir: treeCreate, action: canon.TreeActionServiceCreate, rev: treeOrgRev},
		treeWritable{pattern: item + "title", dir: treeCreate, action: canon.TreeActionSetCreate, rev: treeOrgRev},
		treeWritable{pattern: item + "standing_cap_seconds", dir: treeLower, step: 60, action: canon.TreeActionStandingCap, rev: treeSetRev},
		treeWritable{pattern: item + "handout", dir: treeOff, action: canon.TreeActionHandout, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/levels/write", dir: treeOff, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/caps/*", dir: treeOff, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/wildcards", dir: treeOff, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/issues", dir: treeOff, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/max_repositories", dir: treeLower, floor: 1, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/default_ttl_seconds", dir: treeLower, floor: 60, step: 60, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/max_ttl_seconds", dir: treeLower, floor: 60, step: 60, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: item + "bounds/standing_cap_seconds", dir: treeLower, step: 60, action: treeBoundsAction, rev: treeSetRev},
		treeWritable{pattern: "approvals/grants/*/revoked", dir: treeOn, action: canon.TreeActionGrantRevoke},
		treeWritable{pattern: "approvals/standing/*/revoked", dir: treeOn, action: canon.TreeActionStandingEnd},
		treeWritable{pattern: "approvals/workloads/*/revoked", dir: treeOn, action: canon.TreeActionWLEnd},
		treeWritable{pattern: "approvals/workload_grants/*/revoked", dir: treeOn, action: canon.TreeActionWLGrant},
		treeWritable{pattern: "approvals/workload_principals/*/revoked", dir: treeOn, action: canon.TreeActionWLPrincipal},
		treeWritable{pattern: "seal/buckets/close-all", dir: treeOn, action: canon.TreeActionCloseAll},
	)
	return w
}()

const treeNeverRule = "grants and \"don't ask again\" rules are the owner's decisions: an agent never creates, extends or changes one (it may propose revoking one of its host's: .../revoked=true)"

// treeNever are paths no agent may ever write, with the reason given when one is asked for.
// Everything not in treeWritables is refused anyway; these say why.
var treeNever = []struct{ prefix, why string }{
	{"approvals/tree", treeNeverRule + "; end a read grant with aqmas tree end"},
	{"approvals/grants/*/not_before", treeNeverRule},
	{"approvals/grants/*/not_after", treeNeverRule},
	{"approvals/standing/*/expires", treeNeverRule},
	{"approvals/standing/*/max_ttl_seconds", treeNeverRule},
	{"approvals/workload_grants/*/not_after", treeNeverRule},
	{"audit", "the audit log is history"},
	{"hosts", "a host's identity and admissions are the owner's decisions (removing an admission is not writable yet)"},
	{"fleet/hosts", "what a host reports about itself is read-only (it changes on the host)"},
	{"fleet/autoupgrade/version", "the version follows the bastion's verified release when the owner turns fleet upgrades on"},
	{"catalogue/*/services/*/*/kind", "items are created and changed in the Vault"},
	{"catalogue/*/services/*/*/revision", "revisions are counted by the broker"},
	{"catalogue/*/services/*/*/archived", "items are archived and deleted in the Vault"},
	{"catalogue/*/services/*/*/bounds/repositories", "removing a repository pattern is not writable yet (a pattern is not a value the tree writes): change the bounds in the Vault"},
	{"catalogue/*/services/*/*/bounds/levels/read", "an item offers at least read access"},
	{"catalogue/*/title", "organisations are not renamed through the tree"},
	{"catalogue/*/revision", "revisions are counted by the broker"},
	{"catalogue/*/windows/revision", "revisions are counted by the broker"},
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

// treeNarrows checks that old → new moves in the writable's direction. A refusal names the
// current value only when sees is set: the asking host holds a read grant that covers the path
// (a proposal), or the batch already has a card with its values (the checks at the tap).
func treeNarrows(w treeWritable, path string, old, nw []byte, sees bool) error {
	refuse := func(what string) error {
		if !sees {
			return errForbidden(fmt.Sprintf("%s: agents may only %s", path, what))
		}
		return errForbidden(fmt.Sprintf("%s: agents may only %s (it is %s now)", path, what, old))
	}
	switch {
	case w.dir == treeLower:
		o, err1 := strconv.ParseInt(string(old), 10, 64)
		n, err2 := strconv.ParseInt(string(nw), 10, 64)
		if err1 != nil || err2 != nil {
			return errBad(path + " takes a whole number")
		}
		if n >= o {
			return refuse("lower it")
		}
		if n < int64(w.floor) {
			return errBad(fmt.Sprintf("%s is at least %d", path, w.floor))
		}
		if w.step > 0 && n%int64(w.step) != 0 {
			return errBad(fmt.Sprintf("%s is a multiple of %d", path, w.step))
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
			return refuse("set it to true, which takes access away")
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
	case w.dir == treeCreate:
		if !bytes.Equal(old, treepath.Absent) {
			return errForbidden(path + " exists: agents may only create an empty service or env set that is not there yet (nothing is renamed through the tree)")
		}
		// The new item's title is its name (owner, 2026-12-17): the path names it, so a card
		// cannot show one name and create an item titled another; the owner retitles it in
		// the Vault.
		if want := canon.TreeCreateTitle(path); !bytes.Equal(nw, want) {
			return errBad(fmt.Sprintf("%s takes the new item's name as its title: set it to %s (an item created through the tree is titled with its name; the owner can retitle it in the Vault)", path, want))
		}
	default:
		return errForbidden(path + " is not writable")
	}
	return nil
}

// treeKindAction resolves the bounds action of the item at p (catalogue/ORG/services/SVC/SET/...).
func (s *Server) treeKindAction(ctx context.Context, q *store.Q, sc *treeScope, p treepath.Path) (string, error) {
	// The catalogue calls a GitHub or Forgejo item a signer set (its token is sealed as one);
	// the Vault knows which it is.
	x := sc.set(p[1], p[3], p[4])
	if x == nil || s.seal == nil {
		return "", errNotFound()
	}
	t, err := q.VaultSet(ctx, x.ID)
	if err != nil {
		return "", errNotFound()
	}
	switch t.Kind {
	case api.KindGitHub:
		return canon.TreeActionGitHubBounds, nil
	case api.KindForgejo:
		return canon.TreeActionForgejoBounds, nil
	}
	return "", errNotFound()
}

// treeCurrent reads the canonical value at p and the revision it belongs to, as the host sees
// them now, and the action that writes p. A node the host cannot see is "not found", as one
// that does not exist. creating names the services ("ORG/SVC") the batch creates.
func (s *Server) treeCurrent(ctx context.Context, q *store.Q, sc *treeScope, p treepath.Path, w treeWritable, creating map[string]bool) ([]byte, int, string, error) {
	action := w.action
	if action == treeBoundsAction {
		a, err := s.treeKindAction(ctx, q, sc, p)
		if err != nil {
			return nil, 0, "", err
		}
		action = a
	}
	n, err := s.treeNodeAt(ctx, q, sc, p, treeAuditOpts{})
	if err != nil {
		return nil, 0, "", err
	}
	var v []byte
	switch {
	case w.dir == treeCreate:
		// Only where nothing is yet (treeCanCreate refuses an existing service or set).
		if err := s.treeCanCreate(sc, p, creating); err != nil {
			return nil, 0, "", err
		}
		v = treepath.Absent
	case n == nil || n.Value == nil || !n.Writable:
		return nil, 0, "", errNotFound()
	default:
		raw, err := json.Marshal(n.Value)
		if err != nil {
			return nil, 0, "", err
		}
		if v, err = treepath.Value(raw); err != nil {
			return nil, 0, "", errConflict(p.String() + " holds no value a write can replace")
		}
	}
	if w.rev == nil {
		return v, 0, action, nil
	}
	r, err := s.treeNodeAt(ctx, q, sc, w.rev(p), treeAuditOpts{})
	if err != nil {
		return nil, 0, "", err
	}
	rev, ok := 0, false
	if r != nil {
		rev, ok = r.Value.(int)
	}
	if !ok {
		return nil, 0, "", errNotFound()
	}
	return v, rev, action, nil
}

// treeCanCreate checks that the empty service or env set p would create (its title path) has
// a place the host can see: an organisation that lets hosts list its items, and for an env
// set an application service, there now or created by the same batch.
func (s *Server) treeCanCreate(sc *treeScope, p treepath.Path, creating map[string]bool) error {
	org := sc.org(p[1])
	if org == nil || !org.Policy.Discovery {
		return errNotFound()
	}
	exists := errForbidden(p.String() + " exists: agents may only create an empty service or env set that is not there yet (nothing is renamed through the tree)")
	svc := slices.IndexFunc(org.Services, func(v api.CatalogueService) bool { return v.Slug == p[3] })
	if len(p) == 5 {
		if svc >= 0 {
			return exists
		}
		if !config.ValidName(p[3]) {
			return errBad(p.String() + ": a service's name is lowercase letters, digits and hyphens, at most 63")
		}
		return nil
	}
	switch {
	case sc.set(p[1], p[3], p[4]) != nil:
		return exists
	case svc < 0 && !creating[p[1]+"/"+p[3]]:
		return errNotFound()
	case svc >= 0 && org.Services[svc].Provider != "application":
		return errForbidden(p.String() + ": an empty env set is created only in an application service")
	case !config.ValidName(p[4]) || p[4] == "title":
		return errBad(p.String() + ": an env set's name is lowercase letters, digits and hyphens, at most 63, and not \"title\"")
	}
	return nil
}

// org is the organisation the scope sees by slug, or nil.
func (sc *treeScope) org(slug string) *api.CatalogueOrg {
	for i := range sc.orgs {
		if sc.orgs[i].Slug == slug {
			return &sc.orgs[i]
		}
	}
	return nil
}

// set is the item at catalogue/ORG/services/SVC/SET, or nil.
func (sc *treeScope) set(org, svc, set string) *api.CatalogueSet {
	if o := sc.org(org); o != nil {
		for i := range o.Services {
			if o.Services[i].Slug != svc {
				continue
			}
			for j := range o.Services[i].Sets {
				if o.Services[i].Sets[j].Slug == set {
					return &o.Services[i].Sets[j]
				}
			}
		}
	}
	return nil
}

// treeCreating is the services ("ORG/SVC") a batch creates.
func treeCreating(paths []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range paths {
		if p, err := treepath.Parse(s); err == nil && p.Match("catalogue/*/services/*/title") {
			out[p[1]+"/"+p[3]] = true
		}
	}
	return out
}

// treeProposal checks a proposed batch and returns its changes, each with the value and the
// revision it replaces. Nothing is written. sees says whether a live read grant of the host
// covers a path: only then does a refusal name the path's current value.
func (s *Server) treeProposal(ctx context.Context, q *store.Q, sc *treeScope, in []api.TreeWriteItem, sees func(treepath.Path) bool) ([]api.TreeChange, error) {
	if len(in) == 0 || len(in) > api.TreeMaxWrites {
		return nil, errBad(fmt.Sprintf("a batch has 1 to %d writes", api.TreeMaxWrites))
	}
	paths := []string{}
	for _, item := range in {
		paths = append(paths, item.Path)
	}
	creating := treeCreating(paths)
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
		// A creation's title is its name (canon.TreeCreateTitle), and a value written through
		// the tree is a lowercase word: a name that is not one (a digit first, longer than 32
		// characters) cannot be created here, whatever the value.
		if _, err := treepath.Value(canon.TreeCreateTitle(p.String())); w.dir == treeCreate && err != nil {
			return nil, errBad(p.String() + ": an item created through the tree is titled with its name, so its name must be a lowercase word (a letter first, then letters, digits and hyphens, at most 32): ask the owner to create this one in the Vault")
		}
		nw, err := treepath.Value(item.Value)
		if err != nil {
			return nil, errBad(p.String() + ": " + err.Error())
		}
		old, rev, action, err := s.treeCurrent(ctx, q, sc, p, w, creating)
		if err != nil {
			return nil, err
		}
		if len(item.Old) > 0 {
			if o, err := treepath.OldValue(item.Old); err != nil || !bytes.Equal(o, old) {
				if !sees(p) {
					return nil, errConflict(fmt.Sprintf("%s is not %s now: read it again (a refusal names the value only under a live read grant that covers the path: aqmas tree request %s --why \"...\")", p, item.Old, p))
				}
				return nil, errConflict(fmt.Sprintf("%s is %s now, not %s: read it again", p, old, item.Old))
			}
		}
		if err := treeNarrows(w, p.String(), old, nw, sees(p)); err != nil {
			return nil, err
		}
		out = append(out, api.TreeChange{Action: action, New: nw, Old: old, Path: p.String(), Revision: rev})
	}
	// What each action is given after the batch must still be valid for it (the apply checks
	// again with the action's own validation; this answers before a card).
	for org, pol := range s.treePolicies(sc, out) {
		if pol.Default < s.cfg.TTL.MinSeconds || pol.Default > pol.Soft || pol.StandingDefault > pol.StandingSoft {
			return nil, errBad(fmt.Sprintf("catalogue/%s/policy: after these writes the default must stay between %d seconds and the soft cap, and the standing default at most the standing soft cap; lower the default too", org, s.cfg.TTL.MinSeconds))
		}
	}
	for org, ws := range treeWindowEdits(out, nil) {
		cur, _, err := windowSettingsOf(ctx, q, sc.org(org).ID)
		if err != nil {
			return nil, err
		}
		cfg := treeWindowApply(cur, ws)
		if cfg.Absolute < 300 || cfg.Idle < 15 || cfg.Idle > cfg.Absolute {
			return nil, errBad(fmt.Sprintf("catalogue/%s/windows: after these writes a window lasts 300 to 3600 seconds and the idle limit 15 seconds to the window's length; lower idle_seconds too", org))
		}
	}
	for _, c := range out {
		// The Vault's own check of the limit (a value kept from before a ceiling was lowered
		// may only be lowered to one the action accepts).
		// The write only lowers the current value, so the widest kind's ceiling is enough here;
		// an env set's current value is already within its own.
		if n, _ := strconv.Atoi(string(c.New)); c.Action == canon.TreeActionStandingCap && !validStandingCap(n, s.ruleMaxSeconds()) {
			return nil, errBad(fmt.Sprintf("%s: the limit is between 0 (off) and %d seconds, in whole minutes", c.Path, s.ruleMaxSeconds()))
		}
	}
	for at, cs := range treeBoundsEdits(out) {
		if _, err := s.treeBoundsAfter(ctx, q, sc, at, cs); err != nil {
			var stale *treeStale
			if errors.As(err, &stale) {
				return nil, errConflict(stale.msg)
			}
			return nil, err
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
			if o := sc.org(p[1]); o != nil {
				pol = o.Policy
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

// treeWindowEdits groups a batch's window writes by organisation slug (only those of org
// when it is not nil).
func treeWindowEdits(cs []api.TreeChange, only *string) map[string][]api.TreeChange {
	out := map[string][]api.TreeChange{}
	for _, c := range cs {
		p, _ := treepath.Parse(c.Path)
		if c.Action == canon.TreeActionWindows && len(p) == 4 && (only == nil || *only == p[1]) {
			out[p[1]] = append(out[p[1]], c)
		}
	}
	return out
}

// treeWindowApply is an organisation's window settings with these writes applied.
func treeWindowApply(cfg windowSettings, cs []api.TreeChange) windowSettings {
	cfg.Sets = slices.Clone(cfg.Sets)
	for _, c := range cs {
		p, _ := treepath.Parse(c.Path)
		n, _ := strconv.Atoi(string(c.New))
		switch p[3] {
		case "enabled":
			cfg.Enabled = string(c.New) == "true"
		case "max_seconds":
			cfg.Absolute = n
		case "idle_seconds":
			cfg.Idle = n
		}
	}
	return cfg
}

// treeBoundsEdits groups a batch's bounds writes by item ("ORG/SVC/SET").
func treeBoundsEdits(cs []api.TreeChange) map[string][]api.TreeChange {
	out := map[string][]api.TreeChange{}
	for _, c := range cs {
		if c.Action != canon.TreeActionGitHubBounds && c.Action != canon.TreeActionForgejoBounds {
			continue
		}
		p, _ := treepath.Parse(c.Path)
		at := p[1] + "/" + p[3] + "/" + p[4]
		out[at] = append(out[at], c)
	}
	return out
}

// treeBoundsSet applies one bounds write (the path's segments after "bounds") to b.
func treeBoundsSet(b *treeBounds, field []string, v json.RawMessage) bool {
	n, _ := strconv.Atoi(string(v))
	off := string(v) == "false"
	switch {
	case len(field) == 2 && field[0] == "levels" && field[1] == "write" && off:
		b.Levels = slices.DeleteFunc(b.Levels, func(l string) bool { return l == "write" })
	case len(field) == 2 && field[0] == "caps" && off:
		b.Caps = slices.DeleteFunc(b.Caps, func(c string) bool { return c == field[1] })
	case len(field) == 1 && field[0] == "wildcards" && off:
		b.Wildcards = false
	case len(field) == 1 && field[0] == "issues" && off && b.Issues != nil:
		f := false
		b.Issues = &f
	case len(field) == 1 && field[0] == "max_repositories":
		b.MaxRepos = n
	case len(field) == 1 && field[0] == "default_ttl_seconds":
		b.DefaultTTL = n
	case len(field) == 1 && field[0] == "max_ttl_seconds":
		b.MaxTTL = n
	case len(field) == 1 && field[0] == "standing_cap_seconds":
		b.StandingCap = n
	default:
		return false
	}
	return true
}

// treeItemBounds are an item's new bounds, typed for its action.
type treeItemBounds struct {
	set string
	gh  *ghaccess.Bounds
	fj  *fjaccess.Bounds
}

// treeBoundsAfter is the item's bounds as stored now with these writes applied, checked with
// the bounds' own validation (ghaccess and fjaccess Validate, as the Vault's bounds card).
func (s *Server) treeBoundsAfter(ctx context.Context, q *store.Q, sc *treeScope, at string, cs []api.TreeChange) (treeItemBounds, error) {
	parts := strings.Split(at, "/")
	x := sc.set(parts[0], parts[1], parts[2])
	if x == nil {
		return treeItemBounds{}, &treeStale{"catalogue/" + at + " is no longer there for this host"}
	}
	edit := func(b treeBounds) (treeBounds, error) {
		for _, c := range cs {
			p, _ := treepath.Parse(c.Path)
			if !treeBoundsSet(&b, p[6:], c.New) {
				return b, &treeStale{c.Path + " is not a bounds field"}
			}
		}
		return b, nil
	}
	bad := func(err error) error {
		return errBad(fmt.Sprintf("catalogue/%s/bounds: after these writes %s", at, err))
	}
	out := treeItemBounds{set: x.ID}
	switch cs[0].Action {
	case canon.TreeActionGitHubBounds:
		g, err := q.GitHubItem(ctx, x.ID)
		if err != nil {
			return out, err
		}
		b, err := edit(treeBoundsOfGH(g.Bounds))
		if err != nil {
			return out, err
		}
		nb := g.Bounds
		nb.Repositories, nb.Levels, nb.Caps, nb.Wildcards, nb.MaxRepositories, nb.DefaultTTL, nb.MaxTTL, nb.StandingCap = b.Repositories, b.Levels, b.Caps, b.Wildcards, b.MaxRepos, b.DefaultTTL, b.MaxTTL, b.StandingCap
		if err := nb.Validate(g.WorkflowCapable()); err != nil {
			return out, bad(err)
		}
		// The bounds action's own ceiling check (itemCapWithin), before a card as at the tap: a
		// limit kept from before the ceiling was lowered stays, but a changed one is within it.
		if p := s.itemCapProblem(nb.StandingCap, g.Bounds.StandingCap); p != "" {
			return out, bad(errors.New(p))
		}
		out.gh = &nb
	case canon.TreeActionForgejoBounds:
		g, err := q.ForgejoItem(ctx, x.ID)
		if err != nil {
			return out, err
		}
		b, err := edit(treeBoundsOfFJ(g.Bounds))
		if err != nil {
			return out, err
		}
		nb := g.Bounds
		nb.Repositories, nb.Levels, nb.Caps, nb.Wildcards, nb.MaxRepositories, nb.DefaultTTL, nb.MaxTTL, nb.StandingCap, nb.Issues = b.Repositories, b.Levels, b.Caps, b.Wildcards, b.MaxRepos, b.DefaultTTL, b.MaxTTL, b.StandingCap, *b.Issues
		if err := nb.Validate(); err != nil {
			return out, bad(err)
		}
		if p := s.itemCapProblem(nb.StandingCap, g.Bounds.StandingCap); p != "" {
			return out, bad(errors.New(p))
		}
		out.fj = &nb
	}
	return out, nil
}

// treeStale is a batch that can no longer apply as the owner saw it.
type treeStale struct{ msg string }

func (e *treeStale) Error() string { return e.msg }

// treeActionErr is an action's refusal at apply time: what the action's own checks say no
// to (a 400 or 409) makes the batch stale, with the reason; anything else stays an error.
func treeActionErr(path string, err error) error {
	var ae *apiErr
	if errors.As(err, &ae) && (ae.status == 400 || ae.status == 409) {
		return &treeStale{path + ": " + ae.msg}
	}
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		return &treeStale{path + " changed since it was proposed"}
	}
	return err
}

// treeCAS checks that every change's value and revision are still current for the host.
func (s *Server) treeCAS(ctx context.Context, q *store.Q, sc *treeScope, cs []api.TreeChange) error {
	paths := []string{}
	for _, c := range cs {
		if c.Action == canon.TreeActionServiceCreate {
			paths = append(paths, c.Path)
		}
	}
	creating := treeCreating(paths)
	for _, c := range cs {
		p, err := treepath.Parse(c.Path)
		if err != nil {
			return &treeStale{"invalid path " + c.Path}
		}
		w, err := treeWritableFor(p)
		if err != nil {
			return &treeStale{c.Path + " is not writable any more"}
		}
		old, rev, action, err := s.treeCurrent(ctx, q, sc, p, w, creating)
		if err != nil || action != c.Action {
			return &treeStale{c.Path + " is no longer there for this host"}
		}
		if !bytes.Equal(old, treeRaw(c.Old)) || rev != c.Revision {
			return &treeStale{fmt.Sprintf("%s changed since it was proposed (it is %s at revision %d, the card showed %s at revision %d)", c.Path, old, rev, treeRaw(c.Old), c.Revision)}
		}
		if err := treeNarrows(w, c.Path, old, c.New, true); err != nil {
			return &treeStale{err.Error()}
		}
	}
	return nil
}

// treeRaw is a stored value, with nothing read as null.
func treeRaw(v json.RawMessage) []byte {
	if len(v) == 0 {
		return treepath.Absent
	}
	return v
}

// treeInnerNonce derives an inner action's nonce from the batch signature's: each inner
// canonical text is bound to the one the owner signed.
func treeInnerNonce(outer string, i int) string {
	h := sha256.Sum256([]byte(outer + "/" + strconv.Itoa(i)))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// treeNewID is the ID of an item a batch creates: derived from the batch and the path, so the
// signed record determines it.
func treeNewID(request, path string) string {
	h := sha256.Sum256([]byte("aqmas tree create\x00" + request + "\x00" + path))
	return hex.EncodeToString(h[:16])
}

// treeApply order: revocations first (a policy or bounds change in the same batch would end
// some of them, and their revocation would then find nothing to revoke and fail the batch),
// each before what would end it (a rule before the grant that revoking also stops, a grant
// before its workload, a workload before its launcher); then the settings, then what the
// batch creates (services before their sets).
var treeApplyOrder = []string{canon.TreeActionStandingEnd, canon.TreeActionGrantRevoke, canon.TreeActionWLGrant, canon.TreeActionWLEnd, canon.TreeActionWLPrincipal,
	canon.TreeActionFleetOff, canon.TreeActionOrgPolicy, canon.TreeActionWindows, canon.TreeActionAllowReveal, canon.TreeActionStandingCap, canon.TreeActionHandout,
	canon.TreeActionGitHubBounds, canon.TreeActionForgejoBounds, canon.TreeActionServiceCreate, canon.TreeActionSetCreate, canon.TreeActionCloseAll}

// treeApply applies an approved batch inside the caller's transaction, all or none. The
// caller has checked the signature, the owner and that the signed record is the stored one.
// It returns what is done once the transaction has committed (Close all, which is in memory
// only; deleting a revoked Cloudflare token upstream), never before.
func (s *Server) treeApply(ctx context.Context, q *store.Q, sess string, pk int64, sg canon.Signed, t store.TreeReq) ([]func(), error) {
	h, err := q.GetHost(ctx, t.HostID)
	if err != nil {
		return nil, err
	}
	sc, err := s.treeScopeOf(ctx, q, h)
	if err != nil {
		return nil, err
	}
	if err := s.treeCAS(ctx, q, sc, t.R.Writes); err != nil {
		return nil, err
	}
	via := "tree:" + t.R.ID
	inner := 0
	nonce := func() string {
		inner++
		return treeInnerNonce(sg.Nonce, inner-1)
	}
	byAction := map[string][]api.TreeChange{}
	for _, c := range t.R.Writes {
		if !slices.Contains(treeApplyOrder, c.Action) {
			return nil, &treeStale{"unknown action " + c.Action}
		}
		byAction[c.Action] = append(byAction[c.Action], c)
	}
	var after []func()
	now := s.now()
	vaultAudit := func(action, object, detail, n string) error {
		return q.Audit(ctx, now, "owner", "vault_"+strings.ReplaceAll(action, "-", "_"), object, fmt.Sprintf("passkey=%d nonce=%s %s via=%s", pk, n, detail, via))
	}
	// vault runs a Vault action as the Vault's finish does: its review (the owner, the item,
	// the new value's own checks), then its apply.
	vault := func(path string, c vaultChoice, apply func() (string, string, error)) error {
		n := nonce()
		if _, _, err := s.vaultReview(ctx, q, sess, pk, c, false); err != nil {
			return treeActionErr(path, err)
		}
		object, detail, err := apply()
		if err != nil {
			return treeActionErr(path, err)
		}
		return vaultAudit(c.Action, object, detail, n)
	}
	for _, action := range treeApplyOrder {
		cs := byAction[action]
		if len(cs) == 0 {
			continue
		}
		switch action {
		case canon.TreeActionGrantRevoke, canon.TreeActionStandingEnd:
			obj := map[string]string{canon.TreeActionGrantRevoke: canon.ObjectGrant, canon.TreeActionStandingEnd: canon.ObjectStanding}[action]
			for _, c := range cs {
				id := strings.Split(c.Path, "/")[2]
				if err := s.treeRevokeAction(ctx, q, sess, pk, obj, id, nonce(), via); err != nil {
					return nil, treeActionErr(c.Path, err)
				}
				if obj == canon.ObjectGrant {
					after = append(after, func() { s.afterGrantRevoke(ctx, id) })
				}
			}
		case canon.TreeActionWLGrant, canon.TreeActionWLEnd, canon.TreeActionWLPrincipal:
			what := map[string]string{canon.TreeActionWLGrant: "grant", canon.TreeActionWLEnd: "workload", canon.TreeActionWLPrincipal: "principal"}[action]
			for _, c := range cs {
				if _, err := s.wlRevokeQ(ctx, q, sess, what, strings.Split(c.Path, "/")[2], fmt.Sprintf("passkey=%d via=%s", pk, via)); err != nil {
					return nil, treeActionErr(c.Path, err)
				}
			}
		case canon.TreeActionFleetOff:
			if !s.fleetOn {
				return nil, &treeStale{"fleet upgrades are not available in this mode"}
			}
			if err := s.fleetOffQ(ctx, q, cs[0].Revision, fmt.Sprintf("automatic fleet CLI upgrades stopped (%s, signer=%d nonce=%s)", via, pk, sg.Nonce)); err != nil {
				return nil, &treeStale{err.Error()}
			}
		case canon.TreeActionOrgPolicy:
			byOrg, orgs := treeGroup(cs, 1)
			for _, slug := range orgs {
				if err := s.treeApplyPolicy(ctx, q, sess, pk, slug, byOrg[slug], nonce(), via); err != nil {
					return nil, err
				}
			}
		case canon.TreeActionWindows:
			byOrg, orgs := treeGroup(cs, 1)
			for _, slug := range orgs {
				org := sc.org(slug)
				// The settings as the owner's page shows them (its profile): the sets a window
				// covers are the eligible ones saved, or before any save every eligible one of
				// the personal catalogue. Only the written fields change.
				p, err := s.profile(ctx, q, sess, pk, org.ID)
				if err != nil {
					return nil, treeActionErr("catalogue/"+slug+"/windows", err)
				}
				old, err := reviewJSON(p)
				if err != nil {
					return nil, err
				}
				cfg := treeWindowApply(p.Settings, byOrg[slug])
				n := nonce()
				if err := s.windowPolicyQ(ctx, q, sess, pk, org.ID, old, cfg, fmt.Sprintf("passkey=%d nonce=%s %s via=%s", pk, n, treeChangesText(byOrg[slug]), via)); err != nil {
					return nil, treeActionErr("catalogue/"+slug+"/windows", err)
				}
			}
		case canon.TreeActionAllowReveal:
			for _, c := range cs {
				org := sc.org(strings.Split(c.Path, "/")[1])
				off := false
				err := vault(c.Path, vaultChoice{Action: "policy", ID: org.ID, AllowReveal: &off}, func() (string, string, error) {
					o, d, _, err := s.applyVaultPolicy(ctx, q, org.ID, false)
					return o, d, err
				})
				if err != nil {
					return nil, err
				}
			}
		case canon.TreeActionStandingCap, canon.TreeActionHandout:
			for _, c := range cs {
				p := strings.Split(c.Path, "/")
				x := sc.set(p[1], p[3], p[4])
				if x == nil {
					return nil, &treeStale{c.Path + " is no longer there for this host"}
				}
				var err error
				if action == canon.TreeActionStandingCap {
					limit, _ := strconv.Atoi(string(c.New))
					err = vault(c.Path, vaultChoice{Action: "standing-cap", ID: x.ID, StandingCap: &limit}, func() (string, string, error) {
						o, d, _, err := s.applyStandingCap(ctx, q, x.ID, limit, now)
						return o, d, err
					})
				} else {
					off := false
					err = vault(c.Path, vaultChoice{Action: "ssh-key-handout", ID: x.ID, Handout: &off}, func() (string, string, error) {
						o, d, _, err := s.applySSHHandout(ctx, q, x.ID, false)
						return o, d, err
					})
				}
				if err != nil {
					return nil, err
				}
			}
		case canon.TreeActionGitHubBounds, canon.TreeActionForgejoBounds:
			edits := treeBoundsEdits(cs)
			for _, at := range slices.Sorted(maps.Keys(edits)) {
				b, err := s.treeBoundsAfter(ctx, q, sc, at, edits[at])
				if err != nil {
					return nil, treeActionErr("catalogue/"+at+"/bounds", err)
				}
				path := "catalogue/" + at + "/bounds"
				if b.gh != nil {
					err = vault(path, vaultChoice{Action: "github-bounds", ID: b.set, Bounds: b.gh}, func() (string, string, error) {
						_, o, d, _, err := s.applyGitHub(ctx, q, sess, "github-bounds", b.set, vaultFinishFields{Bounds: b.gh}, now)
						return o, d, err
					})
				} else {
					err = vault(path, vaultChoice{Action: "forgejo-bounds", ID: b.set, FJBounds: b.fj}, func() (string, string, error) {
						_, o, d, _, err := s.applyForgejo(ctx, q, sess, "forgejo-bounds", b.set, fjFinishFields{Bounds: b.fj}, now)
						return o, d, err
					})
				}
				if err != nil {
					return nil, err
				}
			}
		case canon.TreeActionServiceCreate, canon.TreeActionSetCreate:
			for _, c := range cs {
				if err := s.treeCreate(ctx, q, sess, pk, t.R.ID, c, nonce(), via); err != nil {
					return nil, err
				}
			}
		case canon.TreeActionCloseAll:
			if s.seal == nil {
				return nil, &treeStale{"there are no buckets to close in this mode"}
			}
			if err := q.Audit(ctx, now, "owner", "seal_close_all", "seal", fmt.Sprintf("passkey=%d nonce=%s via=%s", pk, sg.Nonce, via)); err != nil {
				return nil, err
			}
			after = append(after, func() {
				s.closeAll()
				s.log.Info("every bucket closed by the owner", "via", via)
			})
		}
	}
	return after, nil
}

// treeGroup groups changes by one segment of their paths, with the keys sorted.
func treeGroup(cs []api.TreeChange, seg int) (map[string][]api.TreeChange, []string) {
	out := map[string][]api.TreeChange{}
	var keys []string
	for _, c := range cs {
		k := strings.Split(c.Path, "/")[seg]
		if _, ok := out[k]; !ok {
			keys = append(keys, k)
		}
		out[k] = append(out[k], c)
	}
	slices.Sort(keys)
	return out, keys
}

// treeRevokeAction revokes one of the host's grants or "don't ask again" rules through the
// canonical action the owner's page signs (object grant or standing, action revoke): the action
// is built from the store (buildActionQ), its canonical text built and parsed, and applied
// by applyQ, as the page's decide does.
func (s *Server) treeRevokeAction(ctx context.Context, q *store.Q, sess string, pk int64, object, id, nonce, via string) error {
	a, err := s.buildActionQ(ctx, q, object, id, api.ChallengeRequest{Action: canon.ActionRevoke})
	if err != nil {
		return err
	}
	text, err := canon.Build(a, nonce, s.now())
	if err != nil {
		return errBad("the revocation is not valid: " + err.Error())
	}
	sg, err := canon.Parse(text)
	if err != nil {
		return err
	}
	return s.applyQ(context.WithValue(ctx, sessionBindingKey{}, sess), q, sg, pk, fmt.Sprintf("signed by %s nonce=%s via=%s", s.passkeyRef(ctx, q, pk), nonce[:8], via))
}

// treeCreate creates an empty application service or env set through the catalogue action the
// owner's page signs (service:create, credential_set:create): its change is built from the
// catalogue as it is now, its canonical text built and parsed, and catalogueApplyQ checks it
// (validateChange) and writes it. The new item's slug is the path's, its title the value,
// and its ID derived from the batch and the path.
func (s *Server) treeCreate(ctx context.Context, q *store.Q, sess string, pk int64, request string, c api.TreeChange, nonce, via string) error {
	p, _ := treepath.Parse(c.Path)
	var title string
	if err := json.Unmarshal(c.New, &title); err != nil {
		return &treeStale{c.Path + " has no title"}
	}
	cat, err := s.ownerCatalogue(ctx, q, sess, pk)
	if err != nil {
		return err
	}
	var org *api.CatalogueOrg
	for i := range cat.Orgs {
		if cat.Orgs[i].Slug == p[1] {
			org = &cat.Orgs[i]
		}
	}
	if org == nil {
		return &treeStale{"catalogue/" + p[1] + " is no longer there"}
	}
	node := api.CatalogueNode{ID: treeNewID(request, c.Path), Title: title}
	change := api.CatalogueChange{Owner: cat.OwnerID, Org: org.CatalogueNode}
	object := "service"
	if c.Action == canon.TreeActionServiceCreate {
		node.Slug = p[3]
		change.Service, change.Kind, change.ResultRevision = &node, "application", 1
	} else {
		i := slices.IndexFunc(org.Services, func(v api.CatalogueService) bool { return v.Slug == p[3] })
		if i < 0 {
			return &treeStale{"catalogue/" + p[1] + "/services/" + p[3] + " is no longer there"}
		}
		object, node.Slug = "credential_set", p[4]
		change.Service, change.Set, change.Kind, change.ResultRevision = &org.Services[i].CatalogueNode, &node, "env-set", 0
	}
	plan, err := json.Marshal(change)
	if err != nil {
		return err
	}
	text, err := canon.Build(canon.Action{Object: object, Action: "create", ID: node.ID, Plan: string(plan)}, nonce, s.now())
	if err != nil {
		return &treeStale{c.Path + ": " + err.Error()}
	}
	inner, err := canon.Parse(text)
	if err != nil {
		return err
	}
	if err := s.catalogueApplyQ(ctx, q, sess, pk, inner, change, via); err != nil {
		return treeActionErr(c.Path, err)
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
		parts = append(parts, fmt.Sprintf("%s %s->%s (rev %d, %s)", c.Path, treeRaw(c.Old), c.New, c.Revision, c.Action))
	}
	return strings.Join(parts, "; ")
}

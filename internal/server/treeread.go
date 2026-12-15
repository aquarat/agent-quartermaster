package server

import (
	"context"
	"slices"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/release"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/treepath"
)

// The read side of aqmas's data tree (docs/TREE.md). The tree is built for one host at a time,
// from typed rows, by code that names every field it puts in: nothing is copied by
// reflection, so a new column (or a secret) appears in the tree only when someone writes it
// here and adds it to treeFields, which the tests hold the output to.
//
// What a host sees stops at the organisation boundary, as everywhere else in aqmas: the
// organisations that admit it now, the hosts admitted to those (and itself), its own grants
// and rules, and the audit entries that concern those. Everything else is absent, which reads
// exactly like a path that does not exist.

// treeFields is the allowlist: the only paths that carry a value ("*" is one name). The tree
// tests fail if the builder puts a value anywhere else.
var treeFields = []string{
	"fleet/autoupgrade", "fleet/autoupgrade/version", "fleet/autoupgrade/revision", "fleet/autoupgrade/set_at", "fleet/interval_seconds",
	"fleet/hosts/*/class", "fleet/hosts/*/version", "fleet/hosts/*/os", "fleet/hosts/*/arch", "fleet/hosts/*/install", "fleet/hosts/*/autoupgrade",
	"fleet/hosts/*/seen_at", "fleet/hosts/*/checkin_at", "fleet/hosts/*/result", "fleet/hosts/*/result_from", "fleet/hosts/*/result_to",
	"fleet/hosts/*/result_error", "fleet/hosts/*/result_at", "fleet/hosts/*/behind",
	"hosts/*/class", "hosts/*/enrollment", "hosts/*/fingerprint", "hosts/*/created", "hosts/*/not_after", "hosts/*/orgs/*",
	"catalogue/*/title", "catalogue/*/revision",
	"catalogue/*/policy/default_seconds", "catalogue/*/policy/soft_cap_seconds", "catalogue/*/policy/indefinite", "catalogue/*/policy/standing_default_seconds",
	"catalogue/*/policy/standing_soft_cap_seconds", "catalogue/*/policy/standing_indefinite", "catalogue/*/policy/discovery", "catalogue/*/policy/deny_get",
	"catalogue/*/services/*/title", "catalogue/*/services/*/*/title", "catalogue/*/services/*/*/kind", "catalogue/*/services/*/*/revision", "catalogue/*/services/*/*/archived",
	"catalogue/*/rules/*/*/auto", "catalogue/*/rules/*/*/standing", "catalogue/*/rules/*/*/relax_proxy_duration",
	"catalogue/*/rules/*/*/scopes/*/auto", "catalogue/*/rules/*/*/scopes/*/standing", "catalogue/*/rules/*/*/scopes/*/relax_proxy_duration",
	"approvals/grants/*/kind", "approvals/grants/*/target", "approvals/grants/*/login_user", "approvals/grants/*/scope", "approvals/grants/*/not_before", "approvals/grants/*/not_after",
	"approvals/standing/*/kind", "approvals/standing/*/target", "approvals/standing/*/login_user", "approvals/standing/*/scope", "approvals/standing/*/max_ttl_seconds", "approvals/standing/*/expires",
	"approvals/tree/*/path", "approvals/tree/*/until", "approvals/tree/*/standing_until",
	"audit",
}

// treeScope is what one host may see, worked out once per read from the store as it is now.
type treeScope struct {
	h     *store.Host
	orgs  []api.CatalogueOrg // the organisations that admit the host now, by slug
	hosts map[int64]bool     // the hosts it may see: itself and those admitted to its organisations
	now   time.Time
}

func (s *Server) treeScopeOf(ctx context.Context, q *store.Q, h *store.Host) (*treeScope, error) {
	now := s.now()
	sc := &treeScope{h: h, hosts: map[int64]bool{h.ID: true}, now: now}
	cat, err := q.Catalogue(ctx, "", now)
	if err != nil {
		return nil, err
	}
	if err := s.refineSetKinds(ctx, q, &cat); err != nil {
		return nil, err
	}
	for _, o := range cat.Orgs {
		if !slices.ContainsFunc(o.Hosts, func(x api.CatalogueHost) bool { return x.ID == h.ID && x.Active }) {
			continue
		}
		sc.orgs = append(sc.orgs, o)
		for _, x := range o.Hosts {
			if x.Active {
				sc.hosts[x.ID] = true
			}
		}
	}
	return sc, nil
}

// orgIDs and setIDs are the organisations and the items the host may read about.
func (sc *treeScope) orgIDs() []string {
	out := []string{}
	for _, o := range sc.orgs {
		out = append(out, o.ID)
	}
	return out
}

// setIDs are only those of organisations that let hosts list their items (discovery): the
// entries about an item name it (its path, its key names), and the tree shows items nowhere
// else without listing.
func (sc *treeScope) setIDs() []string {
	out := []string{}
	for _, o := range sc.orgs {
		if !o.Policy.Discovery {
			continue
		}
		for _, v := range o.Services {
			for _, x := range v.Sets {
				out = append(out, x.ID)
			}
		}
	}
	return out
}

func treeBranch() *api.TreeNode { return &api.TreeNode{Children: map[string]*api.TreeNode{}} }
func treeLeaf(v any) *api.TreeNode {
	return &api.TreeNode{Value: v}
}

// tput adds a child; a name that is not a valid path segment is left out (it could not be
// asked for, and must not appear to be another name).
func tput(p *api.TreeNode, name string, c *api.TreeNode) {
	if c == nil || !treepath.ValidSegment(name) {
		return
	}
	if p.Children == nil {
		p.Children = map[string]*api.TreeNode{}
	}
	p.Children[name] = c
}

func treeTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func treeMS(v int64) string {
	if v <= 0 {
		return ""
	}
	return time.UnixMilli(v).UTC().Format(time.RFC3339)
}

// treeAuditOpts selects the audit entries a read returns.
type treeAuditOpts struct {
	before int64
	limit  int
}

// treeRoot builds one top-level branch for the scope ("" for a branch this broker does not
// have, as fleet without fleet upgrades).
func (s *Server) treeRoot(ctx context.Context, q *store.Q, sc *treeScope, root string, ao treeAuditOpts) (*api.TreeNode, error) {
	switch root {
	case "fleet":
		return s.treeFleet(ctx, q, sc)
	case "hosts":
		return s.treeHosts(ctx, q, sc)
	case "catalogue":
		return s.treeCatalogue(sc), nil
	case "approvals":
		return s.treeApprovals(ctx, q, sc)
	case "audit":
		limit := ao.limit
		if limit <= 0 {
			limit = api.TreeAuditDefault
		}
		entries, err := q.TreeAudit(ctx, sc.h, sc.orgIDs(), sc.setIDs(), ao.before, min(limit, api.TreeAuditMax))
		if err != nil {
			return nil, err
		}
		return treeLeaf(entries), nil
	}
	return nil, nil
}

// treeNodeAt builds the node at p for the scope, or nil when there is none (or the host may
// not see it: the same answer).
func (s *Server) treeNodeAt(ctx context.Context, q *store.Q, sc *treeScope, p treepath.Path, ao treeAuditOpts) (*api.TreeNode, error) {
	n, err := s.treeRoot(ctx, q, sc, p[0], ao)
	if err != nil || n == nil {
		return nil, err
	}
	for _, seg := range p[1:] {
		if n = n.Children[seg]; n == nil {
			return nil, nil
		}
	}
	return n, nil
}

// treeCount counts the nodes of a subtree.
func treeCount(n *api.TreeNode) int {
	c := 1
	for _, k := range n.Children {
		c += treeCount(k)
	}
	return c
}

func (s *Server) treeFleet(ctx context.Context, q *store.Q, sc *treeScope) (*api.TreeNode, error) {
	if !s.fleetOn {
		return nil, nil
	}
	o, err := q.GetFleetOrder(ctx)
	if err != nil {
		return nil, err
	}
	f := treeBranch()
	au := treeLeaf(o.Mode)
	au.Writable = true
	version := ""
	if o.Mode == api.FleetFollow {
		version = o.Version
	}
	tput(au, "version", treeLeaf(version))
	tput(au, "revision", treeLeaf(o.Revision))
	tput(au, "set_at", treeLeaf(treeTime(o.SetAt)))
	tput(f, "autoupgrade", au)
	tput(f, "interval_seconds", treeLeaf(int(FleetInterval/time.Second)))
	hosts, err := q.FleetHosts(ctx)
	if err != nil {
		return nil, err
	}
	visible, err := s.treeVisibleEnrollments(ctx, q, sc)
	if err != nil {
		return nil, err
	}
	target := ""
	if m := s.fleetTarget(); m != nil {
		target = m.Version
	}
	hs := treeBranch()
	for _, x := range hosts {
		if !visible[x.ID] {
			continue
		}
		n := treeBranch()
		for k, v := range map[string]any{"class": x.Class, "version": x.Version, "os": x.OS, "arch": x.Arch, "install": x.Install, "autoupgrade": x.AutoUpgrade,
			"seen_at": treeTime(x.SeenAt), "checkin_at": treeTime(x.CheckinAt), "result": x.Result, "result_from": x.ResultFrom, "result_to": x.ResultTo,
			"result_error": x.ResultError, "result_at": treeTime(x.ResultAt), "behind": target != "" && release.Newer(target, x.Version)} {
			tput(n, k, treeLeaf(v))
		}
		tput(hs, x.Name, n)
	}
	tput(f, "hosts", hs)
	return f, nil
}

// treeVisibleEnrollments maps the enrolment IDs of the hosts the scope may see.
func (s *Server) treeVisibleEnrollments(ctx context.Context, q *store.Q, sc *treeScope) (map[string]bool, error) {
	hosts, err := q.TreeHosts(ctx, sc.now)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, x := range hosts {
		if sc.hosts[x.ID] {
			out[x.Enrollment] = true
		}
	}
	return out, nil
}

func (s *Server) treeHosts(ctx context.Context, q *store.Q, sc *treeScope) (*api.TreeNode, error) {
	hosts, err := q.TreeHosts(ctx, sc.now)
	if err != nil {
		return nil, err
	}
	out := treeBranch()
	for _, x := range hosts {
		if !sc.hosts[x.ID] {
			continue
		}
		n := treeBranch()
		tput(n, "class", treeLeaf(x.Class))
		tput(n, "enrollment", treeLeaf(x.Enrollment))
		tput(n, "fingerprint", treeLeaf(x.Fingerprint))
		tput(n, "created", treeLeaf(treeTime(&x.Created)))
		tput(n, "not_after", treeLeaf(treeTime(&x.NotAfter)))
		orgs := treeBranch()
		// Only the asking host's own organisations: where else another host is admitted is
		// not this host's to know.
		for _, o := range sc.orgs {
			if slices.ContainsFunc(o.Hosts, func(c api.CatalogueHost) bool { return c.ID == x.ID && c.Active }) {
				tput(orgs, o.Slug, treeLeaf(true))
			}
		}
		tput(n, "orgs", orgs)
		tput(out, x.Name, n)
	}
	return out, nil
}

func (s *Server) treeCatalogue(sc *treeScope) *api.TreeNode {
	out := treeBranch()
	for _, o := range sc.orgs {
		n := treeBranch()
		tput(n, "title", treeLeaf(o.Title))
		tput(n, "revision", treeLeaf(o.Revision))
		p := o.Policy
		pol := treeBranch()
		for k, v := range map[string]any{"default_seconds": p.Default, "soft_cap_seconds": p.Soft, "indefinite": p.Indefinite, "standing_default_seconds": p.StandingDefault,
			"standing_soft_cap_seconds": p.StandingSoft, "standing_indefinite": p.StandingIndefinite, "discovery": p.Discovery, "deny_get": p.DenyGet} {
			tput(pol, k, treeLeaf(v))
		}
		tput(n, "policy", pol)
		// Item names and per-item rules only where the owner lets hosts list the
		// organisation's items (discovery), as GET /v2/catalogue.
		if p.Discovery {
			svcs, rules := treeBranch(), treeBranch()
			where := map[string][2]string{}
			for _, v := range o.Services {
				sv := treeBranch()
				tput(sv, "title", treeLeaf(v.Title))
				for _, x := range v.Sets {
					set := treeBranch()
					tput(set, "title", treeLeaf(x.Title))
					tput(set, "kind", treeLeaf(x.Kind))
					tput(set, "revision", treeLeaf(x.Revision))
					tput(set, "archived", treeLeaf(x.Archived))
					tput(sv, x.Slug, set)
					where[x.ID] = [2]string{v.Slug, x.Slug}
				}
				tput(svcs, v.Slug, sv)
			}
			for _, r := range o.Rules {
				at, ok := where[r.Set]
				if !ok {
					continue
				}
				leaf := treeBranch()
				tput(leaf, "auto", treeWritableLeaf(r.Auto))
				tput(leaf, "standing", treeWritableLeaf(r.Standing))
				tput(leaf, "relax_proxy_duration", treeWritableLeaf(r.Relax))
				sv := rules.Children[at[0]]
				if sv == nil {
					sv = treeBranch()
					tput(rules, at[0], sv)
				}
				set := sv.Children[at[1]]
				if set == nil {
					set = treeBranch()
					tput(sv, at[1], set)
				}
				if r.Scope == "" {
					for k, c := range leaf.Children {
						tput(set, k, c)
					}
					continue
				}
				scopes := set.Children["scopes"]
				if scopes == nil {
					scopes = treeBranch()
					tput(set, "scopes", scopes)
				}
				tput(scopes, r.Scope, leaf)
			}
			tput(n, "services", svcs)
			tput(n, "rules", rules)
		}
		treeMarkWritable(n, "policy")
		tput(out, o.Slug, n)
	}
	return out
}

func treeWritableLeaf(v bool) *api.TreeNode { return &api.TreeNode{Value: v, Writable: true} }

// treeMarkWritable marks the policy fields an agent may propose to narrow (treewrite.go).
func treeMarkWritable(org *api.TreeNode, branch string) {
	b := org.Children[branch]
	if b == nil {
		return
	}
	for k, c := range b.Children {
		if treePolicyNarrowing[k] != "" {
			c.Writable = true
		}
	}
}

func (s *Server) treeApprovals(ctx context.Context, q *store.Q, sc *treeScope) (*api.TreeNode, error) {
	out := treeBranch()
	grants := treeBranch()
	gs, err := q.HostGrants(ctx, sc.h.ID, true, sc.now)
	if err != nil {
		return nil, err
	}
	for _, g := range gs {
		n := treeBranch()
		tput(n, "kind", treeLeaf(g.Kind))
		tput(n, "target", treeLeaf(g.TargetHost))
		tput(n, "login_user", treeLeaf(g.LoginUser))
		tput(n, "scope", treeLeaf(g.Scope))
		tput(n, "not_before", treeLeaf(treeTime(&g.NotBefore)))
		notAfter := treeTime(&g.NotAfter)
		if g.NotAfter.Equal(untilRevoked) {
			notAfter = "until revoked"
		}
		tput(n, "not_after", treeLeaf(notAfter))
		tput(grants, g.ID, n)
	}
	tput(out, "grants", grants)
	standing := treeBranch()
	rules, err := q.ActiveStanding(ctx, sc.h.ID, sc.now)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		n := treeBranch()
		tput(n, "kind", treeLeaf(r.Kind))
		tput(n, "target", treeLeaf(r.TargetHost))
		tput(n, "login_user", treeLeaf(r.LoginUser))
		tput(n, "scope", treeLeaf(r.Scope))
		tput(n, "max_ttl_seconds", treeLeaf(r.MaxTTL))
		tput(n, "expires", treeLeaf(treeTime(&r.ExpiresAt)))
		tput(standing, r.ID, n)
	}
	tput(out, "standing", standing)
	tree := treeBranch()
	ts, err := q.TreeOfHost(ctx, sc.h.ID, sc.now)
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		if t.R.Kind != api.TreeRead || t.R.Status != api.StatusApproved {
			continue
		}
		n := treeBranch()
		tput(n, "path", treeLeaf(t.R.Path))
		tput(n, "until", treeLeaf(treeMS(t.R.Until)))
		tput(n, "standing_until", treeLeaf(treeMS(t.R.StandingUntil)))
		tput(tree, t.R.ID, n)
	}
	tput(out, "tree", tree)
	return out, nil
}

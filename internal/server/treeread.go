package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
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
	// Stage 1, second increment (2026-12-17).
	"catalogue/*/vault/allow_reveal",
	"catalogue/*/windows/enabled", "catalogue/*/windows/max_seconds", "catalogue/*/windows/idle_seconds", "catalogue/*/windows/revision",
	"catalogue/*/services/*/*/standing_cap_seconds", "catalogue/*/services/*/*/handout",
	"catalogue/*/services/*/*/bounds/repositories", "catalogue/*/services/*/*/bounds/levels/*", "catalogue/*/services/*/*/bounds/caps/*",
	"catalogue/*/services/*/*/bounds/wildcards", "catalogue/*/services/*/*/bounds/issues", "catalogue/*/services/*/*/bounds/max_repositories",
	"catalogue/*/services/*/*/bounds/default_ttl_seconds", "catalogue/*/services/*/*/bounds/max_ttl_seconds", "catalogue/*/services/*/*/bounds/standing_cap_seconds",
	"approvals/grants/*/revoked", "approvals/standing/*/revoked",
	"approvals/workloads/*/launcher", "approvals/workloads/*/organisation", "approvals/workloads/*/project", "approvals/workloads/*/label", "approvals/workloads/*/created", "approvals/workloads/*/revoked",
	"approvals/workload_grants/*/workload", "approvals/workload_grants/*/audience", "approvals/workload_grants/*/resource", "approvals/workload_grants/*/not_after", "approvals/workload_grants/*/revoked",
	"approvals/workload_principals/*/role", "approvals/workload_principals/*/name", "approvals/workload_principals/*/revoked",
	"seal/buckets/close-all",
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
	n, err := s.treeRootOf(ctx, q, sc, root, ao)
	if n != nil {
		treeMarkWritable(root, n)
	}
	return n, err
}

// treeMarkWritable marks every value an agent may propose to change: exactly the paths that
// match the write allowlist (treewrite.go), except those that only create something that is
// not there yet.
func treeMarkWritable(path string, n *api.TreeNode) {
	if n.Value != nil {
		if p, err := treepath.Parse(path); err == nil {
			if w, err := treeWritableFor(p); err == nil && w.dir != treeCreate {
				n.Writable = true
			}
		}
	}
	for k, c := range n.Children {
		treeMarkWritable(path+"/"+k, c)
	}
}

func (s *Server) treeRootOf(ctx context.Context, q *store.Q, sc *treeScope, root string, ao treeAuditOpts) (*api.TreeNode, error) {
	switch root {
	case "fleet":
		return s.treeFleet(ctx, q, sc)
	case "hosts":
		return s.treeHosts(ctx, q, sc)
	case "catalogue":
		return s.treeCatalogue(ctx, q, sc)
	case "approvals":
		return s.treeApprovals(ctx, q, sc)
	case "seal":
		// Close all: the one seal action an agent may propose. It reads false (nothing is
		// pending) whatever is open: how many buckets are open is not this host's to know.
		if s.seal == nil {
			return nil, nil
		}
		b := treeBranch()
		tput(b, "close-all", treeLeaf(false))
		out := treeBranch()
		tput(out, "buckets", b)
		return out, nil
	case "audit":
		limit := ao.limit
		if limit <= 0 {
			limit = api.TreeAuditDefault
		}
		entries, err := q.TreeAudit(ctx, sc.h, sc.orgIDs(), sc.setIDs(), ao.before, min(limit, api.TreeAuditMax))
		if err != nil {
			return nil, err
		}
		sc.auditStopAtListing(entries)
		return treeLeaf(entries), nil
	}
	return nil, nil
}

// treeAuditWithheld stands in for an audit detail the host may not read.
const treeAuditWithheld = "withheld (the organisation does not list its items to this host)"

// auditStopAtListing withholds the detail of the entries about an organisation
// (organisation:ORG, org_policy:ORG) and about the host's admissions (org_host:ENROLMENT)
// unless that organisation admits the host and lets hosts list its items now. Those details
// carry the change the owner signed, which names items: an admission lists every service and
// item of the organisation and its automatic scopes, a policy change the per-item rules, a
// window policy the items a window covers. The entry itself (time, actor, action, object)
// stays. An admission whose organisation cannot be read from the detail is withheld too.
func (sc *treeScope) auditStopAtListing(entries []api.TreeAuditEntry) {
	listed := map[string]bool{}
	for _, o := range sc.orgs {
		listed[o.ID] = o.Policy.Discovery
	}
	for i := range entries {
		e := &entries[i]
		kind, id, _ := strings.Cut(e.Object, ":")
		switch kind {
		case "organisation", "org_policy":
		case "org_host":
			id = treeAuditOrg(e.Detail)
		default:
			continue
		}
		if e.Detail != "" && !listed[id] {
			e.Detail = treeAuditWithheld
		}
	}
}

// treeAuditOrg is the organisation ID in the signed change an admission's audit detail
// carries ("... change={...}"), or "".
func treeAuditOrg(detail string) string {
	_, change, ok := strings.Cut(detail, "change=")
	if !ok {
		return ""
	}
	var c struct {
		Org struct {
			ID string `json:"id"`
		} `json:"organisation"`
	}
	if json.NewDecoder(strings.NewReader(change)).Decode(&c) != nil {
		return ""
	}
	return c.Org.ID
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

func (s *Server) treeCatalogue(ctx context.Context, q *store.Q, sc *treeScope) (*api.TreeNode, error) {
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
		if s.seal != nil {
			// The Vault's reveal switch and the approval windows: organisation settings, shown
			// as the policy is.
			vo, err := q.VaultOrg(ctx, o.ID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if err == nil {
				v := treeBranch()
				tput(v, "allow_reveal", treeLeaf(vo.AllowReveal))
				tput(n, "vault", v)
			}
			ws, rev, err := windowSettingsOf(ctx, q, o.ID)
			if err != nil {
				return nil, err
			}
			w := treeBranch()
			tput(w, "enabled", treeLeaf(ws.Enabled))
			tput(w, "max_seconds", treeLeaf(ws.Absolute))
			tput(w, "idle_seconds", treeLeaf(ws.Idle))
			tput(w, "revision", treeLeaf(rev))
			tput(n, "windows", w)
		}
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
					if err := s.treeItemSettings(ctx, q, x, set); err != nil {
						return nil, err
					}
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
				tput(leaf, "auto", treeLeaf(r.Auto))
				tput(leaf, "standing", treeLeaf(r.Standing))
				tput(leaf, "relax_proxy_duration", treeLeaf(r.Relax))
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
		tput(out, o.Slug, n)
	}
	return out, nil
}

// treeItemSettings adds an item's own settings that an agent may propose to narrow: the
// "don't ask again" limit of env sets, secrets and SSH keys, an SSH key's hand-out, and a
// GitHub or Forgejo item's bounds. Each field is named here, from the typed row.
func (s *Server) treeItemSettings(ctx context.Context, q *store.Q, x api.CatalogueSet, set *api.TreeNode) error {
	if s.seal == nil || x.Archived {
		return nil
	}
	switch x.Kind { // the catalogue calls GitHub and Forgejo items "signer" sets
	case "env-set", "secret", "ssh-key", "signer", api.KindGitHub, api.KindForgejo:
	default:
		return nil
	}
	t, err := q.VaultSet(ctx, x.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	switch t.Kind {
	case "env-set", "secret":
		tput(set, "standing_cap_seconds", treeLeaf(t.StandingCap))
	case "ssh-key":
		tput(set, "standing_cap_seconds", treeLeaf(t.StandingCap))
		tput(set, "handout", treeLeaf(t.Handout))
	case api.KindGitHub:
		g, err := q.GitHubItem(ctx, t.SetID)
		if err != nil {
			return err
		}
		tput(set, "bounds", treeBoundsNode(treeBoundsOfGH(g.Bounds)))
	case api.KindForgejo:
		g, err := q.ForgejoItem(ctx, t.SetID)
		if err != nil {
			return err
		}
		tput(set, "bounds", treeBoundsNode(treeBoundsOfFJ(g.Bounds)))
	}
	return nil
}

// treeBounds is what the tree shows of a GitHub or Forgejo item's bounds, field by field.
type treeBounds struct {
	Repositories []string
	Levels       []string
	Caps         []string
	Wildcards    bool
	MaxRepos     int
	DefaultTTL   int
	MaxTTL       int
	StandingCap  int
	Issues       *bool // Forgejo only
}

func treeBoundsOfGH(b ghaccess.Bounds) treeBounds {
	return treeBounds{slices.Clone(b.Repositories), slices.Clone(b.Levels), slices.Clone(b.Caps), b.Wildcards, b.MaxRepositories, b.DefaultTTL, b.MaxTTL, b.StandingCap, nil}
}

func treeBoundsOfFJ(b fjaccess.Bounds) treeBounds {
	issues := b.Issues
	return treeBounds{slices.Clone(b.Repositories), slices.Clone(b.Levels), slices.Clone(b.Caps), b.Wildcards, b.MaxRepositories, b.DefaultTTL, b.MaxTTL, b.StandingCap, &issues}
}

// treeBoundsNode: the levels and capabilities the item offers (each true), the switches and
// limits, and the repository patterns as one read-only list.
func treeBoundsNode(b treeBounds) *api.TreeNode {
	n := treeBranch()
	repos := b.Repositories
	if repos == nil {
		repos = []string{}
	}
	tput(n, "repositories", treeLeaf(repos))
	levels, caps := treeBranch(), treeBranch()
	for _, l := range b.Levels {
		tput(levels, l, treeLeaf(true))
	}
	for _, c := range b.Caps {
		tput(caps, c, treeLeaf(true))
	}
	tput(n, "levels", levels)
	tput(n, "caps", caps)
	tput(n, "wildcards", treeLeaf(b.Wildcards))
	tput(n, "max_repositories", treeLeaf(b.MaxRepos))
	tput(n, "default_ttl_seconds", treeLeaf(b.DefaultTTL))
	tput(n, "max_ttl_seconds", treeLeaf(b.MaxTTL))
	tput(n, "standing_cap_seconds", treeLeaf(b.StandingCap))
	if b.Issues != nil {
		tput(n, "issues", treeLeaf(*b.Issues))
	}
	return n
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
		tput(n, "revoked", treeLeaf(false)) // an agent may propose revoking it (true)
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
		tput(n, "revoked", treeLeaf(false))
		tput(standing, r.ID, n)
	}
	tput(out, "standing", standing)
	if err := s.treeWorkloads(ctx, q, sc, out); err != nil {
		return nil, err
	}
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

// treeWorkloads adds the host's own active workload principals, the workloads its launchers
// run and their live grants (docs/WORKLOADS.md), each with "revoked" (false) that an agent may
// propose to set. Pending principals and grant requests are decisions, not settings: they
// are not here.
func (s *Server) treeWorkloads(ctx context.Context, q *store.Q, sc *treeScope, out *api.TreeNode) error {
	if !q.HasWorkloads(ctx) {
		return nil
	}
	ps, err := q.LiveWLPrincipals(ctx, sc.now)
	if err != nil {
		return err
	}
	mine := map[string]bool{}
	principals := treeBranch()
	for _, x := range ps {
		if x.Host != sc.h.ID {
			continue
		}
		mine[x.P.ID] = true
		if x.P.Status != api.WorkloadActive {
			continue
		}
		n := treeBranch()
		tput(n, "role", treeLeaf(x.P.Role))
		tput(n, "name", treeLeaf(x.P.Name))
		tput(n, "revoked", treeLeaf(false))
		tput(principals, x.P.ID, n)
	}
	ws, err := q.ActiveWLWorkloads(ctx)
	if err != nil {
		return err
	}
	workloads := treeBranch()
	for _, x := range ws {
		if !mine[x.W.LauncherID] {
			continue
		}
		n := treeBranch()
		tput(n, "launcher", treeLeaf(x.W.Launcher))
		tput(n, "organisation", treeLeaf(x.W.Organisation))
		tput(n, "project", treeLeaf(x.W.Project))
		tput(n, "label", treeLeaf(x.W.Label))
		tput(n, "created", treeLeaf(treeMS(x.W.Created)))
		tput(n, "revoked", treeLeaf(false))
		tput(workloads, x.W.ID, n)
	}
	gs, err := q.LiveWLGrants(ctx, sc.now)
	if err != nil {
		return err
	}
	grants := treeBranch()
	for _, x := range gs {
		if x.Host != sc.h.ID || x.G.Status != api.StatusApproved {
			continue
		}
		n := treeBranch()
		tput(n, "workload", treeLeaf(x.G.Workload))
		tput(n, "audience", treeLeaf(x.G.Audience))
		tput(n, "resource", treeLeaf(x.G.Resource))
		tput(n, "not_after", treeLeaf(treeMS(x.G.NotAfter)))
		tput(n, "revoked", treeLeaf(false))
		tput(grants, x.G.ID, n)
	}
	tput(out, "workload_principals", principals)
	tput(out, "workloads", workloads)
	tput(out, "workload_grants", grants)
	return nil
}

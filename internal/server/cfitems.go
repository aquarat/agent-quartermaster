package server

// Cloudflare items in any organisation (decision 261205-093808-01). The personal item
// (personal/dns-cdn/proxy) stays as it is: its configuration in the file or the configuration
// pin, its runtime s.cf.rt. Every other item is an application set with a cf_items row, a
// cf-proxy bucket in its organisation's scope holding its token, and its own chain of
// configurations, each row signed by the SSH CA (domain tag aqmas-cf-item-config-v1) and the
// chain's head anchored outside the database in <data_dir>/cf-items.head with the pin
// anchor's rules (decision 261203-151653-01). The items' runtimes are one immutable map from
// set ID to runtime, swapped as a whole.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/server/cfproxy"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// CFItemsAnchorFile is the items' anchor in the data directory.
const CFItemsAnchorFile = "cf-items.head"

// cfItemRemoved is the configuration text of a chain's final row (the item was removed).
const cfItemRemoved = `{"removed":true}`

// Why an item is held (cfItem.HeldKind).
const (
	cfHeldAnchor = "anchor" // its chain is behind or beside its anchor, or the anchor is unreadable
	cfHeldChain  = "chain"  // its chain does not verify, or its set is gone
	cfHeldToken  = "token"  // its token reaches another account (cf_items.held)
	cfHeldRails  = "rails"  // its guard rails are not the account's
)

// cfItemMessage is what the SSH CA signs for row n of an item's chain: the set, organisation,
// service and account it belongs to, its position, the previous row's fingerprint and its own.
func cfItemMessage(set, org, service, account string, n int, prev, sha string) []byte {
	var b []byte
	for _, f := range [][]byte{[]byte("aqmas-cf-item-config-v1"), []byte(set), []byte(org), []byte(service), []byte(account), binary.BigEndian.AppendUint64(nil, uint64(n)), []byte(prev), []byte(sha)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

func cfSHA(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// cfItem is one item as the broker serves it.
type cfItem struct {
	store.CFItem
	Path string
	// The verified head of the chain (N 0: no chain). Web/Conf: its configuration (nil when
	// the chain does not verify or ends in a removal).
	N    int
	SHA  string
	Web  *api.CFWebConfig
	Conf *config.Cloudflare
	// Held: why the item answers 409 held ("" while it serves).
	Held, HeldKind string
	rt             *cfRuntime
}

// cfItemSet is the items' runtimes, by set ID (immutable once stored).
type cfItemSet struct {
	bySet map[string]*cfItem
}

// cfItemHold is a sticky hold found at start (anchor or chain) until the owner confirms.
type cfItemHold struct{ kind, reason string }

// cfItemState is the items' part of cfState.
type cfItemState struct {
	mu        sync.Mutex
	anchor    map[string]cfAnchorEntry // what the anchor file says (the heads applied last)
	holds     map[string]cfItemHold    // sticky holds by set
	limiter   *cfproxy.Limiter
	lastCheck map[string]int64  // set -> unix ms of the last daily token check
	noticeDay map[string]string // set -> local day of the last expiry notice (this process)
}

type cfAnchorEntry struct {
	N   int    `json:"n"`
	SHA string `json:"sha256"`
}

// cfItems is the current item map (never nil).
func (s *Server) cfItems() *cfItemSet {
	if m := s.cf.items.Load(); m != nil {
		return m
	}
	return &cfItemSet{bySet: map[string]*cfItem{}}
}

func (s *Server) cfItemsAnchorPath() string { return filepath.Join(s.cfg.DataDir, CFItemsAnchorFile) }

// readCFItemsAnchor reads the anchor; (nil, nil) when there is none.
func (s *Server) readCFItemsAnchor() (map[string]cfAnchorEntry, error) {
	b, err := os.ReadFile(s.cfItemsAnchorPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a map[string]cfAnchorEntry
	if len(b) > 1<<20 || json.Unmarshal(b, &a) != nil || a == nil {
		return nil, errors.New("the Cloudflare items' anchor file cannot be read")
	}
	for k, e := range a {
		if !catalogueID.MatchString(k) || e.N < 1 || !sha256HexRE.MatchString(e.SHA) {
			return nil, errors.New("the Cloudflare items' anchor file cannot be read")
		}
	}
	return a, nil
}

// writeCFItemsAnchor replaces the anchor atomically (as the pin's anchor), mode 0600.
func (s *Server) writeCFItemsAnchor(a map[string]cfAnchorEntry) error {
	if a == nil {
		a = map[string]cfAnchorEntry{}
	}
	b, _ := json.Marshal(a)
	tmp, err := os.CreateTemp(s.cfg.DataDir, CFItemsAnchorFile+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.cfItemsAnchorPath()); err != nil {
		return err
	}
	if d, err := os.Open(s.cfg.DataDir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// verifyCFChain checks a chain row by row: positions, links, fingerprints, signatures, and
// that every row belongs to the set's organisation and service and to the account its
// configuration names. It returns the verified rows' configuration at the head (nil for a
// removal), or an error naming the first bad row.
func (s *Server) verifyCFChain(set string, rows []store.CFItemConfig, org, service string) (*api.CFWebConfig, error) {
	prev, account := "", ""
	var head *api.CFWebConfig
	for i, r := range rows {
		bad := func(why string) error { return fmt.Errorf("configuration %d of the item: %s", r.N, why) }
		if r.N != i+1 || r.Prev != prev || r.SetID != set {
			return nil, bad("the chain is broken")
		}
		if cfSHA(r.Config) != r.SHA {
			return nil, bad("it does not match its fingerprint")
		}
		if org != "" && (r.OrgID != org || r.ServiceID != service) {
			return nil, bad("it belongs to another organisation or service")
		}
		var sg ssh.Signature
		if ssh.Unmarshal(r.Signature, &sg) != nil || s.pki == nil || s.pki.SSHPublic == nil || s.pki.SSHPublic.Verify(cfItemMessage(set, r.OrgID, r.ServiceID, r.AccountID, r.N, r.Prev, r.SHA), &sg) != nil {
			return nil, bad("its signature does not verify")
		}
		if r.Config == cfItemRemoved {
			if r.AccountID != account || i != len(rows)-1 {
				return nil, bad("a removal must be the last row, of the same account")
			}
			head = nil
		} else {
			var w api.CFWebConfig
			if json.Unmarshal([]byte(r.Config), &w) != nil {
				return nil, bad("it cannot be read")
			}
			if n := normalCFWeb(w); !cfWebEqual(n, w) || w.AccountID != r.AccountID || account != "" && w.AccountID != account {
				return nil, bad("it is not in its canonical form, or names another account")
			}
			account, head = w.AccountID, &w
		}
		prev = r.SHA
	}
	return head, nil
}

// cfRails is the account-wide part of a configuration (decision item 2).
type cfRails struct {
	ProtectedAccessHostnames []string `json:"protected_access_hostnames"`
	ProtectedDNSNames        []string `json:"protected_dns_names"`
	TraefikOrigin            string   `json:"traefik_origin"`
	TraefikPlainOrigins      []string `json:"traefik_plain_origins"`
	EmailForwardAllow        []string `json:"email_forward_allow"`
}

func railsOf(w *api.CFWebConfig) cfRails {
	n := normalCFWeb(*w)
	return cfRails{n.ProtectedAccessHostnames, n.ProtectedDNSNames, n.TraefikOrigin, n.TraefikPlainOrigins, n.EmailForwardAllow}
}

func (r cfRails) equal(o cfRails) bool {
	a, _ := json.Marshal(r)
	b, _ := json.Marshal(o)
	return string(a) == string(b)
}

// withRails is w with the account's guard rails r.
func withRails(w api.CFWebConfig, r cfRails) api.CFWebConfig {
	w.ProtectedAccessHostnames, w.ProtectedDNSNames, w.TraefikOrigin, w.TraefikPlainOrigins, w.EmailForwardAllow = r.ProtectedAccessHostnames, r.ProtectedDNSNames, r.TraefikOrigin, r.TraefikPlainOrigins, r.EmailForwardAllow
	return normalCFWeb(w)
}

// personalRails is the personal item's account and rails while it is set up.
func (s *Server) personalRails() (string, *cfRails) {
	rt := s.cfr()
	if !rt.conf.Enabled {
		return "", nil
	}
	w := cfWebFrom(rt.conf)
	r := railsOf(w)
	return w.AccountID, &r
}

// loadCFItems reads, verifies and anchors every item at start, then builds their runtimes.
func (s *Server) loadCFItems(ctx context.Context) error {
	st := &s.cf.it
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.holds == nil {
		st.holds = map[string]cfItemHold{}
	}
	q := s.store.Q()
	chains, err := q.CFItemChains(ctx)
	if err != nil {
		return err
	}
	items, err := q.CFItems(ctx)
	if err != nil {
		return err
	}
	known := map[string]store.CFItem{}
	for _, it := range items {
		known[it.SetID] = it
	}
	a, aerr := s.readCFItemsAnchor()
	if aerr == nil && a == nil {
		if len(chains) == 0 {
			// Nothing to anchor yet: an empty anchor, so that a missing one later means something.
			a = map[string]cfAnchorEntry{}
			if err := s.writeCFItemsAnchor(a); err != nil {
				s.log.Error("could not write the Cloudflare items' anchor", "error", err)
			}
		} else {
			aerr = errors.New("the Cloudflare items' anchor file is missing")
		}
	}
	if aerr != nil {
		// Every item is held until the owner confirms it.
		for set := range chains {
			st.holds[set] = cfItemHold{cfHeldAnchor, aerr.Error()}
		}
		for set := range known {
			st.holds[set] = cfItemHold{cfHeldAnchor, aerr.Error()}
		}
		st.anchor = map[string]cfAnchorEntry{}
		s.log.Error("cloudflare items: held", "reason", aerr)
		return s.rebuildCFItemsLocked(ctx)
	}
	next := map[string]cfAnchorEntry{}
	for set, e := range a {
		next[set] = e
	}
	moved := false
	for set, rows := range chains {
		it, ok := known[set]
		org, service := "", ""
		if ok {
			org, service = it.OrgID, it.ServiceID
		}
		head, verr := s.verifyCFChain(set, rows, org, service)
		last := rows[len(rows)-1]
		e, anchored := a[set]
		switch {
		case verr != nil:
			st.holds[set] = cfItemHold{cfHeldChain, verr.Error()}
		case anchored && e.N > len(rows):
			st.holds[set] = cfItemHold{cfHeldAnchor, fmt.Sprintf("the database holds %d configurations of this item, the broker had applied %d", len(rows), e.N)}
		case anchored && rows[e.N-1].SHA != e.SHA:
			st.holds[set] = cfItemHold{cfHeldAnchor, "the database's configuration history of this item does not contain the configuration the broker had applied last"}
		case !ok && head != nil:
			// A chain whose item (or set) is gone, while it was never removed.
			st.holds[set] = cfItemHold{cfHeldChain, "the item's set is gone while its configuration was never removed"}
		default:
			if !anchored || e.N < len(rows) {
				next[set] = cfAnchorEntry{last.N, last.SHA}
				moved = true
			}
		}
	}
	for set := range a {
		if _, ok := chains[set]; ok {
			continue
		}
		if _, ok := known[set]; ok {
			st.holds[set] = cfItemHold{cfHeldChain, "the item's configuration history is gone from the database"}
			continue
		}
		if row, err := q.BucketByRef(ctx, seal.RoleCFProxy, set); err == nil && len(row.ID) > 0 {
			st.holds[set] = cfItemHold{cfHeldChain, "the item's configuration history is gone while its token is still stored"}
			continue
		}
		s.log.Warn("cloudflare items: an anchored item is gone from the database with its set", "set", set)
	}
	for set := range known {
		if _, ok := chains[set]; !ok {
			if _, held := st.holds[set]; !held {
				st.holds[set] = cfItemHold{cfHeldChain, "the item has no configuration history"}
			}
		}
	}
	st.anchor = next
	if moved {
		if err := s.writeCFItemsAnchor(next); err != nil {
			s.log.Error("could not write the Cloudflare items' anchor", "error", err)
		}
	}
	for set, h := range st.holds {
		s.log.Warn("cloudflare item held", "set", set, "kind", h.kind, "reason", h.reason)
		if err := q.Audit(ctx, s.now(), "system", "cf_held", "set:"+set, fmt.Sprintf("kind=%s %s", h.kind, h.reason)); err != nil {
			s.log.Warn("could not audit a held Cloudflare item")
		}
	}
	return s.rebuildCFItemsLocked(ctx)
}

// rebuildCFItems rebuilds the item map from the store (after a change, or the personal item's).
func (s *Server) rebuildCFItems(ctx context.Context) error {
	s.cf.it.mu.Lock()
	defer s.cf.it.mu.Unlock()
	return s.rebuildCFItemsLocked(ctx)
}

func (s *Server) rebuildCFItemsLocked(ctx context.Context) error {
	st := &s.cf.it
	if st.limiter == nil {
		st.limiter = cfproxy.NewLimiter()
	}
	q := s.store.Q()
	if !q.Scoped() {
		return nil
	}
	chains, err := q.CFItemChains(ctx)
	if err != nil {
		return err
	}
	items, err := q.CFItems(ctx)
	if err != nil {
		return err
	}
	old := s.cfItems()
	m := &cfItemSet{bySet: map[string]*cfItem{}}
	for _, it := range items {
		if it.Archived {
			continue
		}
		x := &cfItem{CFItem: it, Path: it.Path()}
		rows := chains[it.SetID]
		if len(rows) > 0 {
			x.N, x.SHA = rows[len(rows)-1].N, rows[len(rows)-1].SHA
		}
		head, verr := s.verifyCFChain(it.SetID, rows, it.OrgID, it.ServiceID)
		switch {
		case verr != nil:
			x.Held, x.HeldKind = verr.Error(), cfHeldChain
		case head == nil:
			x.Held, x.HeldKind = "the item has no configuration", cfHeldChain
		default:
			x.Web = head
			if c, err := s.cfConfFromWeb(*head); err != nil {
				x.Held, x.HeldKind = "its configuration cannot be used: "+err.Error(), cfHeldChain
			} else {
				x.Conf = c
			}
		}
		if h, ok := st.holds[it.SetID]; ok && x.Held == "" {
			x.Held, x.HeldKind = h.reason, h.kind
		}
		if it.Held != "" && x.Held == "" {
			x.Held, x.HeldKind = it.Held, cfHeldToken
		}
		if x.Web != nil && x.Web.AccountID != it.AccountID && x.Held == "" {
			x.Held, x.HeldKind = "its token is for another account than its configuration", cfHeldChain
		}
		m.bySet[it.SetID] = x
	}
	// Guard rails are the account's (decision item 2): the personal item's where it is on
	// the account, else one setting every item on the account shares.
	pAcct, pRails := s.personalRails()
	byAcct := map[string][]*cfItem{}
	for _, x := range m.bySet {
		if x.Web != nil {
			byAcct[x.Web.AccountID] = append(byAcct[x.Web.AccountID], x)
		}
	}
	for acct, xs := range byAcct {
		for _, x := range xs {
			r := railsOf(x.Web)
			switch {
			case pRails != nil && acct == pAcct && !r.equal(*pRails):
				if x.Held == "" {
					x.Held, x.HeldKind = "its guard rails are not those of the personal item, which uses the same Cloudflare account: confirm it with the personal item's guard rails", cfHeldRails
				}
			case pRails == nil || acct != pAcct:
				for _, y := range xs {
					if !railsOf(y.Web).equal(r) && x.Held == "" {
						x.Held, x.HeldKind = "the items on this Cloudflare account disagree about its guard rails: change them on one of its items", cfHeldRails
					}
				}
			}
		}
	}
	// An item newly held for its rails ends what it had at once: it was approved under other
	// rails, and the hold may lift later (the rails agree again) without a Confirm.
	s.cfEndNewRailsHolds(ctx, old, m)
	// Runtimes for the items that serve; an unchanged item keeps its runtime (its proxy's
	// tunnel versions and zone checks stay).
	for set, x := range m.bySet {
		if x.Held != "" || x.Conf == nil {
			continue
		}
		if o := old.bySet[set]; o != nil && o.rt != nil && o.SHA == x.SHA && o.N == x.N && o.Path == x.Path && o.OrgID == x.OrgID {
			x.rt = o.rt
			continue
		}
		rt, err := s.buildCFItemRT(x)
		if err != nil {
			x.Held, x.HeldKind = "its configuration cannot be served: "+err.Error(), cfHeldChain
			continue
		}
		x.rt = rt
	}
	s.cf.items.Store(m)
	return nil
}

// buildCFItemRT builds an item's runtime: its own catalogue and proxy, its token from its
// own bucket, its snapshots in a directory of their own.
func (s *Server) buildCFItemRT(x *cfItem) (*cfRuntime, error) {
	o := s.cf.opts
	cat, err := cfscope.NewCatalogue(x.Conf)
	if err != nil {
		return nil, err
	}
	cat.SetLegacyPreset(s.cfLegacyPreset())
	snapDir := s.cfg.Cloudflare.SnapshotDir
	if snapDir == "" {
		snapDir = filepath.Join(s.cfg.DataDir, "cf-snapshots")
	}
	snapDir = filepath.Join(snapDir, "sets", x.SetID)
	set := x.SetID
	newProxy := o.newCFProxy
	if newProxy == nil {
		newProxy = func(po cfproxy.Options) (cfProxy, error) { return cfproxy.New(po) }
	}
	p, err := newProxy(cfproxy.Options{
		Config:      x.Conf,
		Catalogue:   cat,
		Grants:      cfGrantSource{s: s, set: set, item: true},
		Parent:      func(ctx context.Context) (string, error) { return s.cfItemToken(ctx, set) },
		SnapshotDir: snapDir,
		ServiceID:   x.ServiceID,
		Notify:      func(title, text string) { s.notify.Send(title, text, s.cfg.PublicBaseURL+"/") },
		Log:         s.log.With("cf_item", x.Path),
		Now:         s.now,
		HTTPClient:  o.HTTPClient,
		OnWrite:     s.vetOnWrite(),
		Limiter:     s.cf.it.limiter,
	})
	if err != nil {
		return nil, err
	}
	return &cfRuntime{conf: x.Conf, cat: cat, proxy: p, item: x.SetID}, nil
}

// cfItemFields binds an item's cf-proxy record to its organisation, service, set, the API it
// is used with and its account, from its configuration chain.
func (s *Server) cfItemFields(row store.BucketRow) [][]byte {
	x := s.cfItems().bySet[row.Ref]
	if x == nil || x.Conf == nil {
		return cfFieldsFor(&config.Cloudflare{APIBase: s.cfWebBase()}, row.OrgID, row.ServiceID, row.Ref)
	}
	return cfFieldsFor(x.Conf, row.OrgID, row.ServiceID, row.Ref)
}

// cfItemToken decrypts an item's token for one upstream call.
func (s *Server) cfItemToken(ctx context.Context, set string) (string, error) {
	if err := s.bucketsReady(); err != nil {
		return "", err
	}
	row, err := s.store.Q().BucketByRef(ctx, seal.RoleCFProxy, set)
	if err != nil || len(row.Payload) == 0 {
		return "", errConflict("the Cloudflare item has no token")
	}
	var tok string
	err = s.withBucket(row, func(b seal.Bucket, k *seal.Key) error {
		p, err := b.Open(k, seal.RoleCFProxy, s.cfItemFields(row), row.Payload)
		if err != nil {
			return errConflict(row.Label + ": sealed record failed authentication")
		}
		tok = string(p)
		clear(p)
		return nil
	})
	return tok, err
}

// ---- which item, and its runtime ----

// cfIsPersonalSet reports whether set is the personal item's (or names no set: an unscoped
// store has only the personal item).
func (s *Server) cfIsPersonalSet(set string) bool { return set == "" || set == s.cfSetID() }

// cfHeldFor is cfHeldErr for the item of set.
func (s *Server) cfHeldFor(set string) error {
	if s.cfIsPersonalSet(set) {
		return s.cfHeldErr()
	}
	x := s.cfItems().bySet[set]
	if x == nil {
		return errNotFound()
	}
	if x.Held != "" {
		return errHeld(x.Path)
	}
	return nil
}

// cfHeldWords is what hosts learn about a held item: the owner sees why in the Vault.
const cfHeldWords = "held until the owner acts on it in the Vault"

// cfHeldAction is what the owner does about a hold, by its kind.
func cfHeldAction(kind string) string {
	switch kind {
	case cfHeldAnchor, cfHeldRails:
		return "confirm it (Vault → the item → Confirm…)"
	case cfHeldToken:
		return "replace its token (Vault → the item → Replace the token…)"
	}
	// cfHeldChain: no confirmation can vouch for a history the CA did not sign.
	return "remove it and make it again (its configuration history does not verify)"
}

func errHeld(path string) *apiErr {
	return &apiErr{http.StatusConflict, api.ErrHeld, "the Cloudflare item " + path + " is " + cfHeldWords + "; asking again does not help until then"}
}

// cfRTFor is the runtime of the item of set (the personal runtime for the personal set),
// or the item's hold.
func (s *Server) cfRTFor(set string) (*cfRuntime, error) {
	if s.cfIsPersonalSet(set) {
		return s.cfr(), nil
	}
	x := s.cfItems().bySet[set]
	if x == nil {
		return nil, errNotFound()
	}
	if x.Held != "" || x.rt == nil {
		return nil, errHeld(x.Path)
	}
	return x.rt, nil
}

// cfRTOrEmpty is cfRTFor without the error (an empty runtime: no catalogue, no proxy).
func (s *Server) cfRTOrEmpty(set string) *cfRuntime {
	if rt, err := s.cfRTFor(set); err == nil {
		return rt
	}
	return &cfRuntime{conf: &config.Cloudflare{}, item: set}
}

// cfSetOfRequest is the set a Cloudflare request was bound to ("" unscoped).
func (s *Server) cfSetOfRequest(ctx context.Context, q *store.Q, id string) string {
	set, err := q.RequestSet(ctx, id)
	if err != nil {
		return "\x00" // matches no item: fails closed
	}
	return set
}

// cfCardItem is the item path the web state shows on a Cloudflare grant or rule ("" for
// other kinds, or when the binding names no set).
func (s *Server) cfCardItem(ctx context.Context, q *store.Q, kind, set string) string {
	if kind != api.KindCloudflare || set == "" || !q.Scoped() {
		return ""
	}
	return s.cfItemPath(ctx, q, set)
}

// cfItemPath is the path of the item of set ("" when unknown).
func (s *Server) cfItemPath(ctx context.Context, q *store.Q, set string) string {
	if x := s.cfItems().bySet[set]; x != nil {
		return x.Path
	}
	if set == "" {
		return cfProxyPath
	}
	p, _ := q.SetPath(ctx, set)
	return p
}

// cfTarget is the item a host's call is for.
type cfTarget struct {
	path     string
	set      string
	personal bool
	b        organisations.Resource
}

var cfPathRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9-]{0,62}$`)

// errNameTheItem is the answer when a host names no item and does not have exactly one.
func errNameTheItem() *apiErr {
	return &apiErr{http.StatusNotFound, "not_found", "name the item: aqmas cf PATH ... (aqmas cf items lists those you may see)"}
}

// cfPersonalTarget is the personal item for an admitted host (ErrNotFound otherwise).
func (s *Server) cfPersonalTarget(ctx context.Context, q *store.Q, host int64, kind, alias string) (*cfTarget, error) {
	b, err := q.PersonalResource(ctx, host, kind, alias, s.now())
	if err != nil {
		return nil, err
	}
	return &cfTarget{path: b.OrgSlug + "/" + b.ServiceSlug + "/" + b.SetSlug, set: b.SetID, personal: true, b: b}, nil
}

// cfResolve finds the item a host names (decision item 6): by path within the organisations
// that admit it, or, without a path, its only Cloudflare item. Uniform not_found otherwise.
// token: a token-mode request (the personal item's mint set).
func (s *Server) cfResolve(ctx context.Context, q *store.Q, host int64, path string, token bool) (*cfTarget, error) {
	if !q.Scoped() {
		if path != "" && path != cfProxyPath {
			return nil, errNotFound()
		}
		return &cfTarget{path: cfProxyPath, personal: true}, nil
	}
	kind, alias := "cloudflare-proxy", "proxy"
	if token {
		kind, alias = "cloudflare-mint", "mint"
	}
	personal, perr := s.cfPersonalTarget(ctx, q, host, kind, alias)
	if perr != nil && !errors.Is(perr, store.ErrNotFound) {
		return nil, perr
	}
	if token {
		// Child tokens are the personal item's only.
		if perr != nil || path != "" && path != personal.path {
			return nil, errNotFound()
		}
		return personal, nil
	}
	if path != "" {
		if !cfPathRE.MatchString(path) {
			return nil, errBad("an item's path is organisation/service/name")
		}
		if personal != nil && path == personal.path {
			return personal, nil
		}
		b, err := q.CFItemByPath(ctx, host, path, s.now())
		if err != nil {
			return nil, err
		}
		return &cfTarget{path: path, set: b.SetID, b: b}, nil
	}
	var all []*cfTarget
	if personal != nil && s.cfMode() != "off" {
		all = append(all, personal)
	}
	items, err := q.HostCFItems(ctx, host, s.now(), false)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		all = append(all, &cfTarget{path: it.Path, set: it.SetID, b: it.Resource})
	}
	if len(all) != 1 {
		return nil, errNameTheItem()
	}
	return all[0], nil
}

// cfTargetOfSet is the target of a set a host holds grants on.
func (s *Server) cfTargetOfSet(ctx context.Context, q *store.Q, host int64, set string) (*cfTarget, error) {
	if s.cfIsPersonalSet(set) {
		if !q.Scoped() {
			return &cfTarget{path: cfProxyPath, personal: true}, nil
		}
		return s.cfPersonalTarget(ctx, q, host, "cloudflare-proxy", "proxy")
	}
	b, err := q.CFItemResource(ctx, host, set, s.now())
	if err != nil {
		return nil, err
	}
	return &cfTarget{path: b.OrgSlug + "/" + b.ServiceSlug + "/" + b.SetSlug, set: set, b: b}, nil
}

// ---- holds of the item's bucket ----

// cfRowOf is the cf-proxy bucket of the item of set.
func (s *Server) cfRowOf(ctx context.Context, q *store.Q, set string) (store.BucketRow, error) {
	if s.cfIsPersonalSet(set) {
		return s.cfRow(ctx, q)
	}
	row, err := q.BucketByRef(ctx, seal.RoleCFProxy, set)
	if err != nil {
		return row, errConflict("the Cloudflare item's token has no bucket")
	}
	return row, nil
}

// cfReadyFor is cfParentReady for the item of set.
func (s *Server) cfReadyFor(ctx context.Context, set string) error {
	if s.seal == nil {
		return nil
	}
	if err := s.bucketsReady(); err != nil {
		return err
	}
	row, err := s.cfRowOf(ctx, s.store.Q(), set)
	if err != nil {
		return err
	}
	if !s.seal.pool.isOpen(bucketSealID(row)) {
		return closedErr(row)
	}
	return nil
}

// cfOpenFor is cfBucketOpen for the item of set.
func (s *Server) cfOpenFor(ctx context.Context, q *store.Q, set string) bool {
	if s.seal == nil {
		return true
	}
	if !s.sealServing() {
		return false
	}
	row, err := s.cfRowOf(ctx, q, set)
	return err == nil && s.seal.pool.isOpen(bucketSealID(row))
}

// holdCFSet adds holds to the bucket of the item of set.
func (s *Server) holdCFSet(ctx context.Context, set string, holds ...bucketHold) {
	if !s.sealServing() {
		return
	}
	if row, err := s.cfRowOf(ctx, s.store.Q(), set); err == nil {
		s.seal.pool.hold(bucketSealID(row), holds...)
	}
}

// cfAutoHoldOf is the "auto" hold of the bucket of the item of set.
func (s *Server) cfAutoHoldOf(ctx context.Context, q *store.Q, set string) bucketHold {
	if s.cfIsPersonalSet(set) {
		return s.cfAutoHold(ctx, q)
	}
	return bucketHold{Kind: "auto", Ref: "auto:" + set, Reason: "Cloudflare auto-approval until restart"}
}

// ---- listing for hosts ----

// cfItemInfo is what a host may learn about an item: names, never IDs besides the account.
func cfItemInfo(path, title string, w *api.CFWebConfig, accountName, held string) *api.CFItemInfo {
	out := &api.CFItemInfo{Path: path, Title: title, AccountName: accountName, Zones: []string{}, Tunnels: []string{}, D1Databases: []string{}, Held: held}
	if w != nil {
		out.AccountID = w.AccountID
		for _, z := range w.Zones {
			out.Zones = append(out.Zones, z.Name)
		}
		for _, z := range w.Tunnels {
			out.Tunnels = append(out.Tunnels, z.Name)
		}
		for _, z := range w.D1Databases {
			out.D1Databases = append(out.D1Databases, z.Name)
		}
	}
	return out
}

// cfHostItems lists the items a host may see (listing-on organisations that admit it),
// the personal one included while it is set up.
func (s *Server) cfHostItems(ctx context.Context, q *store.Q, host int64) ([]api.CFItemInfo, error) {
	out := []api.CFItemInfo{}
	sets, err := q.HostSets(ctx, host, s.now())
	if err != nil {
		return nil, err
	}
	// Descriptions, where the Vault exists (as aqmas ls): they decide nothing here.
	descs := map[string]describe.Item{}
	if s.seal != nil && s.bucketsReady() == nil {
		if descs, err = q.CurrentDescriptions(ctx); err != nil {
			return nil, err
		}
	}
	described := func(set string) *describe.ForHost {
		if d, ok := descs[set]; ok {
			return forHost(&d)
		}
		return nil
	}
	for _, x := range sets {
		if x.Kind != "cloudflare-proxy" || s.cfMode() == "off" {
			continue
		}
		rt := s.cfr()
		held := ""
		if err := s.cfHeldErr(); err != nil {
			held = "its configuration waits for the owner's review"
		}
		var w *api.CFWebConfig
		if rt.conf.Enabled {
			w = cfWebFrom(rt.conf)
		}
		info := cfItemInfo(x.OrgSlug+"/"+x.ServiceSlug+"/"+x.SetSlug, x.SetTitle, w, "", held)
		info.Description = described(x.SetID)
		out = append(out, *info)
	}
	items, err := q.HostCFItems(ctx, host, s.now(), true)
	if err != nil {
		return nil, err
	}
	m := s.cfItems()
	for _, it := range items {
		x := m.bySet[it.SetID]
		if x == nil {
			continue
		}
		held := ""
		if x.Held != "" {
			held = cfHeldWords
		}
		info := cfItemInfo(it.Path, it.SetTitle, x.Web, x.AccountName, held)
		info.Description = described(it.SetID)
		out = append(out, *info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// handleCFItems is GET /v1/cf/items.
func (s *Server) handleCFItems(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	var out api.CFItemList
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return err
		}
		if !q.Scoped() {
			return errNotFound()
		}
		if ok, err := q.Admitted(ctx, h.ID); err != nil {
			return err
		} else if !ok {
			return errNotAdmitted()
		}
		var err error
		out.Items, err = s.cfHostItems(ctx, q, h.ID)
		return err
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// cfItemsOnAccount lists the live items on acct other than except, by path.
func (s *Server) cfItemsOnAccount(acct, except string) []*cfItem {
	var out []*cfItem
	for set, x := range s.cfItems().bySet {
		if set != except && x.Web != nil && x.Web.AccountID == acct {
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b *cfItem) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// cfCatalogueRT is the runtime whose catalogue describes set's policy rows: the item's own,
// and for a held item a catalogue of its last verified configuration (the owner may still
// edit its policy), or the built-in one.
func (s *Server) cfCatalogueRT(set string) *cfRuntime {
	if s.cfIsPersonalSet(set) {
		return s.cfr()
	}
	x := s.cfItems().bySet[set]
	if x == nil {
		return &cfRuntime{conf: &config.Cloudflare{}, item: set}
	}
	if x.rt != nil {
		return x.rt
	}
	conf := x.Conf
	if conf == nil {
		conf = &config.Cloudflare{}
	}
	cat, err := cfscope.NewCatalogue(conf)
	if err != nil {
		return &cfRuntime{conf: conf, item: set}
	}
	cat.SetLegacyPreset(s.cfLegacyPreset())
	return &cfRuntime{conf: conf, cat: cat, item: set}
}

// cfPersonalChanged follows a change of the personal item's configuration (old → new, nil for
// none): the items on its account(s) whose guard rails it changed end everything they had
// (they were approved under the old rails, decision item 2), and the item map is rebuilt, so
// that an item on the personal item's account with other rails is held until the owner
// confirms it with the personal item's.
func (s *Server) cfPersonalChanged(ctx context.Context, old, new *api.CFWebConfig) {
	changed := map[string]bool{}
	railsChanged := old == nil || new == nil || old.AccountID != new.AccountID || !railsOf(old).equal(railsOf(new))
	if railsChanged {
		for _, w := range []*api.CFWebConfig{old, new} {
			if w != nil {
				for _, x := range s.cfItemsOnAccount(w.AccountID, "") {
					changed[x.SetID] = true
				}
			}
		}
	}
	if len(changed) > 0 {
		now := s.now()
		err := s.store.Tx(ctx, func(q *store.Q) error {
			for set := range changed {
				if err := q.EndCFSet(ctx, set, now, "the guard rails of its Cloudflare account changed"); err != nil {
					return err
				}
				if err := q.BumpCFItem(ctx, set); err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				if err := q.Audit(ctx, now, "system", "cf_item_end", "set:"+set, "the personal item's guard rails or account changed"); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			s.log.Error("cloudflare items: could not end the grants of the items on the personal item's account", "error", err)
		}
		for set := range changed {
			s.cfEndWindows(ctx, set, "the guard rails of its Cloudflare account changed")
		}
	}
	if err := s.rebuildCFItems(ctx); err != nil {
		s.log.Error("cloudflare items: rebuild failed", "error", err)
	}
}

// cfEndNewRailsHolds ends the grants, rules, requests and windows of the items m holds for
// their guard rails that old did not (decision 261205-093808-01 item 2).
func (s *Server) cfEndNewRailsHolds(ctx context.Context, old, m *cfItemSet) {
	var sets []string
	q := s.store.Q()
	for set, x := range m.bySet {
		if x.HeldKind != cfHeldRails {
			continue
		}
		if o := old.bySet[set]; o != nil && o.HeldKind == cfHeldRails {
			continue
		}
		g, st, rq, err := q.CFSetCounts(ctx, set, s.now())
		if err != nil || g+st+rq == 0 && len(s.cfWindows(set)) == 0 {
			continue
		}
		sets = append(sets, set)
	}
	if len(sets) == 0 {
		return
	}
	now := s.now()
	err := s.store.Tx(ctx, func(q *store.Q) error {
		for _, set := range sets {
			if err := q.EndCFSet(ctx, set, now, "the guard rails of its Cloudflare account changed"); err != nil {
				return err
			}
			if err := q.Audit(ctx, now, "system", "cf_item_end", "set:"+set, "held: its guard rails are not its account's"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.log.Error("cloudflare items: could not end a held item's grants", "error", err)
		return
	}
	for _, set := range sets {
		s.cfEndWindows(ctx, set, "the guard rails of its Cloudflare account changed")
	}
}

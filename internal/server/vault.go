package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// The vault is the owner's page for credential-set contents (docs/API.md
// "Vault"): a write-only form, a reveal that only the asking browser can
// read, and signer keys that never leave. Every state change and every reveal
// is its own passkey assertion over a v3 canonical whose metadata this file
// rebuilds from current rows at challenge and again at finish. None of these
// routes accepts an approval-window proof, and none works without a fresh
// assertion.

const (
	vaultAttemptTTL = 5 * time.Minute
	// vaultMaxPacket holds a whole set: 256 KiB of names and values (files among them) in
	// JSON with base64 file data and text values escaped up to six bytes each, with room.
	vaultMaxPacket = 640 << 10
)

// vaultPending is a secret in transit, held only in memory for a few minutes:
// the private half of an upload recipient (and, once submitted, the browser's
// ciphertext), or a freshly generated signer key awaiting its signature.
type vaultPending struct {
	session   string
	expires   time.Time
	recipient *seal.Recipient
	purpose   string // "" until submitted, then "edit" or "signer-import"; "signer-generate"
	target    string // set ID the packet was sealed for
	enc, ct   []byte
	commit    string
	scheme    string
	priv, pub []byte
	gh        *api.GHCheck      // purpose "github-pat": what GitHub said about the pasted tokens
	fj        *api.FJCheck      // purpose "forgejo-token": what Forgejo said about the pasted token
	lin       *api.LinCheck     // purpose "linear-key": what Linear said about the pasted key
	cf        *api.CFTokenCheck // purpose "cf-proxy": what Cloudflare said about the pasted token
}
type vaultPool struct {
	mu  sync.Mutex
	m   map[string]*vaultPending
	ttl time.Duration // zero: vaultAttemptTTL
}

func (p *vaultPool) life() time.Duration {
	if p.ttl > 0 {
		return p.ttl
	}
	return vaultAttemptTTL
}

func (p *vaultPool) prune(now time.Time) {
	for id, v := range p.m {
		if !now.Before(v.expires) {
			clear(v.priv)
			delete(p.m, id)
		}
	}
}
func (p *vaultPool) add(now time.Time, v *vaultPending) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	n := 0
	for _, x := range p.m {
		if x.session == v.session {
			n++
		}
	}
	if n >= 16 || len(p.m) >= 64 {
		return "", &apiErr{429, "rate_limited", "too many unfinished vault ceremonies; retry shortly"}
	}
	if p.m == nil {
		p.m = map[string]*vaultPending{}
	}
	id := seal.RandomID()
	s := encodeID(id[:])
	v.expires = now.Add(p.life())
	p.m[s] = v
	// Expiry does not wait for the next vault call: the recipient key, packet
	// or generated key is dropped on a timer of its own.
	time.AfterFunc(p.life(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.m[s] == v {
			clear(v.priv)
			delete(p.m, s)
		}
	})
	return s, nil
}

// get returns a snapshot of a live entry of this session. The caller owns the
// snapshot's copy of a generated key and clears it; the packet slices are
// written once and never modified. take also removes and wipes the entry.
func (p *vaultPool) get(now time.Time, sess, id string, take bool) *vaultPending {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	v := p.m[id]
	if v == nil || v.session != sess {
		return nil
	}
	c := *v
	c.priv = slices.Clone(v.priv)
	if take {
		clear(v.priv)
		delete(p.m, id)
	}
	return &c
}

// bind records the one packet an upload attempt will ever accept.
func (p *vaultPool) bind(now time.Time, sess, id, purpose, target, commit, scheme string, enc, ct []byte) (*vaultPending, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	v := p.m[id]
	if v == nil || v.session != sess || v.recipient == nil || v.purpose != "" {
		return nil, errConflict("upload attempt expired or already used; start again")
	}
	v.purpose, v.target, v.enc, v.ct, v.commit, v.scheme = purpose, target, enc, ct, commit, scheme
	c := *v
	return &c, nil
}

// setGH records the token check of a bound github-pat packet.
func (p *vaultPool) setGH(now time.Time, sess, id string, c *api.GHCheck) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	v := p.m[id]
	if v == nil || v.session != sess || v.purpose != "github-pat" {
		return false
	}
	v.gh = c
	return true
}

// setFJ records the token check of a bound forgejo-token packet.
func (p *vaultPool) setFJ(now time.Time, sess, id string, c *api.FJCheck) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	v := p.m[id]
	if v == nil || v.session != sess || v.purpose != fjPurpose {
		return false
	}
	v.fj = c
	return true
}

// setLin records the key check of a bound linear-key packet.
func (p *vaultPool) setLin(now time.Time, sess, id string, c *api.LinCheck) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	v := p.m[id]
	if v == nil || v.session != sess || v.purpose != linPurpose {
		return false
	}
	v.lin = c
	return true
}

// setCF records the token check of a bound cf-proxy packet.
func (p *vaultPool) setCF(now time.Time, sess, id string, c *api.CFTokenCheck) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	v := p.m[id]
	if v == nil || v.session != sess || v.purpose != "cf-proxy" {
		return false
	}
	v.cf = c
	return true
}

func (p *vaultPool) logout(sess string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, v := range p.m {
		if v.session == sess {
			clear(v.priv)
			delete(p.m, id)
		}
	}
}

// wipe drops every secret in transit (Close all, shutdown): a generated key is
// cleared, an upload's recipient key and packet are let go. A ceremony the owner had
// begun is refused as expired and starts again.
func (p *vaultPool) wipe() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, v := range p.m {
		clear(v.priv)
		// The entry's timer still refers to it: release what it holds now. The packet
		// slices are shared with snapshots and never modified.
		v.recipient, v.enc, v.ct = nil, nil, nil
		delete(p.m, id)
	}
}

func (s *Server) vaultInfo(purpose string) []byte {
	return seal.Tuple("hpke-vault", s.seal.installation[:], []byte(purpose))
}
func (s *Server) vaultUploadAAD(attempt, set string) ([]byte, error) {
	raw, err := strictB64(attempt, 32)
	if err != nil || len(raw) != 32 {
		return nil, errBad("invalid attempt id")
	}
	epoch := s.seal.opens.Epoch()
	return seal.Tuple("hpke-vault-aad", raw, epoch[:], []byte(set)), nil
}

func (s *Server) vaultRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "POST /api/ui/seal/vault/attempt", s.vaultAttempt)
	s.githubWebRoutes(m)
	s.forgejoWebRoutes(m)
	s.linearWebRoutes(m)
	s.cloudflareWebRoutes(m)
	s.cloudflareItemRoutes(m)
	s.sealedEndpoint(m, "POST /api/ui/seal/vault/tags", s.vaultTag)
	for path, fn := range map[string]capHandler{"GET /api/ui/seal/vault/state": s.vaultState, "GET /api/ui/seal/vault/history": s.vaultHistory, "POST /api/ui/seal/vault/challenge": s.vaultChallenge, "POST /api/ui/seal/vault/finish": s.vaultFinish} {
		s.sealedEndpoint(m, path, fn)
	}
}

// vaultOwner is the common gate: the global owner, in a live session.
func (s *Server) vaultOwner(ctx context.Context, q *store.Q, sess string) (int64, error) {
	pk, err := q.SessionPasskeyID(ctx, sess)
	if err != nil {
		return 0, err
	}
	return pk, s.sealOwner(ctx, q, sess, pk)
}

type vaultSetView struct {
	store.VaultTarget
	PublicKey   string `json:"public_key,omitempty"`
	PublicHex   string `json:"public_hex,omitempty"`
	PublicPEM   string `json:"public_pem,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// An SSH key's public line ("ssh-ed25519 AAAA... comment").
	AuthorizedKey string `json:"authorized_key,omitempty"`
	// A GitHub item's login, token records and bounds (flattened; absent otherwise).
	*ghItemView
	// A Forgejo item's address, bot account and bounds (absent otherwise).
	Forgejo *fjItemView `json:"forgejo,omitempty"`
	// A Linear item's identity, workspace, teams and bounds (absent otherwise).
	Linear *linItemView `json:"linear,omitempty"`
	// Files (0.19.0): the current revision's file entries, by key: file name and size.
	Files []vaultFileView `json:"files,omitempty"`
}

// vaultFileView is one file entry as the Vault lists it (never its bytes).
type vaultFileView struct {
	Name string `json:"name"`
	File string `json:"file"`
	Size int    `json:"size"`
}

// setFiles lists a set revision's file entries from its records (no decryption: the size is
// the ciphertext's length less the envelope).
func setFiles(ctx context.Context, q *store.Q, t store.VaultTarget) ([]vaultFileView, error) {
	if t.Revision == 0 || t.Kind != "env-set" && t.Kind != "secret" {
		return nil, nil
	}
	r, err := q.EnvCipher(ctx, t.SetID, t.Revision)
	if err != nil {
		return nil, err
	}
	recs, err := parseRecords(r.Payload, true)
	if err != nil {
		return nil, err
	}
	var out []vaultFileView
	for _, x := range recs {
		if x.FN != "" {
			c, err := strictB64(x.C, x.maxRecordBytes())
			if err != nil || len(c) < 81 {
				return nil, errConflict("damaged env record")
			}
			out = append(out, vaultFileView{Name: x.N, File: x.FN, Size: len(c) - 81})
		}
	}
	return out, nil
}

// setView adds the public key forms the Vault shows: hex, PEM and a SHA-256
// fingerprint for a signer; the authorized_keys line and the OpenSSH
// fingerprint for an SSH key.
func setView(t store.VaultTarget) vaultSetView {
	v := vaultSetView{VaultTarget: t}
	switch t.Kind {
	case "signer":
		sc, _ := signer.Lookup(t.Scheme)
		v.PublicKey, v.PublicHex, v.Fingerprint = encodeID(t.PublicKey), hex.EncodeToString(t.PublicKey), signer.Fingerprint(t.PublicKey)
		v.PublicPEM, _ = sc.PublicPEM(t.PublicKey)
	case "ssh-key":
		v.PublicKey, v.Fingerprint = encodeID(t.PublicKey), setFingerprint(t)
		v.AuthorizedKey, _ = signer.AuthorizedKey(t.Scheme, t.PublicKey, t.Comment)
	}
	return v
}

func (s *Server) vaultState(ctx context.Context, r *http.Request, sess string) (any, error) {
	out := struct {
		Schemes  []signer.Scheme      `json:"schemes"`
		SSHTypes []signer.SSHKeyType  `json:"ssh_key_types"`
		Orgs     []store.VaultOrg     `json:"organisations"`
		Sets     []vaultSetView       `json:"sets"`
		Deleted  []deletedView        `json:"deleted"`
		Bin      int                  `json:"bin_seconds"`
		Requests []signer.Request     `json:"requests"`
		GitHub   []api.GHOwnerRequest `json:"github"`
		// Forgejo (docs/FORGEJO.md): grant requests, grants and rules; issues waiting.
		Forgejo       []api.FJOwnerRequest  `json:"forgejo"`
		ForgejoIssues []api.FJOwnerIssue    `json:"forgejo_issues"`
		FJCaps        []fjaccess.Capability `json:"forgejo_capabilities"`
		// Linear (docs/LINEAR.md): grant requests, grants and rules, and the capabilities.
		Linear     []api.LinOwnerRequest  `json:"linear"`
		LinearCaps []linaccess.Capability `json:"linear_capabilities"`
		Caps       []ghaccess.Capability  `json:"capabilities"`
		// Descriptions (0.18.0): every live item with its description, and what hosts propose.
		Descriptions []store.DescribeTarget  `json:"descriptions"`
		Proposals    []describeOwnerProposal `json:"describe_proposals"`
		// Deletion requests (itemdelete.go): hosts asking to delete a whole item.
		ItemDeletions []api.ItemDeletionOwner `json:"item_deletions"`
		// "Don't ask again" rules for SSH logins and signing with a key (sshstanding.go).
		SSHStanding []store.SSHStanding `json:"ssh_standing"`
		// RuleMaxSeconds (0.24.0) is the longest "don't ask again" an SSH key or a signing key
		// may allow ([ttl] rule_max_hours); SigningPerHour the signatures a new signing rule
		// approves in an hour ([ttl] signing_rule_per_hour).
		RuleMaxSeconds int `json:"rule_max_seconds"`
		SigningPerHour int `json:"signing_rule_per_hour"`
		// Project tags (0.24.0, itemtags.go), by set ID; items without tags are absent.
		Tags map[string][]string `json:"tags"`
	}{Schemes: signer.All(), SSHTypes: signer.SSHKeyTypes(), Sets: []vaultSetView{}, Deleted: []deletedView{}, Bin: int(store.BinTTL / time.Second), GitHub: []api.GHOwnerRequest{}, Caps: ghaccess.Capabilities, Forgejo: []api.FJOwnerRequest{}, ForgejoIssues: []api.FJOwnerIssue{}, FJCaps: fjaccess.Capabilities, Linear: []api.LinOwnerRequest{}, LinearCaps: linaccess.Capabilities, ItemDeletions: []api.ItemDeletionOwner{}, RuleMaxSeconds: s.ruleMaxSeconds(), SigningPerHour: s.cfg.TTL.SigningPerHour()}
	// The bin never shows an item whose seven days are over.
	s.purgeDue(ctx)
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.vaultOwner(ctx, q, sess); err != nil {
			return err
		}
		if !q.Scoped() {
			return errNotFound()
		}
		if err := q.SweepSign(ctx, s.now()); err != nil {
			return err
		}
		var err error
		if out.Orgs, err = q.VaultOrgs(ctx); err != nil {
			return err
		}
		sets, err := q.VaultSets(ctx)
		if err != nil {
			return err
		}
		items, err := q.GitHubItems(ctx)
		if err != nil {
			return err
		}
		fjItems, err := q.ForgejoItems(ctx)
		if err != nil {
			return err
		}
		linItems, err := q.LinearItems(ctx)
		if err != nil {
			return err
		}
		for _, t := range sets {
			v := setView(t)
			if v.Files, err = setFiles(ctx, q, t); err != nil {
				return err
			}
			if g, ok := items[t.SetID]; ok && t.Kind == api.KindGitHub {
				v.StandingCap = g.Bounds.StandingCap
				v.ghItemView = &ghItemView{Login: g.Login, UserID: g.UserID, Main: g.Main, Workflow: g.Workflow, Bounds: g.Bounds, CheckedAt: g.Checked}
			}
			if g, ok := fjItems[t.SetID]; ok && t.Kind == api.KindForgejo {
				v.StandingCap = g.Bounds.StandingCap
				v.Forgejo = &fjItemView{BaseURL: g.BaseURL, Login: g.Login, UserID: g.UserID, Digest: g.Digest, CloneHosts: g.CloneHosts, Bounds: g.Bounds, CheckedAt: g.Checked}
			}
			if g, ok := linItems[t.SetID]; ok && t.Kind == api.KindLinear {
				v.StandingCap = g.Bounds.StandingCap
				v.Linear = linItemViewOf(g)
			}
			out.Sets = append(out.Sets, v)
		}
		if out.GitHub, err = s.ghOwnerList(ctx, q); err != nil {
			return err
		}
		if out.Forgejo, out.ForgejoIssues, err = s.fjOwnerLists(ctx, q); err != nil {
			return err
		}
		if out.Linear, err = s.linOwnerList(ctx, q); err != nil {
			return err
		}
		if out.ItemDeletions, err = s.itemDeleteOwnerList(ctx, q, sets); err != nil {
			return err
		}
		binned, err := q.DeletedSets(ctx)
		if err != nil {
			return err
		}
		for _, d := range binned {
			out.Deleted = append(out.Deleted, newDeletedView(d))
		}
		if out.Descriptions, out.Proposals, err = s.describeOwnerState(ctx, q); err != nil {
			return err
		}
		if out.SSHStanding, err = q.ActiveSSHStanding(ctx, 0, "", s.now()); err != nil {
			return err
		}
		if out.Tags, err = q.ItemTags(ctx); err != nil {
			return err
		}
		out.Requests, err = q.OwnerSignRequests(ctx)
		return err
	})
	return out, err
}

// vaultHistory is the owner's read-only view of one set's recent audit rows
// and, from them, when it last changed and was last used (0: not in the rows
// read). Display only: no value, and nothing a decision is taken from.
func (s *Server) vaultHistory(ctx context.Context, r *http.Request, sess string) (any, error) {
	out := struct {
		Entries     []api.AuditEntry `json:"entries"`
		LastChanged int64            `json:"last_changed_at"`
		LastUsed    int64            `json:"last_used_at"`
	}{Entries: []api.AuditEntry{}}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.vaultOwner(ctx, q, sess); err != nil {
			return err
		}
		if !q.Scoped() {
			return errNotFound()
		}
		t, err := q.VaultSet(ctx, r.URL.Query().Get("set"))
		if err != nil {
			return err
		}
		rows, err := q.SetHistory(ctx, t.SetID, t.OrgSlug+"/"+t.ServiceSlug+"/"+t.SetSlug, 200)
		if err != nil {
			return err
		}
		for _, e := range rows {
			switch {
			case out.LastChanged == 0 && (e.Action == "vault_commit" || e.Action == "vault_rename" || e.Action == "vault_signer_create" || e.Action == "vault_ssh_key_create" || e.Action == "vault_secret_create" || e.Action == "vault_restore" || e.Action == "env_commit" || e.Action == "env_proposal_commit" || e.Action == "vault_github_create" || e.Action == "vault_github_replace" || e.Action == "vault_github_bounds"):
				out.LastChanged = e.At.UnixMilli()
			case out.LastUsed == 0 && (e.Action == "sign" || e.Action == "ssh_key_collect" || e.Action == "github_write" || strings.HasPrefix(e.Action, "env_collect_")):
				out.LastUsed = e.At.UnixMilli()
			}
		}
		out.Entries = rows[:min(len(rows), 20)]
		return nil
	})
	return out, err
}

// vaultAttempt hands the browser a fresh recipient for one upload.
func (s *Server) vaultAttempt(ctx context.Context, r *http.Request, sess string) (any, error) {
	if err := s.store.Tx(ctx, func(q *store.Q) error { _, err := s.vaultOwner(ctx, q, sess); return err }); err != nil {
		return nil, err
	}
	k, err := seal.NewRecipient()
	if err != nil {
		return nil, err
	}
	id, err := s.seal.vault.add(s.now(), &vaultPending{session: sess, recipient: k})
	if err != nil {
		return nil, err
	}
	return map[string]any{"attempt_id": id, "recipient": encodeID(k.Public()), "expires_at": s.now().Add(vaultAttemptTTL).UnixMilli()}, nil
}

type vaultChoice struct {
	Action string `json:"action"`
	ID     string `json:"id"`
	// commit and signer-create (import): the sealed upload.
	Attempt    string `json:"attempt_id,omitempty"`
	Enc        string `json:"enc,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	Commitment string `json:"commitment,omitempty"`
	// rename: [from, to] pairs, sorted by from
	Rename [][2]string `json:"rename,omitempty"`
	// reveal
	Names     []string `json:"names,omitempty"`
	Recipient string   `json:"recipient,omitempty"`
	// policy
	AllowReveal *bool `json:"allow_reveal,omitempty"`
	// signer-create
	Service string `json:"service_id,omitempty"`
	Slug    string `json:"set_slug,omitempty"`
	Title   string `json:"set_title,omitempty"`
	Scheme  string `json:"scheme,omitempty"`
	Source  string `json:"source,omitempty"`
	// secret-create, secret-convert: optional public note and link
	Note string `json:"note,omitempty"`
	URL  string `json:"url,omitempty"`
	// standing-cap: the set's "longest don't-ask-again" (0 turns it off)
	StandingCap *int `json:"standing_cap_seconds,omitempty"`
	// sign-approve
	TTL int `json:"ttl_seconds,omitempty"`
	Max int `json:"max_signatures,omitempty"`
	// ssh-key-create: the key's comment; ssh-key-create and ssh-key-handout:
	// whether the private key may be handed out
	Comment string `json:"comment,omitempty"`
	Handout *bool  `json:"handout,omitempty"`
	// delete: the revision the owner was shown
	Revision *int `json:"revision,omitempty"`
	// github-create, github-bounds: the bounds; github-approve: the approved access and
	// "don't ask again" (ttl_seconds above is the grant's TTL)
	Bounds          *ghaccess.Bounds `json:"bounds,omitempty"`
	Repositories    []string         `json:"repositories,omitempty"`
	Level           string           `json:"level,omitempty"`
	Caps            []string         `json:"caps,omitempty"`
	StandingSeconds int              `json:"standing_seconds,omitempty"`
	// forgejo-approve: the registry owners approved (docs/FORGEJO.md §6).
	Registry []string `json:"registry,omitempty"`
	// forgejo-create, forgejo-bounds: the bounds (forgejo-approve uses the fields above).
	FJBounds *fjaccess.Bounds `json:"forgejo_bounds,omitempty"`
	// linear-create, linear-bounds: the bounds (linear-approve uses level and caps above).
	LinBounds *linaccess.Bounds `json:"linear_bounds,omitempty"`
	// describe, describe-accept: the description written (url above is its link);
	// describe: the description revision the page showed.
	Text                string          `json:"text,omitempty"`
	Facts               []describe.Fact `json:"facts,omitempty"`
	DescriptionRevision *int            `json:"description_revision,omitempty"`
}

func targetFields(t store.VaultTarget) map[string]any {
	return map[string]any{"org_id": t.OrgID, "org_slug": t.OrgSlug, "org_title": t.OrgTitle, "service_id": t.ServiceID, "service_slug": t.ServiceSlug, "service_title": t.ServiceTitle, "set_id": t.SetID, "set_slug": t.SetSlug, "set_title": t.SetTitle, "kind": t.Kind, "revision": t.Revision}
}

// blockedEntries refuses an owner's form edit that writes a blocked name: the page
// renames or drops it first.
func blockedEntries(entries []envset.Entry) error {
	for _, e := range entries {
		if why := envset.BlockReason(e.Name); why != "" {
			return errBad(e.Name + " is blocked (" + why + "): rename it or drop it")
		}
	}
	return nil
}

// pairRenames reads [from, to] pairs.
func pairRenames(pairs [][2]string) []envset.Rename {
	out := []envset.Rename{}
	for _, p := range pairs {
		out = append(out, envset.Rename{From: p[0], To: p[1]})
	}
	return out
}

// openEdit decrypts a submitted form packet. The caller clears the values.
func (s *Server) openEdit(p *vaultPending, t store.VaultTarget, attempt string) (envset.Edit, error) {
	var e envset.Edit
	aad, err := s.vaultUploadAAD(attempt, t.SetID)
	if err != nil {
		return e, err
	}
	b, err := p.recipient.Open(s.vaultInfo("edit"), aad, p.enc, p.ct)
	if err != nil {
		return e, errBad("the sealed form could not be opened; start again")
	}
	defer clear(b)
	if json.Unmarshal(b, &e) != nil || e.Op != "merge" && e.Op != "import" {
		return envset.Edit{}, errBad("invalid form edit")
	}
	digest, err := e.Commit(t.Binding())
	if err != nil || digest != p.commit {
		return envset.Edit{}, errBad("invalid edit commitment")
	}
	return e, nil
}
func (s *Server) openSignerKey(p *vaultPending, attempt, set string) (priv, pub []byte, err error) {
	sc, ok := signer.Lookup(p.scheme)
	if !ok {
		return nil, nil, errBad("unknown signing scheme")
	}
	aad, err := s.vaultUploadAAD(attempt, set)
	if err != nil {
		return nil, nil, err
	}
	b, err := p.recipient.Open(s.vaultInfo("signer-import"), aad, p.enc, p.ct)
	if err != nil {
		return nil, nil, errBad("the sealed key could not be opened; start again")
	}
	defer clear(b)
	var in struct {
		Key string `json:"private_key"`
	}
	if json.Unmarshal(b, &in) != nil {
		return nil, nil, errBad("invalid key packet")
	}
	priv, pub, err = sc.ParsePrivate([]byte(in.Key))
	if err != nil {
		return nil, nil, errBad(err.Error())
	}
	return priv, pub, nil
}

// submit binds an uploaded packet to its attempt exactly once.
func (s *Server) submit(sess string, c vaultChoice, purpose, target string) (*vaultPending, error) {
	enc, err1 := strictB64(c.Enc, 65)
	ct, err2 := strictB64(c.Ciphertext, vaultMaxPacket)
	if err1 != nil || err2 != nil || len(enc) != 65 || len(ct) < 17 {
		return nil, errBad("invalid sealed packet")
	}
	return s.seal.vault.bind(s.now(), sess, c.Attempt, purpose, target, c.Commitment, c.Scheme, enc, ct)
}

// vaultReview validates one choice against current rows and returns the exact
// metadata the owner signs. With submitted=false (finish) it only re-derives:
// it never accepts new ciphertext, and uses the attempt named in the signed
// metadata. facts are unsigned conveniences the page checks against the
// canonical.
func (s *Server) vaultReview(ctx context.Context, q *store.Q, sess string, pk int64, c vaultChoice, begin bool) (meta string, facts map[string]any, err error) {
	if err = s.sealOwner(ctx, q, sess, pk); err != nil {
		return
	}
	if !q.Scoped() {
		return "", nil, errNotFound()
	}
	if err = q.SweepSign(ctx, s.now()); err != nil {
		return
	}
	owner := func(org string) error {
		if q.IsOrgOwner(ctx, org, sess, pk, s.now()) != nil {
			return errForbidden("organisation approval required")
		}
		return nil
	}
	var m map[string]any
	facts = map[string]any{}
	switch c.Action {
	case "policy":
		o, err := q.VaultOrg(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(o.ID); err != nil {
			return "", nil, err
		}
		if c.AllowReveal == nil || *c.AllowReveal == o.AllowReveal {
			return "", nil, errConflict("policy already has that value; reload")
		}
		m = map[string]any{"org_id": o.ID, "org_slug": o.Slug, "org_title": o.Title, "old_allow_reveal": o.AllowReveal, "allow_reveal": *c.AllowReveal}
	case "commit":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if t.Kind != "env-set" && t.Kind != "secret" {
			return "", nil, errBad("not an env set")
		}
		if err = s.canWrite(ctx, q, "env-set", t.SetID, t.OrgID); err != nil {
			return "", nil, err
		}
		var p *vaultPending
		if begin {
			p, err = s.submit(sess, c, "edit", t.SetID)
		} else if p = s.seal.vault.get(s.now(), sess, c.Attempt, false); p == nil || p.purpose != "edit" || p.target != t.SetID {
			err = errConflict("upload attempt expired; start again")
		}
		if err != nil {
			return "", nil, err
		}
		edit, err := s.openEdit(p, t, c.Attempt)
		if err != nil {
			if !begin { // it opened at review: the base revision moved since
				err = errConflict("the set changed; review again")
			}
			return "", nil, err
		}
		changes, err := edit.Changes(t.Names)
		for i := range edit.Entries {
			edit.Entries[i].Value = ""
		}
		if err != nil {
			return "", nil, errBad(err.Error())
		}
		if t.Kind == "secret" && len(namesAfter(t.Names, edit)) != 1 {
			return "", nil, errBad("a secret holds exactly one value: replace it, or keep several values in an env set")
		}
		// The form is the owner's own: a blocked name is renamed or dropped there before
		// anything is sealed (names it does not touch stay as they are, withheld).
		if err := blockedEntries(edit.Entries); err != nil {
			return "", nil, err
		}
		m = targetFields(t)
		m["attempt_id"], m["operation"], m["changes"], m["commitment"], m["result_revision"] = c.Attempt, edit.Op, changes, p.commit, t.Revision+1
		m["recipient"] = encodeID(p.recipient.Public())
	case "rename":
		// Rename stored keys (0.13.0): the sealed values stay as they are and are
		// delivered under the new names. A stored name that is now blocked is renamed or
		// dropped this way (a drop is a commit with remove).
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if t.Kind != "env-set" && t.Kind != "secret" {
			return "", nil, errBad("not an env set")
		}
		if err = s.canWrite(ctx, q, "env-set", t.SetID, t.OrgID); err != nil {
			return "", nil, err
		}
		names, err := envset.RenameStored(t.Names, pairRenames(c.Rename))
		if err != nil {
			return "", nil, errBad(err.Error())
		}
		m = targetFields(t)
		m["rename"], m["names"], m["result_revision"] = renamePairs(pairRenames(c.Rename)), names, t.Revision+1
	case "reveal":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if t.Kind != "env-set" && t.Kind != "secret" {
			return "", nil, errForbidden("a signer key is never revealed")
		}
		if !t.AllowReveal {
			return "", nil, errForbidden("this organisation does not allow reveal")
		}
		names := slices.Clone(c.Names)
		slices.Sort(names)
		if len(names) == 0 || !slices.Equal(names, slices.Compact(slices.Clone(names))) || !slices.Equal(names, c.Names) {
			return "", nil, errBad("name the keys to reveal, sorted, each once")
		}
		for _, n := range names {
			if !slices.Contains(t.Names, n) {
				return "", nil, errConflict("the set changed; reload")
			}
		}
		pub, err := strictB64(c.Recipient, 65)
		if err != nil || len(pub) != 65 || pub[0] != 4 {
			return "", nil, errBad("invalid reveal recipient")
		}
		if _, err = ecdh.P256().NewPublicKey(pub); err != nil {
			return "", nil, errBad("invalid reveal recipient")
		}
		m = targetFields(t)
		m["names"], m["recipient"] = names, c.Recipient
	case "signer-create":
		t, err := q.VaultService(ctx, c.Service)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		sc, ok := signer.Lookup(c.Scheme)
		if !ok || sc.SSH || !catalogueID.MatchString(c.ID) || !config.ValidName(c.Slug) || !catalogueTitle.MatchString(c.Title) || strings.TrimSpace(c.Title) != c.Title {
			return "", nil, errBad("invalid signer set")
		}
		if free, err := q.SetSlugFree(ctx, t.ServiceID, c.ID, c.Slug); err != nil || !free {
			return "", nil, errConflict("a set with that name or ID exists; reload")
		}
		if err = s.canWrite(ctx, q, "signer", c.ID, t.OrgID); err != nil {
			return "", nil, err
		}
		t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Revision = c.ID, c.Slug, c.Title, "signer", 0
		var pub []byte
		recipient := "" // the upload recipient of an import; empty for a generated key
		switch {
		case c.Source == "generate" && begin:
			if c.Attempt != "" || c.Enc != "" || c.Ciphertext != "" {
				return "", nil, errBad("unexpected upload")
			}
			priv, p, err := sc.Generate()
			if err != nil {
				return "", nil, err
			}
			if c.Attempt, err = s.seal.vault.add(s.now(), &vaultPending{session: sess, purpose: "signer-generate", target: t.SetID, scheme: sc.ID, priv: priv, pub: p}); err != nil {
				clear(priv)
				return "", nil, err
			}
			pub = p
		case c.Source == "generate":
			p := s.seal.vault.get(s.now(), sess, c.Attempt, false)
			if p == nil || p.purpose != "signer-generate" || p.target != t.SetID || p.scheme != sc.ID {
				return "", nil, errConflict("generated key expired; start again")
			}
			clear(p.priv)
			pub = p.pub
		case c.Source == "import":
			var p *vaultPending
			if begin {
				p, err = s.submit(sess, c, "signer-import", t.SetID)
			} else if p = s.seal.vault.get(s.now(), sess, c.Attempt, false); p == nil || p.purpose != "signer-import" || p.target != t.SetID || p.scheme != sc.ID {
				err = errConflict("upload attempt expired; start again")
			}
			if err != nil {
				return "", nil, err
			}
			var priv []byte
			if priv, pub, err = s.openSignerKey(p, c.Attempt, t.SetID); err != nil {
				return "", nil, err
			}
			clear(priv)
			recipient = encodeID(p.recipient.Public())
		default:
			return "", nil, errBad("choose generate or import")
		}
		if err = s.oneFamilyKey(ctx, q, pub, sc.ID); err != nil {
			return "", nil, err
		}
		m = targetFields(t)
		m["scheme"], m["source"], m["attempt_id"], m["public_key"], m["fingerprint"], m["result_revision"] = sc.ID, c.Source, c.Attempt, encodeID(pub), signer.Fingerprint(pub), 0
		m["recipient"] = recipient
		pemText, _ := sc.PublicPEM(pub)
		facts["public_key"], facts["fingerprint"], facts["public_hex"], facts["public_pem"] = encodeID(pub), signer.Fingerprint(pub), hex.EncodeToString(pub), pemText
	case "secret-create":
		// A secret is created with its value in one tap: the set row, its
		// marker and revision 1 (docs/API.md "Secrets").
		t, err := q.VaultService(ctx, c.Service)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if !catalogueID.MatchString(c.ID) || !config.ValidName(c.Slug) || !catalogueTitle.MatchString(c.Title) || strings.TrimSpace(c.Title) != c.Title || !validSecretMeta(c.Note, c.URL) {
			return "", nil, errBad("invalid secret")
		}
		if free, err := q.SetSlugFree(ctx, t.ServiceID, c.ID, c.Slug); err != nil || !free {
			return "", nil, errConflict("a set with that name or ID exists; reload")
		}
		if err = s.canWrite(ctx, q, "env-set", c.ID, t.OrgID); err != nil {
			return "", nil, err
		}
		t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Revision, t.Names = c.ID, c.Slug, c.Title, "secret", 0, []string{}
		var p *vaultPending
		if begin {
			p, err = s.submit(sess, c, "edit", t.SetID)
		} else if p = s.seal.vault.get(s.now(), sess, c.Attempt, false); p == nil || p.purpose != "edit" || p.target != t.SetID {
			err = errConflict("upload attempt expired; start again")
		}
		if err != nil {
			return "", nil, err
		}
		edit, err := s.openEdit(p, t, c.Attempt)
		if err != nil {
			return "", nil, err
		}
		name := ""
		if len(edit.Entries) == 1 {
			name = edit.Entries[0].Name
		}
		for i := range edit.Entries {
			edit.Entries[i].Value = ""
		}
		if edit.Op != "import" || name == "" || len(edit.Remove) != 0 {
			return "", nil, errBad("a secret is one name and one value")
		}
		m = targetFields(t)
		m["attempt_id"], m["env_name"], m["note"], m["url"], m["commitment"], m["result_revision"] = c.Attempt, name, c.Note, c.URL, p.commit, 1
		m["recipient"] = encodeID(p.recipient.Public())
		if err := blockedEntries(edit.Entries); err != nil {
			return "", nil, err
		}
	case "standing-cap":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if t.Kind != "env-set" && t.Kind != "secret" && t.Kind != "ssh-key" && t.Kind != "signer" {
			return "", nil, errBad("only env sets, secrets, SSH keys and signing keys have a don't-ask-again limit")
		}
		most := s.standingCapMost(t.Kind)
		if c.StandingCap == nil || !validStandingCap(*c.StandingCap, most) {
			return "", nil, errBad(fmt.Sprintf("the limit is between 0 (off) and %d hours, in whole minutes", most/3600))
		}
		if *c.StandingCap == t.StandingCap {
			return "", nil, errConflict("the limit already has that value; reload")
		}
		m = targetFields(t)
		m["old_standing_cap_seconds"], m["standing_cap_seconds"] = t.StandingCap, *c.StandingCap
	case "secret-convert":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if t.Kind != "env-set" || len(t.Names) != 1 {
			return "", nil, errConflict("only an env set with exactly one key becomes a secret; reload")
		}
		if !validSecretMeta(c.Note, c.URL) {
			return "", nil, errBad("invalid secret")
		}
		m = targetFields(t)
		m["env_name"], m["note"], m["url"] = t.Names[0], c.Note, c.URL
	case "ssh-key-create":
		if m, err = s.reviewSSHKeyCreate(ctx, q, sess, owner, &c, facts, begin); err != nil {
			return "", nil, err
		}
	case "ssh-key-handout":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if t.Kind != "ssh-key" {
			return "", nil, errBad("only an SSH key has a hand-out setting")
		}
		if c.Handout == nil || *c.Handout == t.Handout {
			return "", nil, errConflict("the setting already has that value; reload")
		}
		m = targetFields(t)
		m["fingerprint"], m["old_handout"], m["handout"] = setFingerprint(t), t.Handout, *c.Handout
	case "delete":
		t, err := q.VaultSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if t.Kind == store.KindCFItem {
			// Its configuration chain and anchor are ended by its own removal (decision
			// 261205-093808-01 item 3), never by the bin.
			return "", nil, errBad("a Cloudflare item is removed on its Cloudflare page (Remove…), not deleted here")
		}
		if err = owner(t.OrgID); err != nil {
			return "", nil, err
		}
		if c.Revision == nil {
			return "", nil, errBad("name the revision you are deleting")
		}
		if *c.Revision != t.Revision {
			return "", nil, errConflict("the item changed since you opened it; reload and review again")
		}
		m = targetFields(t)
		m["path"], m["fingerprint"], m["bin_seconds"] = t.Path(), setFingerprint(t), int(store.BinTTL/time.Second)
	case "restore", "purge":
		d, err := q.DeletedSet(ctx, c.ID)
		if err != nil {
			return "", nil, err
		}
		if err = owner(d.OrgID); err != nil {
			return "", nil, err
		}
		m = targetFields(d.VaultTarget)
		m["path"], m["deleted_at"] = d.Path(), d.DeletedAt
		if c.Action == "purge" {
			m["digest"] = d.Digest
			break
		}
		if d.PurgeAt <= s.now().UnixMilli() {
			return "", nil, errConflict("the seven days are over: this item is being purged")
		}
		if d.PathTaken {
			return "", nil, errConflict("an item named " + d.Path() + " exists now: delete or rename that one first, then restore")
		}
	case "github-create", "github-replace", "github-bounds", "github-approve", "github-deny", "github-revoke", "github-standing-revoke":
		if m, err = s.reviewGitHub(ctx, q, sess, owner, &c, begin); err != nil {
			return "", nil, err
		}
	case "forgejo-create", "forgejo-token", "forgejo-bounds", "forgejo-approve", "forgejo-deny", "forgejo-revoke", "forgejo-standing-revoke", "forgejo-issue-approve", "forgejo-issue-deny":
		if m, err = s.reviewForgejo(ctx, q, sess, owner, &c); err != nil {
			return "", nil, err
		}
	case "linear-create", "linear-key", "linear-bounds", "linear-approve", "linear-deny", "linear-revoke", "linear-standing-revoke":
		if m, err = s.reviewLinear(ctx, q, sess, owner, &c); err != nil {
			return "", nil, err
		}
	case "item-delete-approve", "item-delete-deny":
		if m, err = s.reviewItemDelete(ctx, q, owner, c); err != nil {
			return "", nil, err
		}
	case "describe", "describe-accept", "describe-discard":
		r, err := s.reviewDescribe(ctx, q, owner, c)
		if err != nil {
			return "", nil, err
		}
		meta, err = r.metadata(c.Action)
		return meta, facts, err
	case "sign-approve", "sign-deny", "sign-revoke":
		v, host, err := q.SignRequest(ctx, c.ID, false)
		if err != nil {
			return "", nil, err
		}
		if err = owner(v.Org); err != nil {
			return "", nil, err
		}
		if c.Action == "sign-revoke" && v.Status != "approved" || c.Action != "sign-revoke" && v.Status != "pending" {
			return "", nil, errConflict("decision no longer available")
		}
		t, err := q.VaultSet(ctx, v.Set)
		if err != nil || t.Kind != "signer" && t.Kind != "ssh-key" || (t.Kind == "ssh-key") != (v.Use != "") {
			return "", nil, errConflict("signer no longer available")
		}
		if c.Action == "sign-approve" {
			b, err := q.SignBinding(ctx, host, v.Path, s.now())
			if err != nil || !signBindingEqual(b, v.Binding) {
				return "", nil, errConflict("admission or signer changed")
			}
			single := c.TTL == 0 && c.Max == len(v.Items)
			timed := v.TTL > 0 && c.TTL > 0 && c.TTL <= v.TTL && c.Max >= 1 && c.Max <= v.Max
			switch v.Use {
			case signer.UseSSHAgent: // logins are always a time-boxed grant
				single = false
				timed = timed && c.TTL >= signer.MinGrantSeconds
			case signer.UseSSHHandout: // one delivery of the key, nothing else
				single, timed = c.TTL == 0 && c.Max == 1, false
				if !t.Handout {
					return "", nil, errConflict("this key may no longer be handed out; deny the request")
				}
			}
			if !single && !timed {
				return "", nil, errBad("duration or count exceeds the request")
			}
			if err = s.checkSSHStandingChoice(v, t, c); err != nil {
				return "", nil, err
			}
		} else if c.TTL != 0 || c.Max != 0 || c.StandingSeconds != 0 {
			return "", nil, errBad("unexpected duration")
		}
		items := make([]map[string]any, len(v.Items))
		for i, it := range v.Items {
			items[i] = map[string]any{"name": it.Name, "size": it.Size, "sha256": it.SHA256}
			if it.SHA512 != "" {
				items[i]["sha512"] = it.SHA512
			}
		}
		m = targetFields(t)
		m["request_id"], m["host"], m["enrollment"], m["address"], m["scheme"], m["fingerprint"], m["items"] = v.ID, v.Host, v.Enrollment, v.Peer, v.Scheme, signer.Fingerprint(v.PublicKey), items
		if v.Use != "" { // an SSH key: what the request is for, and the fingerprint as SSH shows it
			m["use"], m["fingerprint"] = v.Use, setFingerprint(t)
		}
		m["requested_ttl_seconds"], m["requested_max_signatures"], m["ttl_seconds"], m["max_signatures"] = v.TTL, v.Max, c.TTL, c.Max
		m["admission_generation"], m["policy_revision"], m["service_revision"], m["soft_cap_seconds"], m["beyond_soft_cap"] = v.Generation, v.PolicyRevision, v.ServiceRevision, v.Soft, c.TTL > v.Soft
		if c.StandingSeconds > 0 { // SSH logins and signing only (checkSSHStandingChoice); absent otherwise
			m["standing_seconds"] = c.StandingSeconds
			if v.Use == "" { // a signing rule: single-use requests, this many signatures an hour
				m["standing_signatures_per_hour"] = s.cfg.TTL.SigningPerHour()
			}
		}
	case "ssh-standing-revoke":
		if m, err = s.reviewSSHStandingRevoke(ctx, q, owner, c); err != nil {
			return "", nil, err
		}
	default:
		return "", nil, errBad("unknown vault action")
	}
	meta, err = reviewJSON(m)
	if c.Attempt != "" {
		facts["attempt_id"] = c.Attempt
	}
	return meta, facts, err
}

// validStandingCap is the Vault's check of a set's "longest don't ask again" (action
// standing-cap): 0 (off) to the most the owner can allow (standingCapMost), in whole minutes. The tree's
// proposals check with it too (treewrite.go).
func validStandingCap(n, most int) bool {
	return n >= 0 && n <= most && n%60 == 0
}

// standingCapMost is the longest limit the owner can set for a kind of item: the configured
// ceiling ([ttl] rule_max_hours), for keys, env sets and secrets alike (decision
// 261217-163555-01; an env set's limit above 24 hours is kept in set_standing_long).
func (s *Server) standingCapMost(kind string) int {
	if kind == "ssh-key" || kind == "signer" {
		return s.ruleMaxSeconds()
	}
	return min(envset.StandingCapMax, s.ruleMaxSeconds())
}

// applyVaultPolicy applies the Vault action "policy" (an organisation's allow_reveal) inside
// the caller's transaction.
func (s *Server) applyVaultPolicy(ctx context.Context, q *store.Q, id string, allow bool) (object, detail, note string, err error) {
	o, err := q.VaultOrg(ctx, id)
	if err != nil {
		return "", "", "", err
	}
	if err = q.SetOrgVault(ctx, o.ID, allow); err != nil {
		return "", "", "", err
	}
	return "org:" + o.ID, fmt.Sprintf("org=%s allow_reveal=%t", o.Slug, allow), fmt.Sprintf("Reveal policy for %s set to %t", o.Slug, allow), nil
}

// applyStandingCap applies the Vault action "standing-cap" inside the caller's transaction:
// the new limit, and the end of the rules made under the old one.
func (s *Server) applyStandingCap(ctx context.Context, q *store.Q, id string, limit int, now time.Time) (object, detail, note string, err error) {
	t, err := q.VaultSet(ctx, id)
	if err != nil {
		return "", "", "", err
	}
	if t.Kind == "ssh-key" || t.Kind == "signer" {
		// A key's limit, and its rules end with the old one (sshstanding.go).
		if err = q.SetKeyStandingCap(ctx, t.SetID, limit); err != nil {
			return "", "", "", err
		}
		if err = s.endSSHStanding(ctx, q, now, t.SetID); err != nil {
			return "", "", "", err
		}
		path := t.Path()
		return "set:" + t.SetID, fmt.Sprintf("%s standing_cap=%d was=%d", path, limit, t.StandingCap), fmt.Sprintf("Don't-ask-again limit of %s set to %d s", path, limit), nil
	}
	if err = q.SetStandingCap(ctx, t.SetID, limit); err != nil {
		return "", "", "", err
	}
	// The rules made under the old limit end with it.
	rules, err := q.ActiveEnvStanding(ctx, 0, t.SetID, now)
	if err != nil {
		return "", "", "", err
	}
	if err = q.RevokeSetStanding(ctx, t.SetID, now); err != nil {
		return "", "", "", err
	}
	ended := make([]string, len(rules))
	for i, st := range rules {
		ended[i] = st.ID
	}
	if err = s.revokeUnder(ctx, q, ended...); err != nil {
		return "", "", "", err
	}
	path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
	return "set:" + t.SetID, fmt.Sprintf("%s standing_cap=%d was=%d", path, limit, t.StandingCap), fmt.Sprintf("Don't-ask-again limit of %s set to %d s", path, limit), nil
}

// applySSHHandout applies the Vault action "ssh-key-handout" inside the caller's transaction.
func (s *Server) applySSHHandout(ctx context.Context, q *store.Q, id string, on bool) (object, detail, note string, err error) {
	t, err := q.VaultSet(ctx, id)
	if err != nil {
		return "", "", "", err
	}
	if err = q.SetSSHHandout(ctx, t.SetID, on); err != nil {
		return "", "", "", err
	}
	return "set:" + t.SetID, fmt.Sprintf("%s handout=%t was=%t fingerprint=%s", t.Path(), on, t.Handout, setFingerprint(t)), fmt.Sprintf("Hand-out of SSH key %s set to %t", t.Path(), on), nil
}

// namesAfter is the key list an edit leaves behind (names only).
func namesAfter(old []string, e envset.Edit) []string {
	m := map[string]bool{}
	if e.Op != "import" {
		for _, n := range old {
			m[n] = true
		}
	}
	for _, x := range e.Entries {
		m[x.Name] = e.Op != "unset"
	}
	for _, n := range e.Remove {
		m[n] = false
	}
	out := []string{}
	for n, ok := range m {
		if ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// validSecretMeta bounds a secret's public note and link: one line of plain
// text, and an http(s) URL with a host and nothing a page would reinterpret.
func validSecretMeta(note, link string) bool {
	if len(note) > 200 || !utf8.ValidString(note) || hasControl(note, false) || strings.TrimSpace(note) != note {
		return false
	}
	if link == "" {
		return true
	}
	u, err := url.Parse(link)
	return err == nil && len(link) <= 300 && utf8.ValidString(link) && !hasControl(link, false) && !strings.ContainsAny(link, " \\\"<>`") && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}
func signBindingEqual(a, b signer.Binding) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (s *Server) vaultChallenge(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in vaultChoice
	if err := decodeN(r, &in, 1<<20); err != nil { // vaultMaxPacket in base64, and JSON

		return nil, err
	}
	var meta string
	var facts map[string]any
	var needs []bucketNeed
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		if meta, facts, err = s.vaultReview(ctx, q, sess, pk, in, true); err != nil {
			return err
		}
		needs, err = s.vaultNeeds(ctx, q, in)
		return err
	})
	if err != nil {
		// A refused upload is not kept: its recipient key and packet go now.
		if p := s.seal.vault.get(s.now(), sess, in.Attempt, true); p != nil {
			clear(p.priv)
		}
		return nil, err
	}
	m := s.reviewFields("vault", in.Action, in.ID)
	m["metadata"] = meta
	text, _ := reviewJSON(m)
	ch, err := s.beginTap(ctx, sess, "vault", in.Action, text, needs, nil)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"canonical": ch.Canonical, "challenge_id": ch.ChallengeID, "public_key": ch.PublicKey, "facts": facts}
	if ch.Open != nil {
		out["open"] = ch.Open
	}
	return out, nil
}

// vaultNeeds: a reveal opens the set for an instant; approving signing keeps
// the signer open until the grant is used up, expires or is revoked.
func (s *Server) vaultNeeds(ctx context.Context, q *store.Q, c vaultChoice) ([]bucketNeed, error) {
	switch c.Action {
	case "reveal":
		row, err := s.setRow(ctx, q, "env-set", c.ID)
		if err != nil {
			return nil, err
		}
		return []bucketNeed{s.need(row)}, nil
	case "sign-approve":
		v, _, err := q.SignRequest(ctx, c.ID, false)
		if err != nil {
			return nil, err
		}
		row, err := s.setRow(ctx, q, "signer", v.Set)
		if err != nil {
			return nil, err
		}
		until := s.now().Add(signer.CollectSeconds * time.Second)
		if c.TTL > 0 {
			until = s.now().Add(secs(c.TTL))
		}
		rules, err := s.sshStandingNeeds(ctx, q, v, c)
		if err != nil {
			return nil, err
		}
		return []bucketNeed{s.need(row, append([]bucketHold{signHold(c.ID, until)}, rules...)...)}, nil
	case "github-approve":
		return s.ghNeeds(ctx, q, c)
	case "forgejo-approve", "forgejo-issue-approve":
		return s.fjNeeds(ctx, q, c)
	case "linear-approve":
		return s.linNeeds(ctx, q, c)
	}
	return nil, nil
}

// canWrite refuses a first write in an organisation without a scope key.
func (s *Server) canWrite(ctx context.Context, q *store.Q, kind, set, org string) error {
	if _, err := q.BucketByRef(ctx, kind, set); err == nil {
		return nil
	}
	if _, err := q.Scope(ctx, org); err != nil {
		return errScopeMissing()
	}
	return nil
}

func (s *Server) vaultFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := cleanOwnerNote(in.Note); err != nil { // before the tap is spent
		return nil, err
	}
	// The only way in: a single-use stored challenge and a fresh user-verified
	// assertion over it. Nothing here consults an approval window.
	c, pk, settle, err := s.takeReview(ctx, sess, "vault", in)
	if err != nil {
		return nil, err
	}
	defer func() { settle(err == nil) }()
	var m struct {
		Action       string
		ID           string
		Metadata     string
		Epoch        seal.ID
		Installation seal.ID
	}
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Action != c.ObjectID || m.Epoch != s.seal.opens.Epoch() || m.Installation != s.seal.installation {
		err = errBad("invalid vault decision")
		return nil, err
	}
	// Rebuild the choice from the signed metadata alone.
	var f struct {
		Attempt     string      `json:"attempt_id"`
		Names       []string    `json:"names"`
		Recipient   string      `json:"recipient"`
		AllowReveal *bool       `json:"allow_reveal"`
		Service     string      `json:"service_id"`
		Slug        string      `json:"set_slug"`
		Title       string      `json:"set_title"`
		Scheme      string      `json:"scheme"`
		Source      string      `json:"source"`
		TTL         int         `json:"ttl_seconds"`
		Max         int         `json:"max_signatures"`
		Changes     string      `json:"changes"`
		PublicKey   string      `json:"public_key"`
		Note        string      `json:"note"`
		URL         string      `json:"url"`
		EnvName     string      `json:"env_name"`
		StandingCap *int        `json:"standing_cap_seconds"`
		Comment     string      `json:"comment"`
		Handout     *bool       `json:"handout"`
		Revision    *int        `json:"revision"`
		Rename      [][2]string `json:"rename"`
		// describe, describe-accept: what is written, and the revision it replaces.
		New         *describe.Description `json:"new"`
		OldRevision *int                  `json:"old_revision"`
	}
	if json.Unmarshal([]byte(m.Metadata), &f) != nil {
		err = errBad("invalid vault decision")
		return nil, err
	}
	var gf vaultFinishFields
	if json.Unmarshal([]byte(m.Metadata), &gf) != nil {
		err = errBad("invalid vault decision")
		return nil, err
	}
	// The owner's reason for refusing what an agent asked for (signing, an SSH key, GitHub
	// access, a description), recorded before the refusal is applied.
	noteKind := map[string]string{"sign-deny": noteSign, "github-deny": noteGitHub, "describe-discard": noteDescribe, "forgejo-deny": noteForgejo, "forgejo-issue-deny": noteForgejoIssue, "linear-deny": noteLinear, "item-delete-deny": noteItemDelete}[m.Action]
	if err = s.recordOwnerNote(ctx, noteKind, m.ID, in.Note, noteKind != ""); err != nil {
		return nil, err
	}
	choice := vaultChoice{Action: m.Action, ID: m.ID, Attempt: f.Attempt}
	if strings.HasPrefix(m.Action, "github-") {
		choice = ghChoice(m.Action, m.ID, gf)
	}
	var ff fjFinishFields
	if strings.HasPrefix(m.Action, "forgejo-") {
		if json.Unmarshal([]byte(m.Metadata), &ff) != nil {
			err = errBad("invalid vault decision")
			return nil, err
		}
		choice = fjChoice(m.Action, m.ID, ff)
	}
	var lf linFinishFields
	if strings.HasPrefix(m.Action, "linear-") {
		if json.Unmarshal([]byte(m.Metadata), &lf) != nil {
			err = errBad("invalid vault decision")
			return nil, err
		}
		choice = linChoice(m.Action, m.ID, lf)
	}
	switch m.Action {
	case "policy":
		choice.AllowReveal = f.AllowReveal
	case "reveal":
		choice.Names, choice.Recipient = f.Names, f.Recipient
	case "rename":
		choice.Rename = f.Rename
	case "signer-create":
		choice.Service, choice.Slug, choice.Title, choice.Scheme, choice.Source = f.Service, f.Slug, f.Title, f.Scheme, f.Source
	case "secret-create":
		choice.Service, choice.Slug, choice.Title, choice.Note, choice.URL = f.Service, f.Slug, f.Title, f.Note, f.URL
	case "secret-convert":
		choice.Note, choice.URL = f.Note, f.URL
	case "standing-cap":
		choice.StandingCap = f.StandingCap
	case "sign-approve":
		choice.TTL, choice.Max, choice.StandingSeconds = f.TTL, f.Max, gf.StandingSeconds
	case "ssh-key-create":
		choice.Service, choice.Slug, choice.Title, choice.Scheme, choice.Source, choice.Comment, choice.Handout = f.Service, f.Slug, f.Title, f.Scheme, f.Source, f.Comment, f.Handout
	case "ssh-key-handout":
		choice.Handout = f.Handout
	case "delete":
		choice.Revision = f.Revision
	case "describe", "describe-accept":
		if f.New == nil || f.OldRevision == nil {
			err = errBad("invalid vault decision")
			return nil, err
		}
		choice.Text, choice.URL, choice.Facts, choice.DescriptionRevision = f.New.Text, f.New.URL, f.New.Facts, f.OldRevision
	}
	var out any = api.OK{OK: true}
	var evict []seal.ID // buckets of a deleted or purged item: closed after commit
	var note, auditObject, detail string
	auditAction := "vault_" + strings.ReplaceAll(m.Action, "-", "_")
	defer func() {
		if f.Attempt != "" { // spent whether or not the decision applied
			if p := s.seal.vault.get(s.now(), sess, f.Attempt, true); p != nil {
				clear(p.priv)
			}
		}
	}()
	err = s.store.Tx(ctx, func(q *store.Q) error {
		meta, _, err := s.vaultReview(ctx, q, sess, pk, choice, false)
		if err != nil {
			return err
		}
		if meta != m.Metadata {
			return errConflict("the proposal changed; review again")
		}
		now := s.now()
		switch m.Action {
		case "policy":
			if auditObject, detail, note, err = s.applyVaultPolicy(ctx, q, m.ID, *f.AllowReveal); err != nil {
				return err
			}
		case "rename":
			t, err := q.VaultSet(ctx, m.ID)
			if err != nil {
				return err
			}
			b := t.Binding()
			old, row, err := s.revisionRecords(ctx, q, b)
			if err != nil || row == nil {
				return errConflict("the set changed; review again")
			}
			recs := make([]envRecord, 0, len(old))
			for _, r := range old {
				for _, x := range f.Rename {
					if x[0] == r.N {
						r = r.relabel(x[1])
						break
					}
				}
				recs = append(recs, r)
			}
			slices.SortFunc(recs, func(a, b envRecord) int { return strings.Compare(a.N, b.N) })
			if err = s.writeRevision(ctx, q, b, *row, recs); err != nil {
				return err
			}
			path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
			var pairs []string
			for _, x := range f.Rename {
				pairs = append(pairs, x[0]+">"+x[1])
			}
			auditObject, detail, note = "set:"+t.SetID, fmt.Sprintf("%s revision=%d rename=%s", path, b.Revision+1, strings.Join(pairs, ",")), fmt.Sprintf("Renamed keys of %s (revision %d)", path, b.Revision+1)
		case "commit":
			t, err := q.VaultSet(ctx, m.ID)
			if err != nil {
				return err
			}
			p := s.seal.vault.get(now, sess, f.Attempt, false)
			if p == nil {
				return errConflict("upload attempt expired; start again")
			}
			edit, err := s.openEdit(p, t, f.Attempt)
			if err != nil {
				return err
			}
			defer func() {
				for i := range edit.Entries {
					edit.Entries[i].Value = ""
				}
			}()
			// Tapless: new values are sealed to the set's public key; the
			// entries this edit does not touch keep their ciphertext.
			b := t.Binding()
			row, err := s.ensureSetBucket(ctx, q, "env-set", t.SetID, t.OrgID)
			if err != nil {
				return err
			}
			old, _, err := s.revisionRecords(ctx, q, b)
			if err != nil {
				return err
			}
			sealed, err := s.sealEntries(s.sealBucket(row), t.SetID, edit.Entries)
			if err != nil {
				return err
			}
			if err = s.writeRevision(ctx, q, b, row, mergeRecords(old, edit.Op, sealed, edit.Remove)); err != nil {
				return err
			}
			next := b
			next.Revision++
			path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
			auditObject, detail, note = "set:"+t.SetID, fmt.Sprintf("%s revision=%d operation=%s changes=%s commitment=%s", path, next.Revision, edit.Op, f.Changes, p.commit), fmt.Sprintf("Saved %s revision %d", path, next.Revision)
		case "reveal":
			t, err := q.VaultSet(ctx, m.ID)
			if err != nil {
				return err
			}
			vals, err := s.values(ctx, q, t.Binding())
			if err != nil {
				return err
			}
			var picked struct {
				Entries []envset.Entry `json:"entries"`
			}
			for _, e := range vals {
				if slices.Contains(f.Names, e.Name) {
					picked.Entries = append(picked.Entries, e)
				}
			}
			if len(picked.Entries) != len(f.Names) {
				return errConflict("the set changed; reload")
			}
			plain, err := json.Marshal(picked)
			if err != nil {
				return err
			}
			defer clear(plain)
			pub, _ := strictB64(f.Recipient, 65)
			epoch := s.seal.opens.Epoch()
			enc, ct, err := seal.SealTo(pub, s.vaultInfo("reveal"), seal.Tuple("hpke-vault-aad", canon.Challenge(c.Canonical), epoch[:], []byte(t.SetID)), plain)
			if err != nil {
				return errBad("invalid reveal recipient")
			}
			out = map[string]any{"enc": encodeID(enc), "ciphertext": encodeID(ct)}
			path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
			auditObject, detail, note = "set:"+t.SetID, fmt.Sprintf("%s revision=%d names=%s", path, t.Revision, strings.Join(f.Names, ",")), fmt.Sprintf("Revealed %d value(s) of %s to the approval page", len(f.Names), path)
		case "signer-create":
			sc, _ := signer.Lookup(f.Scheme)
			p := s.seal.vault.get(now, sess, f.Attempt, false)
			if p == nil {
				return errConflict("key expired; start again")
			}
			var priv, pub []byte
			origin := "generated"
			if f.Source == "import" {
				origin = "imported"
				if priv, pub, err = s.openSignerKey(p, f.Attempt, m.ID); err != nil {
					return err
				}
			} else {
				priv, pub = p.priv, p.pub // p is this request's own snapshot
			}
			defer clear(priv)
			// Whatever happened to the pending entry meanwhile, never seal a key
			// that is not the private half of the public key the owner signed for.
			if derived, err := sc.Public(priv); err != nil || !bytes.Equal(derived, pub) || encodeID(pub) != f.PublicKey {
				return errConflict("key expired; start again")
			}
			t, err := q.VaultService(ctx, f.Service)
			if err != nil {
				return err
			}
			t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Scheme, t.PublicKey, t.Origin = m.ID, f.Slug, f.Title, "signer", sc.ID, pub, origin
			// The signer's bucket is created with it; the key is sealed to its public half.
			row, err := s.ensureSetBucket(ctx, q, "signer", t.SetID, t.OrgID)
			if err != nil {
				return err
			}
			plain, err := json.Marshal(signerSecret{Scheme: sc.ID, Private: priv})
			if err != nil {
				return err
			}
			rec, err := s.sealBucket(row).Seal(seal.RoleSignerKey, signerFields(t), plain)
			clear(plain)
			if err != nil {
				return err
			}
			blob := seal.RandomID()
			if err = q.CreateSigner(ctx, t, store.CipherRecord{Blob: blob[:], Payload: rec, Wrap: row.ID}, now); err != nil {
				return errConflict("a set with that name or ID exists; reload")
			}
			path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
			pemText, _ := sc.PublicPEM(pub)
			out = map[string]any{"set_id": t.SetID, "path": path, "scheme": sc.ID, "public_key": encodeID(pub), "public_hex": hex.EncodeToString(pub), "public_pem": pemText, "fingerprint": signer.Fingerprint(pub)}
			auditObject, detail, note = "set:"+t.SetID, fmt.Sprintf("%s scheme=%s origin=%s fingerprint=%s", path, sc.ID, origin, signer.Fingerprint(pub)), fmt.Sprintf("Created signer %s (%s)", path, sc.ID)
		case "secret-create":
			p := s.seal.vault.get(now, sess, f.Attempt, false)
			if p == nil {
				return errConflict("upload attempt expired; start again")
			}
			t, err := q.VaultService(ctx, f.Service)
			if err != nil {
				return err
			}
			t.SetID, t.SetSlug, t.SetTitle, t.Kind, t.Note, t.URL, t.Names = m.ID, f.Slug, f.Title, "secret", f.Note, f.URL, []string{}
			edit, err := s.openEdit(p, t, f.Attempt)
			if err != nil {
				return err
			}
			defer func() {
				for i := range edit.Entries {
					edit.Entries[i].Value = ""
				}
			}()
			if len(edit.Entries) != 1 || edit.Entries[0].Name != f.EnvName {
				return errConflict("the proposal changed; review again")
			}
			if err = q.CreateSecret(ctx, t, now); err != nil {
				return errConflict("a set with that name or ID exists; reload")
			}
			// Same storage as an env set: the set's own bucket, the value sealed
			// to its public key (nothing is opened to create a secret).
			row, err := s.ensureSetBucket(ctx, q, "env-set", t.SetID, t.OrgID)
			if err != nil {
				return err
			}
			sealed, err := s.sealEntries(s.sealBucket(row), t.SetID, edit.Entries)
			if err != nil {
				return err
			}
			if err = s.writeRevision(ctx, q, t.Binding(), row, sealed); err != nil {
				return err
			}
			// A secret's note and link are its description (revision 1).
			if f.Note != "" || f.URL != "" {
				if _, err = q.WriteDescription(ctx, t.SetID, 1, describe.Description{Text: f.Note, URL: f.URL}, store.DescriptionAuthor{}, now); err != nil {
					return err
				}
			}
			path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
			out = map[string]any{"set_id": t.SetID, "path": path, "env_name": f.EnvName}
			auditObject, detail, note = "set:"+t.SetID, fmt.Sprintf("%s revision=1 env=%s commitment=%s", path, f.EnvName, p.commit), fmt.Sprintf("Created secret %s", path)
		case "standing-cap":
			if auditObject, detail, note, err = s.applyStandingCap(ctx, q, m.ID, *f.StandingCap, now); err != nil {
				return err
			}
		case "secret-convert":
			t, err := q.VaultSet(ctx, m.ID)
			if err != nil {
				return err
			}
			if err = q.MarkSecret(ctx, t.SetID, f.Note, f.URL, now); err != nil {
				return errConflict("the set changed; reload")
			}
			if err = s.convertDescription(ctx, q, t.SetID, f.Note, f.URL, now); err != nil {
				return err
			}
			path := t.OrgSlug + "/" + t.ServiceSlug + "/" + t.SetSlug
			auditObject, detail, note = "set:"+t.SetID, fmt.Sprintf("%s revision=%d env=%s", path, t.Revision, f.EnvName), fmt.Sprintf("%s is now a secret", path)
		case "ssh-key-create":
			if out, auditObject, detail, note, err = s.applySSHKeyCreate(ctx, q, sess, m.ID, f.Service, f.Slug, f.Title, f.Scheme, f.Source, f.Attempt, f.PublicKey, f.Comment, f.Handout != nil && *f.Handout, now); err != nil {
				return err
			}
		case "ssh-key-handout":
			if auditObject, detail, note, err = s.applySSHHandout(ctx, q, m.ID, *f.Handout); err != nil {
				return err
			}
		case "delete":
			if out, auditObject, detail, note, evict, err = s.applyDelete(ctx, q, pk, m.ID, now); err != nil {
				return err
			}
		case "item-delete-approve", "item-delete-deny":
			if out, auditObject, detail, note, evict, err = s.applyItemDelete(ctx, q, pk, m.Action, m.ID, now); err != nil {
				return err
			}
		case "github-create", "github-replace", "github-bounds", "github-approve", "github-deny", "github-revoke", "github-standing-revoke":
			if out, auditObject, detail, note, err = s.applyGitHub(ctx, q, sess, m.Action, m.ID, gf, now); err != nil {
				return err
			}
		case "forgejo-create", "forgejo-token", "forgejo-bounds", "forgejo-approve", "forgejo-deny", "forgejo-revoke", "forgejo-standing-revoke", "forgejo-issue-approve", "forgejo-issue-deny":
			if out, auditObject, detail, note, err = s.applyForgejo(ctx, q, sess, m.Action, m.ID, ff, now); err != nil {
				return err
			}
		case "linear-create", "linear-key", "linear-bounds", "linear-approve", "linear-deny", "linear-revoke", "linear-standing-revoke":
			if out, auditObject, detail, note, err = s.applyLinear(ctx, q, sess, m.Action, m.ID, lf, now); err != nil {
				return err
			}
		case "restore":
			d, err := q.DeletedSet(ctx, m.ID)
			if err != nil {
				return err
			}
			if err = q.RestoreSet(ctx, d.SetID); err != nil {
				if !errors.Is(err, store.ErrConflict) {
					return err
				}
				return errConflict("an item named " + d.Path() + " exists now: delete or rename that one first, then restore")
			}
			out = map[string]any{"ok": true, "path": d.Path()}
			auditObject, detail, note = "set:"+d.SetID, fmt.Sprintf("%s kind=%s revision=%d deleted_at=%d digest=%s", d.Path(), d.Kind, d.Revision, d.DeletedAt, d.Digest), fmt.Sprintf("Restored %s from the bin", d.Path())
		case "purge":
			p, err := q.PurgeSet(ctx, m.ID)
			if err != nil {
				return err
			}
			evict = sealIDs(p.Buckets)
			auditObject, detail, note = "set:"+m.ID, purgeDetail(p), fmt.Sprintf("Purged %s for good", p.Path)
		case "describe", "describe-accept", "describe-discard":
			r, err := s.reviewDescribe(ctx, q, func(string) error { return nil }, choice)
			if err != nil {
				return err
			}
			if out, auditAction, auditObject, detail, note, err = s.applyDescribe(ctx, q, pk, m.Action, m.ID, r, now); err != nil {
				return err
			}
		case "sign-approve":
			v, host, err := q.SignRequest(ctx, m.ID, false)
			if err != nil {
				return err
			}
			until := now.Add(signer.CollectSeconds * time.Second)
			if f.TTL > 0 {
				until = now.Add(secs(f.TTL))
			}
			if err = q.DecideSign(ctx, m.ID, "approved", ids.New(), f.TTL, f.Max, until.UnixMilli()); err != nil {
				return err
			}
			if err = s.makeSSHStanding(ctx, q, host, v, f.TTL, f.Max, gf.StandingSeconds, gf.StandingPerHour, now); err != nil {
				return err
			}
			auditObject, detail, note = "request:"+m.ID, fmt.Sprintf("%s host=%s ttl=%d max=%d items=%s", v.Path, v.Host, f.TTL, f.Max, itemDigests(v.Items)), fmt.Sprintf("Approved signing with %s for %s", v.Path, v.Host)
			switch v.Use {
			case signer.UseSSHAgent:
				detail, note = fmt.Sprintf("%s host=%s use=%s ttl=%d max=%d", v.Path, v.Host, v.Use, f.TTL, f.Max), fmt.Sprintf("Approved SSH logins with %s for %s", v.Path, v.Host)
			case signer.UseSSHHandout:
				detail, note = fmt.Sprintf("%s host=%s use=%s", v.Path, v.Host, v.Use), fmt.Sprintf("Approved handing out the private SSH key %s to %s", v.Path, v.Host)
			}
		case "ssh-standing-revoke":
			st, err := q.SSHStandingRule(ctx, m.ID, now)
			if err != nil {
				return errConflict("no live don't-ask-again rule")
			}
			if err = s.endSSHStanding(ctx, q, now, "", st.ID); err != nil {
				return err
			}
			auditObject, detail, note = "standing:"+st.ID, fmt.Sprintf("%s host=%s address=%s kind=%s", st.Path, st.Host, st.Peer, st.Kind), fmt.Sprintf("Stopped don't ask again for key %s on %s", st.Path, st.Host)
		case "sign-deny", "sign-revoke":
			v, _, err := q.SignRequest(ctx, m.ID, false)
			if err != nil {
				return err
			}
			status := "denied"
			if m.Action == "sign-revoke" {
				status = "revoked"
			}
			if err = q.DecideSign(ctx, m.ID, status, "", 0, 0, 0); err != nil {
				return err
			}
			s.seal.pool.release("sign:" + m.ID)
			auditObject, detail, note = "request:"+m.ID, v.Path+" host="+v.Host, fmt.Sprintf("Signing with %s for %s: %s", v.Path, v.Host, status)
			if v.Use != "" {
				detail, note = v.Path+" host="+v.Host+" use="+v.Use, fmt.Sprintf("SSH key %s for %s: %s", v.Path, v.Host, status)
			}
			if m.Action == "sign-revoke" {
				// Revoking a grant also ends the "don't ask again" rule its approval made and
				// the rule that approved it, as revoking an env release does: otherwise the
				// host's next request would be approved again at once.
				ended, err := s.endSSHStandingOf(ctx, q, now, v)
				if err != nil {
					return err
				}
				if len(ended) > 0 {
					detail, note = detail+" rules_ended="+strings.Join(ended, ","), note+", and its don't-ask-again rule ended"
				}
			}
		}
		return q.Audit(ctx, now, "owner", auditAction, auditObject, fmt.Sprintf("passkey=%d nonce=%s %s", pk, canonNonce(c.Canonical), detail))
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			err = errConflict("the set changed; reload and review again")
		}
		return nil, err
	}
	if len(evict) > 0 {
		// A deleted item's bucket closes at once; a purged one has no bucket any more.
		s.seal.pool.evict(evict...)
		if m.Action == "purge" {
			if err := s.store.CheckpointWAL(ctx); err != nil {
				s.log.Warn("vault: could not truncate the WAL after a purge", "error", err)
			}
		}
	}
	// An approved issue is filed now, its bucket held open for it; the owner's page shows
	// the outcome (filed with its number, or why not).
	if m.Action == "forgejo-issue-approve" {
		res := s.fileFJIssue(ctx, m.ID)
		out = res
		if res.Status == "filed" {
			note = fmt.Sprintf("Filed %s#%d", res.Repository, res.Number)
		} else {
			note = "Filing the Forgejo issue failed: " + res.Error
		}
	}
	// A new revision or a changed limit ends "don't ask again" rules: their holds go now.
	s.reconcileHolds(ctx)
	s.bcast.notify()
	s.notify.Send("aqmas: vault", note+" [ref "+ref(m.ID)+"]", s.cfg.PublicBaseURL+"/")
	return out, nil
}

func itemDigests(items []signer.Item) string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.SHA256
	}
	return strings.Join(out, ",")
}
func canonNonce(canonical string) string {
	var m struct{ Nonce string }
	_ = json.Unmarshal([]byte(canonical), &m)
	return m.Nonce
}

type signerSecret struct {
	Scheme  string `json:"scheme"`
	Private []byte `json:"private"`
}

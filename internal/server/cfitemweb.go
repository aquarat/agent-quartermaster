package server

// Cloudflare items outside the personal organisation on the approval page (decision
// 261205-093808-01 items 1-5, 13-15; docs/API.md 5.9). Every change is one tap over a v3 text
// of object "cloudflare-item" with the preview, byte-for-byte check and compare-and-swap of
// the personal item's (cfweb.go); a configuration change appends a row signed by the SSH CA
// to the item's chain (and, for the account's guard rails, to every item on the account) and
// moves the anchor.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// What an item change ends, in the signed text's words.
const (
	cfItemEndsNew     = "nothing: the item is new"
	cfItemEndsItem    = "every grant, every \"approve similar\" rule, every pending request and every open approval window of this item end"
	cfItemEndsAccount = "every grant, every \"approve similar\" rule, every pending request and every open approval window of every item listed in shared end, and this item's"
	cfItemEndsConfirm = "every grant, every \"approve similar\" rule, every pending request and every open approval window of every item listed end"
	cfItemObject      = "cloudflare-item"
	cfItemConfirmID   = "held-items"
)

func (s *Server) cloudflareItemRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "GET /api/ui/cloudflare/items", s.cfItemsView)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/items/token/check", s.cfItemTokenCheck)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/items/discover", s.cfItemDiscover)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/items/preview", s.cfItemPreview)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/items/challenge", s.cfItemChallenge)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/items/finish", s.cfItemFinish)
}

// ---- the view ----

func (s *Server) cfItemsView(ctx context.Context, r *http.Request, sess string) (any, error) {
	out := &api.CFItemsView{Items: []api.CFItemView{}, Organisations: []api.CFItemOrg{}, Scopes: []api.CFScopeInfo{}}
	q := s.store.Q()
	if _, err := s.vaultOwner(ctx, q, sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	if !q.Scoped() || s.seal == nil || !s.sealServing() {
		out.Reason = "Cloudflare items need a sealed broker (their tokens are kept in sealed buckets)"
		return out, nil
	}
	out.Available = true
	if cat, err := cfscope.NewCatalogue(&config.Cloudflare{}); err == nil {
		out.Scopes = cat.API().Scopes
		if c := cat.API().Call; c != nil {
			out.Scopes = append(out.Scopes, *c) // cf.call's limits are edited beside the scopes'
		}
	}
	out.Lists = s.cfDenyLists()
	pAcct, _ := s.personalRails()
	if pAcct != "" {
		out.PersonalAccount, out.PersonalPath = pAcct, s.cfItemPath(ctx, q, s.cfSetID())
	}
	orgs, err := q.VaultOrgs(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range orgs {
		x := api.CFItemOrg{ID: o.ID, Slug: o.Slug, Title: o.Title, Scope: "ready", Services: []api.CFItemService{}}
		if _, err := q.Scope(ctx, o.ID); errors.Is(err, store.ErrNotFound) {
			x.Scope = "missing"
		} else if err != nil {
			return nil, err
		} else if ok, err := q.ScopeTested(ctx, o.ID); err != nil {
			return nil, err
		} else if !ok {
			x.Scope = "untested"
		}
		svcs, err := q.AppServices(ctx, o.ID)
		if err != nil {
			return nil, err
		}
		for _, v := range svcs {
			x.Services = append(x.Services, api.CFItemService{ID: v.ID, Slug: v.Slug, Title: v.Title})
		}
		out.Organisations = append(out.Organisations, x)
	}
	for _, x := range s.cfItemList() {
		v, err := s.cfItemViewOf(ctx, q, x)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, *v)
	}
	return out, nil
}

// cfItemList is the live items, by path.
func (s *Server) cfItemList() []*cfItem {
	var out []*cfItem
	for _, x := range s.cfItems().bySet {
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b *cfItem) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func (s *Server) cfItemViewOf(ctx context.Context, q *store.Q, x *cfItem) (*api.CFItemView, error) {
	v := &api.CFItemView{SetID: x.SetID, Path: x.Path, OrgID: x.OrgID, Organisation: x.OrgSlug, ServiceID: x.ServiceID, Service: x.ServiceSlug, Name: x.SetSlug, Title: x.Title,
		AccountID: x.AccountID, AccountName: x.AccountName, ChainN: x.N, ChainSHA: x.SHA, Config: x.Web, TokenRevision: x.Revision, Held: x.Held, HeldKind: x.HeldKind,
		SharedWith: s.cfSharedWith(x.AccountID, x.SetID), Auto: []string{}, Warnings: []string{}}
	v.Token = &api.CFStoredToken{CFTokenFacts: api.CFTokenFacts{Kind: x.Kind, TokenID: x.TokenID, Digest: x.Digest, Status: x.Status, NotBefore: x.NotBefore, ExpiresOn: x.ExpiresOn},
		Revision: x.Revision, AccountID: x.AccountID, CheckedAt: x.CheckedAt.UnixMilli(), Known: true}
	if row, err := q.BucketByRef(ctx, seal.RoleCFProxy, x.SetID); err == nil {
		v.BucketOpen = s.seal.pool.isOpen(bucketSealID(row))
	}
	if pAcct, _ := s.personalRails(); pAcct != "" && pAcct == x.AccountID {
		v.RailsFrom = s.cfItemPath(ctx, q, s.cfSetID())
	}
	if x.Conf != nil {
		v.Warnings = append(v.Warnings, x.Conf.Warnings()...)
	}
	var orgRev int
	if err := q.Raw().QueryRowContext(ctx, `SELECT revision FROM organisations WHERE id=?`, x.OrgID).Scan(&orgRev); err == nil {
		for _, sc := range []string{api.CFScopeRead, api.CFScopeCachePurge} {
			if r, err := q.ScopeRule(ctx, x.SetID, sc, orgRev); err == nil && r.Auto {
				v.Auto = append(v.Auto, sc)
			}
		}
	}
	v.Counts = s.cfItemCounts(ctx, q, []string{x.SetID})
	return v, nil
}

// cfSharedWith lists the other items on acct (the personal item included), by path.
func (s *Server) cfSharedWith(acct, except string) []string {
	out := []string{}
	if acct == "" {
		return out
	}
	for _, y := range s.cfItemsOnAccount(acct, except) {
		out = append(out, y.Path)
	}
	if pAcct, _ := s.personalRails(); pAcct == acct {
		out = append(out, cfProxyPath)
	}
	slices.Sort(out)
	return out
}

func (s *Server) cfItemCounts(ctx context.Context, q *store.Q, sets []string) api.CFEndCounts {
	var c api.CFEndCounts
	for _, set := range sets {
		g, st, rq, err := q.CFSetCounts(ctx, set, s.now())
		if err == nil {
			c.Grants, c.Standing, c.Requests = c.Grants+g, c.Standing+st, c.Requests+rq
		}
		c.Windows += len(s.cfWindows(set))
	}
	return c
}

// ---- the token check and discovery ----

// cfItemPacket opens a pasted token sealed to a vault attempt for the item set.
func (s *Server) cfItemPacket(p *vaultPending, attempt, set string) (string, error) {
	aad, err := s.vaultUploadAAD(attempt, set)
	if err != nil {
		return "", err
	}
	b, err := p.recipient.Open(s.vaultInfo("cf-proxy"), aad, p.enc, p.ct)
	if err != nil {
		return "", errBad("the sealed token could not be opened; start again")
	}
	defer clear(b)
	var in struct {
		Token *string `json:"token"`
	}
	if json.Unmarshal(b, &in) != nil || in.Token == nil {
		return "", errBad("invalid token packet")
	}
	tok := strings.TrimSpace(*in.Token)
	if tok == "" || len(tok) > 512 || strings.ContainsFunc(tok, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errBad("the token is one line of printable ASCII")
	}
	return tok, nil
}

// cfItemSetOK accepts the set ID of an item, or of a new one (not a catalogue ID yet).
func (s *Server) cfItemSetOK(ctx context.Context, q *store.Q, set string) error {
	if !catalogueID.MatchString(set) || s.cfIsPersonalSet(set) {
		return errBad("invalid set id")
	}
	if s.cfItems().bySet[set] != nil {
		return nil
	}
	if taken, err := q.CatalogueIDTaken(ctx, set); err != nil {
		return err
	} else if taken {
		return errBad("that set id is taken")
	}
	return nil
}

// cfListAll pages through a whole list (at most maxPages pages of perPage); ok=false when
// Cloudflare did not answer every page or there are more.
func (s *Server) cfListAll(ctx context.Context, base, tok, path string, perPage, maxPages int) ([]map[string]any, bool) {
	var out []map[string]any
	for page := 1; page <= maxPages; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		st, env := s.cfGet(ctx, base, tok, fmt.Sprintf("%s%spage=%d&per_page=%d", path, sep, page, perPage))
		if st != http.StatusOK || env == nil || !env.Success {
			return nil, false
		}
		var items []map[string]any
		if json.Unmarshal(env.Result, &items) != nil {
			return nil, false
		}
		out = append(out, items...)
		if env.ResultInfo.TotalPages <= page && len(items) < perPage || env.ResultInfo.TotalPages > 0 && env.ResultInfo.TotalPages <= page {
			return out, true
		}
	}
	return nil, false // more than aqmas reads: it cannot tell
}

// cfOneAccount checks the rule of item 1: the token reaches exactly one account. GET
// /accounts must list exactly one account (every entry counts, also one whose name or ID aqmas
// cannot use), the one accts names; for a user token an unfiltered GET /zones must list only
// zones of it, every page of it. why says what is wrong ("" when fine); unsure: Cloudflare did
// not answer in full, so aqmas cannot tell (refused at setup, retried by the daily check).
func (s *Server) cfOneAccount(ctx context.Context, base, tok string, facts api.CFTokenFacts, accts []api.CFNamed) (why string, unsure bool) {
	raw, ok := s.cfListAll(ctx, base, tok, "/accounts", 50, 20)
	if !ok {
		return "Cloudflare did not list the token's accounts in full, so aqmas cannot tell which accounts it reaches; try again, or make an account-owned token", true
	}
	if len(raw) != 1 || len(accts) != 1 || cfStr(raw[0], "id") != accts[0].ID {
		return fmt.Sprintf("the token reaches %d Cloudflare accounts: an item is one account. Make an account-owned token (Manage Account → API Tokens), or a user token limited to the one account", len(raw)), false
	}
	if facts.Kind != "user" {
		return "", false
	}
	zones, ok := s.cfListAll(ctx, base, tok, "/zones", 50, 100)
	if !ok {
		return "Cloudflare did not list the token's zones in full, so aqmas cannot tell which accounts it reaches; give the token Zone: Zone Read, or make an account-owned token", true
	}
	for _, z := range zones {
		a, _ := z["account"].(map[string]any)
		if id, _ := a["id"].(string); id != accts[0].ID {
			return "the token reaches zones of another Cloudflare account: limit its zone resources to the one account (\"All zones from an account\"), or make an account-owned token", false
		}
	}
	return "", false
}

// cfItemTokenCheck is POST /api/ui/cloudflare/items/token/check {set_id, attempt_id, enc,
// ciphertext}: as the personal item's check, plus the one-account rule.
func (s *Server) cfItemTokenCheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set        string `json:"set_id"`
		Attempt    string `json:"attempt_id"`
		Enc        string `json:"enc"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	q := s.store.Q()
	if _, err := s.vaultOwner(ctx, q, sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	if !q.Scoped() {
		return nil, errNotFound()
	}
	if err := s.cfItemSetOK(ctx, q, in.Set); err != nil {
		return nil, err
	}
	p, err := s.submit(sess, vaultChoice{Attempt: in.Attempt, Enc: in.Enc, Ciphertext: in.Ciphertext}, "cf-proxy", in.Set)
	if err != nil {
		return nil, err
	}
	tok, err := s.cfItemPacket(p, in.Attempt, in.Set)
	if err != nil {
		return nil, err
	}
	base := s.cfWebBase()
	ctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
	defer cancel()
	facts, accts, err := s.cfVerify(ctx, base, tok)
	if err != nil {
		return nil, err
	}
	if len(accts) == 0 {
		return nil, errBad("the token reaches no account (it needs Account: Account Settings Read)")
	}
	if why, _ := s.cfOneAccount(ctx, base, tok, facts, accts); why != "" {
		return nil, errBad(why)
	}
	out := &api.CFTokenCheck{CFTokenFacts: facts, Accounts: accts, Dangerous: s.cfDangerousFor(ctx, base, tok), Warnings: []string{}}
	for _, k := range out.Dangerous {
		out.Warnings = append(out.Warnings, cfDangerous[k])
	}
	if out.ExpiresOn != "" && cfTimeBefore(out.ExpiresOn, s.now().Add(10*24*time.Hour)) {
		out.Warnings = append(out.Warnings, "the token expires on "+out.ExpiresOn)
	}
	if !s.seal.vault.setCF(s.now(), sess, in.Attempt, out) {
		return nil, errConflict("upload attempt expired; start again")
	}
	return out, nil
}

// cfItemPending is a checked attempt for set.
func (s *Server) cfItemPending(sess, attempt, set string) (*vaultPending, error) {
	p := s.seal.vault.get(s.now(), sess, attempt, false)
	if p == nil || p.purpose != "cf-proxy" || p.target != set || p.cf == nil {
		return nil, errConflict("the token check expired; paste the token again")
	}
	return p, nil
}

func (s *Server) cfItemDiscover(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set     string `json:"set_id"`
		Attempt string `json:"attempt_id"`
		Account string `json:"account_id"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := s.vaultOwner(ctx, s.store.Q(), sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	p, err := s.cfItemPending(sess, in.Attempt, in.Set)
	if err != nil {
		return nil, err
	}
	tok, err := s.cfItemPacket(p, in.Attempt, in.Set)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(p.cf.Accounts, func(a api.CFNamed) bool { return a.ID == in.Account }) {
		return nil, errBad("the token does not reach that account")
	}
	ctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
	defer cancel()
	d := s.cfDiscover(ctx, s.cfWebBase(), tok, in.Account)
	cfCompare(d, nil) // a setup: everything listed is new
	return d, nil
}

// ---- changes ----

// cfItemPlan is one item change derived from current state.
type cfItemPlan struct {
	in        api.CFItemChange
	p         api.CFItemPreview
	item      *cfItem // nil for setup
	newConf   *config.Cloudflare
	token     *api.CFTokenFacts
	account   api.CFNamed
	recipient string
	oldToken  map[string]string
	orgSlug   string
	svcSlug   string
	// rows to append (configure, setup, remove, confirm), by set.
	rows []cfItemRow
	// ends: the sets whose grants end.
	ends []string
}

// cfItemRow is one chain row a change appends.
type cfItemRow struct {
	set, org, service, account string
	n                          int
	prev, config               string
}

func (r cfItemRow) sha() string { return cfSHA(r.config) }

// cfItemText is what a change's text is built from (cfItemTextFields; web/src/cfitems.ts
// expectedItemText mirrors it, with the vectors in web/test/fixtures/cf-item-vectors.json).
type cfItemText struct {
	P            api.CFItemPreview
	AttemptID    string
	Recipient    string
	Token        *api.CFTokenFacts
	Account      api.CFNamed
	Acknowledged []string
	OldToken     map[string]string
	AccountID    string
}

// cfItemTextFields are the signed fields of an item change besides the v3 ones.
func cfItemTextFields(t cfItemText) (string, map[string]any) {
	p := t.P
	m := map[string]any{}
	if p.Action == "confirm" {
		m["items"], m["ends"] = cfJSON(p.Items), p.Ends
		return cfItemConfirmID, m
	}
	m["set_id"], m["path"], m["org_id"], m["service_id"] = p.SetID, p.Path, p.OrgID, p.ServiceID
	cfgJSON := func(c *api.CFWebConfig) string {
		if c == nil {
			return ""
		}
		return cfJSON(*c)
	}
	pasted := func() {
		ack := slices.Clone(t.Acknowledged)
		if ack == nil {
			ack = []string{}
		}
		slices.Sort(ack)
		m["attempt_id"], m["recipient"], m["token"], m["account"], m["acknowledged"] = t.AttemptID, t.Recipient, cfJSON(*t.Token), cfJSON(t.Account), ack
	}
	switch p.Action {
	case "setup":
		pasted()
		m["title"], m["new_service"], m["service_title"], m["token_revision"] = p.Title, p.NewService, p.ServiceTitle, p.TokenRevision
		m["new"], m["config_sha256"], m["shared_with"], m["auto"], m["hosts"], m["ends"] = cfgJSON(p.New), p.ConfigSHA, p.SharedWith, p.Auto, p.Hosts, p.Ends
	case "configure":
		m["chain_n"], m["chain_sha256"], m["old"], m["new"], m["config_sha256"] = p.ChainN, p.ChainSHA, cfgJSON(p.Old), cfgJSON(p.New), p.ConfigSHA
		m["shared"], m["shared_with"], m["ends"] = cfJSON(p.Shared), p.SharedWith, p.Ends
	case "token-replace":
		pasted()
		m["old_token"], m["token_revision"], m["ends"] = cfJSON(t.OldToken), p.TokenRevision, p.Ends
	case "remove":
		m["chain_n"], m["chain_sha256"], m["old"], m["old_token"], m["ends"] = p.ChainN, p.ChainSHA, cfgJSON(p.Old), cfJSON(t.OldToken), p.Ends
	case "lookup":
		m["account_id"], m["token_revision"] = t.AccountID, p.TokenRevision
	}
	return p.SetID, m
}

func (pl *cfItemPlan) text() cfItemText {
	return cfItemText{P: pl.p, AttemptID: pl.in.AttemptID, Recipient: pl.recipient, Token: pl.token, Account: pl.account, Acknowledged: pl.in.Acknowledged, OldToken: pl.oldToken, AccountID: pl.in.AccountID}
}

func (s *Server) cfItemCanonical(pl *cfItemPlan, issued, nonce string) (string, error) {
	id, fields := cfItemTextFields(pl.text())
	m := s.reviewFields(cfItemObject, pl.in.Action, id)
	if issued != "" {
		m["issued_at"], m["nonce"] = issued, nonce
	}
	for k, v := range fields {
		m[k] = v
	}
	return reviewJSON(m)
}

var cfScopeAutoOK = []string{api.CFScopeRead, api.CFScopeCachePurge}

// cfItemDerive checks a change against the state now and works out what it does.
func (s *Server) cfItemDerive(ctx context.Context, sess string, in api.CFItemChange) (*cfItemPlan, error) {
	q := s.store.Q()
	if _, err := s.vaultOwner(ctx, q, sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	if !q.Scoped() || s.seal == nil {
		return nil, errNotFound()
	}
	pl := &cfItemPlan{in: in, p: api.CFItemPreview{Action: in.Action, Shared: []api.CFItemRef{}, SharedWith: []string{}, Auto: []string{}, Hosts: []string{}, Items: []api.CFItemRef{}, Warnings: []string{}}}
	if in.Action != "setup" && in.Action != "confirm" {
		x := s.cfItems().bySet[in.SetID]
		if x == nil {
			return nil, errNotFound()
		}
		pl.item = x
		pl.p.SetID, pl.p.Path, pl.p.OrgID, pl.p.ServiceID, pl.p.Title = x.SetID, x.Path, x.OrgID, x.ServiceID, x.Title
		pl.p.ChainN, pl.p.ChainSHA, pl.p.Old = x.N, x.SHA, x.Web
		pl.oldToken = map[string]string{"token_id": x.TokenID, "digest": x.Digest}
		if in.Action == "configure" || in.Action == "remove" {
			if in.ChainSHA != x.SHA {
				return nil, errConflict("the item's configuration changed since this page loaded it: reload and try again")
			}
		}
		if in.Action == "token-replace" || in.Action == "lookup" {
			if in.TokenRevision != x.Revision {
				return nil, errConflict("the item's token changed since this page loaded it: reload and try again")
			}
		}
	}
	pasted := func(set string) error {
		p, err := s.cfItemPending(sess, in.AttemptID, set)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(p.cf.Accounts, func(a api.CFNamed) bool { return a.ID == in.AccountID })
		if i < 0 || len(p.cf.Accounts) != 1 {
			return errBad("the token does not reach that account (alone)")
		}
		ack := slices.Clone(in.Acknowledged)
		slices.Sort(ack)
		want := slices.Clone(p.cf.Dangerous)
		slices.Sort(want)
		if ack == nil {
			ack = []string{}
		}
		if want == nil {
			want = []string{}
		}
		if !slices.Equal(ack, want) {
			return errBad("acknowledge exactly what the check found the token can do and should not")
		}
		pl.in.Acknowledged = want
		facts := p.cf.CFTokenFacts
		pl.token, pl.account, pl.recipient = &facts, p.cf.Accounts[i], encodeID(p.recipient.Public())
		if pl.item != nil && pl.item.Digest == facts.Digest {
			return errBad("that is the token the item already holds: make a new one")
		}
		return nil
	}
	webConf := func(acct string) (*api.CFWebConfig, *config.Cloudflare, error) {
		if in.Config == nil {
			return nil, nil, errBad("the configuration is missing")
		}
		n := normalCFWeb(*in.Config)
		if !cfWebEqual(n, *in.Config) {
			return nil, nil, errBad("send the configuration in the form the preview returned")
		}
		if n.AccountID != acct {
			return nil, nil, errBad("the configuration's account is not the item's")
		}
		c, err := s.cfConfFromWeb(n)
		if err != nil {
			return nil, nil, err
		}
		return &n, c, nil
	}
	switch in.Action {
	case "setup":
		if err := s.cfItemSetupDerive(ctx, q, pl, pasted, webConf); err != nil {
			return nil, err
		}
	case "configure":
		x := pl.item
		if x.Web == nil || x.HeldKind == cfHeldChain {
			return nil, errConflict("the item's configuration cannot be verified: remove it and make it again")
		}
		if x.Held != "" && x.HeldKind != cfHeldRails {
			return nil, errConflict("the item is held: " + cfHeldAction(x.HeldKind) + " first")
		}
		w, c, err := webConf(x.Web.AccountID)
		if err != nil {
			return nil, err
		}
		if cfWebEqual(*w, *x.Web) {
			return nil, errBad("nothing changes")
		}
		pl.p.New, pl.newConf = w, c
		pl.p.ConfigSHA = cfSHA(cfJSON(*w))
		pl.rows = append(pl.rows, cfItemRow{x.SetID, x.OrgID, x.ServiceID, w.AccountID, x.N + 1, x.SHA, cfJSON(*w)})
		pl.ends = []string{x.SetID}
		pl.p.SharedWith = s.cfSharedWith(w.AccountID, x.SetID)
		pl.p.Ends = cfItemEndsItem
		if r := railsOf(w); !r.equal(railsOf(x.Web)) {
			if pAcct, _ := s.personalRails(); pAcct == w.AccountID {
				return nil, errBad("this account's guard rails are the personal item's: change them on " + cfProxyPath)
			}
			for _, y := range s.cfItemsOnAccount(w.AccountID, x.SetID) {
				if y.Web == nil || y.HeldKind == cfHeldChain || y.HeldKind == cfHeldAnchor {
					return nil, errConflict(y.Path + " shares this account and is held: " + cfHeldAction(y.HeldKind) + " first")
				}
				yc := withRails(*y.Web, r)
				if _, err := s.cfConfFromWeb(yc); err != nil {
					return nil, errBad(y.Path + ": " + err.Error())
				}
				row := cfItemRow{y.SetID, y.OrgID, y.ServiceID, w.AccountID, y.N + 1, y.SHA, cfJSON(yc)}
				pl.rows = append(pl.rows, row)
				pl.ends = append(pl.ends, y.SetID)
				pl.p.Shared = append(pl.p.Shared, api.CFItemRef{SetID: y.SetID, Path: y.Path, ChainN: y.N, ChainSHA: y.SHA, ConfigSHA: row.sha()})
			}
			if len(pl.p.Shared) > 0 {
				pl.p.Ends = cfItemEndsAccount
			}
		}
		pl.p.Counts = s.cfItemCounts(ctx, q, pl.ends)
		pl.p.Warnings = append(pl.p.Warnings, c.Warnings()...)
	case "token-replace":
		x := pl.item
		if x.HeldKind == cfHeldChain || x.HeldKind == cfHeldAnchor {
			return nil, errConflict("the item is held: " + cfHeldAction(x.HeldKind) + " first")
		}
		if err := pasted(x.SetID); err != nil {
			return nil, err
		}
		if in.AccountID != x.AccountID {
			return nil, errBad("a Replace takes a token of the item's account (" + x.AccountID + "); for another account make another item")
		}
		if in.Config != nil {
			return nil, errBad("a Replace changes no configuration")
		}
		pl.p.TokenRevision = x.Revision + 1
		pl.p.Ends = cfEndsNoChange
	case "remove":
		if in.Config != nil || in.AttemptID != "" {
			return nil, errBad("a removal carries no configuration and no token")
		}
		x := pl.item
		acct := x.AccountID
		if len(x.SHA) == 64 {
			pl.rows = []cfItemRow{{x.SetID, x.OrgID, x.ServiceID, acct, x.N + 1, x.SHA, cfItemRemoved}}
		}
		pl.ends = []string{x.SetID}
		pl.p.Ends = cfItemEndsItem
		pl.p.Counts = s.cfItemCounts(ctx, q, pl.ends)
	case "lookup":
		x := pl.item
		if in.Config != nil || in.AttemptID != "" || in.AccountID != x.AccountID {
			return nil, errBad("a Look up names the item's account only")
		}
		if _, err := q.BucketByRef(ctx, seal.RoleCFProxy, x.SetID); err != nil {
			return nil, errConflict("the item's token has no bucket")
		}
		pl.p.TokenRevision = x.Revision
	case "confirm":
		if err := s.cfItemConfirmDerive(ctx, q, pl); err != nil {
			return nil, err
		}
	default:
		return nil, errBad("unknown Cloudflare item action")
	}
	return pl, nil
}

// cfItemSetupDerive is a new item: where, which token, which configuration, which scopes
// without a tap.
func (s *Server) cfItemSetupDerive(ctx context.Context, q *store.Q, pl *cfItemPlan, pasted func(string) error, webConf func(string) (*api.CFWebConfig, *config.Cloudflare, error)) error {
	in := pl.in
	if err := s.cfItemSetOK(ctx, q, in.SetID); err != nil {
		return err
	}
	if s.cfItems().bySet[in.SetID] != nil {
		return errConflict("that item exists already")
	}
	if !config.ValidName(in.Name) || !catalogueTitle.MatchString(in.Title) || strings.TrimSpace(in.Title) != in.Title {
		return errBad("the item needs a name (lower case letters, digits and -) and a title")
	}
	org, err := q.VaultOrg(ctx, in.OrgID)
	if err != nil {
		return errBad("no such organisation")
	}
	pl.orgSlug, pl.p.OrgID = org.Slug, org.ID
	svcs, err := q.AppServices(ctx, org.ID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(svcs, func(v store.CFItemService) bool { return v.Slug == in.Service })
	switch {
	case !config.ValidName(in.Service):
		return errBad("the service is lower case letters, digits and -")
	case i >= 0 && in.ServiceTitle != "":
		return errBad("that service exists: leave its title out")
	case i >= 0:
		pl.p.ServiceID = svcs[i].ID
	default:
		if !catalogueTitle.MatchString(in.ServiceTitle) || strings.TrimSpace(in.ServiceTitle) != in.ServiceTitle {
			return errBad("a new service needs a title")
		}
		pl.p.ServiceID, pl.p.NewService, pl.p.ServiceTitle = cfSHA("aqmas-cf-item-service:" + in.SetID)[:32], true, in.ServiceTitle
		if taken, err := q.CatalogueIDTaken(ctx, pl.p.ServiceID); err != nil {
			return err
		} else if taken {
			return errConflict("choose another set id")
		}
	}
	pcut, err := q.PersonalOrg(ctx)
	if err == nil && pcut == org.ID && in.Service == "dns-cdn" {
		return errBad("personal/dns-cdn is the personal Cloudflare item's service: choose another")
	}
	if !pl.p.NewService {
		if taken, err := q.SetSlugTaken(ctx, pl.p.ServiceID, in.Name); err != nil {
			return err
		} else if taken {
			return errConflict("that service already has an item of that name")
		}
	}
	if _, err := s.writableScope(ctx, q, org.ID); err != nil {
		return err
	}
	pl.svcSlug = in.Service
	pl.p.SetID, pl.p.Path, pl.p.Title = in.SetID, org.Slug+"/"+in.Service+"/"+in.Name, in.Title
	if err := pasted(in.SetID); err != nil {
		return err
	}
	w, c, err := webConf(in.AccountID)
	if err != nil {
		return err
	}
	// The account's guard rails: the personal item's, or those its other items share.
	if pAcct, pRails := s.personalRails(); pAcct == w.AccountID {
		if !railsOf(w).equal(*pRails) {
			return errBad("this account's guard rails are the personal item's (" + cfProxyPath + "): use them")
		}
	} else if others := s.cfItemsOnAccount(w.AccountID, ""); len(others) > 0 && others[0].Web != nil && !railsOf(w).equal(railsOf(others[0].Web)) {
		return errBad("this account's guard rails are those of " + others[0].Path + ": use them (change them there for every item on the account)")
	}
	pl.p.New, pl.newConf = w, c
	pl.p.ConfigSHA = cfSHA(cfJSON(*w))
	pl.p.TokenRevision = 1
	pl.p.SharedWith = s.cfSharedWith(w.AccountID, "")
	auto := cfSortedSet(in.Auto, false)
	for _, a := range auto {
		if !slices.Contains(cfScopeAutoOK, a) {
			return errBad(a + " cannot be approved without a tap")
		}
		if sc, ok := c.Scopes[a]; ok && (sc.Disabled || sc.NoAutoApprove) {
			return errBad(a + " is disabled or set to need a tap in this configuration")
		}
	}
	pl.p.Auto = auto
	if len(auto) > 0 {
		if pl.p.Hosts, err = q.AdmittedHostNames(ctx, org.ID, s.now()); err != nil {
			return err
		}
	}
	pl.p.Ends = cfItemEndsNew
	pl.rows = []cfItemRow{{in.SetID, org.ID, pl.p.ServiceID, w.AccountID, 1, "", cfJSON(*w)}}
	pl.p.Warnings = append(pl.p.Warnings, c.Warnings()...)
	return nil
}

// cfItemConfirmDerive: confirming held items (one, or every one listed).
func (s *Server) cfItemConfirmDerive(ctx context.Context, q *store.Q, pl *cfItemPlan) error {
	sets := pl.in.SetIDs
	if pl.in.SetID != "" {
		sets = append([]string{pl.in.SetID}, sets...)
	}
	slices.Sort(sets)
	sets = slices.Compact(sets)
	if len(sets) == 0 || pl.in.Config != nil || pl.in.AttemptID != "" {
		return errBad("a confirmation names held items and nothing else")
	}
	pAcct, pRails := s.personalRails()
	for _, set := range sets {
		x := s.cfItems().bySet[set]
		if x == nil {
			return errNotFound()
		}
		switch x.HeldKind {
		case cfHeldAnchor, cfHeldRails:
		case "":
			return errConflict(x.Path + " is not held")
		case cfHeldToken:
			return errConflict(x.Path + " is held for its token: replace the token")
		default:
			return errConflict(x.Path + " cannot be confirmed (" + x.Held + "): remove it and make it again")
		}
		if x.Web == nil {
			return errConflict(x.Path + " has no configuration to confirm")
		}
		ref := api.CFItemRef{SetID: x.SetID, Path: x.Path, ChainN: x.N, ChainSHA: x.SHA, Reason: x.Held}
		if x.HeldKind == cfHeldRails {
			if pRails == nil || pAcct != x.Web.AccountID {
				return errConflict(x.Path + ": the items on its account disagree about its guard rails: change them with Configure on one of them")
			}
			w := withRails(*x.Web, *pRails)
			if _, err := s.cfConfFromWeb(w); err != nil {
				return errBad(x.Path + ": " + err.Error())
			}
			row := cfItemRow{x.SetID, x.OrgID, x.ServiceID, w.AccountID, x.N + 1, x.SHA, cfJSON(w)}
			pl.rows = append(pl.rows, row)
			ref.ConfigSHA = row.sha()
		}
		pl.ends = append(pl.ends, x.SetID)
		pl.p.Items = append(pl.p.Items, ref)
	}
	pl.p.Ends = cfItemEndsConfirm
	pl.p.Counts = s.cfItemCounts(ctx, q, pl.ends)
	return nil
}

func (s *Server) cfItemPreview(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.CFItemChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Config != nil {
		n := normalCFWeb(*in.Config)
		in.Config = &n
	}
	pl, err := s.cfItemDerive(ctx, sess, in)
	if err != nil {
		return nil, err
	}
	return pl.p, nil
}

func (s *Server) cfItemChallenge(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.CFItemChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	pl, err := s.cfItemDerive(ctx, sess, in)
	if err != nil {
		return nil, err
	}
	text, err := s.cfItemCanonical(pl, "", "")
	if err != nil {
		return nil, err
	}
	var needs []bucketNeed
	switch {
	case len(pl.rows) > 0:
		// The SSH CA signs the chain rows.
		if needs, err = s.configNeeds(ctx); err != nil {
			return nil, err
		}
	case in.Action == "lookup":
		if err := s.bucketsReady(); err != nil {
			return nil, err
		}
		row, err := s.cfRowOf(ctx, s.store.Q(), pl.item.SetID)
		if err != nil {
			return nil, err
		}
		needs = []bucketNeed{s.need(row)}
	}
	return s.beginTap(ctx, sess, cfItemObject, in.Action, text, needs, nil)
}

// cfItemSigned is the part of a signed text a finish rebuilds the change from.
type cfItemSigned struct {
	Object, Action, Nonce string
	ID                    string   `json:"id"`
	IssuedAt              string   `json:"issued_at"`
	SetID                 string   `json:"set_id"`
	OrgID                 string   `json:"org_id"`
	Path                  string   `json:"path"`
	Title                 string   `json:"title"`
	ServiceTitle          string   `json:"service_title"`
	ChainSHA              string   `json:"chain_sha256"`
	TokenRevision         int      `json:"token_revision"`
	AttemptID             string   `json:"attempt_id"`
	AccountID             string   `json:"account_id"`
	Account               string   `json:"account"`
	New                   string   `json:"new"`
	Acknowledged          []string `json:"acknowledged"`
	Auto                  []string `json:"auto"`
	Items                 string   `json:"items"`
}

func (s *Server) cfItemFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, cfItemObject, in)
	if err != nil {
		return nil, err
	}
	done := false
	defer func() { settle(done) }()
	var m cfItemSigned
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Object != cfItemObject || c.ObjectID != m.Action {
		return nil, errBad("invalid Cloudflare item change")
	}
	ch := api.CFItemChange{Action: m.Action, SetID: m.SetID, ChainSHA: m.ChainSHA, AttemptID: m.AttemptID, AccountID: m.AccountID, Acknowledged: m.Acknowledged, TokenRevision: m.TokenRevision, Title: m.Title, ServiceTitle: m.ServiceTitle, Auto: m.Auto, OrgID: m.OrgID}
	if m.New != "" {
		var w api.CFWebConfig
		if json.Unmarshal([]byte(m.New), &w) != nil {
			return nil, errBad("invalid Cloudflare item change")
		}
		ch.Config = &w
	}
	if m.Account != "" {
		var a api.CFNamed
		if json.Unmarshal([]byte(m.Account), &a) != nil {
			return nil, errBad("invalid Cloudflare item change")
		}
		ch.AccountID = a.ID
		ch.TokenRevision = m.TokenRevision - 1 // the text names the revision the change makes
	}
	switch m.Action {
	case "setup":
		parts := strings.Split(m.Path, "/")
		if len(parts) != 3 {
			return nil, errBad("invalid Cloudflare item change")
		}
		ch.Service, ch.Name = parts[1], parts[2]
	case "confirm":
		var refs []api.CFItemRef
		if json.Unmarshal([]byte(m.Items), &refs) != nil {
			return nil, errBad("invalid Cloudflare item change")
		}
		for _, x := range refs {
			ch.SetIDs = append(ch.SetIDs, x.SetID)
		}
	}
	if m.Action != "lookup" {
		// One configuration change at a time (also against the personal item's re-pins).
		s.pin.repin.Lock()
		defer s.pin.repin.Unlock()
	}
	pl, err := s.cfItemDerive(ctx, sess, ch)
	if err != nil {
		return nil, err
	}
	again, err := s.cfItemCanonical(pl, m.IssuedAt, m.Nonce)
	if err != nil || again != c.Canonical {
		return nil, errConflict("the Cloudflare item changed since the review: reload and try again")
	}
	out, err := s.cfItemApply(ctx, r, sess, pl, c.Canonical, string(in.Assertion), pk, m.Nonce)
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) || isLocked(err) {
			return nil, err
		}
		s.log.Error("cloudflare item change failed", "action", pl.in.Action, "error", err)
		return nil, errInternal()
	}
	done = true
	return out, nil
}

// cfItemApply applies a checked change.
func (s *Server) cfItemApply(ctx context.Context, r *http.Request, sess string, pl *cfItemPlan, canonical, assertion string, pk int64, nonce string) (*api.CFItemApplied, error) {
	now := s.now()
	out := &api.CFItemApplied{OK: true, Action: pl.in.Action, SetID: pl.p.SetID, Path: pl.p.Path}
	if pl.in.Action == "lookup" {
		return s.cfItemLookup(ctx, pl, pk, nonce)
	}
	var tok string
	if pl.token != nil {
		p, err := s.cfItemPending(sess, pl.in.AttemptID, pl.p.SetID)
		if err != nil {
			return nil, err
		}
		if tok, err = s.cfItemPacket(p, pl.in.AttemptID, pl.p.SetID); err != nil {
			return nil, err
		}
		if ghDigest(tok) != pl.token.Digest {
			return nil, errConflict("the token changed; check it again")
		}
	}
	// The token sealed to the item's bucket, bound to its account: no bucket is opened.
	sealTok := func(q *store.Q, row store.BucketRow, conf *config.Cloudflare) error {
		rec, err := s.sealBucket(row).Seal(seal.RoleCFProxy, cfFieldsFor(conf, row.OrgID, row.ServiceID, row.Ref), []byte(tok))
		if err != nil {
			return err
		}
		return q.UpdateBucketPayload(ctx, row.ID, rec)
	}
	what := fmt.Sprintf("%s account=%s", pl.p.Path, pl.account.ID)
	if pl.token != nil {
		what += fmt.Sprintf(" token=%s digest=%s", pl.token.TokenID, pl.token.Digest)
	}
	if pl.oldToken != nil {
		what += fmt.Sprintf(" old_token=%s old_digest=%s", addressWord(pl.oldToken["token_id"]), addressWord(pl.oldToken["digest"]))
	}
	what += fmt.Sprintf(" ends=%q passkey=%d nonce=%s", pl.p.Ends, pk, nonce)
	if pl.in.Action == "token-replace" {
		err := s.store.Tx(ctx, func(q *store.Q) error {
			row, err := q.BucketByRef(ctx, seal.RoleCFProxy, pl.item.SetID)
			if err != nil {
				return errConflict("the item's token has no bucket")
			}
			conf := pl.item.Conf
			if conf == nil {
				return errConflict("the item's configuration cannot be verified")
			}
			if err := sealTok(q, row, conf); err != nil {
				return err
			}
			if err := q.PutCFItemToken(ctx, store.CFItem{SetID: pl.item.SetID, Revision: pl.p.TokenRevision, Kind: pl.token.Kind, TokenID: pl.token.TokenID, Digest: pl.token.Digest,
				AccountID: pl.account.ID, AccountName: pl.account.Name, Status: pl.token.Status, NotBefore: pl.token.NotBefore, ExpiresOn: pl.token.ExpiresOn}, now); err != nil {
				return conflictOr(err, "the item's token changed since the review: reload and try again")
			}
			return q.Audit(ctx, now, "owner", "cf_token_replace", "set:"+pl.item.SetID, what)
		})
		if err != nil {
			return nil, err
		}
		s.takeAttemptOf(sess, pl.in.AttemptID)
		if err := s.rebuildCFItems(ctx); err != nil {
			s.log.Error("cloudflare items: rebuild failed", "error", err)
		}
		s.bcast.notify()
		s.cfItemAnnounce(r, pl, "the token of the Cloudflare item "+pl.p.Path+" was replaced (digest "+pl.token.Digest+")")
		return out, nil
	}
	var removed []byte
	s.cf.swapMu.Lock()
	apply := func(sign func([]byte) ([]byte, error)) error {
		return s.store.Tx(ctx, func(q *store.Q) error {
			if pl.in.Action == "setup" {
				if err := q.CreateCFItem(ctx, pl.p.OrgID, store.CFItemService{ID: pl.p.ServiceID, Slug: pl.svcSlug, Title: pl.p.ServiceTitle, New: pl.p.NewService}, pl.p.SetID, pl.in.Name, pl.p.Title,
					store.CFItem{Kind: pl.token.Kind, TokenID: pl.token.TokenID, Digest: pl.token.Digest, AccountID: pl.account.ID, AccountName: pl.account.Name, Status: pl.token.Status, NotBefore: pl.token.NotBefore, ExpiresOn: pl.token.ExpiresOn}, now); err != nil {
					return conflictOr(err, "the organisation or service changed, or the name is taken: reload and try again")
				}
				sc, err := s.writableScope(ctx, q, pl.p.OrgID)
				if err != nil {
					return err
				}
				if err := s.insertBucket(ctx, q, sc, seal.RoleCFProxy, pl.p.SetID, nil); err != nil {
					return err
				}
				row, err := q.BucketByRef(ctx, seal.RoleCFProxy, pl.p.SetID)
				if err != nil {
					return err
				}
				// Sealed to the bucket's public key, bound to the item's org, service, set,
				// API and account (the row's org and service are the new item's).
				row.OrgID, row.ServiceID = pl.p.OrgID, pl.p.ServiceID
				if err := sealTok(q, row, pl.newConf); err != nil {
					return err
				}
				if err := q.PutCFItemPolicies(ctx, pl.p.SetID, pl.p.OrgID, s.cfItemPolicies(pl.newConf, pl.p.Auto)); err != nil {
					return err
				}
				// A scope made automatic gets its time limit from this tap (autoapproval.go).
				if err := s.syncAutoApprovals(ctx, q, "policy", now); err != nil {
					return err
				}
			}
			for _, row := range pl.rows {
				sig, err := sign(cfItemMessage(row.set, row.org, row.service, row.account, row.n, row.prev, row.sha()))
				if err != nil {
					return err
				}
				if err := q.AppendCFItemConfig(ctx, store.CFItemConfig{SetID: row.set, N: row.n, Prev: row.prev, Config: row.config, SHA: row.sha(), OrgID: row.org, ServiceID: row.service,
					AccountID: row.account, Signed: canonical, Signer: pk, Assertion: assertion, Signature: sig, At: now}); err != nil {
					return conflictOr(err, "the item's configuration changed since the review: reload and try again")
				}
			}
			for _, set := range pl.ends {
				if err := q.EndCFSet(ctx, set, now, "Cloudflare item configuration changed"); err != nil {
					return err
				}
				if pl.in.Action != "remove" {
					if err := q.BumpCFItem(ctx, set); err != nil {
						return err
					}
				}
			}
			if pl.in.Action == "remove" {
				if row, err := q.BucketByRef(ctx, seal.RoleCFProxy, pl.item.SetID); err == nil {
					if err := q.DeleteBucket(ctx, row.ID); err != nil {
						return err
					}
					removed = row.ID
				}
				if err := q.RemoveCFItem(ctx, pl.item.SetID, pl.item.SetSlug, pl.item.SetRevision); err != nil {
					return conflictOr(err, "the item changed since the review: reload and try again")
				}
				// What was written about it goes with it (nothing purges it later, as the
				// bin does for other items).
				ended, err := q.ForgetDescriptions(ctx, pl.item.SetID)
				if err != nil {
					return err
				}
				for _, g := range ended {
					if err := q.Audit(ctx, now, "system", "describe_proposal_expire", "describe:"+g[0], g[1]); err != nil {
						return err
					}
				}
			}
			action := map[string]string{"setup": "cf_setup", "configure": "cf_configure", "remove": "cf_remove", "confirm": "cf_confirm"}[pl.in.Action]
			object := "set:" + pl.p.SetID
			if pl.in.Action == "confirm" {
				object = "set:" + strings.Join(pl.ends, ",")
				what = fmt.Sprintf("confirmed=%s ends=%q passkey=%d nonce=%s", cfJSON(pl.p.Items), pl.p.Ends, pk, nonce)
			} else if len(pl.p.Shared) > 0 {
				what += " shared=" + cfJSON(pl.p.Shared)
			}
			return q.Audit(ctx, now, "owner", action, object, what)
		})
	}
	var err error
	if len(pl.rows) == 0 {
		// A confirmation that appends nothing (an anchor hold): no signature to make.
		err = apply(nil)
	} else {
		err = s.withCA(ctx, s.store.Q(), seal.RoleSSHCA, func(p *pki.PKI) error {
			return apply(func(msg []byte) ([]byte, error) {
				sig, err := p.SSHSigner.Sign(rand.Reader, msg)
				if err != nil {
					return nil, err
				}
				return ssh.Marshal(sig), nil
			})
		})
	}
	if err != nil {
		s.cf.swapMu.Unlock()
		return nil, err
	}
	// The anchor moves to every head written now, and confirmed items' holds end.
	st := &s.cf.it
	st.mu.Lock()
	if st.anchor == nil {
		st.anchor = map[string]cfAnchorEntry{}
	}
	for _, row := range pl.rows {
		st.anchor[row.set] = cfAnchorEntry{row.n, row.sha()}
	}
	if pl.in.Action == "confirm" {
		for _, ref := range pl.p.Items {
			delete(st.holds, ref.SetID)
			if ref.ConfigSHA == "" {
				st.anchor[ref.SetID] = cfAnchorEntry{ref.ChainN, ref.ChainSHA}
			}
		}
	}
	if err := s.writeCFItemsAnchor(st.anchor); err != nil {
		s.log.Error("could not write the Cloudflare items' anchor", "error", err)
	}
	rerr := s.rebuildCFItemsLocked(ctx)
	st.mu.Unlock()
	s.cf.swapMu.Unlock()
	if rerr != nil {
		s.log.Error("cloudflare items: rebuild failed", "error", rerr)
	}
	if pl.token != nil {
		s.takeAttemptOf(sess, pl.in.AttemptID)
	}
	for _, set := range pl.ends {
		s.cfEndWindows(ctx, set, "Cloudflare item configuration changed")
	}
	if removed != nil {
		var id seal.ID
		copy(id[:], removed)
		s.seal.pool.drop(func(b seal.ID, _ bucketHold) bool { return b == id })
		if err := s.store.CheckpointWAL(ctx); err != nil {
			s.log.Warn("WAL checkpoint after removing a Cloudflare item failed")
		}
	}
	s.reconcileHolds(ctx)
	s.bcast.notify()
	if x := s.cfItems().bySet[pl.p.SetID]; x != nil {
		out.ChainSHA = x.SHA
	}
	var words string
	switch pl.in.Action {
	case "setup":
		words = fmt.Sprintf("the Cloudflare item %s was set up for account %s (token %s, digest %s)", pl.p.Path, pl.account.ID, pl.token.TokenID, pl.token.Digest)
	case "configure":
		words = "the configuration of the Cloudflare item " + pl.p.Path + " changed; its grants, rules, pending requests and windows ended"
		if len(pl.p.Shared) > 0 {
			words += ", and those of every item on its account (its guard rails changed)"
		}
	case "remove":
		words = "the Cloudflare item " + pl.p.Path + " was removed; its grants ended"
	case "confirm":
		var paths []string
		for _, x := range pl.p.Items {
			paths = append(paths, x.Path)
		}
		words = "held Cloudflare items were confirmed (" + strings.Join(paths, ", ") + "); their grants ended"
	}
	s.cfItemAnnounce(r, pl, words)
	return out, nil
}

// cfItemPolicies are a new item's policy rows: the scopes its configuration offers in proxy
// mode, durations within each scope's built-in limits, "approve similar" where the scope
// allows it, and without a tap only the scopes the owner left ticked.
func (s *Server) cfItemPolicies(conf *config.Cloudflare, auto []string) []store.CFPolicyRow {
	cat, err := cfscope.NewCatalogue(conf)
	if err != nil {
		return nil
	}
	var out []store.CFPolicyRow
	for _, sc := range cat.API().Scopes {
		if !slices.Contains(sc.Modes, api.CFModeProxy) {
			continue
		}
		cp := min(sc.MaxTTL, s.cfg.TTL.MaxSeconds)
		out = append(out, store.CFPolicyRow{Scope: sc.Name, Default: max(1, min(sc.DefaultTTL, cp)), Cap: max(1, cp), Auto: sc.AutoApprove && slices.Contains(auto, sc.Name), Standing: sc.StandingAllowed})
	}
	return out
}

// takeAttemptOf spends an attempt once its token is stored.
func (s *Server) takeAttemptOf(sess, attempt string) {
	if attempt == "" {
		return
	}
	if p := s.seal.vault.get(s.now(), sess, attempt, true); p != nil {
		clear(p.priv)
	}
}

// cfItemAnnounce tells the owner on ntfy and every browser. No token value, no free text.
func (s *Server) cfItemAnnounce(r *http.Request, pl *cfItemPlan, words string) {
	s.ownerNotice("aqmas: Cloudflare", fmt.Sprintf("aqmas: %s, on the approval page %s. If this was not you, remove the item in the Vault, delete its token at Cloudflare and sign out everywhere (Settings).", words, s.whereFrom(r)), "/#/vault", "")
}

// cfItemLookup is the finish of a Look up: the tap opened the item's bucket for an instant.
func (s *Server) cfItemLookup(ctx context.Context, pl *cfItemPlan, pk int64, nonce string) (*api.CFItemApplied, error) {
	x := pl.item
	now := s.now()
	s.cf.lookMu.Lock()
	if !s.cf.lastLook.IsZero() && now.Sub(s.cf.lastLook) < cfLookupEvery && !now.Before(s.cf.lastLook) {
		s.cf.lookMu.Unlock()
		return nil, &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "a Look up ran a moment ago; wait ten seconds"}
	}
	s.cf.lastLook = now
	s.cf.lookMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
	defer cancel()
	facts, reach, unsure, d, verr := s.cfItemCheck(ctx, x)
	if d == nil {
		return nil, verr
	}
	cfCompare(d, x.Web) // what Cloudflare lists beside what the item names (issue 21)
	if unsure {
		d.Notes = append(d.Notes, "Cloudflare did not list the token's accounts or zones in full: aqmas cannot tell whether it reaches only the item's account")
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.CheckedCFItem(ctx, store.CFItem{SetID: x.SetID, Revision: x.Revision, Kind: facts.Kind, TokenID: facts.TokenID, Digest: facts.Digest, Status: facts.Status, NotBefore: facts.NotBefore, ExpiresOn: facts.ExpiresOn}, now); err != nil {
			return conflictOr(err, "the item's token changed meanwhile: reload")
		}
		return q.Audit(ctx, now, "owner", "cf_lookup", "set:"+x.SetID, fmt.Sprintf("%s account=%s token=%s status=%s zones=%d tunnels=%d d1=%d passkey=%d nonce=%s", x.Path, x.AccountID, facts.TokenID, facts.Status, len(d.Zones), len(d.Tunnels), len(d.D1Databases), pk, nonce))
	})
	if err != nil {
		return nil, err
	}
	if reach != "" {
		s.cfItemHoldToken(ctx, x, reach)
	}
	s.bcast.notify()
	if verr != nil {
		d.Notes = append(d.Notes, "Cloudflare: "+verr.Error())
	}
	return &api.CFItemApplied{OK: true, Action: "lookup", SetID: x.SetID, Path: x.Path, ChainSHA: x.SHA, Lookup: d, Token: &facts}, nil
}

// cfItemCheck asks Cloudflare about an item's token with the open bucket: its facts, whether
// it reaches another account ("" when not) and what it sees in the item's account.
// unsure: Cloudflare did not answer in full, so aqmas cannot tell (never a pass).
func (s *Server) cfItemCheck(ctx context.Context, x *cfItem) (facts api.CFTokenFacts, reach string, unsure bool, d *api.CFDiscovery, verr error) {
	tok, err := s.cfItemToken(ctx, x.SetID)
	if err != nil {
		return api.CFTokenFacts{}, "", false, nil, err
	}
	base := s.cfWebBase()
	if x.Conf != nil {
		base = x.Conf.APIBase
	}
	var accts []api.CFNamed
	facts, accts, verr = s.cfVerify(ctx, base, tok)
	if verr == nil || facts.TokenID != "" {
		if len(accts) == 1 && accts[0].ID != x.AccountID {
			reach = "its token reaches account " + accts[0].ID + ", not the item's"
		} else {
			reach, unsure = s.cfOneAccount(ctx, base, tok, facts, accts)
			if unsure {
				reach = ""
			}
		}
		d = s.cfDiscover(ctx, base, tok, x.AccountID)
	}
	tok = ""
	return facts, reach, unsure, d, verr
}

// cfItemHoldToken holds an item whose token reaches another account (pushed once).
func (s *Server) cfItemHoldToken(ctx context.Context, x *cfItem, why string) {
	newly, err := s.store.Q().HoldCFItem(ctx, x.SetID, x.Revision, why)
	if err != nil {
		s.log.Error("cloudflare items: could not hold an item", "item", x.Path, "error", err)
		return
	}
	if err := s.rebuildCFItems(ctx); err != nil {
		s.log.Error("cloudflare items: rebuild failed", "error", err)
	}
	if !newly {
		return
	}
	if err := s.store.Q().Audit(ctx, s.now(), "system", "cf_held", "set:"+x.SetID, x.Path+" kind=token "+why); err != nil {
		s.log.Warn("could not audit a held Cloudflare item")
	}
	s.ownerNotice("aqmas: Cloudflare", "aqmas: the Cloudflare item "+x.Path+" is held: "+why+". Replace its token with one limited to the item's account (Vault → the item → Replace the token…).", "/#/vault", "")
}

// ---- the daily check and expiry notices ----

// cfItemsSweep re-checks each item's token at most once a day while its bucket is open
// (decision item 1), and sends its expiry notice at most once a local day.
func (s *Server) cfItemsSweep(ctx context.Context) {
	if !s.sealServing() || !s.store.Q().Scoped() {
		return
	}
	now := s.now()
	for _, x := range s.cfItemList() {
		if ctx.Err() != nil {
			return
		}
		s.cfItemExpiry(ctx, x, now)
		if x.HeldKind == cfHeldToken || x.Conf == nil {
			continue
		}
		st := &s.cf.it
		st.mu.Lock()
		if st.lastCheck == nil {
			st.lastCheck = map[string]int64{}
		}
		last := st.lastCheck[x.SetID]
		due := last == 0 && now.Sub(x.CheckedAt) >= 24*time.Hour || last != 0 && now.UnixMilli()-last >= int64(24*time.Hour/time.Millisecond)
		st.mu.Unlock()
		if !due || !s.cfOpenFor(ctx, s.store.Q(), x.SetID) {
			continue
		}
		st.mu.Lock()
		st.lastCheck[x.SetID] = now.UnixMilli()
		st.mu.Unlock()
		cctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
		facts, reach, unsure, _, verr := s.cfItemCheck(cctx, x)
		cancel()
		if verr != nil && facts.TokenID == "" || unsure {
			// Not a pass: tried again in an hour.
			s.log.Warn("cloudflare items: the daily token check could not tell which accounts the token reaches", "item", x.Path, "error", verr)
			st.mu.Lock()
			st.lastCheck[x.SetID] = now.Add(-23 * time.Hour).UnixMilli()
			st.mu.Unlock()
			continue
		}
		if err := s.store.Q().CheckedCFItem(ctx, store.CFItem{SetID: x.SetID, Revision: x.Revision, Kind: facts.Kind, TokenID: facts.TokenID, Digest: facts.Digest, Status: facts.Status, NotBefore: facts.NotBefore, ExpiresOn: facts.ExpiresOn}, now); err != nil {
			continue
		}
		if reach != "" {
			s.cfItemHoldToken(ctx, x, reach)
		}
	}
}

func (s *Server) cfItemExpiry(ctx context.Context, x *cfItem, now time.Time) {
	local := now.In(time.Local)
	if local.Hour() < ghNoticeHour {
		return
	}
	text := cfExpiryNotice(x.Path, x.ExpiresOn, now)
	day := local.Format("2006-01-02")
	st := &s.cf.it
	st.mu.Lock()
	if st.noticeDay == nil {
		st.noticeDay = map[string]string{}
	}
	sent := st.noticeDay[x.SetID] == day
	if text != "" && !sent {
		st.noticeDay[x.SetID] = day
	}
	st.mu.Unlock()
	if text == "" || sent || x.NoticeDay == day {
		return
	}
	if err := s.store.Q().SetCFItemNoticeDay(ctx, x.SetID, day); err != nil {
		return
	}
	s.notify.Send("aqmas: Cloudflare token", text, s.cfg.PublicBaseURL+"/#/vault")
}

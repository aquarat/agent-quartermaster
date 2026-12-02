package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The scope key of an organisation created from a host's request (docs/BUCKETS.md §7 "New
// organisation", decision 261201-232700-01-org-scope-key). A brand-new scope has nothing to open, so
// the one tap that signs org_request:create can also carry the PRF evaluation for the new
// scope's first passkey wrap:
//
//  1. POST /api/ui/org-requests/{id}/scope-key stages a fresh (skS, pkS), its recovery wrap
//     and a fresh salt for the signed-in passkey, in memory only (the capability stages'
//     deadline and wipe rules: five minutes, its own timer, the 15 s reconcile pass, Close
//     all, a removed passkey).
//  2. The page puts the credential, the salt and pkS into the plan (scope_key), so the owner
//     signs them; the challenge is a scope-enrol tap ("enrol") bound to that text.
//  3. The decide verifies the assertion of exactly that credential over the bound challenge,
//     opens the KEK packet, and in the apply transaction writes the scope (pkS, recovery wrap)
//     and the passkey's wrap of skS under the KEK, untested; skS is wiped.
//
// A DB writer cannot plant a wrap (it never holds skS), a stale or swapped stage is refused,
// and nothing is written into the scope until a passkey has opened it (Test), as before.

// orgScopeStage is one staged scope key, keyed by session and request.
type orgScopeStage struct {
	session, request, org string
	cred                  []byte
	salt                  seal.ID
	key                   *seal.Key
	public, recovery      []byte
	expires               time.Time
	timer                 *time.Timer
	// live: the stage still holds its key (set by put, cleared by wipe, both under the
	// registry's lock while registered; a copy from peek carries it without the key).
	live bool
}

func (st *orgScopeStage) wipe() {
	st.live = false
	if st.timer != nil {
		st.timer.Stop()
	}
	if st.key != nil {
		st.key.Destroy()
		st.key = nil
	}
}

// binding is what the plan must carry for this stage.
func (st *orgScopeStage) binding() api.OrgScopeKey {
	return api.OrgScopeKey{Credential: encodeID(st.cred), Salt: encodeID(st.salt[:]), Public: encodeID(st.public)}
}

type orgScopeStages struct {
	sync.Mutex
	m map[string]*orgScopeStage
}

func orgScopeStageKey(sess, request string) string { return sess + "\x00" + request }

// put replaces the session's stage for the request (the old one is wiped).
func (p *orgScopeStages) put(st *orgScopeStage) error {
	p.Lock()
	defer p.Unlock()
	if p.m == nil {
		p.m = map[string]*orgScopeStage{}
	}
	k := orgScopeStageKey(st.session, st.request)
	if old := p.m[k]; old != nil {
		old.wipe()
		delete(p.m, k)
	}
	if len(p.m) >= 16 {
		return errConflict("too many organisations being created at once; try again shortly")
	}
	p.m[k] = st
	st.live = true
	st.timer = time.AfterFunc(time.Until(st.expires), func() { p.drop(st) })
	return nil
}

// peek returns a copy of the session's stage for the request, read under the lock, without
// removing it. The copy never holds the key (live says whether the stage still does).
func (p *orgScopeStages) peek(sess, request string) *orgScopeStage {
	p.Lock()
	defer p.Unlock()
	st := p.m[orgScopeStageKey(sess, request)]
	if st == nil {
		return nil
	}
	c := *st
	c.key, c.timer = nil, nil
	return &c
}

// takeIf removes and returns the stage only when match accepts it (under the lock): a stale
// tab cannot wipe a fresh stage. The stage's timer is stopped, so once taken only the
// caller wipes it.
func (p *orgScopeStages) takeIf(sess, request string, match func(*orgScopeStage) bool) *orgScopeStage {
	p.Lock()
	defer p.Unlock()
	k := orgScopeStageKey(sess, request)
	st := p.m[k]
	if st == nil || !st.live || !match(st) {
		return nil
	}
	if st.timer != nil {
		st.timer.Stop()
	}
	delete(p.m, k)
	return st
}

// drop is the stage's timer: it wipes the stage only while it is still the registered one
// (a taken stage belongs to its decide).
func (p *orgScopeStages) drop(st *orgScopeStage) {
	p.Lock()
	defer p.Unlock()
	k := orgScopeStageKey(st.session, st.request)
	if p.m[k] == st {
		delete(p.m, k)
		st.wipe()
	}
}

// dropRequest wipes every session's stage for a request that has been decided.
func (p *orgScopeStages) dropRequest(request string) {
	p.Lock()
	defer p.Unlock()
	for k, st := range p.m {
		if st.request == request {
			st.wipe()
			delete(p.m, k)
		}
	}
}

func (p *orgScopeStages) expire(now time.Time) {
	p.Lock()
	defer p.Unlock()
	for k, st := range p.m {
		if !now.Before(st.expires) {
			st.wipe()
			delete(p.m, k)
		}
	}
}

func (p *orgScopeStages) wipe() {
	p.Lock()
	defer p.Unlock()
	for k, st := range p.m {
		st.wipe()
		delete(p.m, k)
	}
}

// orgScopeKey is POST /api/ui/org-requests/{id}/scope-key: stage the scope key of the
// organisation a "Create and admit" will create, for the signed-in passkey.
func (s *Server) orgScopeKey(w http.ResponseWriter, r *http.Request, sess string) {
	out, err := s.stageOrgScope(r.Context(), r, sess)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) stageOrgScope(ctx context.Context, r *http.Request, sess string) (api.OrgScopeKey, error) {
	var none api.OrgScopeKey
	var in api.OrgScopeKeyRequest
	if err := decode(r, &in); err != nil {
		return none, err
	}
	if s.seal == nil || !s.store.Q().Scoped() || s.maintenance {
		return none, errNotFound()
	}
	if err := s.bucketsReady(); err != nil {
		return none, err
	}
	raw, err := strictB64(in.Credential, 1023)
	if err != nil || len(raw) == 0 || !catalogueID.MatchString(in.Org) {
		return none, errBad("a credential ID and a new organisation ID are required")
	}
	q := s.store.Q()
	pk, err := q.SessionPasskeyID(ctx, sess)
	if err != nil {
		return none, err
	}
	if _, err := s.ownerCatalogue(ctx, q, sess, pk); err != nil {
		return none, err
	}
	// The key is wrapped for the passkey this session signed in with, and no other.
	if signed, err := s.passkeyRow(ctx, pk); err != nil {
		return none, err
	} else if !bytes.Equal(signed.CredentialID, raw) {
		return none, errBad("the organisation's key is made for the passkey you signed in with")
	}
	x, err := q.OrgRequest(ctx, r.PathValue("id"))
	if err != nil {
		return none, errNotFound()
	}
	if x.R.Status != api.OrgRequestPending || !s.now().Before(time.UnixMilli(x.R.Expires)) {
		return none, errConflict("this request is no longer waiting")
	}
	if _, err := s.orgPasskey(ctx, raw); err != nil {
		return none, err
	}
	if _, err := q.Scope(ctx, in.Org); err == nil {
		return none, errConflict("that organisation ID has a scope key already")
	} else if !isStoreNotFound(err) {
		return none, err
	}
	k, pub, err := seal.NewKeyPair()
	if err != nil {
		return none, err
	}
	rec, err := seal.Scope{Installation: s.seal.installation, Name: in.Org, Public: pub}.RecoveryWrap(s.seal.recipient, k)
	if err != nil {
		k.Destroy()
		return none, err
	}
	st := &orgScopeStage{session: sess, request: x.R.ID, org: in.Org, cred: raw, salt: seal.RandomID(), key: k, public: pub, recovery: rec, expires: s.now().Add(RegisterTTL)}
	if err := s.seal.orgScopes.put(st); err != nil {
		st.wipe()
		return none, err
	}
	return st.binding(), nil
}

// orgPasskey is the owner's passkey with this raw credential ID.
func (s *Server) orgPasskey(ctx context.Context, raw []byte) (webauthn.Credential, error) {
	o, err := s.loadOwner(ctx)
	if err != nil {
		return webauthn.Credential{}, err
	}
	for _, c := range o.creds {
		if bytes.Equal(c.ID, raw) {
			return c, nil
		}
	}
	return webauthn.Credential{}, errBad("not a passkey of the owner")
}

// orgScopePlan returns the plan's scope key binding, or nil.
func orgScopePlan(a canon.Action) *api.OrgScopeKey {
	if a.Object != canon.ObjectOrgRequest || a.Action != "create" {
		return nil
	}
	var p api.OrgRequestCreatePlan
	if json.Unmarshal([]byte(a.Plan), &p) != nil {
		return nil
	}
	return p.ScopeKey
}

// checkOrgScopeStage refuses a plan whose scope key is not the session's live stage for this
// request and organisation.
func (s *Server) checkOrgScopeStage(sess string, st *orgScopeStage, request, org string, k *api.OrgScopeKey) error {
	if s.seal == nil {
		return errBad("this broker has no sealed store: an organisation is created without a scope key")
	}
	if st == nil || st.session != sess || st.request != request || st.org != org || !s.now().Before(st.expires) || !st.live || st.binding() != *k {
		return errConflict("the organisation's new key was prepared for another tap, or too long ago; review again")
	}
	return nil
}

// orgScopeOptions is the scope-enrol tap of an org_request:create whose plan creates the
// scope key: exactly the staged passkey, PRF at the staged salt, bound to the plan's text.
func (s *Server) orgScopeOptions(ctx context.Context, sess, text string, a canon.Action, k *api.OrgScopeKey) (protocol.PublicKeyCredentialRequestOptions, *tapOpen, error) {
	if s.seal == nil {
		return protocol.PublicKeyCredentialRequestOptions{}, nil, errBad("this broker has no sealed store: an organisation is created without a scope key")
	}
	var p api.OrgRequestCreatePlan
	_ = json.Unmarshal([]byte(a.Plan), &p)
	st := s.seal.orgScopes.peek(sess, a.ID)
	if err := s.checkOrgScopeStage(sess, st, a.ID, p.Org.ID, k); err != nil {
		return protocol.PublicKeyCredentialRequestOptions{}, nil, err
	}
	cred, err := s.orgPasskey(ctx, st.cred)
	if err != nil {
		return protocol.PublicKeyCredentialRequestOptions{}, nil, err
	}
	return s.enrolTap(sess, "enrol", text, cred, []string{p.Org.ID}, []seal.ID{st.salt}, nil)
}

// orgScopeKEK verifies the decide of an org_request:create that creates a scope key: the
// assertion of the staged passkey over the bound challenge, and its KEK packet. It returns
// the signing passkey's row, the KEK (the caller destroys it) and the stage (taken: it is
// used once; the caller wipes it).
func (s *Server) orgScopeKEK(ctx context.Context, sess string, t *tapOpen, canonical string, in api.DecideRequest) (int64, *seal.Key, error) {
	if t == nil || t.purpose != "enrol" || t.session != sess || !s.now().Before(t.expires) || len(t.scopes) != 1 {
		return 0, nil, errConflict("stale approval; review again")
	}
	challenge := seal.OpenChallenge([]byte(canonical), []byte(t.descriptor))
	row, err := s.verifySelected(ctx, challenge, in.Assertion, [][]byte{t.cred}, t.ext)
	if err != nil {
		return 0, nil, err
	}
	if in.Open == nil {
		return 0, nil, &apiErr{http.StatusLocked, api.ErrPRFMissing, "this passkey returned no PRF result, so it cannot hold the organisation's key: create the organisation without it (the page offers that next), then create its key from a remembered browser (Security → Buckets)"}
	}
	keks, err := s.enrolKEKs(t, sess, canonical, in.Open)
	if err != nil {
		return 0, nil, err
	}
	return row, keks[0], nil
}

// writeOrgScope inserts the staged scope and the signing passkey's wrap of it (untested), in
// the caller's apply transaction.
func (s *Server) writeOrgScope(ctx context.Context, q *store.Q, st *orgScopeStage, row int64, kek *seal.Key) error {
	ps := seal.PasskeyScope{Installation: s.seal.installation, RPID: s.rpID, RawID: st.cred, Scope: st.org, Salt: st.salt}
	wrap, err := ps.Wrap(kek, st.key, st.public)
	if err != nil {
		return errConflict("could not wrap the organisation's key; review again")
	}
	now := s.now()
	if err := q.InsertScope(ctx, store.ScopeRow{Scope: st.org, Public: st.public, Recovery: st.recovery, Created: now}); err != nil {
		return conflictOr(err, "the organisation's scope key exists now; review again")
	}
	if err := q.PutScopeWrap(ctx, store.ScopeWrapRow{Passkey: row, Scope: st.org, Salt: bytes.Clone(st.salt[:]), Wrap: wrap, Created: now}); err != nil {
		if errors.Is(err, store.ErrTestedWrap) {
			return errConflict("this passkey already opens that scope")
		}
		return err
	}
	return nil
}

// scopeState is what GET /v2/orgs says about an organisation's scope key: ready, untested
// or none ("" on a store that is not sealed, or not serving buckets yet: no scope tables).
func (s *Server) scopeState(ctx context.Context, q *store.Q, org string) (string, error) {
	if !s.sealServing() {
		return "", nil
	}
	if _, err := q.Scope(ctx, org); isStoreNotFound(err) {
		return "none", nil
	} else if err != nil {
		return "", err
	}
	if ok, err := q.ScopeTested(ctx, org); err != nil {
		return "", err
	} else if !ok {
		return "untested", nil
	}
	return "ready", nil
}

// errScopeMissing and errScopeUntested: a first write into an organisation whose scope key
// does not exist or has never been opened (409 as before; distinct codes since 0.15.0).
func errScopeMissing() *apiErr {
	return &apiErr{http.StatusConflict, api.ErrScopeMissing, "this organisation has no scope key yet: create the scope first (Security → Buckets)"}
}
func errScopeUntested(name string) *apiErr {
	return &apiErr{http.StatusConflict, api.ErrScopeUntested, "test the new scope first: no passkey has opened " + name + " yet (Security → Passkeys → Test)"}
}

// orgScopeApply is what the apply of a scope-creating org_request:create needs: the stage
// (taken), the raw ID of the passkey that signed, and the KEK from its tap.
type orgScopeApply struct {
	stage  *orgScopeStage
	signer []byte
	kek    *seal.Key
}

// decideOrgScope is the decide of an org_request:create that also creates the scope key.
func (s *Server) decideOrgScope(w http.ResponseWriter, r *http.Request, sess, id string, in api.DecideRequest) {
	ctx := r.Context()
	err := func() error {
		c, sg, err := s.consumeAction(ctx, sess, canon.ObjectOrgRequest, id, in.ChallengeID)
		if err != nil {
			return err
		}
		t := s.seal.taps.take(c.ID)
		// Compared before it is taken, so a stale tab cannot wipe a fresh stage; once taken
		// it is used once, whatever happens next, and its key is wiped on the way out.
		mine := func(st *orgScopeStage) bool {
			return t != nil && len(t.scopes) == 1 && t.scopes[0] == st.org && t.salts[0] == st.salt && bytes.Equal(t.cred, st.cred)
		}
		row, kek, err := s.orgScopeKEK(ctx, sess, t, c.Canonical, in)
		if err != nil {
			// Used once, whatever the outcome: a failed decide (no PRF result, an assertion
			// that does not verify, a stale tap) wipes the stage its tap was for, and only that.
			if st := s.seal.orgScopes.takeIf(sess, id, mine); st != nil {
				st.wipe()
			}
			return err
		}
		defer kek.Destroy()
		st := s.seal.orgScopes.takeIf(sess, id, mine)
		if st == nil {
			return errConflict("the organisation's new key was prepared for another tap; review again")
		}
		defer st.wipe()
		signer, err := s.passkeyRow(ctx, row)
		if err != nil {
			return err
		}
		if err := s.orgRequestApply(ctx, sess, row, sg, &orgScopeApply{stage: st, signer: signer.CredentialID, kek: kek}); err != nil {
			return err
		}
		s.bcast.notify()
		s.notifyDecision(sg)
		return nil
	}()
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, 200, api.OK{OK: true})
}

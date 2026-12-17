package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/policy"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Consumers of open buckets (docs/BUCKETS.md §3.2, §5): every secret is
// decrypted per operation from a bucket the pool holds open, and holds are
// derived from stored state, never from the page.

const envHoldMax = 10 * time.Minute

// ---- holds ----

func untilOf(t time.Time) time.Time {
	if t.IsZero() || t.Equal(untilRevoked) {
		return time.Time{}
	}
	return t
}
func standingHold(st *store.Standing) bucketHold {
	return bucketHold{Kind: "standing", Ref: "standing:" + st.ID, Reason: "standing rule " + st.ID, Many: "%d standing rules", Until: untilOf(st.ExpiresAt)}
}
func standingFromHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "standing", Ref: "standing-from:" + request, Reason: "new standing rule", Until: untilOf(until)}
}
func rearmHold(st *store.Standing) bucketHold {
	h := standingHold(st)
	h.Reason = "re-arms standing rule " + st.ID
	if !h.Until.IsZero() {
		h.Reason += " until " + h.Until.UTC().Format(time.RFC3339)
	}
	h.Many = "re-arms %d standing rules"
	return h
}
func (s *Server) cfGrantHold(request string, notAfter time.Time) bucketHold {
	return bucketHold{Kind: "grant", Ref: "request:" + request, Reason: "Cloudflare grant", Many: "%d Cloudflare grants", Until: untilOf(notAfter)}
}
func (s *Server) envHold(release string, until int64) bucketHold {
	u := s.now().Add(envHoldMax)
	if until > 0 && time.UnixMilli(until).Before(u) {
		u = time.UnixMilli(until)
	}
	return bucketHold{Kind: "env", Ref: "env:" + release, Reason: "env release until collected (10 minutes at most)", Many: "%d env releases until collected (10 minutes at most)", Until: u.UTC()}
}
func signHold(request string, until time.Time) bucketHold {
	return bucketHold{Kind: "sign", Ref: "sign:" + request, Reason: "signing grant until used up", Many: "%d signing grants until used up", Until: untilOf(until)}
}
func windowHold(id string, until time.Time) bucketHold {
	return bucketHold{Kind: "window", Ref: "window:" + id, Reason: "approval window", Until: untilOf(until)}
}
func instantHold() bucketHold {
	return bucketHold{Kind: "instant", Ref: "instant", Reason: "instant (this approval only)"}
}

// ---- the CAs ----

func (s *Server) caRow(ctx context.Context, q *store.Q, role string) (store.BucketRow, error) {
	row, err := q.BucketByRef(ctx, role, caBucketRef)
	if err != nil {
		return row, errConflict("the " + role + " bucket is missing; restore from backup")
	}
	return row, nil
}

// withCA lends a PKI holding the CA's private key for one operation. The PEM
// record is decrypted from the open bucket and cleared afterwards.
func (s *Server) withCA(ctx context.Context, q *store.Q, role string, fn func(*pki.PKI) error) error {
	if s.seal == nil {
		return fn(s.pki)
	}
	if err := s.bucketsReady(); err != nil {
		return err
	}
	row, err := s.caRow(ctx, q, role)
	if err != nil {
		return err
	}
	return s.withBucket(row, func(b seal.Bucket, k *seal.Key) error {
		pemBytes, err := b.Open(k, role, nil, row.Payload)
		if err != nil {
			return errConflict(row.Label + ": sealed record failed authentication")
		}
		defer clear(pemBytes)
		p, err := s.pki.WithPrivate(role, pemBytes)
		if err != nil {
			return errConflict(row.Label + ": record does not match the pinned public key")
		}
		return fn(p)
	})
}

func (s *Server) caOpen(ctx context.Context, q *store.Q, role string) bool {
	if s.seal == nil {
		return true
	}
	if !s.sealServing() {
		return false
	}
	row, err := s.caRow(ctx, q, role)
	return err == nil && s.seal.pool.isOpen(bucketSealID(row))
}
func (s *Server) holdCA(ctx context.Context, role string, holds ...bucketHold) {
	if !s.sealServing() {
		return
	}
	if row, err := s.caRow(ctx, s.store.Q(), role); err == nil {
		s.seal.pool.hold(bucketSealID(row), holds...)
	}
}

// ---- the Cloudflare proxy parent ----

func cfProxySet(ctx context.Context, q *store.Q) (string, error) { return q.CFProxySet(ctx) }
func (s *Server) cfRow(ctx context.Context, q *store.Q) (store.BucketRow, error) {
	set, err := cfProxySet(ctx, q)
	if err != nil {
		return store.BucketRow{}, errConflict("no Cloudflare proxy set")
	}
	row, err := q.BucketByRef(ctx, seal.RoleCFProxy, set)
	if err != nil {
		return row, errConflict("the Cloudflare proxy parent has no bucket")
	}
	return row, nil
}

// CFRecordFields are the context fields of a cf-proxy record (§3.2).
// The personal item's record (cfParentToken; items use cfItemToken).
func (s *Server) cfRecordFields(row store.BucketRow) [][]byte {
	return s.cfFields(row.OrgID, row.ServiceID, row.Ref)
}

// cfRecordCandidates are the context fields a cf-proxy record may be bound to, for the
// record checks of rekey, recovery and the drills. A Cloudflare item's record is bound to its
// own account, from its configuration chain (decision 261205-093808-01 item 5) — read from the
// store, so that a broker that has not loaded its items (recovery, a drill of a backup) binds
// it the same way. With the SSH CA's public key the chain must verify; a chain that does not
// is refused with the item named, except in recovery, which must stay possible for everything
// else: there (and in an offline drill, which has no CA) the newest configuration's account,
// and the one cf_items records, are tried (a wrong one only fails to open), and warn says so.
func (s *Server) cfRecordCandidates(ctx context.Context, q *store.Q, row store.BucketRow) (cands [][][]byte, warn string, err error) {
	if x := s.cfItems().bySet[row.Ref]; x != nil && x.Conf != nil {
		return [][][]byte{cfFieldsFor(x.Conf, row.OrgID, row.ServiceID, row.Ref)}, "", nil
	}
	rows, err := q.CFItemChain(ctx, row.Ref)
	if err != nil {
		return nil, "", err
	}
	if len(rows) == 0 {
		return [][][]byte{s.cfFields(row.OrgID, row.ServiceID, row.Ref)}, "", nil
	}
	path, _ := q.SetPath(ctx, row.Ref)
	if path == "" {
		path = row.Label
	}
	issuer := &config.Cloudflare{APIBase: s.cfWebBase()}
	fieldsOf := func(acct string) [][]byte {
		c := *issuer
		c.AccountID = acct
		return cfFieldsFor(&c, row.OrgID, row.ServiceID, row.Ref)
	}
	if s.pki != nil && s.pki.SSHPublic != nil {
		head, verr := s.verifyCFChain(row.Ref, rows, row.OrgID, row.ServiceID)
		if verr == nil && head != nil {
			return [][][]byte{fieldsOf(head.AccountID)}, "", nil
		}
		if verr == nil {
			verr = errors.New("it was removed")
		}
		if !s.recovery {
			return nil, "", errConflict("the Cloudflare item " + path + ": its configuration history does not verify (" + verr.Error() + "): " + cfHeldAction(cfHeldChain) + " in the Vault first")
		}
		warn = "the Cloudflare item " + path + ": its configuration history does not verify (" + verr.Error() + "); it is held after recovery until the owner removes it and makes it again"
	}
	var accts []string
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].AccountID != "" {
			accts = append(accts, rows[i].AccountID)
			break
		}
	}
	if a := q.CFItemAccount(ctx, row.Ref); a != "" && !slices.Contains(accts, a) {
		accts = append(accts, a)
	}
	for _, a := range accts {
		cands = append(cands, fieldsOf(a))
	}
	if len(cands) == 0 {
		return nil, warn, errConflict("the Cloudflare item " + path + " names no account")
	}
	return cands, warn, nil
}
func (s *Server) cfFields(org, service, set string) [][]byte {
	rt := s.cfr()
	return cfFieldsFor(rt.conf, org, service, set)
}

// cfFieldsFor binds a cf-proxy record to the issuer and account of conf.
func cfFieldsFor(conf *config.Cloudflare, org, service, set string) [][]byte {
	issuer := conf.APIBase
	if issuer == "" {
		issuer = "https://api.cloudflare.com/client/v4"
	}
	return [][]byte{[]byte(org), []byte(service), []byte(set), []byte(issuer), []byte(conf.AccountID)}
}

// cfParentToken decrypts the proxy parent for one upstream call. The Go
// string copy is the documented heap exception (§1).
func (s *Server) cfParentToken(ctx context.Context) (string, error) {
	if err := s.bucketsReady(); err != nil {
		return "", err
	}
	row, err := s.cfRow(ctx, s.store.Q())
	if err != nil {
		return "", err
	}
	var tok string
	err = s.withBucket(row, func(b seal.Bucket, k *seal.Key) error {
		p, err := b.Open(k, seal.RoleCFProxy, s.cfRecordFields(row), row.Payload)
		if err != nil {
			return errConflict(row.Label + ": sealed record failed authentication")
		}
		tok = string(p)
		clear(p)
		return nil
	})
	return tok, err
}
func (s *Server) cfParentReady(ctx context.Context) error {
	if err := s.bucketsReady(); err != nil {
		return err
	}
	row, err := s.cfRow(ctx, s.store.Q())
	if err != nil {
		return err
	}
	if !s.seal.pool.isOpen(bucketSealID(row)) {
		return closedErr(row)
	}
	return nil
}
func (s *Server) cfBucketOpen(ctx context.Context, q *store.Q) bool {
	if s.seal == nil {
		return true
	}
	if !s.sealServing() {
		return false
	}
	row, err := s.cfRow(ctx, q)
	return err == nil && s.seal.pool.isOpen(bucketSealID(row))
}
func (s *Server) cfAutoHold(ctx context.Context, q *store.Q) bucketHold {
	set, _ := cfProxySet(ctx, q)
	return bucketHold{Kind: "auto", Ref: "auto:" + set, Reason: "Cloudflare auto-approval until restart"}
}

// cfAutoOn reports whether the set's current policy still auto-approves some
// scope the catalogue allows, within that scope's time limit (autoapproval.go):
// the "auto" hold lives only while it does (§5).
func (s *Server) cfAutoOn(ctx context.Context, q *store.Q, set string) (bool, error) {
	rt := s.cfr()
	if !s.cfIsPersonalSet(set) {
		rt = s.cfRTOrEmpty(set)
	}
	if rt.cat == nil {
		return false, nil
	}
	scopes, err := q.AutoScopes(ctx, set)
	if err != nil {
		return false, err
	}
	for _, name := range scopes {
		if sc, ok := rt.cat.Lookup(name); ok && sc.AutoApprove && s.autoInForce(ctx, q, api.AutoKindCloudflare, set+"/"+name, s.now()) {
			return true, nil
		}
	}
	return false, nil
}
func (s *Server) holdCF(ctx context.Context, holds ...bucketHold) {
	if !s.sealServing() {
		return
	}
	if row, err := s.cfRow(ctx, s.store.Q()); err == nil {
		s.seal.pool.hold(bucketSealID(row), holds...)
	}
}

// ---- set buckets (env sets and signers) ----

func (s *Server) setRow(ctx context.Context, q *store.Q, kind, set string) (store.BucketRow, error) {
	row, err := q.BucketByRef(ctx, kind, set)
	if errors.Is(err, store.ErrNotFound) {
		return row, errConflict("this set has no stored values yet")
	}
	return row, err
}

// ensureSetBucket returns the set's bucket, creating it at the first write:
// a fresh key pair wrapped to the scope's public key, the private half wiped
// at once. No bucket or scope key is opened.
func (s *Server) ensureSetBucket(ctx context.Context, q *store.Q, kind, set, org string) (store.BucketRow, error) {
	row, err := q.BucketByRef(ctx, kind, set)
	if err == nil || !errors.Is(err, store.ErrNotFound) {
		return row, err
	}
	sc, err := s.writableScope(ctx, q, org)
	if err != nil {
		return row, err
	}
	if err = s.insertBucket(ctx, q, sc, kind, set, nil); err != nil {
		return row, err
	}
	return q.BucketByRef(ctx, kind, set)
}

// writableScope is the organisation's scope key when a first write may be
// sealed under it.
func (s *Server) writableScope(ctx context.Context, q *store.Q, org string) (store.ScopeRow, error) {
	sc, err := q.Scope(ctx, org)
	if errors.Is(err, store.ErrNotFound) {
		return sc, errScopeMissing()
	}
	if err != nil {
		return sc, err
	}
	// A new scope's only wrap was made with a page-supplied KEK: nothing is
	// written into it until a passkey has opened it once (§7).
	if ok, err := q.ScopeTested(ctx, org); err != nil {
		return sc, err
	} else if !ok {
		return sc, errScopeUntested(scopeName(ctx, q, org))
	}
	return sc, nil
}

// insertBucket creates a bucket in scope sc. With seal non-nil the caller
// receives the new private key (rekey); otherwise it is wiped here.
func (s *Server) insertBucket(ctx context.Context, q *store.Q, sc store.ScopeRow, kind, ref string, keep **seal.Key) error {
	row, err := s.newBucket(sc, kind, ref, keep)
	if err != nil {
		return err
	}
	return q.InsertBucket(ctx, row)
}

// newBucket makes a bucket's row without storing it: a fresh key pair wrapped
// to the scope's public key.
func (s *Server) newBucket(sc store.ScopeRow, kind, ref string, keep **seal.Key) (store.BucketRow, error) {
	sk, pub, err := seal.NewKeyPair()
	if err != nil {
		return store.BucketRow{}, err
	}
	id := seal.RandomID()
	b := seal.Bucket{Installation: s.seal.installation, ID: id, Scope: sc.Scope, Kind: kind, Public: pub}
	wrap, err := b.WrapTo(sc.Public, sk)
	if keep != nil && err == nil {
		*keep = sk
	} else {
		sk.Destroy()
	}
	if err != nil {
		return store.BucketRow{}, err
	}
	return store.BucketRow{ID: id[:], Scope: sc.Scope, Kind: kind, Ref: ref, Public: pub, Wrap: wrap, Created: s.now()}, nil
}

// ---- env entry records (§3.2, §11) ----

// envRecord is one entry of an env revision or draft: name, random entry ID
// and the record sealed to the set's bucket (unset drafts carry names only).
type envRecord struct {
	N string `json:"n"`
	I string `json:"i,omitempty"`
	C string `json:"c,omitempty"`
	// S (0.13.0) is the name the value was sealed under, when the owner stored it under
	// another name (N) at review or in the Vault: the ciphertext stays as sealed, bound
	// to S, and is delivered as N. Empty when the two are the same.
	S string `json:"s,omitempty"`
	// F (0.15.0) is how `aqmas checkout --file` can write the value (envset.FileClass),
	// recorded where the broker sees the plaintext: when it seals the value. Empty for a
	// record sealed earlier (unknown) and for an unset. Never part of what is sealed: it
	// only decides whether a file checkout is refused before the owner is asked.
	F string `json:"f,omitempty"`
	// FN (0.19.0) is a file entry's file name (decision 261208-130000-01). A file entry is
	// sealed under role env-file with the file name among its fields, so neither the file
	// name nor the fact that it is a file can be changed without the record failing to
	// open. F is empty for a file entry.
	FN string `json:"fn,omitempty"`
}

// role is the seal role the record's ciphertext is bound to.
func (r envRecord) role() string {
	if r.FN != "" {
		return seal.RoleEnvFile
	}
	return seal.RoleEnvEntry
}

// fields are the seal context fields of the record's ciphertext.
func (r envRecord) fields(set string, id []byte) [][]byte {
	f := entryFields(set, id, r.sealedAs())
	if r.FN != "" {
		f = append(f, []byte(r.FN))
	}
	return f
}

// maxRecordBytes is the longest ciphertext a record may hold (enc 65 + tag 16 + the value).
func (r envRecord) maxRecordBytes() int {
	if r.FN != "" {
		return envset.MaxFileBytes + 81 + 16
	}
	return 8192 + 81 + 16
}

// sealedAs is the name the record's ciphertext is bound to.
func (r envRecord) sealedAs() string {
	if r.S != "" {
		return r.S
	}
	return r.N
}

// relabel stores the record under name to (it keeps the name it was sealed under).
func (r envRecord) relabel(to string) envRecord {
	if r.S == "" {
		r.S = r.N
	}
	r.N = to
	if r.S == r.N {
		r.S = ""
	}
	return r
}

// applyReview applies the owner's review to an edit's sealed records: dropped names go,
// renamed ones are relabelled. The caller has checked the review (envset.Resolve).
func applyReview(recs []envRecord, rv envset.Review) []envRecord {
	out := make([]envRecord, 0, len(recs))
	for _, r := range recs {
		if slices.Contains(rv.Drop, r.N) {
			continue
		}
		for _, m := range rv.Rename {
			if m.From == r.N {
				r = r.relabel(m.To)
				break
			}
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b envRecord) int { return strings.Compare(a.N, b.N) })
	return out
}

func entryFields(set string, id []byte, name string) [][]byte {
	return [][]byte{[]byte(set), id, []byte(name)}
}

// sealEntries encrypts values to the bucket's public key: no secret needed.
func (s *Server) sealEntries(b seal.Bucket, set string, entries []envset.Entry) ([]envRecord, error) {
	out := make([]envRecord, 0, len(entries))
	for _, e := range entries {
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
		r := envRecord{N: e.Name, I: encodeID(id), FN: e.File}
		c, err := b.Seal(r.role(), r.fields(set, id), []byte(e.Value))
		if err != nil {
			return nil, err
		}
		if e.File == "" {
			r.F, _ = envset.FileClass(e.Value)
		}
		r.C = encodeID(c)
		out = append(out, r)
	}
	return out, nil
}

// fileDelivery is what `aqmas checkout --file` can do with these records, by name.
func fileDelivery(recs []envRecord) envset.FileDelivery {
	d := envset.NewFileDelivery()
	for _, r := range recs {
		if r.FN == "" { // a file entry is delivered as a file, never in a .env
			d.Add(r.N, r.F)
		}
	}
	return d
}

// revisionFiles are the names of the revision's file entries, sorted (none for revision 0).
func (s *Server) revisionFiles(ctx context.Context, q *store.Q, set string, revision int) ([]string, error) {
	if revision == 0 {
		return nil, nil
	}
	r, err := q.EnvCipher(ctx, set, revision)
	if err != nil {
		return nil, err
	}
	recs, err := parseRecords(r.Payload, true)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range recs {
		if r.FN != "" {
			out = append(out, r.N)
		}
	}
	return out, nil
}

// revisionDelivery is fileDelivery for a set's revision, without the names it withholds
// (blocked names are never delivered, so they never stop a checkout).
func (s *Server) revisionDelivery(ctx context.Context, q *store.Q, set string, revision int) (envset.FileDelivery, error) {
	if revision == 0 {
		return envset.NewFileDelivery(), nil
	}
	r, err := q.EnvCipher(ctx, set, revision)
	if err != nil {
		return envset.FileDelivery{}, err
	}
	recs, err := parseRecords(r.Payload, true)
	if err != nil {
		return envset.FileDelivery{}, err
	}
	return deliveredFiles(recs), nil
}

// deliveredFiles is fileDelivery of the records a release delivers (not the withheld ones).
func deliveredFiles(recs []envRecord) envset.FileDelivery {
	return fileDelivery(slices.DeleteFunc(slices.Clone(recs), func(r envRecord) bool { return !envset.Deliverable(r.N) }))
}

// openEntries decrypts records with the open bucket key. The caller clears values.
func openEntries(b seal.Bucket, k *seal.Key, set string, recs []envRecord) ([]envset.Entry, error) {
	out := make([]envset.Entry, 0, len(recs))
	for _, r := range recs {
		id, err1 := strictB64(r.I, 32)
		c, err2 := strictB64(r.C, r.maxRecordBytes())
		if err1 != nil || err2 != nil || len(id) != 32 {
			return nil, errConflict("damaged env record")
		}
		p, err := b.Open(k, r.role(), r.fields(set, id), c)
		if err != nil {
			return nil, errConflict("env record failed authentication")
		}
		out = append(out, envset.Entry{Name: r.N, Value: string(p), File: r.FN})
		clear(p)
	}
	return out, nil
}

func parseRecords(payload []byte, values bool) ([]envRecord, error) {
	var recs []envRecord
	if json.Unmarshal(payload, &recs) != nil || recs == nil && string(payload) != "[]" {
		return nil, errConflict("damaged env record list")
	}
	for i, r := range recs {
		if i > 0 && recs[i-1].N >= r.N || (r.C != "") != values || values && r.I == "" || r.S != "" && (r.S == r.N || !envset.ValidName(r.S)) || r.FN != "" && (!envset.ValidFileName(r.FN) || r.F != "") {
			return nil, errConflict("damaged env record list")
		}
		// The file class is advisory: one this broker does not know (a newer broker wrote
		// it, or the row was edited) is "unknown", never a reason to refuse a delivery, a
		// release or a rekey.
		if !slices.Contains([]string{envset.FileBare, envset.FileQuote, envset.FileProcess}, r.F) {
			recs[i].F = ""
		}
	}
	return recs, nil
}
func recordsJSON(recs []envRecord) ([]byte, error) {
	slices.SortFunc(recs, func(a, b envRecord) int { return strings.Compare(a.N, b.N) })
	if recs == nil {
		recs = []envRecord{}
	}
	return json.Marshal(recs)
}
func recordNames(recs []envRecord) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.N
	}
	slices.Sort(out)
	return out
}

// checkRecordLimits applies envset.Validate's limits from record lengths:
// a value is len(record) − 81 bytes (enc 65 + tag 16).
func checkRecordLimits(recs []envRecord) error {
	if len(recs) > 64 {
		return errBad("result exceeds env-set limits: too many keys")
	}
	size, total := 0, 0
	seen, files := map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		c, err := strictB64(r.C, r.maxRecordBytes())
		if err != nil || len(c) < 81 || len(c)-81 > r.maxRecordBytes()-97 || !envset.ValidName(r.N) || seen[r.N] {
			return errBad("result exceeds env-set limits")
		}
		seen[r.N] = true
		if r.FN != "" {
			if len(c) == 81 {
				return errBad("result exceeds env-set limits: the file " + r.N + " is empty")
			}
			if files[r.FN] {
				return errBad("result exceeds env-set limits: two files share the file name " + r.FN)
			}
			files[r.FN] = true
			total += len(r.N) + len(r.FN) + len(c) - 81
			continue
		}
		size += len(r.N) + len(c) - 81
	}
	if size > envset.MaxBytes {
		return errBad("result exceeds env-set limits: environment too large")
	}
	if size+total > envset.MaxSetBytes {
		return errBad(fmt.Sprintf("result exceeds env-set limits: more than %d KiB in all", envset.MaxSetBytes>>10))
	}
	return nil
}

// revisionRecords reads the current revision's records (no decryption) and
// checks they belong to the set's current bucket.
func (s *Server) revisionRecords(ctx context.Context, q *store.Q, b envset.Binding) ([]envRecord, *store.BucketRow, error) {
	if b.Revision == 0 {
		return []envRecord{}, nil, nil
	}
	r, err := q.EnvCipher(ctx, b.Set, b.Revision)
	if err != nil {
		return nil, nil, err
	}
	row, err := s.setRow(ctx, q, "env-set", b.Set)
	if err != nil {
		return nil, nil, err
	}
	if string(r.Wrap) != string(row.ID) {
		return nil, nil, errConflict("env revision is not sealed to the set's bucket")
	}
	recs, err := parseRecords(r.Payload, true)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Equal(recordNames(recs), b.Names) {
		return nil, nil, errConflict("damaged env revision")
	}
	return recs, &row, nil
}

// values decrypts the current revision from the open set bucket.
func (s *Server) values(ctx context.Context, q *store.Q, b envset.Binding) ([]envset.Entry, error) {
	recs, row, err := s.revisionRecords(ctx, q, b)
	if err != nil || row == nil {
		return []envset.Entry{}, err
	}
	var out []envset.Entry
	err = s.withBucket(*row, func(bk seal.Bucket, k *seal.Key) error {
		var err error
		out, err = openEntries(bk, k, b.Set, recs)
		return err
	})
	if err != nil {
		return nil, err
	}
	if envset.CheckEntries(out) != nil {
		return nil, errConflict("damaged env revision")
	}
	if err := s.resealRelabelled(ctx, q, b, *row, recs, out); err != nil {
		return nil, err
	}
	return out, nil
}

// resealRelabelled seals the values of relabelled records (a rename at review or in the
// Vault: field s) again under their names, while the bucket is open anyway, and stores them
// in place of the old ciphertext in the same revision. Until then a relabelled record's name
// is not bound to its ciphertext (it is opened as s); afterwards it is again, as every other
// record's is, so a database writer can no longer move that value to another name.
func (s *Server) resealRelabelled(ctx context.Context, q *store.Q, b envset.Binding, row store.BucketRow, recs []envRecord, values []envset.Entry) error {
	var moved []envset.Entry
	for _, r := range recs {
		if r.S != "" {
			for _, e := range values {
				if e.Name == r.N {
					moved = append(moved, e)
				}
			}
		}
	}
	if len(moved) == 0 {
		return nil
	}
	sealed, err := s.sealEntries(s.sealBucket(row), b.Set, moved)
	if err != nil {
		return err
	}
	out := make([]envRecord, 0, len(recs))
	var names []string
	for _, r := range recs {
		if r.S != "" {
			names = append(names, r.N)
			r = sealed[slices.IndexFunc(sealed, func(x envRecord) bool { return x.N == r.N })]
		}
		out = append(out, r)
	}
	payload, err := recordsJSON(out)
	if err != nil {
		return err
	}
	if err = q.RekeyEnv(ctx, b.Set, b.Revision, payload, row.ID); err != nil {
		return err
	}
	return q.Audit(ctx, s.now(), "system", "env_reseal", "set:"+b.Set, fmt.Sprintf("%s revision=%d names=%s", b.Path, b.Revision, strings.Join(names, ",")))
}

// writeRevision stores the next revision of an env set from records.
//
// Every write path ends here, so this is where a name is checked once more: a record that
// is new in this revision, or stored under a new name, must have a deliverable name. Records
// the revision keeps as they were may hold a name blocked since (it stays withheld).
func (s *Server) writeRevision(ctx context.Context, q *store.Q, b envset.Binding, row store.BucketRow, recs []envRecord) error {
	if err := checkRecordLimits(recs); err != nil {
		return err
	}
	old, _, err := s.revisionRecords(ctx, q, b)
	if err != nil {
		return err
	}
	for _, r := range recs {
		kept := slices.ContainsFunc(old, func(o envRecord) bool { return o == r })
		if why := envset.BlockReason(r.N); !kept && why != "" {
			return errBad(r.N + " is blocked (" + why + "): rename it or drop it")
		}
	}
	payload, err := recordsJSON(recs)
	if err != nil {
		return err
	}
	blob := seal.RandomID()
	return q.ReplaceEnv(ctx, b, recordNames(recs), store.CipherRecord{Blob: blob[:], Payload: payload, Wrap: row.ID})
}

// mergeRecords applies an edit to records: new values come sealed already,
// unchanged entries keep their ciphertext.
func mergeRecords(old []envRecord, op string, sealed []envRecord, remove []string) []envRecord {
	m := map[string]envRecord{}
	if op != "import" {
		for _, r := range old {
			m[r.N] = r
		}
	}
	for _, r := range sealed {
		if op == "unset" {
			delete(m, r.N)
		} else {
			m[r.N] = r
		}
	}
	for _, n := range remove {
		delete(m, n)
	}
	out := make([]envRecord, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b envRecord) int { return strings.Compare(a.N, b.N) })
	return out
}

// ---- signer records ----

func signerFields(t store.VaultTarget) [][]byte {
	return [][]byte{[]byte(t.SetID), []byte(t.Scheme), t.PublicKey}
}

// ---- what an approval needs (§4.1) ----

func (s *Server) need(row store.BucketRow, holds ...bucketHold) bucketNeed {
	return bucketNeed{Bucket: row, Holds: append([]bucketHold{instantHold()}, holds...)}
}

// matchingStanding lists active standing rules that would approve r.
func (s *Server) matchingStanding(ctx context.Context, q *store.Q, r *store.Request) ([]*store.Standing, error) {
	if r.Kind == api.KindExec {
		return s.execStanding(ctx, q, r)
	}
	now := s.now()
	rules, err := q.ActiveStanding(ctx, r.HostID, now)
	if err != nil {
		return nil, err
	}
	cand := policy.Candidate{HostID: r.HostID, PeerAddress: r.PeerAddress, Kind: r.Kind, Target: r.TargetHost, LoginUser: r.LoginUser, TTL: r.TTLRequested, Scope: r.Scope, ScopeParams: r.ScopeParams, Mode: r.Mode}
	if r.Kind == api.KindCloudflare {
		// A rule approves requests for its own Cloudflare item only.
		if cand.SetID, err = q.RequestSet(ctx, r.ID); err != nil {
			return nil, err
		}
	}
	var out []*store.Standing
	for _, st := range rules {
		rule := policy.Rule{HostID: st.HostID, PeerAddress: st.PeerAddress, Kind: st.Kind, Target: st.TargetHost, LoginUser: st.LoginUser,
			MaxTTL: st.MaxTTL, ExpiresAt: st.ExpiresAt, Revoked: st.RevokedAt != nil, Scope: st.Scope, ScopeParams: st.ScopeParams, Mode: st.Mode}
		if r.Kind == api.KindCloudflare {
			rule.SetID = st.SetID
		}
		if !policy.Matches(rule, cand, now) {
			continue
		}
		if r.Kind == api.KindSSH {
			source, err := q.GetRequest(ctx, st.SourceRequestID)
			if err != nil || source.Principal != r.Principal || source.TargetAddress != r.TargetAddress || source.TargetPort != r.TargetPort || s.highRisk(r) {
				continue
			}
		}
		out = append(out, st)
	}
	return out, nil
}

// cfAutoFor reports whether r would have been auto-approved with the bucket open (and its
// scope's automatic approval has not lapsed or been turned off).
func (s *Server) cfAutoFor(ctx context.Context, q *store.Q, r *store.Request) bool {
	if r.Mode != api.CFModeProxy || !q.Scoped() {
		return false
	}
	b, err := q.BoundResource(ctx, r.HostID, r.ID, s.now())
	if err != nil {
		return false
	}
	l, err := s.limits(ctx, q, b, r.Scope)
	return err == nil && l.Auto && r.TTLRequested > 0 && r.TTLRequested <= l.Soft && s.autoInForce(ctx, q, api.AutoKindCloudflare, b.SetID+"/"+r.Scope, s.now())
}

// decisionNeeds derives the buckets of a request or enrollment decision from
// stored state and the signed choice.
func (s *Server) decisionNeeds(ctx context.Context, q *store.Q, a canon.Action) ([]bucketNeed, error) {
	if s.seal == nil || a.Action != canon.ActionApprove && a.Action != canon.ActionConfirm || a.Object != canon.ObjectRequest && a.Object != canon.ObjectEnrollment {
		return nil, nil
	}
	if err := s.bucketsReady(); err != nil {
		return nil, err
	}
	if a.Object == canon.ObjectEnrollment {
		row, err := s.caRow(ctx, q, seal.RoleInternalCA)
		if err != nil {
			return nil, err
		}
		return []bucketNeed{s.need(row)}, nil
	}
	r, err := q.GetRequest(ctx, a.ID)
	if err != nil {
		return nil, mapNotFound(err)
	}
	switch r.Kind {
	case api.KindBastion:
		// A root session's first approval signs nothing (decision 261210-190000-01): the CA
		// opens for the second, which issues the certificate.
		if a.Level == api.LevelRoot && a.Action == canon.ActionApprove {
			return nil, nil
		}
		// The SSH CA for the instant of signing: no hold afterwards, no standing rule re-armed.
		row, err := s.caRow(ctx, q, seal.RoleSSHCA)
		if err != nil {
			return nil, err
		}
		return []bucketNeed{s.need(row)}, nil
	case api.KindSSH, api.KindCloudflare, api.KindExec:
	default:
		return nil, errBad("unknown request kind")
	}
	now := s.now()
	standingUntil := time.Time{}
	switch {
	case a.StandingIndefinite:
		standingUntil = untilRevoked
	case a.StandingSeconds > 0:
		standingUntil = now.Add(secs(a.StandingSeconds))
	case a.StandingHours > 0:
		standingUntil = now.Add(time.Duration(a.StandingHours) * time.Hour)
	}
	var holds []bucketHold
	if a.StandingHours > 0 || a.StandingSeconds > 0 || a.StandingIndefinite {
		holds = append(holds, standingFromHold(r.ID, standingUntil))
	}
	rules, err := s.matchingStanding(ctx, q, r)
	if err != nil {
		return nil, err
	}
	for _, st := range rules {
		holds = append(holds, rearmHold(st))
	}
	if r.Kind == api.KindCloudflare {
		if r.Mode != api.CFModeProxy {
			return nil, nil
		}
		set, err := q.RequestSet(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		row, err := s.cfRowOf(ctx, q, set)
		if err != nil {
			return nil, err
		}
		grantUntil := now.Add(secs(a.TTLSeconds))
		if a.Indefinite {
			grantUntil = untilRevoked
		}
		holds = append(holds, s.cfGrantHold(r.ID, grantUntil))
		if s.cfAutoFor(ctx, q, r) {
			h := s.cfAutoHoldOf(ctx, q, set)
			h.Reason = "re-arms Cloudflare auto-approval until restart"
			holds = append(holds, h)
		}
		return []bucketNeed{s.need(row, holds...)}, nil
	}
	if h, ok := s.execAutoHoldFor(ctx, q, r); ok {
		holds = append(holds, h)
	}
	row, err := s.caRow(ctx, q, seal.RoleSSHCA)
	if err != nil {
		return nil, err
	}
	return []bucketNeed{s.need(row, holds...)}, nil
}

// addDecisionHolds keeps the buckets of an applied decision open for what it
// created (window confirm, batch): only buckets already open gain holds.
func (s *Server) addDecisionHolds(ctx context.Context, a canon.Action) {
	if !s.sealServing() || a.Action != canon.ActionApprove {
		return
	}
	needs, err := s.decisionNeeds(ctx, s.store.Q(), a)
	if err != nil {
		return
	}
	for _, n := range needs {
		var keep []bucketHold
		for _, h := range n.Holds {
			if h.Kind != "instant" {
				keep = append(keep, h)
			}
		}
		if len(keep) > 0 {
			s.seal.pool.hold(bucketSealID(n.Bucket), keep...)
		}
	}
}

// ---- reconcile and paused users ----

// reconcileHolds drops holds whose grant, rule, release, signing grant or
// window is no longer live, and turns "standing-from:<request>" into the
// rule's own hold. It runs every 15 s and after every revoke-like event.
func (s *Server) reconcileHolds(ctx context.Context) {
	if !s.sealServing() {
		return
	}
	z := s.seal
	z.pool.expire(s.now())
	z.capabilities.expire(s.now())
	z.orgScopes.expire(s.now())
	q := s.store.Q()
	dead := map[string]bool{}
	for id, holds := range z.pool.allHolds() {
		for _, h := range holds {
			live, repl := s.holdLive(ctx, q, h)
			if repl != nil {
				z.pool.hold(id, *repl)
				live = false
			}
			if !live {
				dead[h.Ref] = true
			}
		}
	}
	if len(dead) > 0 {
		z.pool.drop(func(_ seal.ID, h bucketHold) bool { return dead[h.Ref] })
	}
}

func (s *Server) holdLive(ctx context.Context, q *store.Q, h bucketHold) (bool, *bucketHold) {
	now := s.now()
	kind, id, _ := strings.Cut(h.Ref, ":")
	gone := func(err error) bool { return errors.Is(err, store.ErrNotFound) }
	switch kind {
	case "tap":
		return true, nil
	case "auto":
		// Until restart, Close all, or the policy no longer auto-approving. Fails
		// closed: a policy that cannot be read drops the hold.
		on, err := s.cfAutoOn(ctx, q, id)
		return on && err == nil, nil
	case "execauto":
		// Until restart, Close all, or the organisation's templates change.
		return s.execAutoLive(ctx, q, id), nil
	case "request":
		g, err := q.GrantByRequest(ctx, id)
		if err != nil {
			return !gone(err), nil
		}
		return g.Status(now) == api.StatusApproved, nil
	case "standing":
		st, err := q.GetStanding(ctx, id)
		if err != nil {
			return !gone(err), nil
		}
		return st.RevokedAt == nil && now.Before(st.ExpiresAt), nil
	case "standing-from":
		rules, err := q.ActiveStanding(ctx, 0, now)
		if err != nil {
			return true, nil
		}
		for _, st := range rules {
			if st.SourceRequestID == id {
				h := standingHold(st)
				return true, &h
			}
		}
		return false, nil
	case "env":
		r, _, err := q.EnvRelease(ctx, id, false)
		if err != nil {
			return !gone(err), nil
		}
		return r.Status == "approved" && !r.Consumed && r.Until > now.UnixMilli(), nil
	case "envstanding":
		_, err := q.EnvStanding(ctx, id, now)
		return err == nil || !gone(err), nil
	case "sign":
		r, _, err := q.SignRequest(ctx, id, false)
		if err != nil {
			return !gone(err), nil
		}
		return r.Status == "approved" && r.Until > now.UnixMilli(), nil
	case "gh", "ghstanding":
		return s.ghHoldLive(ctx, q, kind, id), nil
	case "sshstanding":
		_, err := q.SSHStandingRule(ctx, id, now)
		return err == nil || !gone(err), nil
	case "fj", "fjstanding", "fjissue":
		return s.fjHoldLive(ctx, q, kind, id), nil
	case "lin", "linstanding":
		return s.linHoldLive(ctx, q, kind, id), nil
	case "window":
		p := &s.seal.windows
		p.Lock()
		defer p.Unlock()
		w := p.active[id]
		return w != nil && w.live(now), nil
	}
	return false, nil
}

// liveUsers are the grants, releases, signing grants and standing rules that
// need this bucket: its holds when open, its paused users when closed.
func (s *Server) liveUsers(ctx context.Context, q *store.Q, row store.BucketRow) ([]bucketHold, error) {
	now := s.now()
	var out []bucketHold
	switch row.Kind {
	case seal.RoleSSHCA, seal.RoleCFProxy:
		rules, err := q.ActiveStanding(ctx, 0, now)
		if err != nil {
			return nil, err
		}
		// A cf-proxy bucket is one Cloudflare item's: only what is bound to its set.
		ofItem := func(request string) bool {
			if !q.Scoped() {
				return true
			}
			set, err := q.RequestSet(ctx, request)
			return err == nil && (set == row.Ref || set == "" && s.cfIsPersonalSet(row.Ref))
		}
		for _, st := range rules {
			if row.Kind == seal.RoleSSHCA && (st.Kind == api.KindSSH || st.Kind == api.KindExec) || row.Kind == seal.RoleCFProxy && st.Kind == api.KindCloudflare && st.Mode == api.CFModeProxy && ofItem(st.SourceRequestID) {
				out = append(out, standingHold(st))
			}
		}
		if row.Kind == seal.RoleCFProxy {
			gs, err := q.ActiveGrants(ctx, now)
			if err != nil {
				return nil, err
			}
			for _, g := range gs {
				if g.Kind == api.KindCloudflare && g.Mode == api.CFModeProxy && ofItem(g.RequestID) {
					out = append(out, s.cfGrantHold(g.RequestID, g.NotAfter))
				}
			}
		}
	case "env-set":
		rs, err := q.OwnerEnvReleases(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			if r.Set == row.Ref && r.Status == "approved" && !r.Consumed && r.Until > now.UnixMilli() {
				out = append(out, s.envHold(r.ID, r.Until))
			}
		}
		rules, err := q.ActiveEnvStanding(ctx, 0, row.Ref, now)
		if err != nil {
			return nil, err
		}
		for _, st := range rules {
			out = append(out, envStandingHold(st))
		}
	case "signer":
		rs, err := q.OwnerSignRequests(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			if r.Set == row.Ref && r.Status == "approved" && r.Until > now.UnixMilli() {
				out = append(out, signHold(r.ID, time.UnixMilli(r.Until)))
			}
		}
		gh, err := s.ghLiveHolds(ctx, q, row.Ref)
		if err != nil {
			return nil, err
		}
		out = append(out, gh...)
		ssh, err := s.sshStandingLiveHolds(ctx, q, row.Ref)
		if err != nil {
			return nil, err
		}
		out = append(out, ssh...)
		fj, err := s.fjLiveHolds(ctx, q, row.Ref)
		if err != nil {
			return nil, err
		}
		out = append(out, fj...)
		lin, err := s.linLiveHolds(ctx, q, row.Ref)
		if err != nil {
			return nil, err
		}
		out = append(out, lin...)
	}
	return out, nil
}

func holdPlan(h bucketHold) string {
	if h.Until.IsZero() {
		return h.Reason
	}
	return fmt.Sprintf("%s until %s", h.Reason, h.Until.UTC().Format(time.RFC3339))
}

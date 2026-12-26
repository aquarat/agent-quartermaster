// Package store is aqmasd's SQLite persistence (pure-Go modernc.org/sqlite, WAL, foreign keys,
// numbered migrations). It stores no private keys and no bearer secrets: web sessions and enroll
// codes are kept as SHA-256 hashes only.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/nickname"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a state transition is not possible (already decided, used, ...).
var ErrConflict = errors.New("conflict")

// Store wraps the database.
type Store struct {
	db     *sql.DB
	scoped bool
	limits func() Limits // the configured ceilings of rules (SetLimits); nil: DefaultLimits
}

// querier is satisfied by *sql.DB and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Q runs queries against either the database or a transaction.
type Q struct {
	q      querier
	scoped bool
	limits func() Limits
}

// Open opens (creating if needed) the database at path and applies migrations.
func Open(path string) (*Store, error) {
	v := url.Values{}
	v.Add("_pragma", "foreign_keys(1)")
	v.Add("_pragma", "journal_mode(WAL)")
	v.Add("_pragma", "busy_timeout(10000)")
	v.Add("_pragma", "synchronous(NORMAL)")
	// Freed pages are zeroed: removed wraps and records do not linger (docs/BUCKETS.md §7).
	v.Add("_pragma", "secure_delete(1)")
	v.Add("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+v.Encode())
	if err != nil {
		return nil, err
	}
	// One connection: serialises writers, avoids SQLITE_BUSY between our own goroutines.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.markDenyLegacy(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// DB exposes the underlying database (tests and diagnostics).
func (s *Store) DB() *sql.DB { return s.db }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	var fk int
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		return err
	}
	if fk != 1 {
		return errors.New("store: foreign keys not enabled")
	}
	var ver int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&ver); err != nil {
		return err
	}
	if ver > len(migrations) {
		// Version 6 is applied exclusively by the supervised signed cutover.
		// Opening a schema-5 store must never select it (self-update rollback).
		if ver >= 6 && ver <= SchemaBuckets && len(migrations) == 5 {
			if ver >= 8 {
				var marker int
				if err := s.db.QueryRowContext(ctx, `SELECT singleton FROM seal_active WHERE singleton=1`).Scan(&marker); err != nil {
					return fmt.Errorf("store: incomplete sealed activation: %w", err)
				}
			}
			var marker int
			if err := s.db.QueryRowContext(ctx, `SELECT singleton FROM personal_cutover WHERE singleton=1`).Scan(&marker); err != nil {
				return fmt.Errorf("store: incomplete personal cutover: %w", err)
			}
			s.scoped = true
			if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS relaxed_proxy_scopes(set_id TEXT NOT NULL REFERENCES credential_sets(id),scope TEXT NOT NULL,revision INTEGER NOT NULL,PRIMARY KEY(set_id,scope,revision)) STRICT`); err != nil {
				return err
			}
			if _, err := s.db.ExecContext(ctx, orgFlagsDDL); err != nil {
				return err
			}
			if _, err := s.db.ExecContext(ctx, execDDL); err != nil {
				return err
			}
			if _, err := s.db.ExecContext(ctx, cfItemsDDL); err != nil {
				return err
			}
			return upgradeRequestsView(ctx, s.db)
		}
		return fmt.Errorf("store: database schema version %d is newer than this binary (%d)", ver, len(migrations))
	}
	for i := ver; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
		if i+1 == 3 {
			if err := fixPasskeyNames(ctx, tx); err != nil {
				tx.Rollback()
				return fmt.Errorf("store: migration 3: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// fixPasskeyNames (migration 3) gives every passkey a nickname that passes nickname.Normalize
// and is unique ignoring case: a valid existing name is kept (normalised) unless an earlier
// passkey already has it; otherwise the row becomes "Passkey N" (N = its position in
// registration order, or the next free number).
func fixPasskeyNames(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "SELECT id, name FROM passkeys ORDER BY id")
	if err != nil {
		return err
	}
	type row struct {
		id   int64
		name string
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var kept []string
	taken := func(c string) bool {
		for _, k := range kept {
			if nickname.Same(k, c) {
				return true
			}
		}
		return false
	}
	// Valid names first (in order), so a later "Passkey N" never collides with them.
	want := make([]string, len(all))
	for i, r := range all {
		if n, err := nickname.Normalize(r.name); err == nil && !taken(n) {
			want[i] = n
			kept = append(kept, n)
		}
	}
	for i := range all {
		if want[i] == "" {
			for n := i + 1; ; n++ {
				if c := fmt.Sprintf("Passkey %d", n); !taken(c) {
					want[i] = c
					break
				}
			}
			kept = append(kept, want[i])
		}
	}
	for i, r := range all {
		if want[i] != r.name {
			if _, err := tx.ExecContext(ctx, "UPDATE passkeys SET name = ? WHERE id = ?", want[i], r.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// Q returns a querier on the database (do not use inside Tx callbacks).
func (s *Store) Q() *Q { return &Q{s.db, s.scoped, s.limits} }

// Tx runs fn in an IMMEDIATE transaction. Inside fn, use only the given *Q.
func (s *Store) Tx(ctx context.Context, fn func(q *Q) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Q{tx, s.scoped, s.limits}); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

func fromNullMS(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMS(v.Int64)
	return &t
}

func nullMS(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ms(*t)
}

func one(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// ---- meta ----

// Meta returns a meta value or ErrNotFound.
func (q *Q) Meta(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := q.q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	return v, notFound(err)
}

// SetMetaIfAbsent stores value unless key exists, and returns the stored value.
func (q *Q) SetMetaIfAbsent(ctx context.Context, key string, value []byte) ([]byte, error) {
	if _, err := q.q.ExecContext(ctx, "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", key, value); err != nil {
		return nil, err
	}
	return q.Meta(ctx, key)
}

// ---- audit ----

// Audit appends an audit entry. Never pass secrets in detail.
func (q *Q) Audit(ctx context.Context, at time.Time, actor, action, object, detail string) error {
	_, err := q.q.ExecContext(ctx, "INSERT INTO audit(at, actor, action, object, detail) VALUES (?, ?, ?, ?, ?)",
		ms(at), actor, action, object, detail)
	return err
}

// RecentAudit returns the newest n audit entries, newest first.
func (q *Q) RecentAudit(ctx context.Context, n int) ([]api.AuditEntry, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT at, actor, action, object, detail FROM audit ORDER BY id DESC LIMIT ?", n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.AuditEntry{}
	for rows.Next() {
		var e api.AuditEntry
		var at int64
		if err := rows.Scan(&at, &e.Actor, &e.Action, &e.Object, &e.Detail); err != nil {
			return nil, err
		}
		e.At = fromMS(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- expiry ----

// ExpireStale marks undecided requests/enrollments past their expiry as expired and deletes
// spent challenges and sessions. It returns how many requests+enrollments it expired.
func (q *Q) ExpireStale(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	for _, stmt := range []string{
		"UPDATE requests SET status = 'expired', decided_at = ? WHERE status = 'pending' AND expires_at <= ?",
		"UPDATE enrollments SET status = 'expired', decided_at = ? WHERE status = 'pending' AND expires_at <= ?",
	} {
		res, err := q.q.ExecContext(ctx, stmt, ms(now), ms(now))
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	cut := ms(now.Add(-time.Hour))
	if _, err := q.q.ExecContext(ctx, "DELETE FROM challenges WHERE expires_at < ?", cut); err != nil {
		return total, err
	}
	if _, err := q.q.ExecContext(ctx, "DELETE FROM web_sessions WHERE expires_at < ?", ms(now)); err != nil {
		return total, err
	}
	return total, nil
}

// ---- enrollments ----

// Enrollment is a host enrollment request.
type Enrollment struct {
	Class          string
	ID             string
	Hostname       string
	CSRPEM         string
	KeyFingerprint string
	SSHHostKeyFPs  []string
	Note           string
	PeerAddress    string
	Status         string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	DecidedAt      *time.Time
	DecisionNote   string
	CertPEM        string
	CertDelivered  bool
	PollTokenHash  string // SHA-256 hex of the enroller's poll token
}

const enrollCols = "id, hostname, csr_pem, key_fingerprint, ssh_host_key_fps, note, peer_address, status, created_at, expires_at, decided_at, decision_note, cert_pem, cert_delivered, poll_token_hash, class"

func scanEnrollment(sc interface{ Scan(...any) error }) (*Enrollment, error) {
	var e Enrollment
	var fps string
	var created, expires int64
	var decided sql.NullInt64
	var delivered int
	if err := sc.Scan(&e.ID, &e.Hostname, &e.CSRPEM, &e.KeyFingerprint, &fps, &e.Note, &e.PeerAddress, &e.Status,
		&created, &expires, &decided, &e.DecisionNote, &e.CertPEM, &delivered, &e.PollTokenHash, &e.Class); err != nil {
		return nil, notFound(err)
	}
	_ = json.Unmarshal([]byte(fps), &e.SSHHostKeyFPs)
	e.CreatedAt, e.ExpiresAt, e.DecidedAt = fromMS(created), fromMS(expires), fromNullMS(decided)
	e.CertDelivered = delivered != 0
	return &e, nil
}

// InsertEnrollment stores a new pending enrollment.
func (q *Q) InsertEnrollment(ctx context.Context, e *Enrollment) error {
	fps, _ := json.Marshal(e.SSHHostKeyFPs)
	if e.SSHHostKeyFPs == nil {
		fps = []byte("[]")
	}
	if e.Class == "" {
		e.Class = api.ClassAgent
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO enrollments(id, hostname, csr_pem, key_fingerprint, ssh_host_key_fps, note, peer_address, status, created_at, expires_at, poll_token_hash,class)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?,?)`,
		e.ID, e.Hostname, e.CSRPEM, e.KeyFingerprint, string(fps), e.Note, e.PeerAddress, ms(e.CreatedAt), ms(e.ExpiresAt), e.PollTokenHash, e.Class)
	return err
}

// GetEnrollment loads one enrollment.
func (q *Q) GetEnrollment(ctx context.Context, id string) (*Enrollment, error) {
	return scanEnrollment(q.q.QueryRowContext(ctx, "SELECT "+enrollCols+" FROM enrollments WHERE id = ?", id))
}

// PendingEnrollments lists undecided, unexpired enrollments, oldest first.
func (q *Q) PendingEnrollments(ctx context.Context, now time.Time) ([]*Enrollment, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+enrollCols+" FROM enrollments WHERE status = 'pending' AND expires_at > ? ORDER BY created_at", ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Enrollment
	for rows.Next() {
		e, err := scanEnrollment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountPendingEnrollments counts undecided, unexpired enrollments.
func (q *Q) CountPendingEnrollments(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM enrollments WHERE status = 'pending' AND expires_at > ?", ms(now)).Scan(&n)
	return n, err
}

// CountPendingEnrollmentsFrom counts undecided, unexpired enrollments from one peer address.
func (q *Q) CountPendingEnrollmentsFrom(ctx context.Context, peer string, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM enrollments WHERE status = 'pending' AND expires_at > ? AND peer_address = ?", ms(now), peer).Scan(&n)
	return n, err
}

// EnrollmentPeer is the source of one enrollment that counts against the enrollment limits.
type EnrollmentPeer struct {
	Address string
	Pending bool // undecided and unexpired; otherwise refused or lapsed since the time asked for
}

// EnrollmentPeers lists the enrollments that count against the limits at now: the undecided,
// unexpired ones, and those made after since that were not approved (denied, expired).
func (q *Q) EnrollmentPeers(ctx context.Context, now, since time.Time) ([]EnrollmentPeer, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT peer_address, status = 'pending' AND expires_at > ?1 FROM enrollments
		WHERE (status = 'pending' AND expires_at > ?1) OR (status <> 'approved' AND created_at > ?2)`, ms(now), ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentPeer
	for rows.Next() {
		var p EnrollmentPeer
		if err := rows.Scan(&p.Address, &p.Pending); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// CountPendingRequests counts undecided, unexpired requests of one host.
func (q *Q) CountPendingRequests(ctx context.Context, hostID int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM requests WHERE status = 'pending' AND expires_at > ? AND host_id = ?", ms(now), hostID).Scan(&n)
	return n, err
}

// CountWaitedRequests counts the requests of one host made after t that waited for the owner,
// whatever became of them. A request approved in the transaction that made it (a standing
// rule, a template, an automatic scope) is the only kind whose decision carries the time of
// its creation while it is approved (or its grant revoked): the owner's tap always comes
// later, and a request cancelled, denied or expired counts whatever its times.
func (q *Q) CountWaitedRequests(ctx context.Context, hostID int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE host_id = ? AND created_at > ?
		AND NOT (status IN ('approved','revoked') AND decided_at IS NOT NULL AND decided_at = created_at)`, hostID, ms(t)).Scan(&n)
	return n, err
}

// DecideEnrollment moves a pending, unexpired enrollment to approved/denied.
func (q *Q) DecideEnrollment(ctx context.Context, id, status, note, certPEM string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE enrollments SET status = ?, decision_note = ?, cert_pem = ?, decided_at = ?
		WHERE id = ? AND status = 'pending' AND expires_at > ?`, status, note, certPEM, ms(now), id, ms(now)))
}

// MarkCertDelivered records that the client certificate was handed out (returned once).
func (q *Q) MarkCertDelivered(ctx context.Context, id string) (bool, error) {
	res, err := q.q.ExecContext(ctx, "UPDATE enrollments SET cert_delivered = 1 WHERE id = ? AND status = 'approved' AND cert_delivered = 0", id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ---- hosts ----

// Host is an enrolled host identity (one client certificate).
type Host struct {
	Class        string
	ID           int64
	Name         string
	CertSHA256   string
	EnrollmentID string
	CreatedAt    time.Time
	NotAfter     time.Time
	RevokedAt    *time.Time
}

const hostCols = "id, name, cert_sha256, enrollment_id, created_at, not_after, revoked_at, (SELECT class FROM enrollments WHERE id=hosts.enrollment_id)"

func scanHost(sc interface{ Scan(...any) error }) (*Host, error) {
	var h Host
	var created, notAfter int64
	var revoked sql.NullInt64
	if err := sc.Scan(&h.ID, &h.Name, &h.CertSHA256, &h.EnrollmentID, &created, &notAfter, &revoked, &h.Class); err != nil {
		return nil, notFound(err)
	}
	h.CreatedAt, h.NotAfter, h.RevokedAt = fromMS(created), fromMS(notAfter), fromNullMS(revoked)
	return &h, nil
}

// HostByCert finds the host whose client certificate has this DER SHA-256.
func (q *Q) HostByCert(ctx context.Context, certSHA256 string) (*Host, error) {
	return scanHost(q.q.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE cert_sha256 = ?", certSHA256))
}

// ActiveHostByName finds the non-revoked host with this name.
func (q *Q) ActiveHostByName(ctx context.Context, name string) (*Host, error) {
	return scanHost(q.q.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE name = ? AND revoked_at IS NULL", name))
}

// GetHost loads a host by id.
func (q *Q) GetHost(ctx context.Context, id int64) (*Host, error) {
	return scanHost(q.q.QueryRowContext(ctx, "SELECT "+hostCols+" FROM hosts WHERE id = ?", id))
}

// InsertHost records a new host identity.
func (q *Q) InsertHost(ctx context.Context, h *Host) (int64, error) {
	res, err := q.q.ExecContext(ctx, "INSERT INTO hosts(name, cert_sha256, enrollment_id, created_at, not_after) VALUES (?, ?, ?, ?, ?)",
		h.Name, h.CertSHA256, h.EnrollmentID, ms(h.CreatedAt), ms(h.NotAfter))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// RevokeHost marks a host identity revoked and revokes its standing approvals and its
// Cloudflare grants (the sweeper then deletes their child tokens upstream; SSH certificates
// cannot be recalled and stay as they are).
func (q *Q) RevokeHost(ctx context.Context, id int64, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, "UPDATE hosts SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", ms(now), id)); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, "UPDATE standing SET revoked_at = ? WHERE host_id = ? AND revoked_at IS NULL", ms(now), id); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, `UPDATE requests SET status = 'revoked' WHERE status = 'approved' AND id IN
		(SELECT request_id FROM grants WHERE host_id = ? AND kind = 'cloudflare' AND revoked_at IS NULL)`, id); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, "UPDATE grants SET revoked_at = ? WHERE host_id = ? AND kind = 'cloudflare' AND revoked_at IS NULL", ms(now), id); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, "UPDATE requests SET status = 'expired', decision_note = 'host identity revoked', decided_at = ? WHERE host_id = ? AND status = 'pending'", ms(now), id); err != nil {
		return err
	}
	// What the host proposed to store ends with its identity, sealed values
	// included (the table exists once a 0.11.0 broker has served a sealed store).
	var proposals int
	if err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='env_proposals'`).Scan(&proposals); err != nil || proposals == 0 {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE env_proposals SET status='superseded',payload=NULL,bucket=NULL WHERE status='pending' AND host=?`, id)
	return err
}

// ---- requests ----

// Request is an access request.
type Request struct {
	Principal                      string
	RequestedTarget, TargetAddress string
	TargetPort                     int
	ID                             string
	HostID                         int64
	HostName                       string
	PeerAddress                    string
	Kind                           string
	TargetHost                     string
	LoginUser                      string
	PublicKey                      string
	KeyFingerprint                 string
	Reason                         string
	Requester                      api.Requester
	TTLRequested                   int
	Status                         string
	CreatedAt                      time.Time
	ExpiresAt                      time.Time
	DecidedAt                      *time.Time
	DecisionNote                   string
	StandingID                     string
	// Kind "cloudflare" (milestone 2): scope, canonical scope_params, mode and, in token mode,
	// the child token's IP condition (sorted CIDRs joined by ",") as it will be signed.
	Scope       string
	ScopeParams string
	Mode        string
	IPCondition string
}

const reqCols = "id, host_id, host_name, peer_address, kind, target_host, login_user, public_key, key_fingerprint, reason, requester_json, ttl_requested, status, created_at, expires_at, decided_at, decision_note, standing_id, scope, scope_params, mode, ip_condition, requested_target,target_address,target_port,principal"

func scanRequest(sc interface{ Scan(...any) error }) (*Request, error) {
	var r Request
	var reqJSON string
	var created, expires int64
	var decided sql.NullInt64
	var standing sql.NullString
	if err := sc.Scan(&r.ID, &r.HostID, &r.HostName, &r.PeerAddress, &r.Kind, &r.TargetHost, &r.LoginUser, &r.PublicKey,
		&r.KeyFingerprint, &r.Reason, &reqJSON, &r.TTLRequested, &r.Status, &created, &expires, &decided, &r.DecisionNote, &standing,
		&r.Scope, &r.ScopeParams, &r.Mode, &r.IPCondition, &r.RequestedTarget, &r.TargetAddress, &r.TargetPort, &r.Principal); err != nil {
		return nil, notFound(err)
	}
	_ = json.Unmarshal([]byte(reqJSON), &r.Requester)
	r.CreatedAt, r.ExpiresAt, r.DecidedAt = fromMS(created), fromMS(expires), fromNullMS(decided)
	r.StandingID = standing.String
	return &r, nil
}

// InsertRequest stores a new request with the given status.
func (q *Q) InsertRequest(ctx context.Context, r *Request) error {
	rj, _ := json.Marshal(r.Requester)
	var standing any
	if r.StandingID != "" {
		standing = r.StandingID
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO requests(`+reqCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.HostID, r.HostName, r.PeerAddress, r.Kind, r.TargetHost, r.LoginUser, r.PublicKey, r.KeyFingerprint, r.Reason,
		string(rj), r.TTLRequested, r.Status, ms(r.CreatedAt), ms(r.ExpiresAt), nullMS(r.DecidedAt), r.DecisionNote, standing,
		r.Scope, r.ScopeParams, r.Mode, r.IPCondition, r.RequestedTarget, r.TargetAddress, r.TargetPort, r.Principal)
	return err
}

// GetRequest loads one request.
func (q *Q) GetRequest(ctx context.Context, id string) (*Request, error) {
	return scanRequest(q.q.QueryRowContext(ctx, "SELECT "+reqCols+" FROM requests WHERE id = ?", id))
}

// PendingRequests lists undecided, unexpired requests, oldest first.
func (q *Q) PendingRequests(ctx context.Context, now time.Time) ([]*Request, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+reqCols+" FROM requests WHERE status = 'pending' AND expires_at > ? ORDER BY created_at", ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Request
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecideRequest moves a pending, unexpired request to approved or denied.
func (q *Q) DecideRequest(ctx context.Context, id, status, note string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE requests SET status = ?, decision_note = ?, decided_at = ?
		WHERE id = ? AND status = 'pending' AND expires_at > ?`, status, note, ms(now), id, ms(now)))
}

// CancelRequest moves a pending request of hostID to cancelled.
func (q *Q) CancelRequest(ctx context.Context, id string, hostID int64, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE requests SET status = 'cancelled', decision_note = 'cancelled by requester', decided_at = ?
		WHERE id = ? AND host_id = ? AND status = 'pending'`, ms(now), id, hostID))
}

// MarkRequestRevoked marks an approved request revoked (its grant was revoked).
func (q *Q) MarkRequestRevoked(ctx context.Context, id string) error {
	_, err := q.q.ExecContext(ctx, "UPDATE requests SET status = 'revoked' WHERE id = ? AND status = 'approved'", id)
	return err
}

// CountSimilar counts approved requests from the same host for the same target and user since t.
func (q *Q) CountSimilar(ctx context.Context, hostID int64, target, user string, since time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE host_id = ? AND target_host = ? AND login_user = ?
		AND status IN ('approved','revoked') AND created_at >= ?`, hostID, target, user, ms(since)).Scan(&n)
	return n, err
}

// CountSimilarScope counts approved Cloudflare requests from the same host for the same scope
// since t (similar_recent on a Cloudflare card).
func (q *Q) CountSimilarScope(ctx context.Context, hostID int64, scope string, since time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE host_id = ? AND kind = 'cloudflare' AND scope = ?
		AND status IN ('approved','revoked') AND created_at >= ?`, hostID, scope, ms(since)).Scan(&n)
	return n, err
}

// ---- grants ----

// Grant is an issued credential.
type Grant struct {
	Serial      int64
	ID          string
	RequestID   string
	HostID      int64
	HostName    string
	Kind        string
	TargetHost  string
	LoginUser   string
	Principals  []string
	Certificate string
	NotBefore   time.Time
	NotAfter    time.Time
	RevokedAt   *time.Time
	// PeerAddress is the address of the request that created the grant.
	PeerAddress string
	// Kind "cloudflare" (milestone 2).
	Scope       string
	ScopeParams string
	Mode        string
	IPCondition string // token mode: sorted CIDRs joined by ","
	// Token mode: the child token's upstream id (never its value), whether it was handed out,
	// and when aqmasd deleted it upstream.
	TokenID        string
	TokenDelivered bool
	TokenDeletedAt *time.Time
	// SetID is the set the grant's request was bound to (filled by ActiveProxyGrants on a
	// scoped store: the Cloudflare item the proxy serves it with).
	SetID string
}

// Active reports whether the grant is usable at now (not revoked, inside its validity).
func (g *Grant) Active(now time.Time) bool {
	return g.RevokedAt == nil && !now.Before(g.NotBefore) && now.Before(g.NotAfter)
}

// Status derives the grant status at now.
func (g *Grant) Status(now time.Time) string {
	switch {
	case g.RevokedAt != nil:
		return api.StatusRevoked
	case !now.Before(g.NotAfter):
		return api.StatusExpired
	}
	return api.StatusApproved
}

const grantCols = "serial, id, request_id, host_id, host_name, kind, target_host, login_user, principals, certificate, not_before, not_after, revoked_at, " +
	"peer_address, scope, scope_params, mode, ip_condition, token_id, token_delivered, token_deleted_at"

func scanGrant(sc interface{ Scan(...any) error }) (*Grant, error) {
	var g Grant
	var principals string
	var nb, na int64
	var revoked, tokenDeleted sql.NullInt64
	var delivered int
	if err := sc.Scan(&g.Serial, &g.ID, &g.RequestID, &g.HostID, &g.HostName, &g.Kind, &g.TargetHost, &g.LoginUser,
		&principals, &g.Certificate, &nb, &na, &revoked,
		&g.PeerAddress, &g.Scope, &g.ScopeParams, &g.Mode, &g.IPCondition, &g.TokenID, &delivered, &tokenDeleted); err != nil {
		return nil, notFound(err)
	}
	_ = json.Unmarshal([]byte(principals), &g.Principals)
	g.NotBefore, g.NotAfter, g.RevokedAt = fromMS(nb), fromMS(na), fromNullMS(revoked)
	g.TokenDelivered, g.TokenDeletedAt = delivered != 0, fromNullMS(tokenDeleted)
	return &g, nil
}

// InsertGrant reserves a grant row and returns its serial; fill the certificate with SetGrantCert.
func (q *Q) InsertGrant(ctx context.Context, g *Grant) (int64, error) {
	pj, _ := json.Marshal(g.Principals)
	if g.Principals == nil {
		pj = []byte("[]")
	}
	res, err := q.q.ExecContext(ctx, `INSERT INTO grants(id, request_id, host_id, host_name, kind, target_host, login_user, principals, certificate, not_before, not_after,
			peer_address, scope, scope_params, mode, ip_condition)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.ID, g.RequestID, g.HostID, g.HostName, g.Kind, g.TargetHost, g.LoginUser, string(pj), g.Certificate, ms(g.NotBefore), ms(g.NotAfter),
		g.PeerAddress, g.Scope, g.ScopeParams, g.Mode, g.IPCondition)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetGrantCert stores the signed certificate (public data) for a grant.
func (q *Q) SetGrantCert(ctx context.Context, serial int64, cert string) error {
	return one(q.q.ExecContext(ctx, "UPDATE grants SET certificate = ? WHERE serial = ?", cert, serial))
}

// GrantByRequest loads the grant issued for a request.
func (q *Q) GrantByRequest(ctx context.Context, requestID string) (*Grant, error) {
	return scanGrant(q.q.QueryRowContext(ctx, "SELECT "+grantCols+" FROM grants WHERE request_id = ?", requestID))
}

// GetGrant loads a grant by id.
func (q *Q) GetGrant(ctx context.Context, id string) (*Grant, error) {
	return scanGrant(q.q.QueryRowContext(ctx, "SELECT "+grantCols+" FROM grants WHERE id = ?", id))
}

// HostGrants lists a host's grants, newest first; activeOnly limits to unexpired, unrevoked ones.
func (q *Q) HostGrants(ctx context.Context, hostID int64, activeOnly bool, now time.Time) ([]*Grant, error) {
	query := "SELECT " + grantCols + " FROM grants WHERE host_id = ?"
	args := []any{hostID}
	if activeOnly {
		query += " AND revoked_at IS NULL AND not_after > ?"
		args = append(args, ms(now))
	}
	query, args = q.personalOnly(query, args, "request_id", hostID, now)
	query += " ORDER BY serial DESC LIMIT 200"
	rows, err := q.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ActiveGrants lists unexpired, unrevoked grants of all hosts, newest first.
func (q *Q) ActiveGrants(ctx context.Context, now time.Time) ([]*Grant, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+grantCols+" FROM grants WHERE revoked_at IS NULL AND not_after > ? ORDER BY serial DESC LIMIT 200", ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// RevokeGrant marks a grant revoked (it cannot recall an issued certificate in M1).
func (q *Q) RevokeGrant(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, "UPDATE grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", ms(now), id))
}

func (q *Q) grants(ctx context.Context, where string, args ...any) ([]*Grant, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT "+grantCols+" FROM grants WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// activeCF is the condition for a usable Cloudflare grant at now (args: now, now).
const activeCF = "kind = 'cloudflare' AND revoked_at IS NULL AND not_before <= ? AND not_after > ?"

// ActiveProxyGrants returns those of ids that are hostID's active proxy-mode Cloudflare grants,
// in the order of ids (unknown, foreign, inactive and duplicate ids are skipped).
func (q *Q) ActiveProxyGrants(ctx context.Context, hostID int64, ids []string, now time.Time) ([]*Grant, error) {
	var out []*Grant
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		query, args := q.personalOnly("SELECT "+grantCols+" FROM grants WHERE id = ? AND host_id = ? AND mode = 'proxy' AND "+activeCF, []any{id, hostID, ms(now), ms(now)}, "request_id", hostID, now)
		g, err := scanGrant(q.q.QueryRowContext(ctx, query, args...))
		if errors.Is(err, ErrNotFound) {
			if q.scoped {
				return nil, nil
			} // mixed or unknown ID: reject the entire set alike
			continue
		}
		if err != nil {
			return nil, err
		}
		if g.SetID, err = q.RequestSet(ctx, g.RequestID); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// HasActiveCFGrant reports whether hostID holds any active Cloudflare grant (either mode).
// CountActiveCFGrantsLike counts hostID's active Cloudflare grants with this scope, canonical
// params and mode (caps auto-approved grants: an agent should reuse one, not mint many).
// On a scoped store only grants bound to set count (the cap is per Cloudflare item).
func (q *Q) CountActiveCFGrantsLike(ctx context.Context, hostID int64, set, scope, scopeParams, mode string, now time.Time) (int, error) {
	var n int
	query, args := q.personalOnly("SELECT count(*) FROM grants WHERE host_id = ? AND scope = ? AND scope_params = ? AND mode = ? AND "+activeCF, []any{hostID, scope, scopeParams, mode, ms(now), ms(now)}, "request_id", hostID, now)
	if q.scoped {
		query += " AND request_id IN (SELECT request_id FROM request_bindings WHERE set_id=?)"
		args = append(args, set)
	}
	err := q.q.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

// ActiveCFScopes lists the distinct scopes of hostID's active Cloudflare grants (either mode).
func (q *Q) ActiveCFScopes(ctx context.Context, hostID int64, now time.Time) ([]string, error) {
	return q.CFScopesAt(ctx, hostID, now, "", "")
}

// CFScopesAt lists the scopes of hostID's active Cloudflare grants; on a scoped store only
// those requested from peer and bound to set (one Cloudflare item).
func (q *Q) CFScopesAt(ctx context.Context, hostID int64, now time.Time, peer, set string) ([]string, error) {
	query, args := q.personalOnly("SELECT DISTINCT scope FROM grants WHERE host_id = ? AND "+activeCF, []any{hostID, ms(now), ms(now)}, "request_id", hostID, now)
	if q.scoped {
		query += " AND peer_address=? AND request_id IN (SELECT request_id FROM request_bindings WHERE set_id=?)"
		args = append(args, peer, set)
	}
	rows, err := q.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sc string
		if err := rows.Scan(&sc); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (q *Q) HasActiveCFGrant(ctx context.Context, hostID int64, now time.Time) (bool, error) {
	var n int
	query, args := q.personalOnly("SELECT count(*) FROM grants WHERE host_id = ? AND "+activeCF, []any{hostID, ms(now), ms(now)}, "request_id", hostID, now)
	err := q.q.QueryRowContext(ctx, query, args...).Scan(&n)
	return n > 0, err
}

// MarkTokenDelivering claims the first delivery of an active token-mode grant's child token:
// it sets token_delivered and reports whether this caller won (exactly one caller does).
func (q *Q) MarkTokenDelivering(ctx context.Context, id string, now time.Time) (bool, error) {
	res, err := q.q.ExecContext(ctx, "UPDATE grants SET token_delivered = 1 WHERE id = ? AND mode = 'token' AND token_delivered = 0 AND token_id = '' AND "+activeCF,
		id, ms(now), ms(now))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// UnmarkTokenDelivered undoes MarkTokenDelivering after a failed mint (the next poll retries).
func (q *Q) UnmarkTokenDelivered(ctx context.Context, id string) error {
	_, err := q.q.ExecContext(ctx, "UPDATE grants SET token_delivered = 0 WHERE id = ? AND token_id = ''", id)
	return err
}

// SetTokenID records the minted child token's upstream id.
func (q *Q) SetTokenID(ctx context.Context, id, tokenID string) error {
	return one(q.q.ExecContext(ctx, "UPDATE grants SET token_id = ? WHERE id = ? AND mode = 'token' AND token_id = ''", tokenID, id))
}

// TokenGrantsToDelete lists token-mode grants whose child token exists upstream (as far as
// aqmasd knows) but must not any more: revoked, or past not_after.
func (q *Q) TokenGrantsToDelete(ctx context.Context, now time.Time) ([]*Grant, error) {
	return q.grants(ctx, "kind = 'cloudflare' AND mode = 'token' AND token_id != '' AND token_deleted_at IS NULL AND (revoked_at IS NOT NULL OR not_after <= ?) ORDER BY serial LIMIT 500", ms(now))
}

// MarkTokenDeleted records that a grant's child token was deleted upstream.
func (q *Q) MarkTokenDeleted(ctx context.Context, id string, now time.Time) error {
	_, err := q.q.ExecContext(ctx, "UPDATE grants SET token_deleted_at = ? WHERE id = ? AND token_deleted_at IS NULL", ms(now), id)
	return err
}

// ---- standing approvals ----

// Standing is a standing approval ("approve similar requests for N hours").
type Standing struct {
	ID              string
	HostID          int64
	HostName        string
	Kind            string
	TargetHost      string
	LoginUser       string
	MaxTTL          int
	CreatedAt       time.Time
	ExpiresAt       time.Time
	RevokedAt       *time.Time
	Uses            int
	SourceRequestID string
	PeerAddress     string // address of the source request; later requests must come from it
	// Kind "cloudflare" (milestone 2): the exact scope, scope_params and mode it approves.
	Scope       string
	ScopeParams string
	Mode        string
	// SetID is the set the source request was bound to (scoped stores; "" otherwise): a
	// rule approves requests for that set only.
	SetID string
}

const standingCols = "id, host_id, host_name, kind, target_host, login_user, max_ttl, created_at, expires_at, revoked_at, uses, source_request_id, peer_address, scope, scope_params, mode"

func scanStanding(sc interface{ Scan(...any) error }) (*Standing, error) {
	var s Standing
	var created, expires int64
	var revoked sql.NullInt64
	if err := sc.Scan(&s.ID, &s.HostID, &s.HostName, &s.Kind, &s.TargetHost, &s.LoginUser, &s.MaxTTL, &created, &expires, &revoked, &s.Uses, &s.SourceRequestID, &s.PeerAddress,
		&s.Scope, &s.ScopeParams, &s.Mode); err != nil {
		return nil, notFound(err)
	}
	s.CreatedAt, s.ExpiresAt, s.RevokedAt = fromMS(created), fromMS(expires), fromNullMS(revoked)
	return &s, nil
}

// InsertStanding stores a standing approval.
func (q *Q) InsertStanding(ctx context.Context, s *Standing) error {
	// The longest finite rule any host class may have; "until revoked" only for Cloudflare,
	// where the organisation's policy offers it (the broker checks the policy).
	if forever := s.ExpiresAt.Year() == 9999; forever && s.Kind != "cloudflare" || !forever && ms(s.ExpiresAt)-ms(s.CreatedAt) > int64(q.ceilings().StandingMaxSeconds)*1000 {
		return ErrStandingCeiling
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO standing(id, host_id, host_name, kind, target_host, login_user, max_ttl, created_at, expires_at, source_request_id, peer_address,
			scope, scope_params, mode)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.HostID, s.HostName, s.Kind, s.TargetHost, s.LoginUser, s.MaxTTL, ms(s.CreatedAt), ms(s.ExpiresAt), s.SourceRequestID, s.PeerAddress,
		s.Scope, s.ScopeParams, s.Mode)
	return err
}

// GetStanding loads one standing approval.
func (q *Q) GetStanding(ctx context.Context, id string) (*Standing, error) {
	return scanStanding(q.q.QueryRowContext(ctx, "SELECT "+standingCols+" FROM standing WHERE id = ?", id))
}

// ActiveStanding lists unexpired, unrevoked standing approvals; hostID 0 means all hosts.
func (q *Q) ActiveStanding(ctx context.Context, hostID int64, now time.Time) ([]*Standing, error) {
	query := "SELECT " + standingCols + " FROM standing WHERE revoked_at IS NULL AND expires_at > ?"
	args := []any{ms(now)}
	if hostID != 0 {
		query += " AND host_id = ?"
		args = append(args, hostID)
		query, args = q.personalOnly(query, args, "source_request_id", hostID, now)
	}
	rows, err := q.q.QueryContext(ctx, query+" ORDER BY created_at", args...)
	if err != nil {
		return nil, err
	}
	var out []*Standing
	for rows.Next() {
		s, err := scanStanding(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, s)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, st := range out {
		if st.SetID, err = q.RequestSet(ctx, st.SourceRequestID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// UseStanding increments the use counter of an active standing approval.
func (q *Q) UseStanding(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, "UPDATE standing SET uses = uses + 1 WHERE id = ? AND revoked_at IS NULL AND expires_at > ?", id, ms(now)))
}

// RevokeStandingFromRequest revokes active standing approvals created by approving requestID.
func (q *Q) RevokeStandingFromRequest(ctx context.Context, requestID string, now time.Time) (int64, error) {
	res, err := q.q.ExecContext(ctx, "UPDATE standing SET revoked_at = ? WHERE source_request_id = ? AND revoked_at IS NULL", ms(now), requestID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeStanding revokes a standing approval.
func (q *Q) RevokeStanding(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, "UPDATE standing SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", ms(now), id))
}

// ---- passkeys ----

// Passkey is a stored WebAuthn credential (public data only).
type Passkey struct {
	ID             int64
	CredentialID   []byte
	CredentialJSON string
	Name           string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// Passkeys lists all passkeys.
func (q *Q) Passkeys(ctx context.Context) ([]*Passkey, error) {
	rows, err := q.q.QueryContext(ctx, "SELECT id, credential_id, credential_json, name, created_at, last_used_at FROM passkeys ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Passkey
	for rows.Next() {
		var p Passkey
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&p.ID, &p.CredentialID, &p.CredentialJSON, &p.Name, &created, &used); err != nil {
			return nil, err
		}
		p.CreatedAt, p.LastUsedAt = fromMS(created), fromNullMS(used)
		out = append(out, &p)
	}
	return out, rows.Err()
}

// CountPasskeys counts registered passkeys.
func (q *Q) CountPasskeys(ctx context.Context) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM passkeys").Scan(&n)
	return n, err
}

// InsertPasskey stores a new passkey.
func (q *Q) InsertPasskey(ctx context.Context, p *Passkey) (int64, error) {
	res, err := q.q.ExecContext(ctx, "INSERT INTO passkeys(credential_id, credential_json, name, created_at) VALUES (?, ?, ?, ?)",
		p.CredentialID, p.CredentialJSON, p.Name, ms(p.CreatedAt))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdatePasskeyAfterUse stores the updated credential (sign count, flags) after an assertion.
// It only succeeds if the stored credential is unchanged since it was read (oldJSON), so two
// concurrent assertions cannot both pass with the same counter.
func (q *Q) UpdatePasskeyAfterUse(ctx context.Context, credID []byte, oldJSON, newJSON string, now time.Time) (int64, error) {
	var id int64
	err := q.q.QueryRowContext(ctx, "UPDATE passkeys SET credential_json = ?, last_used_at = ? WHERE credential_id = ? AND credential_json = ? RETURNING id",
		newJSON, ms(now), credID, oldJSON).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrConflict
	}
	return id, err
}

// SessionPasskeyID returns the passkey row id a web session signed in with.
func (q *Q) SessionPasskeyID(ctx context.Context, sessionHash string) (int64, error) {
	var id int64
	err := q.q.QueryRowContext(ctx, "SELECT passkey_id FROM web_sessions WHERE hash = ?", sessionHash).Scan(&id)
	return id, notFound(err)
}

// RenamePasskey sets a passkey's nickname if it is still oldName (ErrConflict otherwise).
func (q *Q) RenamePasskey(ctx context.Context, id int64, oldName, newName string) error {
	return one(q.q.ExecContext(ctx, "UPDATE passkeys SET name = ? WHERE id = ? AND name = ?", newName, id, oldName))
}

// DeletePasskey removes a passkey and ends every web session that signed in with it. It
// returns how many sessions ended. ErrNotFound if the passkey does not exist.
func (q *Q) DeletePasskey(ctx context.Context, id int64) (int64, error) {
	res, err := q.q.ExecContext(ctx, "DELETE FROM web_sessions WHERE passkey_id = ?", id)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := one(q.q.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ?", id)); err != nil {
		if errors.Is(err, ErrConflict) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return n, nil
}

// ---- challenges ----

// Challenge is a stored WebAuthn ceremony (per-action approval, login or registration).
type Challenge struct {
	ID          string
	Purpose     string // action, login, register
	ObjectType  string
	ObjectID    string
	Canonical   string
	SessionData string // webauthn.SessionData JSON (login/register)
	SessionHash string // web session the challenge was issued to ("" for unauthenticated ceremonies)
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// InsertChallenge stores a challenge.
func (q *Q) InsertChallenge(ctx context.Context, c *Challenge) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO challenges(id, purpose, object_type, object_id, canonical, session_data, session_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Purpose, c.ObjectType, c.ObjectID, c.Canonical, c.SessionData, c.SessionHash, ms(c.CreatedAt), ms(c.ExpiresAt))
	return err
}

// ErrExpired is returned for a challenge or code past its expiry.
var ErrExpired = errors.New("expired")

// ConsumeChallenge atomically marks a challenge used and returns it. A challenge can be consumed
// once; an expired one is consumed and ErrExpired returned. Unknown or used: ErrNotFound.
func (q *Q) ConsumeChallenge(ctx context.Context, id, purpose string, now time.Time) (*Challenge, error) {
	var c Challenge
	var created, expires int64
	err := q.q.QueryRowContext(ctx, `UPDATE challenges SET used = 1 WHERE id = ? AND purpose = ? AND used = 0
		RETURNING id, purpose, object_type, object_id, canonical, session_data, session_hash, created_at, expires_at`, id, purpose).
		Scan(&c.ID, &c.Purpose, &c.ObjectType, &c.ObjectID, &c.Canonical, &c.SessionData, &c.SessionHash, &created, &expires)
	if err != nil {
		return nil, notFound(err)
	}
	c.CreatedAt, c.ExpiresAt = fromMS(created), fromMS(expires)
	if !now.Before(c.ExpiresAt) {
		return nil, ErrExpired
	}
	return &c, nil
}

// ChallengePending reports whether a challenge is still unused and unexpired.
func (q *Q) ChallengePending(ctx context.Context, id string, now time.Time) (bool, error) {
	var ok bool
	err := q.q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM challenges WHERE id=? AND used=0 AND expires_at>?)`, id, ms(now)).Scan(&ok)
	return ok, err
}

// ---- enroll codes ----

// InsertEnrollCode stores the hash of a one-time passkey enroll code.
func (q *Q) InsertEnrollCode(ctx context.Context, hash string, now, expires time.Time) error {
	_, err := q.q.ExecContext(ctx, "INSERT INTO enroll_codes(hash, created_at, expires_at) VALUES (?, ?, ?)", hash, ms(now), ms(expires))
	return err
}

// EnrollCodeValid reports whether an unused, unexpired code with this hash exists.
func (q *Q) EnrollCodeValid(ctx context.Context, hash string, now time.Time) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM enroll_codes WHERE hash = ? AND used_at IS NULL AND expires_at > ?", hash, ms(now)).Scan(&n)
	return n == 1, err
}

// ConsumeEnrollCode marks a valid code used; ErrConflict if it is not valid.
func (q *Q) ConsumeEnrollCode(ctx context.Context, hash string, now time.Time) error {
	return one(q.q.ExecContext(ctx, "UPDATE enroll_codes SET used_at = ? WHERE hash = ? AND used_at IS NULL AND expires_at > ?", ms(now), hash, ms(now)))
}

// ---- web sessions ----

// InsertSession stores a session by the hash of its cookie value.
func (q *Q) InsertSession(ctx context.Context, hash string, passkeyID int64, accessSub string, now, expires time.Time) error {
	_, err := q.q.ExecContext(ctx, "INSERT INTO web_sessions(hash, passkey_id, access_sub, created_at, expires_at) VALUES (?, ?, ?, ?, ?)", hash, passkeyID, accessSub, ms(now), ms(expires))
	return err
}

// SessionValid reports whether the session hash exists, is unexpired and was created under the
// same Cloudflare Access subject ("" when Access is not configured).
func (q *Q) SessionValid(ctx context.Context, hash, accessSub string, now time.Time) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM web_sessions WHERE hash = ? AND access_sub = ? AND expires_at > ?", hash, accessSub, ms(now)).Scan(&n)
	return n == 1, err
}

// DeleteSession removes a session.
func (q *Q) DeleteSession(ctx context.Context, hash string) error {
	_, err := q.q.ExecContext(ctx, "DELETE FROM web_sessions WHERE hash = ?", hash)
	return err
}

// DeleteAllSessions removes every web session and returns how many there were.
func (q *Q) DeleteAllSessions(ctx context.Context) (int64, error) {
	res, err := q.q.ExecContext(ctx, "DELETE FROM web_sessions")
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

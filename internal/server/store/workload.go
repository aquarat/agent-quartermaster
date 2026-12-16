package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Workload grants (docs/WORKLOADS.md, decision 261213-235700-01). Additive tables, created by
// the first workload call on a scoped broker (EnsureWorkloads); readers treat missing tables
// as empty. An older binary ignores them; the trigger only writes to them.
//
// wl_principals: launchers and resources, bound to one enrolment (hosts.id) and one key.
// wl_workloads: one row per job's run, bound to one proof key (never reused).
// wl_grants: one audience, resource and operation for one workload; spent per use.
// wl_nonces: call nonces and proof jtis, kept until they are stale.
//
// Revoking a host ends its principals, their workloads and grants (wl_end_host). Any change to
// a host's admission to an organisation ends the workloads its launchers run for that
// organisation, and their grants (wl_end_admission), as it ends every other grant scoped to an
// admission: admitting the host again later revives none of them.
const workloadDDL = `CREATE TABLE IF NOT EXISTS wl_principals(id TEXT PRIMARY KEY,role TEXT NOT NULL CHECK(role IN ('launcher','resource')),name TEXT NOT NULL,host INTEGER NOT NULL REFERENCES hosts(id),host_name TEXT NOT NULL,enrollment TEXT NOT NULL,peer TEXT NOT NULL,public_key TEXT NOT NULL UNIQUE,key_fp TEXT NOT NULL,ceiling TEXT NOT NULL,audience TEXT NOT NULL,reason TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','active','denied','expired','revoked')),created INTEGER NOT NULL,expires INTEGER NOT NULL,decided INTEGER NOT NULL DEFAULT 0,passkey INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS wl_principal_live_name ON wl_principals(role,name) WHERE status IN ('pending','active');
CREATE TABLE IF NOT EXISTS wl_workloads(id TEXT PRIMARY KEY,launcher TEXT NOT NULL REFERENCES wl_principals(id),org_id TEXT NOT NULL,org_slug TEXT NOT NULL,project TEXT NOT NULL,label TEXT NOT NULL,proof_key TEXT NOT NULL UNIQUE,proof_fp TEXT NOT NULL,created INTEGER NOT NULL,ended INTEGER NOT NULL DEFAULT 0,end_reason TEXT NOT NULL DEFAULT '') STRICT;
CREATE INDEX IF NOT EXISTS wl_workloads_by_launcher ON wl_workloads(launcher,ended);
CREATE TABLE IF NOT EXISTS wl_grants(id TEXT PRIMARY KEY,workload TEXT NOT NULL REFERENCES wl_workloads(id),peer TEXT NOT NULL,audience TEXT NOT NULL,resource TEXT NOT NULL,operation TEXT NOT NULL,ttl INTEGER NOT NULL CHECK(ttl>0),max_uses INTEGER NOT NULL CHECK(max_uses>0),uses INTEGER NOT NULL DEFAULT 0 CHECK(uses>=0 AND uses<=max_uses),reason TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','expired','cancelled','revoked')),created INTEGER NOT NULL,deadline INTEGER NOT NULL,decided INTEGER NOT NULL DEFAULT 0,not_after INTEGER NOT NULL DEFAULT 0,passkey INTEGER NOT NULL DEFAULT 0,end_reason TEXT NOT NULL DEFAULT '') STRICT;
CREATE INDEX IF NOT EXISTS wl_grants_by_workload ON wl_grants(workload,status);
CREATE INDEX IF NOT EXISTS wl_grants_by_status ON wl_grants(status);
CREATE TABLE IF NOT EXISTS wl_nonces(scope TEXT NOT NULL,nonce TEXT NOT NULL,until INTEGER NOT NULL,PRIMARY KEY(scope,nonce)) STRICT;
CREATE INDEX IF NOT EXISTS wl_nonces_until ON wl_nonces(until);
CREATE TRIGGER IF NOT EXISTS wl_end_host AFTER UPDATE OF revoked_at ON hosts WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN UPDATE wl_principals SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,decided=NEW.revoked_at WHERE host=NEW.id AND status IN ('pending','active');UPDATE wl_workloads SET ended=NEW.revoked_at,end_reason='host revoked' WHERE ended=0 AND launcher IN (SELECT id FROM wl_principals WHERE host=NEW.id);UPDATE wl_grants SET status=CASE status WHEN 'pending' THEN 'cancelled' ELSE 'revoked' END,end_reason='host revoked' WHERE status IN ('pending','approved') AND workload IN (SELECT w.id FROM wl_workloads w JOIN wl_principals p ON p.id=w.launcher WHERE p.host=NEW.id);END;
CREATE TRIGGER IF NOT EXISTS wl_end_admission AFTER UPDATE ON org_hosts BEGIN UPDATE wl_grants SET status=CASE status WHEN 'pending' THEN 'cancelled' ELSE 'revoked' END,end_reason='admission changed',decided=CASE status WHEN 'pending' THEN CAST(unixepoch('subsec')*1000 AS INTEGER) ELSE decided END WHERE status IN ('pending','approved') AND workload IN (SELECT w.id FROM wl_workloads w JOIN wl_principals p ON p.id=w.launcher WHERE p.host=NEW.host_id AND w.org_id=NEW.org_id);UPDATE wl_workloads SET ended=CAST(unixepoch('subsec')*1000 AS INTEGER),end_reason='admission changed' WHERE ended=0 AND org_id=NEW.org_id AND launcher IN (SELECT id FROM wl_principals WHERE host=NEW.host_id);END;` + workloadAutoDDL

// Automatic approval (0.24.0, decision 261215-160000-01). Two more additive tables; 0.23.0
// ignores them (its grant requests then always wait for a tap) and never writes them.
//
// wl_automatic: the subset of a launcher's ceiling the owner signed as automatic, one live row
// per launcher (ended=0), on from since to until (at most 24 h); turning it off, signing a new
// one or revoking the launcher ends it.
// wl_auto_grants: which grants an automatic approval approved, for the hourly cap and the
// panel; the grant itself is an ordinary approved wl_grants row (passkey 0).
const workloadAutoDDL = `
CREATE TABLE IF NOT EXISTS wl_automatic(id TEXT PRIMARY KEY,launcher TEXT NOT NULL REFERENCES wl_principals(id),subset TEXT NOT NULL,since INTEGER NOT NULL,until INTEGER NOT NULL,passkey INTEGER NOT NULL,signed_by TEXT NOT NULL,ended INTEGER NOT NULL DEFAULT 0,end_reason TEXT NOT NULL DEFAULT '') STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS wl_automatic_live ON wl_automatic(launcher) WHERE ended=0;
CREATE TABLE IF NOT EXISTS wl_auto_grants(grant_id TEXT PRIMARY KEY REFERENCES wl_grants(id),automatic TEXT NOT NULL REFERENCES wl_automatic(id),launcher TEXT NOT NULL,at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS wl_auto_grants_by_launcher ON wl_auto_grants(launcher,at);`

// EnsureWorkloads creates the tables (idempotent; inside the caller's transaction).
func (q *Q) EnsureWorkloads(ctx context.Context) error {
	_, err := q.q.ExecContext(ctx, workloadDDL)
	return err
}

// hasAuto reports whether the automatic-approval tables exist (a database a 0.23.0 broker
// made has the others only, until the first workload call of this one).
func (q *Q) hasAuto(ctx context.Context) bool { return q.HasTable(ctx, "wl_auto_grants") }

// HasWorkloads reports whether the tables exist.
func (q *Q) HasWorkloads(ctx context.Context) bool { return q.HasTable(ctx, "wl_grants") }

// SweepWorkloads persists lapsed proposals and grant requests and forgets stale nonces.
func (q *Q) SweepWorkloads(ctx context.Context, now time.Time) error {
	t := ms(now)
	if _, err := q.q.ExecContext(ctx, `UPDATE wl_principals SET status='expired' WHERE status='pending' AND expires<=?`, t); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, `UPDATE wl_grants SET status='expired' WHERE status='pending' AND deadline<=?`, t); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM wl_nonces WHERE until<=?`, t)
	return err
}

// UseNonce records a nonce once: ErrConflict when this scope saw it before.
func (q *Q) UseNonce(ctx context.Context, scope, nonce string, until time.Time) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO wl_nonces(scope,nonce,until) VALUES(?,?,?)`, scope, nonce, ms(until))
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
		return ErrConflict
	}
	return err
}

// ---- principals ----

// WLPrincipal is a principal with what only the broker uses.
type WLPrincipal struct {
	P         api.WorkloadPrincipal
	Host      int64
	PublicKey string
	Passkey   int64
}

const wlPrincipalCols = `id,role,name,host,host_name,enrollment,peer,public_key,key_fp,ceiling,audience,reason,status,created,expires,decided,passkey FROM wl_principals`

func scanWLPrincipal(row interface{ Scan(...any) error }) (WLPrincipal, error) {
	var x WLPrincipal
	p := &x.P
	var ceiling string
	if err := row.Scan(&p.ID, &p.Role, &p.Name, &x.Host, &p.Host, &p.Enrollment, &p.Address, &x.PublicKey, &p.KeyFingerprint, &ceiling, &p.Audience, &p.Reason, &p.Status, &p.Created, &p.Expires, &p.Decided, &x.Passkey); err != nil {
		return x, notFound(err)
	}
	p.Ref = refOf(p.ID)
	if ceiling != "" {
		p.Ceiling = &api.WorkloadCeiling{}
		if err := json.Unmarshal([]byte(ceiling), p.Ceiling); err != nil {
			return x, err
		}
	}
	return x, nil
}

// NewWLPrincipal stores a pending proposal. ErrConflict when the key was ever used or a live
// principal of that role has the name.
func (q *Q) NewWLPrincipal(ctx context.Context, x WLPrincipal) error {
	p := x.P
	ceiling := ""
	if p.Ceiling != nil {
		b, err := json.Marshal(p.Ceiling)
		if err != nil {
			return err
		}
		ceiling = string(b)
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO wl_principals(id,role,name,host,host_name,enrollment,peer,public_key,key_fp,ceiling,audience,reason,status,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?)`,
		p.ID, p.Role, p.Name, x.Host, p.Host, p.Enrollment, p.Address, x.PublicKey, p.KeyFingerprint, ceiling, p.Audience, p.Reason, p.Created, p.Expires)
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
		return ErrConflict
	}
	return err
}

// WLPrincipalByID loads a principal in any state.
func (q *Q) WLPrincipalByID(ctx context.Context, id string) (WLPrincipal, error) {
	if !q.HasWorkloads(ctx) {
		return WLPrincipal{}, ErrNotFound
	}
	return scanWLPrincipal(q.q.QueryRowContext(ctx, `SELECT `+wlPrincipalCols+` WHERE id=?`, id))
}

// LiveWLPrincipals lists pending (unexpired) and active principals, oldest first.
func (q *Q) LiveWLPrincipals(ctx context.Context, now time.Time) ([]WLPrincipal, error) {
	out := []WLPrincipal{}
	if !q.HasWorkloads(ctx) {
		return out, nil
	}
	err := q.rows(ctx, `SELECT `+wlPrincipalCols+` WHERE status='active' OR status='pending' AND expires>? ORDER BY id`, func(rs *sql.Rows) error {
		x, err := scanWLPrincipal(rs)
		out = append(out, x)
		return err
	}, ms(now))
	return out, err
}

// PendingWLPrincipals counts a host's proposals that wait for the owner.
func (q *Q) PendingWLPrincipals(ctx context.Context, host int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM wl_principals WHERE host=? AND status='pending' AND expires>?`, host, ms(now)).Scan(&n)
	return n, err
}

// DecideWLPrincipal moves a pending, unexpired proposal to active or denied.
func (q *Q) DecideWLPrincipal(ctx context.Context, id, status string, passkey int64, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE wl_principals SET status=?,decided=?,passkey=? WHERE id=? AND status='pending' AND expires>?`, status, ms(now), passkey, id, ms(now)))
}

// RevokeWLPrincipal revokes an active principal (or withdraws a pending one); a launcher's
// workloads end and their grants with them.
func (q *Q) RevokeWLPrincipal(ctx context.Context, id string, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE wl_principals SET status=CASE status WHEN 'pending' THEN 'denied' ELSE 'revoked' END,decided=? WHERE id=? AND status IN ('pending','active')`, ms(now), id)); err != nil {
		return err
	}
	if _, err := q.EndWLAutomatic(ctx, id, "launcher revoked", now); err != nil {
		return err
	}
	return q.endWorkloadsWhere(ctx, `launcher=?`, "launcher revoked", now, id)
}

// WLPrincipalByKey loads the principal a public key was ever proposed for.
func (q *Q) WLPrincipalByKey(ctx context.Context, key string) (WLPrincipal, error) {
	return scanWLPrincipal(q.q.QueryRowContext(ctx, `SELECT `+wlPrincipalCols+` WHERE public_key=?`, key))
}

// WLProofKeyUsed reports whether a key was ever bound to a workload.
func (q *Q) WLProofKeyUsed(ctx context.Context, key string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM wl_workloads WHERE proof_key=?`, key).Scan(&n)
	return n > 0, err
}

// ---- workloads ----

// WLWorkload is a workload with what only the broker uses.
type WLWorkload struct {
	W        api.Workload
	OrgID    string
	ProofKey string
}

const wlWorkloadCols = `w.id,w.launcher,p.name,p.host_name,w.org_id,w.org_slug,w.project,w.label,w.proof_key,w.proof_fp,w.created,w.ended,w.end_reason FROM wl_workloads w JOIN wl_principals p ON p.id=w.launcher`

func scanWLWorkload(row interface{ Scan(...any) error }) (WLWorkload, error) {
	var x WLWorkload
	w := &x.W
	if err := row.Scan(&w.ID, &w.LauncherID, &w.Launcher, &w.Host, &x.OrgID, &w.Organisation, &w.Project, &w.Label, &x.ProofKey, &w.ProofKeyFingerprint, &w.Created, &w.Ended, &w.EndReason); err != nil {
		return x, notFound(err)
	}
	w.Ref = refOf(w.ID)
	w.Status = api.WorkloadActive
	if w.Ended != 0 {
		w.Status = api.WorkloadEnded
	}
	return x, nil
}

// NewWLWorkload stores a workload. ErrConflict when its proof key was ever bound.
func (q *Q) NewWLWorkload(ctx context.Context, x WLWorkload) error {
	w := x.W
	_, err := q.q.ExecContext(ctx, `INSERT INTO wl_workloads(id,launcher,org_id,org_slug,project,label,proof_key,proof_fp,created) VALUES(?,?,?,?,?,?,?,?,?)`,
		w.ID, w.LauncherID, x.OrgID, w.Organisation, w.Project, w.Label, x.ProofKey, w.ProofKeyFingerprint, w.Created)
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
		return ErrConflict
	}
	return err
}

// WLWorkloadByID loads a workload.
func (q *Q) WLWorkloadByID(ctx context.Context, id string) (WLWorkload, error) {
	if !q.HasWorkloads(ctx) {
		return WLWorkload{}, ErrNotFound
	}
	return scanWLWorkload(q.q.QueryRowContext(ctx, `SELECT `+wlWorkloadCols+` WHERE w.id=?`, id))
}

// ActiveWLWorkloads lists the workloads that have not ended, oldest first.
func (q *Q) ActiveWLWorkloads(ctx context.Context) ([]WLWorkload, error) {
	out := []WLWorkload{}
	if !q.HasWorkloads(ctx) {
		return out, nil
	}
	err := q.rows(ctx, `SELECT `+wlWorkloadCols+` WHERE w.ended=0 ORDER BY w.id`, func(rs *sql.Rows) error {
		x, err := scanWLWorkload(rs)
		out = append(out, x)
		return err
	})
	return out, err
}

// ActiveWLWorkloadsOf counts a launcher's workloads that have not ended.
func (q *Q) ActiveWLWorkloadsOf(ctx context.Context, launcher string) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM wl_workloads WHERE launcher=? AND ended=0`, launcher).Scan(&n)
	return n, err
}

// EndWLWorkload ends one workload and its grants. ErrConflict when it had ended.
func (q *Q) EndWLWorkload(ctx context.Context, id, reason string, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE wl_workloads SET ended=?,end_reason=? WHERE id=? AND ended=0`, ms(now), reason, id)); err != nil {
		return err
	}
	return q.endGrantsWhere(ctx, `workload=?`, reason, now, id)
}

func (q *Q) endWorkloadsWhere(ctx context.Context, where, reason string, now time.Time, args ...any) error {
	if _, err := q.q.ExecContext(ctx, `UPDATE wl_workloads SET ended=?,end_reason=? WHERE ended=0 AND `+where, append([]any{ms(now), reason}, args...)...); err != nil {
		return err
	}
	return q.endGrantsWhere(ctx, `workload IN (SELECT id FROM wl_workloads WHERE `+where+`)`, reason, now, args...)
}

func (q *Q) endGrantsWhere(ctx context.Context, where, reason string, now time.Time, args ...any) error {
	_, err := q.q.ExecContext(ctx, `UPDATE wl_grants SET status=CASE status WHEN 'pending' THEN 'cancelled' ELSE 'revoked' END,end_reason=?,decided=CASE status WHEN 'pending' THEN ? ELSE decided END WHERE status IN ('pending','approved') AND `+where,
		append([]any{reason, ms(now)}, args...)...)
	return err
}

// ---- grants ----

// WLGrant is a grant with what only the broker uses.
type WLGrant struct {
	G        api.WorkloadGrant
	Host     int64
	OrgID    string
	ProofKey string
	Passkey  int64
}

const wlGrantColsBase = `g.id,g.workload,w.label,p.name,p.id,p.key_fp,p.host_name,p.enrollment,g.peer,w.org_id,w.org_slug,w.project,w.proof_fp,g.audience,g.resource,g.operation,g.ttl,g.max_uses,g.uses,g.reason,g.status,g.created,g.deadline,g.not_after,g.decided,p.host,w.proof_key,g.passkey,`

const wlGrantFrom = ` FROM wl_grants g JOIN wl_workloads w ON w.id=g.workload JOIN wl_principals p ON p.id=w.launcher`

// wlGrantCols is the grant columns: with the automatic approval that approved it, where the
// table exists.
func (q *Q) wlGrantCols(ctx context.Context) string {
	if q.hasAuto(ctx) {
		return wlGrantColsBase + `COALESCE((SELECT a.automatic FROM wl_auto_grants a WHERE a.grant_id=g.id),'')` + wlGrantFrom
	}
	return wlGrantColsBase + `''` + wlGrantFrom
}

func scanWLGrant(row interface{ Scan(...any) error }) (WLGrant, error) {
	var x WLGrant
	g := &x.G
	if err := row.Scan(&g.ID, &g.Workload, &g.Label, &g.Launcher, &g.LauncherID, &g.LauncherKey, &g.Host, &g.Enrollment, &g.Address, &g.OrgID, &g.Organisation, &g.Project, &g.ProofKeyFingerprint,
		&g.Audience, &g.Resource, &g.Operation, &g.TTLSeconds, &g.MaxUses, &g.Uses, &g.Reason, &g.Status, &g.Created, &g.Deadline, &g.NotAfter, &g.Decided, &x.Host, &x.ProofKey, &x.Passkey, &g.Automatic); err != nil {
		return x, notFound(err)
	}
	g.Ref = refOf(g.ID)
	x.OrgID = g.OrgID
	return x, nil
}

// NewWLGrant stores a pending grant request.
func (q *Q) NewWLGrant(ctx context.Context, g api.WorkloadGrant) error {
	return one(q.q.ExecContext(ctx, `INSERT INTO wl_grants(id,workload,peer,audience,resource,operation,ttl,max_uses,reason,status,created,deadline) VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?)`,
		g.ID, g.Workload, g.Address, g.Audience, g.Resource, g.Operation, g.TTLSeconds, g.MaxUses, g.Reason, g.Created, g.Deadline))
}

// WLGrantByID loads a grant in any state.
func (q *Q) WLGrantByID(ctx context.Context, id string) (WLGrant, error) {
	if !q.HasWorkloads(ctx) {
		return WLGrant{}, ErrNotFound
	}
	return scanWLGrant(q.q.QueryRowContext(ctx, `SELECT `+q.wlGrantCols(ctx)+` WHERE g.id=?`, id))
}

// LiveWLGrants lists grant requests waiting for the owner and grants still in force.
func (q *Q) LiveWLGrants(ctx context.Context, now time.Time) ([]WLGrant, error) {
	return q.liveWLGrantsWhere(ctx, now, "")
}

// LiveWLGrantsOf is LiveWLGrants for one launcher.
func (q *Q) LiveWLGrantsOf(ctx context.Context, launcher string, now time.Time) ([]WLGrant, error) {
	return q.liveWLGrantsWhere(ctx, now, launcher)
}

func (q *Q) liveWLGrantsWhere(ctx context.Context, now time.Time, launcher string) ([]WLGrant, error) {
	out := []WLGrant{}
	if !q.HasWorkloads(ctx) {
		return out, nil
	}
	t := ms(now)
	query, args := `SELECT `+q.wlGrantCols(ctx)+` WHERE (g.status='pending' AND g.deadline>? OR g.status='approved' AND g.not_after>?)`, []any{t, t}
	if launcher != "" {
		query, args = query+` AND w.launcher=?`, append(args, launcher)
	}
	err := q.rows(ctx, query+` ORDER BY g.id`, func(rs *sql.Rows) error {
		x, err := scanWLGrant(rs)
		out = append(out, x)
		return err
	}, args...)
	return out, err
}

// PendingWLGrants counts a launcher's grant requests that wait for the owner.
func (q *Q) PendingWLGrants(ctx context.Context, launcher string, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM wl_grants g JOIN wl_workloads w ON w.id=g.workload WHERE w.launcher=? AND g.status='pending' AND g.deadline>?`, launcher, ms(now)).Scan(&n)
	return n, err
}

// DecideWLGrant approves (the grant runs from now for its TTL) or denies a pending request.
func (q *Q) DecideWLGrant(ctx context.Context, id string, approve bool, passkey int64, now time.Time) error {
	if !approve {
		return one(q.q.ExecContext(ctx, `UPDATE wl_grants SET status='denied',decided=?,passkey=? WHERE id=? AND status='pending' AND deadline>?`, ms(now), passkey, id, ms(now)))
	}
	return one(q.q.ExecContext(ctx, `UPDATE wl_grants SET status='approved',decided=?,passkey=?,not_after=?+ttl*1000 WHERE id=? AND status='pending' AND deadline>?`, ms(now), passkey, ms(now), id, ms(now)))
}

// RevokeWLGrant ends a pending request or a live grant.
func (q *Q) RevokeWLGrant(ctx context.Context, id, reason string, now time.Time) error {
	res, err := q.q.ExecContext(ctx, `UPDATE wl_grants SET status=CASE status WHEN 'pending' THEN 'cancelled' ELSE 'revoked' END,end_reason=?,decided=CASE status WHEN 'pending' THEN ? ELSE decided END WHERE id=? AND (status='pending' AND deadline>? OR status='approved' AND not_after>?)`,
		reason, ms(now), id, ms(now), ms(now))
	return one(res, err)
}

// SpendWLGrant takes one use of a live grant; ErrConflict when none is left (or it ended).
func (q *Q) SpendWLGrant(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE wl_grants SET uses=uses+1 WHERE id=? AND status='approved' AND not_after>? AND uses<max_uses`, id, ms(now)))
}

// ---- automatic approval (decision 261215-160000-01) ----

// WLAutomatic is a launcher's automatic approval.
type WLAutomatic struct {
	State     api.WorkloadAutomaticState
	Launcher  string
	Passkey   int64
	SignedBy  string
	Ended     int64
	EndReason string
}

const wlAutomaticCols = `id,launcher,subset,since,until,passkey,signed_by,ended,end_reason FROM wl_automatic`

func scanWLAutomatic(row interface{ Scan(...any) error }) (WLAutomatic, error) {
	var x WLAutomatic
	var subset string
	if err := row.Scan(&x.State.ID, &x.Launcher, &subset, &x.State.Since, &x.State.Until, &x.Passkey, &x.SignedBy, &x.Ended, &x.EndReason); err != nil {
		return x, notFound(err)
	}
	return x, json.Unmarshal([]byte(subset), &x.State.Subset)
}

// LiveWLAutomatic is a launcher's automatic approval that is on now (ErrNotFound otherwise),
// with the number of grants it approved in the last hour.
func (q *Q) LiveWLAutomatic(ctx context.Context, launcher string, now time.Time) (WLAutomatic, error) {
	if !q.hasAuto(ctx) {
		return WLAutomatic{}, ErrNotFound
	}
	// Only for a launcher that is still active: a host's revocation (trigger wl_end_host) revokes
	// its principals without touching this table.
	x, err := scanWLAutomatic(q.q.QueryRowContext(ctx, `SELECT `+wlAutomaticCols+` WHERE launcher=? AND ended=0 AND until>? AND EXISTS(SELECT 1 FROM wl_principals p WHERE p.id=wl_automatic.launcher AND p.status='active' AND p.role='launcher')`, launcher, ms(now)))
	if err != nil {
		return x, err
	}
	x.State.GrantsLastHour, err = q.WLAutoGrantsSince(ctx, launcher, now.Add(-time.Hour))
	return x, err
}

// WLAutoGrantsSince counts the grants a launcher's automatic approvals approved since then.
func (q *Q) WLAutoGrantsSince(ctx context.Context, launcher string, since time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM wl_auto_grants WHERE launcher=? AND at>?`, launcher, ms(since)).Scan(&n)
	return n, err
}

// SetWLAutomatic makes subset a launcher's automatic approval from now for its duration,
// ending the one it had (the owner signed this one in its place).
func (q *Q) SetWLAutomatic(ctx context.Context, id, launcher string, subset api.WorkloadAutomatic, passkey int64, signedBy string, now time.Time) error {
	b, err := json.Marshal(subset)
	if err != nil {
		return err
	}
	if _, err := q.EndWLAutomatic(ctx, launcher, "replaced by a new automatic approval", now); err != nil {
		return err
	}
	_, err = q.q.ExecContext(ctx, `INSERT INTO wl_automatic(id,launcher,subset,since,until,passkey,signed_by) VALUES(?,?,?,?,?,?,?)`,
		id, launcher, string(b), ms(now), ms(now)+int64(subset.DurationSeconds)*1000, passkey, signedBy)
	return err
}

// EndWLAutomatic turns a launcher's automatic approval off; it reports whether one was on.
// Grants it approved stay as they are (each can be revoked on its own).
func (q *Q) EndWLAutomatic(ctx context.Context, launcher, reason string, now time.Time) (bool, error) {
	if !q.hasAuto(ctx) {
		return false, nil
	}
	res, err := q.q.ExecContext(ctx, `UPDATE wl_automatic SET ended=?,end_reason=? WHERE launcher=? AND ended=0`, ms(now), reason, launcher)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AutoApproveWLGrant approves a pending grant request under an automatic approval: the grant
// runs from now for its TTL, and the approval is recorded for the hourly cap.
func (q *Q) AutoApproveWLGrant(ctx context.Context, id, automatic, launcher string, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE wl_grants SET status='approved',decided=?,passkey=0,not_after=?+ttl*1000 WHERE id=? AND status='pending'`, ms(now), ms(now), id)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO wl_auto_grants(grant_id,automatic,launcher,at) VALUES(?,?,?,?)`, id, automatic, launcher, ms(now))
	return err
}

// ActiveWLWorkloadsOfLauncher lists a launcher's workloads that have not ended, oldest first.
func (q *Q) ActiveWLWorkloadsOfLauncher(ctx context.Context, launcher string) ([]WLWorkload, error) {
	out := []WLWorkload{}
	err := q.rows(ctx, `SELECT `+wlWorkloadCols+` WHERE w.ended=0 AND w.launcher=? ORDER BY w.id`, func(rs *sql.Rows) error {
		x, err := scanWLWorkload(rs)
		out = append(out, x)
		return err
	}, launcher)
	return out, err
}

// IsConflict reports ErrConflict.
func IsConflict(err error) bool { return errors.Is(err, ErrConflict) }

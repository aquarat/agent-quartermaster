package store

import (
	"context"
	"database/sql"
	"time"
)

// Time limits of policy automatic approvals (decision 261217-120000-01). The signed policy says
// whether a setting (a Cloudflare scope marked automatic, an exec template whose approval is
// auto) approves without a tap; this table, outside it, says until when. A setting is live while
// its row has not ended and its expiry is ahead. Rows are keyed by the setting (kind and key),
// never deleted while the setting is on, and dropped when it is turned off, so turning it on
// again starts a new time limit. A 0.23.0 broker ignores the table.

const autoApprovalDDL = `CREATE TABLE IF NOT EXISTS auto_approvals(kind TEXT NOT NULL CHECK(kind IN ('cloudflare','exec')),key TEXT NOT NULL,org_id TEXT NOT NULL,armed_at INTEGER NOT NULL,expires INTEGER NOT NULL,armed_by TEXT NOT NULL,ended_at INTEGER,noticed INTEGER NOT NULL DEFAULT 0 CHECK(noticed IN (0,1,2)),PRIMARY KEY(kind,key)) STRICT`

// ensureAuto makes the table where a store made before 0.24.0 (or cut over by this process)
// lacks it; a no-op otherwise.
func (q *Q) ensureAuto(ctx context.Context) error {
	_, err := q.q.ExecContext(ctx, autoApprovalDDL)
	return err
}

// AutoRow is one setting's time limit. Noticed: 1 once the owner was told it ends soon, 2 once
// its lapse was audited.
type AutoRow struct {
	Kind, Key, OrgID string
	ArmedAt, Expires int64
	ArmedBy          string
	EndedAt          int64 // 0: not turned off
	Noticed          int
}

// Live reports whether the setting approves at now.
func (r AutoRow) Live(now time.Time) bool { return r.EndedAt == 0 && r.Expires > ms(now) }

const autoCols = `kind,key,org_id,armed_at,expires,armed_by,coalesce(ended_at,0),noticed FROM auto_approvals`

func scanAuto(row interface{ Scan(...any) error }) (r AutoRow, err error) {
	err = row.Scan(&r.Kind, &r.Key, &r.OrgID, &r.ArmedAt, &r.Expires, &r.ArmedBy, &r.EndedAt, &r.Noticed)
	return r, notFound(err)
}

// AutoApproval loads one setting's time limit (ErrNotFound: none yet).
func (q *Q) AutoApproval(ctx context.Context, kind, key string) (AutoRow, error) {
	if err := q.ensureAuto(ctx); err != nil {
		return AutoRow{}, err
	}
	return scanAuto(q.q.QueryRowContext(ctx, `SELECT `+autoCols+` WHERE kind=? AND key=?`, kind, key))
}

// AutoApprovalPeek is AutoApproval without making the table (a read-only check, e.g. whether
// a bucket hold still has a live setting behind it): a store without it has no time limit.
func (q *Q) AutoApprovalPeek(ctx context.Context, kind, key string) (AutoRow, error) {
	r, err := scanAuto(q.q.QueryRowContext(ctx, `SELECT `+autoCols+` WHERE kind=? AND key=?`, kind, key))
	if noTable(err) {
		return AutoRow{}, ErrNotFound
	}
	return r, err
}

// AutoApprovals lists every time limit.
func (q *Q) AutoApprovals(ctx context.Context) ([]AutoRow, error) {
	if err := q.ensureAuto(ctx); err != nil {
		return nil, err
	}
	out := []AutoRow{}
	err := q.rows(ctx, `SELECT `+autoCols+` ORDER BY kind,key`, func(rs *sql.Rows) error {
		r, err := scanAuto(rs)
		out = append(out, r)
		return err
	})
	return out, err
}

// ArmAuto starts a setting's time limit now: on until now+seconds, not turned off, not noticed.
func (q *Q) ArmAuto(ctx context.Context, kind, key, org, by string, seconds int, now time.Time) error {
	if err := q.ensureAuto(ctx); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO auto_approvals(kind,key,org_id,armed_at,expires,armed_by) VALUES(?1,?2,?3,?4,?5,?6)
		ON CONFLICT(kind,key) DO UPDATE SET org_id=?3,armed_at=?4,expires=?5,armed_by=?6,ended_at=NULL,noticed=0`, kind, key, org, ms(now), ms(now)+int64(seconds)*1000, by)
	return err
}

// EndAuto turns a live setting off now (the owner's "turn off", no tap). It reports whether it
// was live.
func (q *Q) EndAuto(ctx context.Context, kind, key string, now time.Time) (bool, error) {
	if err := q.ensureAuto(ctx); err != nil {
		return false, err
	}
	res, err := q.q.ExecContext(ctx, `UPDATE auto_approvals SET ended_at=?1 WHERE kind=?2 AND key=?3 AND ended_at IS NULL AND expires>?1`, ms(now), kind, key)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DropAuto forgets a setting's time limit (the setting was turned off in its policy).
func (q *Q) DropAuto(ctx context.Context, kind, key string) error {
	if err := q.ensureAuto(ctx); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM auto_approvals WHERE kind=? AND key=?`, kind, key)
	return err
}

// MarkAutoNoticed records that the owner was told (1) or the lapse audited (2).
func (q *Q) MarkAutoNoticed(ctx context.Context, kind, key string, noticed int, expires int64) error {
	_, err := q.q.ExecContext(ctx, `UPDATE auto_approvals SET noticed=? WHERE kind=? AND key=? AND expires=? AND noticed<?`, noticed, kind, key, expires, noticed)
	return err
}

// AutoCFOn lists the Cloudflare scopes marked automatic in their organisation's current policy:
// set ID, scope and organisation ID.
func (q *Q) AutoCFOn(ctx context.Context) ([][3]string, error) {
	var out [][3]string
	err := q.rows(ctx, `SELECT p.set_id,p.scope,o.id FROM set_policies p JOIN credential_sets s ON s.id=p.set_id JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id
		WHERE p.auto=1 AND p.scope<>'' AND NOT o.archived AND NOT v.archived AND NOT s.archived
		AND p.revision=(SELECT max(x.revision) FROM set_policies x WHERE x.set_id=p.set_id AND x.scope=p.scope AND x.revision<=o.revision)
		ORDER BY p.set_id,p.scope`, func(rs *sql.Rows) error {
		var r [3]string
		err := rs.Scan(&r[0], &r[1], &r[2])
		out = append(out, r)
		return err
	})
	return out, err
}

// LiveOrgIDs lists the organisations that are not archived.
func (q *Q) LiveOrgIDs(ctx context.Context) ([]string, error) {
	var out []string
	err := q.rows(ctx, `SELECT id FROM organisations WHERE NOT archived ORDER BY id`, func(rs *sql.Rows) error {
		var id string
		err := rs.Scan(&id)
		out = append(out, id)
		return err
	})
	return out, err
}

// OrgSlugByID is an organisation's slug ("" when there is none).
func (q *Q) OrgSlugByID(ctx context.Context, org string) (string, error) {
	var slug string
	err := q.q.QueryRowContext(ctx, `SELECT slug FROM organisations WHERE id=?`, org).Scan(&slug)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return slug, err
}

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// SSH target proposals (docs/API.md "SSH target proposals"): a host admitted to the personal
// organisation proposes a new SSH target and waits for the owner. The proposal names a target
// name, never a catalogue object: whether a target of that name exists is the card's to say.

// targetProposalDDL (0.18.0) is created by the first proposal (EnsureTargetProposals); readers
// treat a missing table as "no proposals". The trigger ends a host's pending proposals when
// its enrolment is revoked or replaced (both set revoked_at). An older binary ignores the
// table; the trigger only writes to it.
const targetProposalDDL = `CREATE TABLE IF NOT EXISTS target_proposals(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),host_name TEXT NOT NULL,peer TEXT NOT NULL,name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 63),target TEXT NOT NULL,reason TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','cancelled','expired','superseded')),created INTEGER NOT NULL,expires INTEGER NOT NULL,pinned_key TEXT NOT NULL DEFAULT '') STRICT;
CREATE INDEX IF NOT EXISTS target_proposals_by_host ON target_proposals(host,status);
CREATE TRIGGER IF NOT EXISTS target_proposal_end_host AFTER UPDATE OF revoked_at ON hosts WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN UPDATE target_proposals SET status='superseded' WHERE status='pending' AND host=NEW.id;END;`

// EnsureTargetProposals creates the table (idempotent; inside the caller's transaction).
func (q *Q) EnsureTargetProposals(ctx context.Context) error {
	_, err := q.q.ExecContext(ctx, targetProposalDDL)
	return err
}

// TargetProposalRow is a proposal with the host row it belongs to.
type TargetProposalRow struct {
	P    api.TargetProposal
	Host int64
}

const targetProposalCols = `id,host,host_name,peer,target,reason,status,created,expires,pinned_key FROM target_proposals`

func scanTargetProposal(row interface{ Scan(...any) error }) (TargetProposalRow, error) {
	var x TargetProposalRow
	p := &x.P
	var target string
	if err := row.Scan(&p.ID, &x.Host, &p.Host, &p.Address, &target, &p.Reason, &p.Status, &p.Created, &p.Expires, &p.PinnedKey); err != nil {
		return x, err
	}
	if len(p.ID) > 6 {
		p.Ref = p.ID[len(p.ID)-6:]
	}
	return x, json.Unmarshal([]byte(target), &p.Target)
}

// NewTargetProposal stores a pending proposal.
func (q *Q) NewTargetProposal(ctx context.Context, host int64, p api.TargetProposal) error {
	b, err := json.Marshal(p.Target)
	if err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO target_proposals(id,host,host_name,peer,name,target,reason,status,created,expires) VALUES(?,?,?,?,?,?,?,'pending',?,?)`,
		p.ID, host, p.Host, p.Address, p.Target.Name, string(b), p.Reason, p.Created, p.Expires))
}

// TargetProposal loads one proposal in any state (ErrNotFound also when there is no table yet).
func (q *Q) TargetProposal(ctx context.Context, id string) (TargetProposalRow, error) {
	if !q.HasTable(ctx, "target_proposals") {
		return TargetProposalRow{}, ErrNotFound
	}
	x, err := scanTargetProposal(q.q.QueryRowContext(ctx, `SELECT `+targetProposalCols+` WHERE id=?`, id))
	return x, notFound(err)
}

// PendingTargetProposals lists what waits for the owner, oldest first.
func (q *Q) PendingTargetProposals(ctx context.Context, now time.Time) ([]TargetProposalRow, error) {
	out := []TargetProposalRow{}
	if !q.HasTable(ctx, "target_proposals") {
		return out, nil
	}
	err := q.rows(ctx, `SELECT `+targetProposalCols+` WHERE status='pending' AND expires>? ORDER BY id`, func(rs *sql.Rows) error {
		x, err := scanTargetProposal(rs)
		out = append(out, x)
		return err
	}, ms(now))
	return out, err
}

// TargetProposalsPending counts a host's proposals that wait for the owner.
func (q *Q) TargetProposalsPending(ctx context.Context, host int64, now time.Time) (int, error) {
	if !q.HasTable(ctx, "target_proposals") {
		return 0, nil
	}
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM target_proposals WHERE host=? AND status='pending' AND expires>?`, host, ms(now)).Scan(&n)
	return n, err
}

// PendingTargetProposalFor reports whether the host already waits for the owner about name.
func (q *Q) PendingTargetProposalFor(ctx context.Context, host int64, name string, now time.Time) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM target_proposals WHERE host=? AND name=? AND status='pending' AND expires>?`, host, name, ms(now)).Scan(&n)
	return n > 0, err
}

// TargetProposalsSince counts the proposals a host made since t, whatever became of them
// (ended rows are kept for a day after they expired).
func (q *Q) TargetProposalsSince(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM target_proposals WHERE host=? AND created>?`, host, ms(t)).Scan(&n)
	return n, err
}

// EndTargetProposal moves a pending proposal to its final state (pinnedKey: the host key an
// approval pinned). ErrConflict when it is no longer pending.
func (q *Q) EndTargetProposal(ctx context.Context, id, status, pinnedKey string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE target_proposals SET status=?,pinned_key=? WHERE id=? AND status='pending' AND expires>?`, status, pinnedKey, id, ms(now)))
}

// SweepTargetProposals expires proposals nobody decided (audited) and forgets ended ones a day
// after they expired.
func (q *Q) SweepTargetProposals(ctx context.Context, now time.Time) (int, error) {
	if !q.HasTable(ctx, "target_proposals") {
		return 0, nil
	}
	type gone struct{ id, detail string }
	var expired []gone
	if err := q.rows(ctx, `UPDATE target_proposals SET status='expired' WHERE status='pending' AND expires<=? RETURNING id,'name='||name||' host='||host_name`, func(rs *sql.Rows) error {
		var g gone
		err := rs.Scan(&g.id, &g.detail)
		expired = append(expired, g)
		return err
	}, ms(now)); err != nil {
		return 0, err
	}
	for _, g := range expired {
		if err := q.Audit(ctx, now, "system", "target_proposal_expire", "target_proposal:"+g.id, g.detail); err != nil {
			return 0, err
		}
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM target_proposals WHERE status!='pending' AND expires<=?`, ms(now.Add(-24*time.Hour)))
	return len(expired), err
}

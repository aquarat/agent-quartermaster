package store

import (
	"context"
	"database/sql"
	"time"
)

// The owner's reason for refusing something an agent asked for (a denial, a discarded
// proposal, a refused enrolment, a dismissed task). It is a note sent with the signed
// decision over the owner's session, not part of what the passkey signs. Kept beside the
// request tables, keyed by the kind of request and its id; shown to the agent only once
// the request ended refused.

// InitOwnerNotes creates the table.
func (s *Store) InitOwnerNotes(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS owner_notes(kind TEXT NOT NULL,id TEXT NOT NULL,note TEXT NOT NULL,at INTEGER NOT NULL,PRIMARY KEY(kind,id)) STRICT`)
	return err
}

// SetOwnerNote records the reason for refusing (kind, id), replacing any earlier one; an
// empty note removes it, so each refusal says exactly what its own decision said.
func (q *Q) SetOwnerNote(ctx context.Context, kind, id, note string, now time.Time) error {
	if note == "" {
		_, err := q.q.ExecContext(ctx, `DELETE FROM owner_notes WHERE kind=? AND id=?`, kind, id)
		return err
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO owner_notes(kind,id,note,at) VALUES(?,?,?,?)
ON CONFLICT(kind,id) DO UPDATE SET note=excluded.note,at=excluded.at`, kind, id, note, ms(now))
	return err
}

// OwnerNote returns the reason recorded for (kind, id), or "".
func (q *Q) OwnerNote(ctx context.Context, kind, id string) (string, error) {
	var note string
	err := q.q.QueryRowContext(ctx, `SELECT note FROM owner_notes WHERE kind=? AND id=?`, kind, id).Scan(&note)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return note, err
}

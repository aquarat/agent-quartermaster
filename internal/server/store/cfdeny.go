package store

import (
	"context"
	"time"
)

// Whether this database was in use before aqmas dropped its built-in Cloudflare deny-list
// (Forgejo #25, decision 261217-213025-01). A Cloudflare configuration that does not set
// deny_preset keeps the former list (the preset) on a broker upgraded from an earlier release,
// and starts without it on one installed with this release.
//
// The first Open by a release that knows the table decides, once: a database that already has
// audit rows (every request, decision and sign-in writes one) was in use, so it is an upgrade;
// a new database has none. The row is never changed afterwards. An earlier release ignores
// the table (a rollback has the list built in anyway).

const cfDenyLegacyDDL = `CREATE TABLE IF NOT EXISTS cf_deny_legacy(singleton INTEGER PRIMARY KEY CHECK(singleton=1),legacy INTEGER NOT NULL CHECK(legacy IN (0,1)),decided_at INTEGER NOT NULL) STRICT`

func (s *Store) markDenyLegacy(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, cfDenyLegacyDDL); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO cf_deny_legacy(singleton,legacy,decided_at) SELECT 1,EXISTS(SELECT 1 FROM audit),?`, ms(time.Now()))
	return err
}

// CFDenyLegacy reports whether the database was in use before the built-in Cloudflare
// deny-list became a preset.
func (q *Q) CFDenyLegacy(ctx context.Context) (bool, error) {
	var v int
	if err := q.q.QueryRowContext(ctx, `SELECT legacy FROM cf_deny_legacy WHERE singleton=1`).Scan(&v); err != nil {
		return false, err
	}
	return v == 1, nil
}

// SetCFDenyLegacy records the answer (tests).
func (q *Q) SetCFDenyLegacy(ctx context.Context, legacy bool, now time.Time) error {
	v := 0
	if legacy {
		v = 1
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO cf_deny_legacy(singleton,legacy,decided_at) VALUES(1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET legacy=?1,decided_at=?2`, v, ms(now))
	return err
}

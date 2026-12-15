package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The 24-hour ceiling of every "don't ask again" rule (issue #23, decision
// 261215-150000-01). The broker checks each choice against it before it gets here; the store
// refuses a longer rule as the last line, whichever path made it.

// ErrStandingCeiling refuses a rule that would last longer than api.MaxStandingSeconds.
var ErrStandingCeiling = errors.New("a don't-ask-again rule lasts 24 hours at most")

const maxStandingMS = int64(api.MaxStandingSeconds) * 1000

// standingWithin checks one rule's span in milliseconds: created to expires.
func standingWithin(created, expires int64) error {
	if expires-created > maxStandingMS {
		return ErrStandingCeiling
	}
	return nil
}

// LongStanding is a rule EndLongStanding ended or shortened.
type LongStanding struct {
	Table, ID string
	// Ended: a rule "until revoked", ended now. Otherwise its end moved to the ceiling.
	Ended bool
}

// EndLongStanding brings the rules made before the ceiling within it, once at start-up: a rule
// "until revoked" (an indefinite Cloudflare rule) ends now, and a finite one that runs on for
// more than 24 hours from now (an owner device's, up to 720 hours) ends 24 hours from now. It
// only removes access. It reports what it changed, for the audit log.
func (q *Q) EndLongStanding(ctx context.Context, now time.Time) ([]LongStanding, error) {
	var out []LongStanding
	limit := ms(now) + maxStandingMS
	// "Until revoked" is stored as the year 9999; anything ten years out is one.
	forever := ms(now.AddDate(10, 0, 0))
	tables := []struct{ name, ended, shortened string }{
		{"standing",
			`UPDATE standing SET revoked_at=?1 WHERE revoked_at IS NULL AND expires_at>=?2 RETURNING id`,
			`UPDATE standing SET expires_at=?1 WHERE revoked_at IS NULL AND expires_at>?1 RETURNING id`},
		{"env_standing",
			`UPDATE env_standing SET revoked_at=?1 WHERE revoked_at IS NULL AND expires>=?2 RETURNING id`,
			`UPDATE env_standing SET expires=?1 WHERE revoked_at IS NULL AND expires>?1 RETURNING id`},
		{"gh_requests", "",
			`UPDATE gh_requests SET standing_until=?1 WHERE status='approved' AND standing_until>?1 RETURNING id`},
		{"fj_requests", "",
			`UPDATE fj_requests SET standing_until=?1 WHERE status='approved' AND standing_until>?1 RETURNING id`},
		{"lin_requests", "",
			`UPDATE lin_requests SET standing_until=?1 WHERE status='approved' AND standing_until>?1 RETURNING id`},
		{"tree_requests", "",
			`UPDATE tree_requests SET standing_until=?1 WHERE status='approved' AND standing_until>?1 RETURNING id`},
		{"sign_standing",
			`UPDATE sign_standing SET revoked_at=?1 WHERE revoked_at IS NULL AND expires>=?2 RETURNING id`,
			`UPDATE sign_standing SET expires=?1 WHERE revoked_at IS NULL AND expires>?1 RETURNING id`},
	}
	for _, t := range tables {
		var n int
		if err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?`, t.name).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		collect := func(query string, ended bool, args ...any) error {
			return q.rows(ctx, query, func(rs *sql.Rows) error {
				var id string
				err := rs.Scan(&id)
				out = append(out, LongStanding{Table: t.name, ID: id, Ended: ended})
				return err
			}, args...)
		}
		if t.ended != "" {
			if err := collect(t.ended, true, ms(now), forever); err != nil {
				return nil, err
			}
		}
		if err := collect(t.shortened, false, limit); err != nil {
			return nil, err
		}
	}
	return out, nil
}

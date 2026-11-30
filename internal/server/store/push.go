package store

import (
	"context"
	"database/sql"
	"time"
)

// Web Push (docs/NOTIFICATIONS.md). Like the bastion and env tables, this table sits beside
// the numbered schema ladder: created idempotently at start, so a sealed store keeps its
// schema version and an older build ignores it. Nothing here is sealed: notices must go out
// while every bucket is closed (docs/BUCKETS.md §9). The VAPID key is a meta row.

// MetaVAPIDKey is the meta key of the broker's VAPID private key (32-byte P-256 scalar).
const MetaVAPIDKey = "webpush_vapid_p256"

// InitPush creates the subscription table.
func (s *Store) InitPush(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS push_subscriptions(id TEXT PRIMARY KEY,endpoint TEXT NOT NULL UNIQUE CHECK(length(endpoint)<=2048),p256dh BLOB NOT NULL CHECK(length(p256dh)=65),auth BLOB NOT NULL CHECK(length(auth)=16),label TEXT NOT NULL,created INTEGER NOT NULL,last_success INTEGER,last_failure INTEGER,last_error TEXT NOT NULL DEFAULT '') STRICT;`)
	return err
}

// PushSubscription is one browser that receives notices.
type PushSubscription struct {
	ID          string
	Endpoint    string
	P256DH      []byte
	Auth        []byte
	Label       string
	Created     time.Time
	LastSuccess *time.Time
	LastFailure *time.Time
	LastError   string
}

const pushCols = `id,endpoint,p256dh,auth,label,created,last_success,last_failure,last_error`

func scanPush(sc interface{ Scan(...any) error }) (*PushSubscription, error) {
	var p PushSubscription
	var created int64
	var ok, fail sql.NullInt64
	if err := sc.Scan(&p.ID, &p.Endpoint, &p.P256DH, &p.Auth, &p.Label, &created, &ok, &fail, &p.LastError); err != nil {
		return nil, err
	}
	p.Created, p.LastSuccess, p.LastFailure = fromMS(created), fromNullMS(ok), fromNullMS(fail)
	return &p, nil
}

// PushSubscriptions lists every subscription, oldest first.
func (q *Q) PushSubscriptions(ctx context.Context) ([]*PushSubscription, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+pushCols+` FROM push_subscriptions ORDER BY created, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PushSubscription
	for rows.Next() {
		p, err := scanPush(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PushSubscription loads one subscription or ErrNotFound.
func (q *Q) PushSubscription(ctx context.Context, id string) (*PushSubscription, error) {
	p, err := scanPush(q.q.QueryRowContext(ctx, `SELECT `+pushCols+` FROM push_subscriptions WHERE id=?`, id))
	return p, notFound(err)
}

// PushSubscriptionByEndpoint loads the subscription of an endpoint or ErrNotFound.
func (q *Q) PushSubscriptionByEndpoint(ctx context.Context, endpoint string) (*PushSubscription, error) {
	p, err := scanPush(q.q.QueryRowContext(ctx, `SELECT `+pushCols+` FROM push_subscriptions WHERE endpoint=?`, endpoint))
	return p, notFound(err)
}

// CountPushSubscriptions counts subscriptions.
func (q *Q) CountPushSubscriptions(ctx context.Context) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM push_subscriptions`).Scan(&n)
	return n, err
}

// InsertPushSubscription adds a subscription.
func (q *Q) InsertPushSubscription(ctx context.Context, p *PushSubscription) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO push_subscriptions(id,endpoint,p256dh,auth,label,created) VALUES(?,?,?,?,?,?)`,
		p.ID, p.Endpoint, p.P256DH, p.Auth, p.Label, ms(p.Created))
	return err
}

// RefreshPushSubscription replaces an existing endpoint's keys and label (a browser that
// subscribes again); its delivery history starts over.
func (q *Q) RefreshPushSubscription(ctx context.Context, id string, p256dh, auth []byte, label string) error {
	return one(q.q.ExecContext(ctx, `UPDATE push_subscriptions SET p256dh=?,auth=?,label=?,last_success=NULL,last_failure=NULL,last_error='' WHERE id=?`, p256dh, auth, label, id))
}

// DeletePushSubscription removes a subscription.
func (q *Q) DeletePushSubscription(ctx context.Context, id string) error {
	return one(q.q.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE id=?`, id))
}

// PushResult records a delivery outcome (errText "" for success).
func (q *Q) PushResult(ctx context.Context, id string, at time.Time, errText string) error {
	if errText == "" {
		_, err := q.q.ExecContext(ctx, `UPDATE push_subscriptions SET last_success=? WHERE id=?`, ms(at), id)
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE push_subscriptions SET last_failure=?,last_error=? WHERE id=?`, ms(at), errText, id)
	return err
}

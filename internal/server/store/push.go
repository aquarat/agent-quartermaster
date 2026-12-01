package store

import (
	"context"
	"database/sql"
	"strings"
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

// ReplacePushEndpoint moves a subscription to the new endpoint of the same browser (the
// browser rotated it); id and label stay, the delivery history starts over.
func (q *Q) ReplacePushEndpoint(ctx context.Context, id, endpoint string, p256dh, auth []byte) error {
	return one(q.q.ExecContext(ctx, `UPDATE push_subscriptions SET endpoint=?,p256dh=?,auth=?,last_success=NULL,last_failure=NULL,last_error='' WHERE id=?`, endpoint, p256dh, auth, id))
}

// PendingNote is one item waiting for the owner, as a notice names it.
type PendingNote struct {
	ID, Host, Kind string
	At             int64 // when it was asked for (unix ms), for ordering
	// Target is an SSH or exec request's target ("" for other kinds): the broker relabels
	// an SSH request for a target whose certificates are not address-bound. Never sent.
	Target string
}

// PendingSnapshot lists every item waiting for the owner, newest first: the Approvals page's
// cards (requests, enrolments, maintenance tasks, env releases, signing and SSH key requests,
// env proposals). Tables that do not exist in this mode are skipped. Kinds are the push
// payload's: a bastion request is bastion-inspect when its login user is inspectUser,
// bastion-root otherwise; env releases and signing requests have only a deadline, so their
// time is the deadline minus pendingTTL, a proposal's its expiry minus proposalTTL.
func (q *Q) PendingSnapshot(ctx context.Context, now time.Time, inspectUser string, pendingTTL, proposalTTL time.Duration) ([]PendingNote, error) {
	have := map[string]bool{}
	rows, err := q.q.QueryContext(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('requests','enrollments','setup_requests','env_releases','sign_requests','env_proposals','gh_requests','org_requests')`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		have[n] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	t, pt, xt := ms(now), pendingTTL.Milliseconds(), proposalTTL.Milliseconds()
	var parts []string
	var args []any
	if have["requests"] {
		parts = append(parts, `SELECT id,host_name,CASE WHEN kind='bastion' THEN CASE WHEN login_user=? THEN 'bastion-inspect' ELSE 'bastion-root' END ELSE kind END,created_at,coalesce(target_host,'') FROM requests WHERE status='pending' AND expires_at>?`)
		args = append(args, inspectUser, t)
	}
	if have["enrollments"] {
		parts = append(parts, `SELECT id,hostname,'enrollment',created_at,'' FROM enrollments WHERE status='pending' AND expires_at>?`)
		args = append(args, t)
	}
	if have["setup_requests"] {
		parts = append(parts, `SELECT id,host_name,'setup',created_at,'' FROM setup_requests WHERE status='pending' AND expires_at>?`)
		args = append(args, t)
	}
	if have["env_releases"] {
		parts = append(parts, `SELECT r.id,coalesce(h.name,''),'env-release',r.deadline-?,'' FROM env_releases r LEFT JOIN hosts h ON h.id=r.host WHERE r.status='pending' AND r.deadline>?`)
		args = append(args, pt, t)
	}
	if have["sign_requests"] {
		parts = append(parts, `SELECT r.id,coalesce(h.name,''),CASE r."use" WHEN 'ssh-agent' THEN 'ssh-key' WHEN 'ssh-handout' THEN 'ssh-handout' ELSE 'sign' END,r.deadline-?,'' FROM sign_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.status='pending' AND r.deadline>?`)
		args = append(args, pt, t)
	}
	if have["env_proposals"] {
		parts = append(parts, `SELECT p.id,coalesce(h.name,''),'env-proposal',p.expires-?,'' FROM env_proposals p LEFT JOIN hosts h ON h.id=p.host WHERE p.status='pending' AND p.expires>?`)
		args = append(args, xt, t)
	}
	if have["gh_requests"] {
		// GitHub proxy grant requests (docs/GITHUB.md); exec requests are rows of requests.
		parts = append(parts, `SELECT r.id,coalesce(h.name,''),'github',r.created,'' FROM gh_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.status='pending' AND r.deadline>?`)
		args = append(args, t)
	}
	if have["org_requests"] {
		parts = append(parts, `SELECT id,host_name,'org-request',created,'' FROM org_requests WHERE status='pending' AND expires>?`)
		args = append(args, t)
	}
	if len(parts) == 0 {
		return nil, nil
	}
	rows, err = q.q.QueryContext(ctx, strings.Join(parts, " UNION ALL ")+` ORDER BY 4 DESC, 1 DESC`, args...) // ids are time-ordered
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingNote
	for rows.Next() {
		var p PendingNote
		if err := rows.Scan(&p.ID, &p.Host, &p.Kind, &p.At, &p.Target); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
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

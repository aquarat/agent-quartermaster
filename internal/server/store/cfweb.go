package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// The facts about the Cloudflare proxy parent that are not secret (decision
// 261203-141315-01): which token the cf-proxy bucket holds, what Cloudflare said about it
// when it was last checked, and the day of the last expiry notice. One row, created by the
// first web action; the token itself is only ever in the bucket's sealed record.

const cfTokenDDL = `CREATE TABLE IF NOT EXISTS cf_token(singleton INTEGER PRIMARY KEY CHECK(singleton=1),set_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),kind TEXT NOT NULL CHECK(kind IN ('user','account','')),token_id TEXT NOT NULL,digest TEXT NOT NULL,account_id TEXT NOT NULL,status TEXT NOT NULL,not_before TEXT NOT NULL,expires_on TEXT NOT NULL,checked_at INTEGER NOT NULL,notice_day TEXT NOT NULL DEFAULT '') STRICT`

// CFToken is the cf_token row. Revision counts the tokens stored from the web (0: the one
// sealed at seal-import, or none).
type CFToken struct {
	SetID     string
	Revision  int
	Kind      string // user, account, or "" (not known)
	TokenID   string
	Digest    string // first 8 bytes of SHA-256, hex; "" when not known
	AccountID string
	Status    string
	NotBefore string // RFC 3339 or ""
	ExpiresOn string // RFC 3339 or ""
	CheckedAt time.Time
	NoticeDay string // local date of the last expiry notice
}

// CFTokenRow reads the row (ok=false when there is none).
func (q *Q) CFTokenRow(ctx context.Context) (CFToken, bool, error) {
	var t CFToken
	if !q.HasTable(ctx, "cf_token") {
		return t, false, nil
	}
	var checked int64
	err := q.q.QueryRowContext(ctx, `SELECT set_id,revision,kind,token_id,digest,account_id,status,not_before,expires_on,checked_at,notice_day FROM cf_token WHERE singleton=1`).
		Scan(&t.SetID, &t.Revision, &t.Kind, &t.TokenID, &t.Digest, &t.AccountID, &t.Status, &t.NotBefore, &t.ExpiresOn, &checked, &t.NoticeDay)
	if errors.Is(err, sql.ErrNoRows) {
		return t, false, nil
	}
	t.CheckedAt = fromMS(checked)
	return t, err == nil, err
}

// PutCFToken stores the facts of a newly stored token at t.Revision, only over revision
// t.Revision-1 (no row counts as revision 0): ErrConflict otherwise.
func (q *Q) PutCFToken(ctx context.Context, t CFToken) error {
	if t.Revision < 1 {
		return ErrConflict
	}
	if _, err := q.q.ExecContext(ctx, cfTokenDDL); err != nil {
		return err
	}
	cur, ok, err := q.CFTokenRow(ctx)
	if err != nil {
		return err
	}
	if ok && cur.Revision != t.Revision-1 || !ok && t.Revision != 1 {
		return ErrConflict
	}
	_, err = q.q.ExecContext(ctx, `INSERT OR REPLACE INTO cf_token VALUES(1,?,?,?,?,?,?,?,?,?,?,'')`,
		t.SetID, t.Revision, t.Kind, t.TokenID, t.Digest, t.AccountID, t.Status, t.NotBefore, t.ExpiresOn, ms(t.CheckedAt))
	return err
}

// CheckedCFToken records what Cloudflare said about the stored token now (a Look up): the
// revision stays, a missing row is created at revision 0 (a token sealed at seal-import).
func (q *Q) CheckedCFToken(ctx context.Context, t CFToken) error {
	if _, err := q.q.ExecContext(ctx, cfTokenDDL); err != nil {
		return err
	}
	cur, ok, err := q.CFTokenRow(ctx)
	if err != nil {
		return err
	}
	if ok && cur.Revision != t.Revision || !ok && t.Revision != 0 {
		return ErrConflict
	}
	day := ""
	if ok && cur.ExpiresOn == t.ExpiresOn {
		day = cur.NoticeDay
	}
	_, err = q.q.ExecContext(ctx, `INSERT OR REPLACE INTO cf_token VALUES(1,?,?,?,?,?,?,?,?,?,?,?)`,
		t.SetID, t.Revision, t.Kind, t.TokenID, t.Digest, t.AccountID, t.Status, t.NotBefore, t.ExpiresOn, ms(t.CheckedAt), day)
	return err
}

// DeleteCFToken forgets the token's facts (Cloudflare removed) but keeps the row and its
// revision, so the revision only grows: a Look up that started before a removal and a new
// setup cannot record its answer over the new token's facts.
func (q *Q) DeleteCFToken(ctx context.Context) error {
	if !q.HasTable(ctx, "cf_token") {
		return nil
	}
	_, err := q.q.ExecContext(ctx, `UPDATE cf_token SET kind='',token_id='',digest='',account_id='',status='',not_before='',expires_on='',notice_day='' WHERE singleton=1`)
	return err
}

// SetCFTokenNoticeDay records the local day of an expiry notice.
func (q *Q) SetCFTokenNoticeDay(ctx context.Context, day string) error {
	if !q.HasTable(ctx, "cf_token") {
		return nil
	}
	_, err := q.q.ExecContext(ctx, `UPDATE cf_token SET notice_day=? WHERE singleton=1`, day)
	return err
}

// UpdateBucketPayload replaces a bucket's record (a new token sealed to its public key).
func (q *Q) UpdateBucketPayload(ctx context.Context, id, payload []byte) error {
	return one(q.q.ExecContext(ctx, `UPDATE buckets SET payload=? WHERE id=?`, payload, id))
}

// DeleteBucket removes one bucket row with its wrap and record.
func (q *Q) DeleteBucket(ctx context.Context, id []byte) error {
	return one(q.q.ExecContext(ctx, `DELETE FROM buckets WHERE id=?`, id))
}

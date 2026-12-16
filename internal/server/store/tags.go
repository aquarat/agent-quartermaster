package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Project tags on Vault items (0.24.0, decision 261215-160000-01). A tag names a project the
// item belongs to; any number of items may carry one, and an item up to MaxItemTags. A tag
// decides nothing about the item: no grant, no release, no listing reads it. Its one use is
// that a workload launcher's ceiling may name, as projects, only tags on live items of the
// ceiling's organisations (checked when the owner approves the launcher).
//
// item_tags is additive and created on a sealed start with the Vault tables (and by the first
// tag written): an older binary ignores it.
const itemTagsDDL = `CREATE TABLE IF NOT EXISTS item_tags(set_id TEXT NOT NULL REFERENCES credential_sets(id),tag TEXT NOT NULL,added INTEGER NOT NULL,PRIMARY KEY(set_id,tag)) STRICT;
CREATE INDEX IF NOT EXISTS item_tags_by_tag ON item_tags(tag);`

// MaxItemTags bounds the tags on one item.
const MaxItemTags = 16

// InitItemTags creates the table.
func (s *Store) InitItemTags(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, itemTagsDDL)
	return err
}

func (q *Q) hasTags(ctx context.Context) bool { return q.HasTable(ctx, "item_tags") }

// AddItemTag tags a live item. ErrNotFound when the item is not live; ErrConflict when it has
// the tag already or MaxItemTags tags.
func (q *Q) AddItemTag(ctx context.Context, set, tag string, now time.Time) error {
	if _, err := q.q.ExecContext(ctx, itemTagsDDL); err != nil {
		return err
	}
	if _, err := q.DescribeTarget(ctx, set); err != nil {
		return err
	}
	var n int
	if err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM item_tags WHERE set_id=?`, set).Scan(&n); err != nil {
		return err
	}
	if n >= MaxItemTags {
		return ErrConflict
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO item_tags(set_id,tag,added) VALUES(?,?,?)`, set, tag, ms(now))
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
		return ErrConflict
	}
	return err
}

// RemoveItemTag removes a tag from an item (ErrNotFound when it had none of that name).
func (q *Q) RemoveItemTag(ctx context.Context, set, tag string) error {
	if !q.hasTags(ctx) {
		return ErrNotFound
	}
	return one(q.q.ExecContext(ctx, `DELETE FROM item_tags WHERE set_id=? AND tag=?`, set, tag))
}

// ItemTags lists the tags of every item that has any, by set ID, each list sorted.
func (q *Q) ItemTags(ctx context.Context) (map[string][]string, error) {
	out := map[string][]string{}
	if !q.hasTags(ctx) {
		return out, nil
	}
	err := q.rows(ctx, `SELECT set_id,tag FROM item_tags ORDER BY set_id,tag`, func(rs *sql.Rows) error {
		var set, tag string
		if err := rs.Scan(&set, &tag); err != nil {
			return err
		}
		out[set] = append(out[set], tag)
		return nil
	})
	return out, err
}

// ProjectTags lists the tags on live items, by organisation slug, each list sorted and
// distinct.
func (q *Q) ProjectTags(ctx context.Context) (map[string][]string, error) {
	out := map[string][]string{}
	if !q.hasTags(ctx) {
		return out, nil
	}
	err := q.rows(ctx, `SELECT DISTINCT o.slug,t.tag FROM item_tags t JOIN credential_sets s ON s.id=t.set_id JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id WHERE`+describeLive+` ORDER BY o.slug,t.tag`, func(rs *sql.Rows) error {
		var org, tag string
		if err := rs.Scan(&org, &tag); err != nil {
			return err
		}
		out[org] = append(out[org], tag)
		return nil
	})
	return out, err
}

// ProjectTagged reports whether tag is on a live item of one of the organisations (slugs).
func (q *Q) ProjectTagged(ctx context.Context, tag string, orgs []string) (bool, error) {
	if !q.hasTags(ctx) || len(orgs) == 0 {
		return false, nil
	}
	args := []any{tag}
	for _, o := range orgs {
		args = append(args, o)
	}
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM item_tags t JOIN credential_sets s ON s.id=t.set_id JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id WHERE`+describeLive+` AND t.tag=? AND o.slug IN (?`+strings.Repeat(",?", len(orgs)-1)+`)`, args...).Scan(&n)
	return n > 0, err
}

// ---- organisation approvers (ORGANISATIONS.md "Approvers are people, not keys") ----

// OrgApprover reports (nil) whether the session's person signed with a passkey of their own
// and approves for the organisation: a membership in org_approvers, owner or not. ErrConflict
// otherwise.
func (q *Q) OrgApprover(ctx context.Context, org, session string, signer int64, now time.Time) error {
	var one int
	err := q.q.QueryRowContext(ctx, `SELECT 1 FROM people p JOIN org_approvers a ON a.person_id=p.id JOIN passkey_people login ON login.person_id=p.id JOIN web_sessions w ON w.passkey_id=login.passkey_id JOIN passkey_people signing ON signing.person_id=p.id WHERE a.org_id=? AND w.hash=? AND w.expires_at>? AND signing.passkey_id=?`, org, session, ms(now), signer).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	return err
}

// ApproverOrgs lists the organisations (IDs) the session's person approves for.
func (q *Q) ApproverOrgs(ctx context.Context, session string, now time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	err := q.rows(ctx, `SELECT a.org_id FROM org_approvers a JOIN passkey_people login ON login.person_id=a.person_id JOIN web_sessions w ON w.passkey_id=login.passkey_id WHERE w.hash=? AND w.expires_at>?`, func(rs *sql.Rows) error {
		var id string
		if err := rs.Scan(&id); err != nil {
			return err
		}
		out[id] = true
		return nil
	}, session, ms(now))
	return out, err
}

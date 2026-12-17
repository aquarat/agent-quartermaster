package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Item deletion requests (docs/API.md "Item deletion requests"): a host asks the owner to
// delete a whole Vault item. A row pins the item (set ID and revision) and the host's
// admission; approval moves the item to the bin (BinSet) in the same transaction that marks
// the row deleted. Any change to the set or to the host's admission ends a waiting request
// (the triggers), so a request is only ever decided about the item as it was asked about.
// Additive table, created with the Vault's.

// InitItemDeletions creates the deletion request table and its triggers (idempotent).
func (s *Store) InitItemDeletions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS item_deletions(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),set_id TEXT NOT NULL REFERENCES credential_sets(id),binding TEXT NOT NULL,peer TEXT NOT NULL,reason TEXT NOT NULL,created INTEGER NOT NULL,deadline INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','deleted','expired','cancelled','denied')),decided INTEGER NOT NULL DEFAULT 0,result TEXT NOT NULL DEFAULT '') STRICT;
CREATE INDEX IF NOT EXISTS item_deletions_by_host_status ON item_deletions(host,status);
CREATE INDEX IF NOT EXISTS item_deletions_by_set ON item_deletions(set_id);
CREATE TRIGGER IF NOT EXISTS item_del_end_set AFTER UPDATE ON credential_sets BEGIN UPDATE item_deletions SET status='expired' WHERE status='pending' AND set_id=NEW.id;END;
CREATE TRIGGER IF NOT EXISTS item_del_end_admission AFTER UPDATE ON org_hosts BEGIN UPDATE item_deletions SET status='expired' WHERE status='pending' AND host=NEW.host_id AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.org_id);END;`)
	return err
}

// ItemDeleteBinding is the live application item at path in an organisation that admits the
// host (any kind the Vault lists), with the host's admission. ErrNotFound otherwise.
func (q *Q) ItemDeleteBinding(ctx context.Context, host int64, path string, now time.Time) (api.ItemBinding, error) {
	var b api.ItemBinding
	err := q.q.QueryRowContext(ctx, `SELECT o.slug||'/'||v.slug||'/'||s.slug,s.title,o.id,v.id,s.id,s.revision,a.generation,h.enrollment_id,h.name,e.class FROM org_hosts a JOIN hosts h ON h.id=a.host_id JOIN enrollments e ON e.id=h.enrollment_id JOIN organisations o ON o.id=a.org_id JOIN services v ON v.org_id=o.id JOIN credential_sets s ON s.service_id=v.id WHERE h.id=? AND o.slug||'/'||v.slug||'/'||s.slug=? AND a.active=1 AND NOT o.archived AND NOT v.archived AND NOT s.archived AND v.provider='application' AND s.kind='env-set' AND h.revoked_at IS NULL AND h.not_after>?`, host, path, ms(now)).
		Scan(&b.Path, &b.Title, &b.Org, &b.Service, &b.Set, &b.Revision, &b.AdmissionGeneration, &b.Enrollment, &b.Host, &b.Class)
	if err != nil {
		return b, notFound(err)
	}
	t, err := q.VaultSet(ctx, b.Set)
	if err != nil {
		return b, err
	}
	b.Kind = t.Kind
	return b, nil
}

// ItemDeletionReq is one deletion request row. Status: pending, deleted, denied, expired,
// cancelled; a deleted one carries what ended and when the bin purges the item.
type ItemDeletionReq struct {
	Binding  api.ItemBinding
	ID       string
	HostID   int64
	Peer     string
	Reason   string
	Created  int64
	Deadline int64
	Status   string
	Decided  int64
	Ended    *api.ItemEnded
	PurgeAt  int64
}

// itemDeleteResult is the result column of a deleted request.
type itemDeleteResult struct {
	Ended   api.ItemEnded `json:"ended"`
	PurgeAt int64         `json:"purge_at"`
}

const itemDeleteCols = `id,host,binding,peer,reason,created,deadline,status,decided,result`

func scanItemDeletion(row interface{ Scan(...any) error }) (ItemDeletionReq, error) {
	var r ItemDeletionReq
	var b, res string
	if err := row.Scan(&r.ID, &r.HostID, &b, &r.Peer, &r.Reason, &r.Created, &r.Deadline, &r.Status, &r.Decided, &res); err != nil {
		return r, notFound(err)
	}
	if err := json.Unmarshal([]byte(b), &r.Binding); err != nil {
		return r, err
	}
	if res != "" {
		var x itemDeleteResult
		if err := json.Unmarshal([]byte(res), &x); err != nil {
			return r, err
		}
		r.Ended, r.PurgeAt = &x.Ended, x.PurgeAt
	}
	return r, nil
}

// NewItemDeletion inserts a pending deletion request.
func (q *Q) NewItemDeletion(ctx context.Context, r ItemDeletionReq) error {
	return one(q.q.ExecContext(ctx, `INSERT INTO item_deletions(id,host,set_id,binding,peer,reason,created,deadline,status) VALUES(?,?,?,?,?,?,?,?,'pending')`,
		r.ID, r.HostID, r.Binding.Set, mustJSON(r.Binding), r.Peer, r.Reason, r.Created, r.Deadline))
}

// ItemDeletion reads a deletion request.
func (q *Q) ItemDeletion(ctx context.Context, id string) (ItemDeletionReq, error) {
	return scanItemDeletion(q.q.QueryRowContext(ctx, `SELECT `+itemDeleteCols+` FROM item_deletions WHERE id=?`, id))
}

// VisibleItemDeletion hides a deletion request from every other host and address.
func (q *Q) VisibleItemDeletion(ctx context.Context, host int64, peer, id string) (ItemDeletionReq, error) {
	r, err := q.ItemDeletion(ctx, id)
	if err != nil || r.HostID != host || r.Peer != peer {
		return r, ErrNotFound
	}
	return r, nil
}

// ItemDeletionsPending counts a host's undecided deletion requests.
func (q *Q) ItemDeletionsPending(ctx context.Context, host int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM item_deletions WHERE host=? AND status='pending' AND deadline>?`, host, ms(now)).Scan(&n)
	return n, err
}

// ItemDeletionsRecent counts a host's deletion requests made after t.
func (q *Q) ItemDeletionsRecent(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM item_deletions WHERE host=? AND created>?`, host, ms(t)).Scan(&n)
	return n, err
}

// PendingItemDeletion is the ID of a host's waiting request about a set ("" if none).
func (q *Q) PendingItemDeletion(ctx context.Context, host int64, set string, now time.Time) (string, error) {
	var id string
	err := q.q.QueryRowContext(ctx, `SELECT id FROM item_deletions WHERE host=? AND set_id=? AND status='pending' AND deadline>? ORDER BY id LIMIT 1`, host, set, ms(now)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// DecideItemDeletion moves a pending request to deleted or denied. A deletion is marked
// before the item is binned, so the set trigger leaves this row alone.
func (q *Q) DecideItemDeletion(ctx context.Context, id, status string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE item_deletions SET status=?,decided=? WHERE id=? AND status='pending' AND deadline>?`, status, ms(now), id, ms(now)))
}

// SetItemDeletionResult records what an approved deletion ended and when the bin purges it.
func (q *Q) SetItemDeletionResult(ctx context.Context, id string, ended api.ItemEnded, purgeAt int64) error {
	return one(q.q.ExecContext(ctx, `UPDATE item_deletions SET result=? WHERE id=? AND status='deleted'`, mustJSON(itemDeleteResult{Ended: ended, PurgeAt: purgeAt}), id))
}

// CancelItemDeletion withdraws a pending request.
func (q *Q) CancelItemDeletion(ctx context.Context, id string) error {
	return one(q.q.ExecContext(ctx, `UPDATE item_deletions SET status='cancelled' WHERE id=? AND status='pending'`, id))
}

// ItemDeletionsOpen lists the requests waiting for the owner, oldest first.
func (q *Q) ItemDeletionsOpen(ctx context.Context, now time.Time) ([]ItemDeletionReq, error) {
	var out []ItemDeletionReq
	err := q.rows(ctx, `SELECT `+itemDeleteCols+` FROM item_deletions WHERE status='pending' AND deadline>? ORDER BY id`, func(rs *sql.Rows) error {
		r, err := scanItemDeletion(rs)
		out = append(out, r)
		return err
	}, ms(now))
	return out, err
}

// SweepItemDeletions expires overdue requests and forgets rows that ended 30 days ago (the
// audit log keeps their history).
func (q *Q) SweepItemDeletions(ctx context.Context, now time.Time) error {
	if _, err := q.q.ExecContext(ctx, `UPDATE item_deletions SET status='expired' WHERE status='pending' AND deadline<=?`, ms(now)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM item_deletions WHERE status!='pending' AND max(deadline,decided)<?`, ms(now.Add(-30*24*time.Hour)))
	return err
}

// ItemUses lists the live grants, "don't ask again" rules and uncollected releases of a set,
// by host, the longest-lived first: what deleting it ends.
func (q *Q) ItemUses(ctx context.Context, set string, now time.Time) ([]api.ItemUse, error) {
	out := []api.ItemUse{}
	err := q.rows(ctx, `SELECT CASE coalesce(r."use",'') WHEN 'ssh-agent' THEN 'ssh-login' WHEN 'ssh-handout' THEN 'ssh-handout' ELSE 'signing' END,'grant',coalesce(h.name,''),r.until_ms FROM sign_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.until_ms>?2
UNION ALL SELECT CASE WHEN EXISTS(SELECT 1 FROM ssh_keys k WHERE k.set_id=r.set_id) THEN 'ssh-login' ELSE 'signing' END,'rule',coalesce(h.name,''),r.expires FROM sign_standing r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.revoked_at IS NULL AND r.expires>?2
UNION ALL SELECT 'github','grant',coalesce(h.name,''),r.until_ms FROM gh_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.until_ms>?2
UNION ALL SELECT 'github','rule',coalesce(h.name,''),r.standing_until FROM gh_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.standing_until>?2
UNION ALL SELECT 'forgejo','grant',coalesce(h.name,''),r.until_ms FROM fj_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.until_ms>?2
UNION ALL SELECT 'forgejo','rule',coalesce(h.name,''),r.standing_until FROM fj_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.standing_until>?2
UNION ALL SELECT 'linear','grant',coalesce(h.name,''),r.until_ms FROM lin_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.until_ms>?2
UNION ALL SELECT 'linear','rule',coalesce(h.name,''),r.standing_until FROM lin_requests r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND r.standing_until>?2
UNION ALL SELECT 'env','release',coalesce(h.name,''),r.until_ms FROM env_releases r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.status='approved' AND NOT r.consumed AND r.until_ms>?2
UNION ALL SELECT 'env','rule',coalesce(h.name,''),r.expires FROM env_standing r LEFT JOIN hosts h ON h.id=r.host WHERE r.set_id=?1 AND r.revoked_at IS NULL AND r.expires>?2
ORDER BY 4 DESC,3,1`, func(rs *sql.Rows) error {
		var u api.ItemUse
		err := rs.Scan(&u.What, &u.Kind, &u.Host, &u.Until)
		out = append(out, u)
		return err
	}, set, ms(now))
	return out, err
}

// ItemPendingRequests counts the requests about a set that are waiting for the owner
// (deletion requests aside): what deleting it expires.
func (q *Q) ItemPendingRequests(ctx context.Context, set string, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sign_requests WHERE set_id=?1 AND status='pending' AND deadline>?2)+(SELECT count(*) FROM env_releases WHERE set_id=?1 AND status='pending' AND deadline>?2)+(SELECT count(*) FROM gh_requests WHERE set_id=?1 AND status='pending' AND deadline>?2)+(SELECT count(*) FROM fj_requests WHERE set_id=?1 AND status='pending' AND deadline>?2)+(SELECT count(*) FROM fj_issues WHERE set_id=?1 AND status='pending' AND deadline>?2)+(SELECT count(*) FROM lin_requests WHERE set_id=?1 AND status='pending' AND deadline>?2)`, set, ms(now)).Scan(&n)
	return n, err
}

// itemRecentWindow bounds how much of the audit log ItemRecentHosts reads (newest rows).
const itemRecentWindow = 20000

// ItemRecentHosts are the hosts that asked for or used a set since t, newest first: audit rows
// of a host about the set's ID, or whose detail starts with its path (deletion requests
// aside). Display only.
func (q *Q) ItemRecentHosts(ctx context.Context, set, path string, since time.Time) ([]api.ItemRecentHost, error) {
	out := []api.ItemRecentHost{}
	err := q.rows(ctx, `SELECT substr(actor,6),max(at) FROM (SELECT actor,action,object,detail,at FROM audit ORDER BY id DESC LIMIT ?4)
 WHERE actor LIKE 'host:%' AND at>?3 AND action NOT LIKE 'item~_delete%' ESCAPE '~' AND (object='set:'||?1 OR detail=?2 OR substr(detail,1,length(?2)+1)=?2||' ')
 GROUP BY actor ORDER BY 2 DESC,1 LIMIT 20`, func(rs *sql.Rows) error {
		var h api.ItemRecentHost
		err := rs.Scan(&h.Host, &h.At)
		out = append(out, h)
		return err
	}, set, path, ms(since), itemRecentWindow)
	return out, err
}

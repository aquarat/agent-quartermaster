package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// aqmas's own data tree (docs/TREE.md, decision 261215-150000-02). One additive table, created
// by the first tree request on a scoped broker (EnsureTree); readers treat a missing table as
// empty, and an older binary ignores it.
//
// tree_requests holds both kinds. A read request becomes a read grant when the owner approves
// it (until_ms), and also a "don't ask again" rule for reads when the owner chose one
// (standing_until): later read requests from the same host and address, for a path at or
// below the same branch and no longer than the grant, are approved without a card while the
// rule lasts. A grant a rule approved is a row of its own whose rule column names the rule's
// row: one live row per rule and path (a repeat renews it), and all of them end when the rule
// is ended. A write batch becomes "applied" when the owner approves it, all or none.
// Revoking a host ends its grants and rules (tree_end_host).
const treeDDL = `CREATE TABLE IF NOT EXISTS tree_requests(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('read','write')),host INTEGER NOT NULL REFERENCES hosts(id),host_name TEXT NOT NULL,enrollment TEXT NOT NULL,peer TEXT NOT NULL,path TEXT NOT NULL,writes TEXT NOT NULL,ttl INTEGER NOT NULL CHECK(ttl>=0),reason TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','applied','denied','expired','cancelled','revoked','stale')),created INTEGER NOT NULL,deadline INTEGER NOT NULL,decided INTEGER NOT NULL DEFAULT 0,passkey INTEGER NOT NULL DEFAULT 0,gttl INTEGER NOT NULL DEFAULT 0,until_ms INTEGER NOT NULL DEFAULT 0,standing_until INTEGER NOT NULL DEFAULT 0,rule TEXT NOT NULL DEFAULT '',note TEXT NOT NULL DEFAULT '') STRICT;
CREATE INDEX IF NOT EXISTS tree_by_host ON tree_requests(host,status);
CREATE INDEX IF NOT EXISTS tree_by_status ON tree_requests(status);
CREATE TRIGGER IF NOT EXISTS tree_end_host AFTER UPDATE OF revoked_at ON hosts WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN UPDATE tree_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0,note='host revoked' WHERE host=NEW.id AND status IN ('pending','approved');END;`

// EnsureTree creates the table (idempotent; inside the caller's transaction).
func (q *Q) EnsureTree(ctx context.Context) error {
	_, err := q.q.ExecContext(ctx, treeDDL)
	return err
}

// HasTree reports whether the table exists.
func (q *Q) HasTree(ctx context.Context) bool { return q.HasTable(ctx, "tree_requests") }

// TreeReq is a tree request with what only the broker uses.
type TreeReq struct {
	R      api.TreeRequest
	HostID int64
	// Passkey: the owner's passkey that decided it (0: none, or a rule).
	Passkey int64
}

const treeCols = `id,kind,host,host_name,enrollment,peer,path,writes,ttl,reason,status,created,deadline,decided,passkey,gttl,until_ms,standing_until,rule,note FROM tree_requests`

func scanTree(row interface{ Scan(...any) error }) (TreeReq, error) {
	var t TreeReq
	r := &t.R
	var writes string
	if err := row.Scan(&r.ID, &r.Kind, &t.HostID, &r.Host, &r.Enrollment, &r.Address, &r.Path, &writes, &r.TTLSeconds, &r.Reason, &r.Status, &r.Created, &r.Expires,
		&r.Decided, &t.Passkey, &r.GrantSeconds, &r.Until, &r.StandingUntil, &r.Rule, &r.Note); err != nil {
		return t, notFound(err)
	}
	if r.Kind == api.TreeWrite {
		if err := json.Unmarshal([]byte(writes), &r.Writes); err != nil {
			return t, err
		}
	}
	r.Ref = refOf(r.ID)
	return t, nil
}

// NewTreeRequest inserts a request (pending, or approved by a rule).
func (q *Q) NewTreeRequest(ctx context.Context, t TreeReq) error {
	r := t.R
	writes := "[]"
	if r.Kind == api.TreeWrite {
		b, err := json.Marshal(r.Writes)
		if err != nil {
			return err
		}
		writes = string(b)
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO tree_requests(id,kind,host,host_name,enrollment,peer,path,writes,ttl,reason,status,created,deadline,decided,passkey,gttl,until_ms,standing_until,rule,note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Kind, t.HostID, r.Host, r.Enrollment, r.Address, r.Path, writes, r.TTLSeconds, r.Reason, r.Status, r.Created, r.Expires, r.Decided, t.Passkey, r.GrantSeconds, r.Until, r.StandingUntil, r.Rule, r.Note)
	return err
}

// TreeRequestByID reads one request.
func (q *Q) TreeRequestByID(ctx context.Context, id string) (TreeReq, error) {
	if !q.HasTree(ctx) {
		return TreeReq{}, ErrNotFound
	}
	return scanTree(q.q.QueryRowContext(ctx, `SELECT `+treeCols+` WHERE id=?`, id))
}

func (q *Q) treeList(ctx context.Context, where string, args ...any) ([]TreeReq, error) {
	return q.treeRows(ctx, 500, where, args...)
}

// treeRows lists requests newest first, at most limit (below 0: all of them).
func (q *Q) treeRows(ctx context.Context, limit int, where string, args ...any) ([]TreeReq, error) {
	out := []TreeReq{}
	if !q.HasTree(ctx) {
		return out, nil
	}
	err := q.rows(ctx, `SELECT `+treeCols+` WHERE `+where+` ORDER BY created DESC,id DESC LIMIT ?`, func(rs *sql.Rows) error {
		t, err := scanTree(rs)
		out = append(out, t)
		return err
	}, append(args[:len(args):len(args)], limit)...)
	return out, err
}

// SweepTree persists lapsed requests and ended rules (a rule's end is kept in the row).
func (q *Q) SweepTree(ctx context.Context, now time.Time) error {
	if !q.HasTree(ctx) {
		return nil
	}
	_, err := q.q.ExecContext(ctx, `UPDATE tree_requests SET status='expired' WHERE status='pending' AND deadline<=?`, ms(now))
	return err
}

// TreePending is every request waiting for the owner.
func (q *Q) TreePending(ctx context.Context, now time.Time) ([]TreeReq, error) {
	return q.treeList(ctx, `status='pending' AND deadline>?`, ms(now))
}

// TreeLive is every read grant or rule that has not ended, for the owner's list. First all
// those the owner approved, rules among them, without a cut: each took a tap, so they are few,
// and no number of other rows can push one off the list. Then the newest of the grants a rule
// approved; a rule holds few of them (api.TreeMaxRuleGrants), and every one, listed or not,
// ends with its rule (EndTreeGrant).
func (q *Q) TreeLive(ctx context.Context, now time.Time) ([]TreeReq, error) {
	out, err := q.treeRows(ctx, -1, `kind='read' AND status='approved' AND rule='' AND (until_ms>? OR standing_until>?)`, ms(now), ms(now))
	if err != nil {
		return nil, err
	}
	issued, err := q.treeList(ctx, `kind='read' AND status='approved' AND rule<>'' AND until_ms>?`+treeRuleNotEnded, ms(now))
	return append(out, issued...), err
}

// treeRuleNotEnded: a grant a rule approved is live only while that rule has not been ended.
// EndTreeGrant ends both together; the condition also holds for a grant left by a rule that
// was ended before it did.
const treeRuleNotEnded = ` AND (rule='' OR NOT EXISTS(SELECT 1 FROM tree_requests r WHERE r.id=tree_requests.rule AND r.status='revoked'))`

// TreeOfHost is one host's pending requests and live grants and rules.
func (q *Q) TreeOfHost(ctx context.Context, host int64, now time.Time) ([]TreeReq, error) {
	return q.treeList(ctx, `host=? AND (status='pending' AND deadline>? OR kind='read' AND status='approved' AND (until_ms>? OR standing_until>?))`+treeRuleNotEnded, host, ms(now), ms(now), ms(now))
}

// TreePendingOf counts a host's requests waiting for the owner.
func (q *Q) TreePendingOf(ctx context.Context, host int64, now time.Time) (int, error) {
	if !q.HasTree(ctx) {
		return 0, nil
	}
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM tree_requests WHERE host=? AND status='pending' AND deadline>?`, host, ms(now)).Scan(&n)
	return n, err
}

// TreeGrants are a host's live read grants for calls from peer (treeRuleNotEnded: a grant a
// rule approved reads only while that rule has not been ended).
func (q *Q) TreeGrants(ctx context.Context, host int64, peer string, now time.Time) ([]TreeReq, error) {
	return q.treeList(ctx, `host=? AND peer=? AND kind='read' AND status='approved' AND until_ms>?`+treeRuleNotEnded, host, peer, ms(now))
}

// TreeRuleGrants are the live read grants a host's rule approved (rule: the rule's request ID).
func (q *Q) TreeRuleGrants(ctx context.Context, host int64, rule string, now time.Time) ([]TreeReq, error) {
	return q.treeList(ctx, `host=? AND rule=? AND kind='read' AND status='approved' AND until_ms>?`, host, rule, ms(now))
}

// RenewTreeGrant gives a live read grant that a rule approved a new length, counted from now:
// a rule keeps one grant per path, and a repeat of the request renews it.
func (q *Q) RenewTreeGrant(ctx context.Context, id string, ttl int, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE tree_requests SET ttl=?,gttl=?,until_ms=?,decided=? WHERE id=? AND kind='read' AND status='approved' AND rule<>'' AND until_ms>?`,
		ttl, ttl, ms(now)+int64(ttl)*1000, ms(now), id, ms(now)))
}

// TreeRules are a host's live "don't ask again" rules for reads from peer.
func (q *Q) TreeRules(ctx context.Context, host int64, peer string, now time.Time) ([]TreeReq, error) {
	return q.treeList(ctx, `host=? AND peer=? AND kind='read' AND status='approved' AND standing_until>?`, host, peer, ms(now))
}

// DecideTreeRead approves (with the grant's length and the rule's end) or denies a pending
// read request. ErrConflict when it is no longer pending.
func (q *Q) DecideTreeRead(ctx context.Context, id string, approve bool, ttl int, standingUntil int64, pk int64, now time.Time) error {
	if !approve {
		return one(q.q.ExecContext(ctx, `UPDATE tree_requests SET status='denied',decided=?,passkey=? WHERE id=? AND kind='read' AND status='pending' AND deadline>?`, ms(now), pk, id, ms(now)))
	}
	if err := q.standingWithin(ms(now), standingUntil); standingUntil > 0 && err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE tree_requests SET status='approved',decided=?,passkey=?,gttl=?,until_ms=?,standing_until=? WHERE id=? AND kind='read' AND status='pending' AND deadline>?`,
		ms(now), pk, ttl, ms(now)+int64(ttl)*1000, standingUntil, id, ms(now)))
}

// DecideTreeWrite records the outcome of a pending write batch: applied, denied or stale.
func (q *Q) DecideTreeWrite(ctx context.Context, id, status, note string, pk int64, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE tree_requests SET status=?,decided=?,passkey=?,note=? WHERE id=? AND kind='write' AND status='pending'`, status, ms(now), pk, note, id))
}

// CancelTreeRequest withdraws a host's own pending request.
func (q *Q) CancelTreeRequest(ctx context.Context, id string, host int64, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE tree_requests SET status='cancelled',decided=? WHERE id=? AND host=? AND status='pending' AND deadline>?`, ms(now), id, host, ms(now)))
}

// EndTreeGrant ends a live read grant and its rule now, and with a rule every live grant the
// rule approved (their rule column names it): it returns how many of those. host 0: any host
// (the owner).
func (q *Q) EndTreeGrant(ctx context.Context, id string, host int64, note string, now time.Time) (int, error) {
	if err := one(q.q.ExecContext(ctx, `UPDATE tree_requests SET status='revoked',until_ms=min(until_ms,?),standing_until=0,note=? WHERE id=? AND (?=0 OR host=?) AND kind='read' AND status='approved' AND (until_ms>? OR standing_until>?)`,
		ms(now), note, id, host, host, ms(now), ms(now))); err != nil {
		return 0, err
	}
	return q.endTreeRuleGrants(ctx, id, note, now)
}

// EndTreeRule ends a "don't ask again" rule now, and every live grant the rule approved: it
// returns how many of those. The grant the rule came with (the rule's own row, which the
// owner approved on a card) is left as it is. A rule that has ended already is no error.
func (q *Q) EndTreeRule(ctx context.Context, rule, note string, now time.Time) (int, error) {
	if _, err := q.q.ExecContext(ctx, `UPDATE tree_requests SET standing_until=0 WHERE id=? AND kind='read' AND standing_until>?`, rule, ms(now)); err != nil {
		return 0, err
	}
	return q.endTreeRuleGrants(ctx, rule, note, now)
}

// endTreeRuleGrants ends the live grants a rule approved.
func (q *Q) endTreeRuleGrants(ctx context.Context, rule, note string, now time.Time) (int, error) {
	res, err := q.q.ExecContext(ctx, `UPDATE tree_requests SET status='revoked',until_ms=min(until_ms,?),note=? WHERE host=(SELECT host FROM tree_requests WHERE id=?) AND rule=? AND kind='read' AND status='approved' AND until_ms>?`,
		ms(now), note+" (with the rule that approved it)", rule, rule, ms(now))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// TreeAudit is the audit entries a host may read (docs/TREE.md "Audit"), newest first, with
// ids below before (0: from the newest). It is a fixed filter, not a search: entries this host
// made; entries about its own requests, grants, standing approvals, tree requests and
// enrolment; the fleet order; and the entries about the organisations in orgs (their policy,
// and the items in them, by set id in sets).
func (q *Q) TreeAudit(ctx context.Context, h *Host, orgs, sets []string, before int64, limit int) ([]api.TreeAuditEntry, error) {
	if before <= 0 {
		before = 1<<62 - 1
	}
	objects := []any{"host:" + h.Name}
	for _, o := range orgs {
		objects = append(objects, "organisation:"+o, "org_policy:"+o)
	}
	for _, s := range sets {
		objects = append(objects, "set:"+s)
	}
	where := `actor=? AND at>=?`
	args := []any{"host:" + h.Name, ms(h.CreatedAt)}
	where += ` OR object='fleet:cli' OR object='org_host:'||?`
	args = append(args, h.EnrollmentID)
	in := "?"
	for range objects[1:] {
		in += ",?"
	}
	where += ` OR object IN (` + in + `) AND at>=?`
	args = append(args, objects...)
	args = append(args, ms(h.CreatedAt))
	own := []struct{ table, col, prefix string }{{"requests", "host_id", "request:"}, {"grants", "host_id", "grant:"}, {"standing", "host_id", "standing:"},
		{"fj_requests", "host", "request:"}, {"gh_requests", "host", "request:"}, {"tree_requests", "host", "tree:"}}
	for _, o := range own {
		if !q.HasTable(ctx, o.table) {
			continue
		}
		where += ` OR object IN (SELECT '` + o.prefix + `'||id FROM ` + o.table + ` WHERE ` + o.col + `=?)`
		args = append(args, h.ID)
	}
	args = append(args, before, limit)
	out := []api.TreeAuditEntry{}
	size, full := 0, false
	err := q.rows(ctx, `SELECT id,at,actor,action,object,detail FROM audit WHERE (`+where+`) AND id<? ORDER BY id DESC LIMIT ?`, func(rs *sql.Rows) error {
		var e api.TreeAuditEntry
		var at int64
		err := rs.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Object, &e.Detail)
		e.At = fromMS(at).Format(time.RFC3339)
		// A read carries at most about TreeAuditMaxBytes (at least one entry); the rest is
		// read by paging back from the last entry (before=ID), so nothing is skipped.
		size += len(e.Actor) + len(e.Action) + len(e.Object) + len(e.Detail) + 64
		if full = full || len(out) > 0 && size > api.TreeAuditMaxBytes; !full {
			out = append(out, e)
		}
		return err
	}, args...)
	return out, err
}

// TreeHostInfo is what the tree shows of an active host.
type TreeHostInfo struct {
	ID          int64
	Name        string
	Enrollment  string
	Class       string
	Fingerprint string
	Created     time.Time
	NotAfter    time.Time
}

// TreeHosts lists every active host (not revoked, not expired).
func (q *Q) TreeHosts(ctx context.Context, now time.Time) ([]TreeHostInfo, error) {
	out := []TreeHostInfo{}
	err := q.rows(ctx, `SELECT h.id,h.name,h.enrollment_id,e.class,h.cert_sha256,h.created_at,h.not_after FROM hosts h JOIN enrollments e ON e.id=h.enrollment_id WHERE h.revoked_at IS NULL AND h.not_after>? ORDER BY h.name,h.id`, func(rs *sql.Rows) error {
		var x TreeHostInfo
		var c, n int64
		err := rs.Scan(&x.ID, &x.Name, &x.Enrollment, &x.Class, &x.Fingerprint, &c, &n)
		x.Created, x.NotAfter = fromMS(c), fromMS(n)
		out = append(out, x)
		return err
	}, ms(now))
	return out, err
}

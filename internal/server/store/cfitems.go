package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

// Cloudflare items outside the personal organisation (decision 261205-093808-01). An item is
// an application set (kind env-set, revision from 1, like a secret or a signer) with a
// cf_items row holding the token's facts (never the token: that is the record of the set's
// cf-proxy bucket) and an append-only chain of CA-signed configurations in cf_item_configs.
// The tables are created at every scoped open; a previous binary never reads them and sees an
// empty env set it cannot deliver anything from (its personal_requests view does not show the
// item's requests, so its proxy never serves them with the personal token).
const cfItemsDDL = `CREATE TABLE IF NOT EXISTS cf_items(
	set_id       TEXT PRIMARY KEY REFERENCES credential_sets(id),
	revision     INTEGER NOT NULL CHECK(revision>=1),
	kind         TEXT NOT NULL CHECK(kind IN ('user','account')),
	token_id     TEXT NOT NULL,
	digest       TEXT NOT NULL,
	account_id   TEXT NOT NULL,
	account_name TEXT NOT NULL,
	status       TEXT NOT NULL,
	not_before   TEXT NOT NULL,
	expires_on   TEXT NOT NULL,
	created      INTEGER NOT NULL,
	checked_at   INTEGER NOT NULL,
	notice_day   TEXT NOT NULL DEFAULT '',
	held         TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE TABLE IF NOT EXISTS cf_item_configs(
	set_id      TEXT NOT NULL,
	n           INTEGER NOT NULL CHECK(n>=1),
	prev_sha256 TEXT NOT NULL,
	config      TEXT NOT NULL,
	sha256      TEXT NOT NULL CHECK(length(sha256)=64),
	org_id      TEXT NOT NULL,
	service_id  TEXT NOT NULL,
	account_id  TEXT NOT NULL,
	signed      TEXT NOT NULL,
	signer      INTEGER NOT NULL,
	assertion   TEXT NOT NULL,
	signature   BLOB NOT NULL,
	at          INTEGER NOT NULL,
	PRIMARY KEY(set_id,n)
) STRICT;
CREATE TRIGGER IF NOT EXISTS cf_item_configs_no_update BEFORE UPDATE ON cf_item_configs BEGIN SELECT RAISE(ABORT,'Cloudflare item configurations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS cf_item_configs_no_delete BEFORE DELETE ON cf_item_configs BEGIN SELECT RAISE(ABORT,'Cloudflare item configurations are append-only'); END;
CREATE VIEW IF NOT EXISTS cf_item_resources AS
 SELECT s.id AS set_id,s.revision AS set_revision,v.id AS service_id,v.revision AS service_revision,
 o.id AS org_id,o.revision AS policy_revision,h.host_id,h.generation,'cloudflare-proxy' AS kind,'' AS alias,
 e.class,hst.enrollment_id,hst.not_after AS host_not_after,
 o.slug AS org_slug,o.title AS org_title,v.slug AS service_slug,v.title AS service_title,s.slug AS set_slug,s.title AS set_title
 FROM cf_items i JOIN credential_sets s ON s.id=i.set_id JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id
 JOIN org_hosts h ON h.org_id=o.id JOIN hosts hst ON hst.id=h.host_id JOIN enrollments e ON e.id=hst.enrollment_id
 WHERE h.active=1 AND hst.revoked_at IS NULL AND o.archived=0 AND v.archived=0 AND s.archived=0 AND v.provider='application';
CREATE VIEW IF NOT EXISTS cf_item_requests AS
 SELECT r.id AS request_id,p.* FROM requests r JOIN request_bindings b ON b.request_id=r.id
 JOIN cf_item_resources p ON p.host_id=r.host_id AND p.set_id=b.set_id AND p.set_revision=b.set_revision
 AND p.policy_revision=b.policy_revision AND p.service_revision=b.service_revision AND p.generation=b.generation
 WHERE r.kind='cloudflare' AND r.mode='proxy'`

const cfResourceCols = `org_id,org_slug,org_title,service_id,service_slug,service_title,set_id,set_slug,set_title,kind,set_revision,service_revision,policy_revision,generation,enrollment_id,class`

func scanResource(row interface{ Scan(...any) error }) (organisations.Resource, error) {
	var r organisations.Resource
	err := row.Scan(&r.OrgID, &r.OrgSlug, &r.OrgTitle, &r.ServiceID, &r.ServiceSlug, &r.ServiceTitle, &r.SetID, &r.SetSlug, &r.SetTitle, &r.Kind, &r.SetRevision, &r.ServiceRevision, &r.PolicyRevision, &r.Generation, &r.Enrollment, &r.Class)
	return r, notFound(err)
}

// CFItem is one Cloudflare item: the set it is, where it is, and its token's facts.
type CFItem struct {
	SetID, SetSlug, Title        string
	SetRevision                  int
	OrgID, OrgSlug, OrgTitle     string
	ServiceID, ServiceSlug       string
	Archived                     bool // the set, its service or its organisation
	Revision                     int  // token revision: grows with every token stored
	Kind, TokenID, Digest        string
	AccountID, AccountName       string
	Status, NotBefore, ExpiresOn string
	Created, CheckedAt           time.Time
	NoticeDay, Held              string
}

// Path is org/service/name.
func (c CFItem) Path() string { return c.OrgSlug + "/" + c.ServiceSlug + "/" + c.SetSlug }

const cfItemCols = `i.set_id,s.slug,s.title,s.revision,o.id,o.slug,o.title,v.id,v.slug,(s.archived OR v.archived OR o.archived),i.revision,i.kind,i.token_id,i.digest,i.account_id,i.account_name,i.status,i.not_before,i.expires_on,i.created,i.checked_at,i.notice_day,i.held FROM cf_items i JOIN credential_sets s ON s.id=i.set_id JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id`

func scanCFItem(row interface{ Scan(...any) error }) (CFItem, error) {
	var c CFItem
	var created, checked int64
	err := row.Scan(&c.SetID, &c.SetSlug, &c.Title, &c.SetRevision, &c.OrgID, &c.OrgSlug, &c.OrgTitle, &c.ServiceID, &c.ServiceSlug, &c.Archived, &c.Revision, &c.Kind, &c.TokenID, &c.Digest, &c.AccountID, &c.AccountName,
		&c.Status, &c.NotBefore, &c.ExpiresOn, &created, &checked, &c.NoticeDay, &c.Held)
	c.Created, c.CheckedAt = fromMS(created), fromMS(checked)
	return c, notFound(err)
}

// CFItems lists every Cloudflare item (archived ones included), by path.
func (q *Q) CFItems(ctx context.Context) ([]CFItem, error) {
	var out []CFItem
	err := q.rows(ctx, `SELECT `+cfItemCols+` ORDER BY o.slug,v.slug,s.slug`, func(rs *sql.Rows) error {
		c, err := scanCFItem(rs)
		out = append(out, c)
		return err
	})
	return out, err
}

// CFItemOf reads one item.
func (q *Q) CFItemOf(ctx context.Context, set string) (CFItem, error) {
	return scanCFItem(q.q.QueryRowContext(ctx, `SELECT `+cfItemCols+` WHERE i.set_id=?`, set))
}

// IsCFItem reports whether set is a Cloudflare item.
func (q *Q) IsCFItem(ctx context.Context, set string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM cf_items WHERE set_id=?`, set).Scan(&n)
	return n > 0, err
}

// CFItemSets names the sets that are Cloudflare items (for listings that show their kind).
func (q *Q) CFItemSets(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	err := q.rows(ctx, `SELECT set_id FROM cf_items`, func(rs *sql.Rows) error {
		var id string
		err := rs.Scan(&id)
		out[id] = true
		return err
	})
	return out, err
}

// CFItemService is a service an item may be put into: an application service (or a new one).
type CFItemService struct {
	ID, Slug, Title string
	New             bool
}

// CreateCFItem inserts the service (when new), the set and its cf_items row. The set's slug
// must be free in the service (ErrConflict otherwise).
func (q *Q) CreateCFItem(ctx context.Context, org string, svc CFItemService, setID, slug, title string, c CFItem, now time.Time) error {
	if svc.New {
		if err := one(q.q.ExecContext(ctx, `INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES(?,?,?,?,'application',1)`, svc.ID, org, svc.Slug, svc.Title)); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return ErrConflict
			}
			return err
		}
	}
	if err := one(q.q.ExecContext(ctx, `INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) SELECT ?,v.id,'application',?,?,'env-set',1 FROM services v WHERE v.id=? AND v.org_id=? AND v.provider='application' AND NOT v.archived`, setID, slug, title, svc.ID, org)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		return err
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO cf_items(set_id,revision,kind,token_id,digest,account_id,account_name,status,not_before,expires_on,created,checked_at) VALUES(?,1,?,?,?,?,?,?,?,?,?,?)`,
		setID, c.Kind, c.TokenID, c.Digest, c.AccountID, c.AccountName, c.Status, c.NotBefore, c.ExpiresOn, ms(now), ms(now)))
}

// PutCFItemToken stores the facts of a new token at revision c.Revision, only over
// c.Revision-1 (ErrConflict otherwise). The hold a token check put on the item ends with it.
func (q *Q) PutCFItemToken(ctx context.Context, c CFItem, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE cf_items SET revision=?,kind=?,token_id=?,digest=?,account_id=?,account_name=?,status=?,not_before=?,expires_on=?,checked_at=?,notice_day='',held='' WHERE set_id=? AND revision=?`,
		c.Revision, c.Kind, c.TokenID, c.Digest, c.AccountID, c.AccountName, c.Status, c.NotBefore, c.ExpiresOn, ms(now), c.SetID, c.Revision-1))
}

// CheckedCFItem records what Cloudflare said about the stored token now (Look up, the daily
// check), at the same revision (ErrConflict when the token changed meanwhile).
func (q *Q) CheckedCFItem(ctx context.Context, c CFItem, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE cf_items SET kind=?,token_id=?,digest=?,status=?,not_before=?,expires_on=?,checked_at=?,notice_day=CASE WHEN expires_on=? THEN notice_day ELSE '' END WHERE set_id=? AND revision=?`,
		c.Kind, c.TokenID, c.Digest, c.Status, c.NotBefore, c.ExpiresOn, ms(now), c.ExpiresOn, c.SetID, c.Revision))
}

// HoldCFItem holds an item for reason (its token reaches another account) at revision rev;
// ok=false when it was already held for it (the hold is pushed once).
func (q *Q) HoldCFItem(ctx context.Context, set string, rev int, reason string) (bool, error) {
	r, err := q.q.ExecContext(ctx, `UPDATE cf_items SET held=? WHERE set_id=? AND revision=? AND held!=?`, reason, set, rev, reason)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// SetCFItemNoticeDay records the local day of an item's expiry notice.
func (q *Q) SetCFItemNoticeDay(ctx context.Context, set, day string) error {
	_, err := q.q.ExecContext(ctx, `UPDATE cf_items SET notice_day=? WHERE set_id=?`, day, set)
	return err
}

// RemoveCFItem archives the set under a tombstone slug (the path is free again) and forgets
// the token's facts. The configuration chain stays.
func (q *Q) RemoveCFItem(ctx context.Context, set, slug string, rev int) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE credential_sets SET archived=1,slug=?,revision=revision+1 WHERE id=? AND NOT archived AND revision=?`, TombstoneSlug(set, slug), set, rev)); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrConflict
		}
		return err
	}
	return one(q.q.ExecContext(ctx, `DELETE FROM cf_items WHERE set_id=?`, set))
}

// CFItemConfig is one row of an item's configuration chain.
type CFItemConfig struct {
	SetID, Prev, Config, SHA    string
	N                           int
	OrgID, ServiceID, AccountID string
	Signed, Assertion           string
	Signer                      int64
	Signature                   []byte
	At                          time.Time
}

// CFItemChains reads every chain, rows in order, by set.
func (q *Q) CFItemChains(ctx context.Context) (map[string][]CFItemConfig, error) {
	out := map[string][]CFItemConfig{}
	err := q.rows(ctx, `SELECT set_id,n,prev_sha256,config,sha256,org_id,service_id,account_id,signed,signer,assertion,signature,at FROM cf_item_configs ORDER BY set_id,n`, func(rs *sql.Rows) error {
		var c CFItemConfig
		var at int64
		err := rs.Scan(&c.SetID, &c.N, &c.Prev, &c.Config, &c.SHA, &c.OrgID, &c.ServiceID, &c.AccountID, &c.Signed, &c.Signer, &c.Assertion, &c.Signature, &at)
		c.At = fromMS(at)
		out[c.SetID] = append(out[c.SetID], c)
		return err
	})
	return out, err
}

// CFItemHead is the newest row of a chain (ErrNotFound for none).
func (q *Q) CFItemHead(ctx context.Context, set string) (n int, sha string, err error) {
	err = q.q.QueryRowContext(ctx, `SELECT n,sha256 FROM cf_item_configs WHERE set_id=? ORDER BY n DESC LIMIT 1`, set).Scan(&n, &sha)
	return n, sha, notFound(err)
}

// AppendCFItemConfig appends c to its chain: c.N must follow the head and c.Prev be its
// fingerprint ("" and 1 for a new chain), else ErrConflict.
func (q *Q) AppendCFItemConfig(ctx context.Context, c CFItemConfig) error {
	n, sha, err := q.CFItemHead(ctx, c.SetID)
	if errors.Is(err, ErrNotFound) {
		n, sha, err = 0, "", nil
	}
	if err != nil {
		return err
	}
	if c.N != n+1 || c.Prev != sha {
		return ErrConflict
	}
	_, err = q.q.ExecContext(ctx, `INSERT INTO cf_item_configs(set_id,n,prev_sha256,config,sha256,org_id,service_id,account_id,signed,signer,assertion,signature,at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.SetID, c.N, c.Prev, c.Config, c.SHA, c.OrgID, c.ServiceID, c.AccountID, c.Signed, c.Signer, c.Assertion, c.Signature, ms(c.At))
	return err
}

// ---- hosts and items ----

// HostCFItem is an item a host may name, with its path.
type HostCFItem struct {
	organisations.Resource
	Path string
}

// HostCFItems lists the items of the organisations admitting the host (by path). listing:
// only those whose organisation lets hosts list what they can ask for.
func (q *Q) HostCFItems(ctx context.Context, host int64, now time.Time, listing bool) ([]HostCFItem, error) {
	query := `SELECT ` + cfResourceCols + ` FROM cf_item_resources WHERE host_id=? AND host_not_after>?`
	if listing {
		query += ` AND EXISTS(SELECT 1 FROM org_flags f WHERE f.org_id=cf_item_resources.org_id AND f.revision=cf_item_resources.policy_revision AND f.discovery=1)`
	}
	var out []HostCFItem
	err := q.rows(ctx, query+` ORDER BY org_slug,service_slug,set_slug`, func(rs *sql.Rows) error {
		r, err := scanResource(rs)
		out = append(out, HostCFItem{Resource: r, Path: r.OrgSlug + "/" + r.ServiceSlug + "/" + r.SetSlug})
		return err
	}, host, ms(now))
	return out, err
}

// CFItemResource is the item of set as the host may use it (ErrNotFound when it may not).
func (q *Q) CFItemResource(ctx context.Context, host int64, set string, now time.Time) (organisations.Resource, error) {
	return scanResource(q.q.QueryRowContext(ctx, `SELECT `+cfResourceCols+` FROM cf_item_resources WHERE host_id=? AND set_id=? AND host_not_after>?`, host, set, ms(now)))
}

// CFItemByPath is the item at path in an organisation admitting the host.
func (q *Q) CFItemByPath(ctx context.Context, host int64, path string, now time.Time) (organisations.Resource, error) {
	return scanResource(q.q.QueryRowContext(ctx, `SELECT `+cfResourceCols+` FROM cf_item_resources WHERE host_id=? AND org_slug||'/'||service_slug||'/'||set_slug=? AND host_not_after>?`, host, path, ms(now)))
}

// InsertCFItemRequest stores a Cloudflare request bound to the item b (the caller resolved b
// for the request's host in this transaction).
func (q *Q) InsertCFItemRequest(ctx context.Context, r *Request, b organisations.Resource) error {
	if r.Kind != "cloudflare" || r.Mode != "proxy" || b.Kind != "cloudflare-proxy" {
		return ErrNotFound
	}
	again, err := q.CFItemResource(ctx, r.HostID, b.SetID, r.CreatedAt)
	if err != nil {
		return err
	}
	if again != b {
		return ErrConflict
	}
	if err := q.InsertRequest(ctx, r); err != nil {
		return err
	}
	_, err = q.q.ExecContext(ctx, `INSERT INTO request_bindings VALUES(?,?,?,?,?,?)`, r.ID, b.SetID, b.SetRevision, b.ServiceRevision, b.PolicyRevision, b.Generation)
	return err
}

// RequestSet is the set a request was bound to ("" for none: an unscoped store, a bastion
// session).
func (q *Q) RequestSet(ctx context.Context, request string) (string, error) {
	if !q.scoped {
		return "", nil
	}
	var set string
	err := q.q.QueryRowContext(ctx, `SELECT set_id FROM request_bindings WHERE request_id=?`, request).Scan(&set)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return set, err
}

// EndCFSet ends everything of Cloudflare bound to set: pending requests expire, approved
// ones and their grants are revoked, "approve similar" rules end.
func (q *Q) EndCFSet(ctx context.Context, set string, now time.Time, note string) error {
	sub := `SELECT request_id FROM request_bindings WHERE set_id=?`
	for _, x := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE requests SET status=CASE status WHEN 'approved' THEN 'revoked' ELSE 'expired' END,decision_note=? WHERE kind='cloudflare' AND status IN ('approved','pending') AND id IN (` + sub + `)`, []any{note, set}},
		{`UPDATE grants SET revoked_at=? WHERE kind='cloudflare' AND revoked_at IS NULL AND request_id IN (` + sub + `)`, []any{ms(now), set}},
		{`UPDATE standing SET revoked_at=? WHERE kind='cloudflare' AND revoked_at IS NULL AND source_request_id IN (` + sub + `)`, []any{ms(now), set}},
	} {
		if _, err := q.q.ExecContext(ctx, x.sql, x.args...); err != nil {
			return err
		}
	}
	return nil
}

// BumpCFItem moves an item's set to its next revision (what was bound to the old one is no
// longer visible to hosts).
func (q *Q) BumpCFItem(ctx context.Context, set string) error {
	return one(q.q.ExecContext(ctx, `UPDATE credential_sets SET revision=revision+1 WHERE id=? AND NOT archived`, set))
}

// CFSetCounts is how many live grants, rules and pending requests are bound to set.
func (q *Q) CFSetCounts(ctx context.Context, set string, now time.Time) (grants, standing, requests int, err error) {
	sub := `SELECT request_id FROM request_bindings WHERE set_id=?1`
	err = q.q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM grants WHERE kind='cloudflare' AND revoked_at IS NULL AND not_after>?2 AND request_id IN (`+sub+`)),
		(SELECT count(*) FROM standing WHERE kind='cloudflare' AND revoked_at IS NULL AND expires_at>?2 AND source_request_id IN (`+sub+`)),
		(SELECT count(*) FROM requests WHERE kind='cloudflare' AND status='pending' AND id IN (`+sub+`))`, set, ms(now)).Scan(&grants, &standing, &requests)
	return
}

// AdmittedHostNames lists the active hosts admitted to org (sorted).
func (q *Q) AdmittedHostNames(ctx context.Context, org string, now time.Time) ([]string, error) {
	out := []string{}
	err := q.rows(ctx, `SELECT h.name FROM org_hosts a JOIN hosts h ON h.id=a.host_id WHERE a.org_id=? AND a.active=1 AND h.revoked_at IS NULL AND h.not_after>? ORDER BY h.name`, func(rs *sql.Rows) error {
		var n string
		err := rs.Scan(&n)
		out = append(out, n)
		return err
	}, org, ms(now))
	return out, err
}

// PutCFItemPolicies writes the new item's policy rows at the organisation's current policy
// revision: rows[scope] = (default, cap, auto, standing).
func (q *Q) PutCFItemPolicies(ctx context.Context, set, org string, rows []CFPolicyRow) error {
	var rev int
	if err := q.q.QueryRowContext(ctx, `SELECT revision FROM organisations WHERE id=?`, org).Scan(&rev); err != nil {
		return notFound(err)
	}
	for _, r := range rows {
		if _, err := q.q.ExecContext(ctx, `INSERT INTO set_policies VALUES(?,?,?,?,?,0,?,?)`, set, rev, r.Scope, r.Default, r.Cap, r.Auto, r.Standing); err != nil {
			return err
		}
	}
	return nil
}

// CFPolicyRow is one set_policies row of a new item.
type CFPolicyRow struct {
	Scope          string
	Default, Cap   int
	Auto, Standing bool
}

// OrgsWithCFItems reports whether org (or, with service set, that service) holds a live
// Cloudflare item: such an organisation or service cannot be archived (decision item 3).
func (q *Q) HoldsCFItems(ctx context.Context, org, service string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM cf_items i JOIN credential_sets s ON s.id=i.set_id JOIN services v ON v.id=s.service_id WHERE NOT s.archived AND (v.org_id=?1 AND ?2='' OR v.id=?2)`, org, service).Scan(&n)
	return n > 0, err
}

// SetPath is a set's org/service/name path (ErrNotFound when there is no such set).
func (q *Q) SetPath(ctx context.Context, set string) (string, error) {
	var p string
	err := q.q.QueryRowContext(ctx, `SELECT o.slug||'/'||v.slug||'/'||s.slug FROM credential_sets s JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id WHERE s.id=?`, set).Scan(&p)
	return p, notFound(err)
}

// AppServices lists an organisation's live application services (where items may be made).
func (q *Q) AppServices(ctx context.Context, org string) ([]CFItemService, error) {
	out := []CFItemService{}
	err := q.rows(ctx, `SELECT id,slug,title FROM services WHERE org_id=? AND provider='application' AND NOT archived ORDER BY slug`, func(rs *sql.Rows) error {
		var v CFItemService
		err := rs.Scan(&v.ID, &v.Slug, &v.Title)
		out = append(out, v)
		return err
	}, org)
	return out, err
}

// SetSlugTaken reports whether a live or archived set of service already has slug.
func (q *Q) SetSlugTaken(ctx context.Context, service, slug string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM credential_sets WHERE service_id=? AND slug=?`, service, slug).Scan(&n)
	return n > 0, err
}

// SetExists reports whether a set (or service) row with this ID exists.
func (q *Q) CatalogueIDTaken(ctx context.Context, id string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM credential_sets WHERE id=?1)+(SELECT count(*) FROM services WHERE id=?1)+(SELECT count(*) FROM organisations WHERE id=?1)`, id).Scan(&n)
	return n > 0, err
}

// PersonalOrg is the personal organisation's ID.
func (q *Q) PersonalOrg(ctx context.Context) (string, error) {
	var org string
	err := q.q.QueryRowContext(ctx, `SELECT org_id FROM personal_cutover WHERE singleton=1`).Scan(&org)
	return org, notFound(err)
}

// CFItemChain reads one item's chain, rows in order (none: the set is not an item).
func (q *Q) CFItemChain(ctx context.Context, set string) ([]CFItemConfig, error) {
	var out []CFItemConfig
	err := q.rows(ctx, `SELECT set_id,n,prev_sha256,config,sha256,org_id,service_id,account_id,signed,signer,assertion,signature,at FROM cf_item_configs WHERE set_id=? ORDER BY n`, func(rs *sql.Rows) error {
		var c CFItemConfig
		var at int64
		err := rs.Scan(&c.SetID, &c.N, &c.Prev, &c.Config, &c.SHA, &c.OrgID, &c.ServiceID, &c.AccountID, &c.Signed, &c.Signer, &c.Assertion, &c.Signature, &at)
		c.At = fromMS(at)
		out = append(out, c)
		return err
	}, set)
	if err != nil && strings.Contains(err.Error(), "no such table") {
		return nil, nil // a store from before Cloudflare items
	}
	return out, err
}

// CFItemAccount is the account cf_items records for set ("" when none).
func (q *Q) CFItemAccount(ctx context.Context, set string) string {
	var a string
	if err := q.q.QueryRowContext(ctx, `SELECT account_id FROM cf_items WHERE set_id=?`, set).Scan(&a); err != nil {
		return ""
	}
	return a
}

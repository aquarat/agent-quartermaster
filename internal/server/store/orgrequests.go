package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Organisation requests (docs/API.md "Organisation requests"): a host asks to join an
// organisation, or proposes a new one, and waits for the owner. A request names a slug,
// never an organisation ID: whether an organisation of that name exists is not the host's
// to learn until the owner decides, so nothing here links a request to one before then.

// orgRequestDDL (0.14.0) is created by the first write that needs it (EnsureOrgRequests);
// readers treat a missing table as "no requests". The trigger ends a host's pending
// requests when its enrolment is revoked or replaced (both set revoked_at). A previous
// binary ignores the table; the trigger only writes to it.
const orgRequestDDL = `CREATE TABLE IF NOT EXISTS org_requests(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),host_name TEXT NOT NULL,peer TEXT NOT NULL,slug TEXT NOT NULL CHECK(length(slug) BETWEEN 1 AND 63 AND slug GLOB '[a-z0-9]*' AND slug NOT GLOB '*[^a-z0-9-]*'),title TEXT NOT NULL,reason TEXT NOT NULL,create_org INTEGER NOT NULL CHECK(create_org IN (0,1)),status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','cancelled','expired','superseded')),created INTEGER NOT NULL,expires INTEGER NOT NULL,org_id TEXT,org_created INTEGER NOT NULL DEFAULT 0 CHECK(org_created IN (0,1))) STRICT;
CREATE INDEX IF NOT EXISTS org_requests_by_host ON org_requests(host,status);
CREATE TRIGGER IF NOT EXISTS org_request_end_host AFTER UPDATE OF revoked_at ON hosts WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN UPDATE org_requests SET status='superseded' WHERE status='pending' AND host=NEW.id;END;`

// EnsureOrgRequests creates the table (idempotent; inside the caller's transaction).
func (q *Q) EnsureOrgRequests(ctx context.Context) error {
	_, err := q.q.ExecContext(ctx, orgRequestDDL)
	return err
}

// OrgRequestRow is a request with the host row it belongs to.
type OrgRequestRow struct {
	R    api.OrgRequest
	Host int64
}

const orgRequestCols = `id,host,host_name,peer,slug,title,reason,create_org,status,created,expires,coalesce(org_id,''),org_created FROM org_requests`

func scanOrgRequest(row interface{ Scan(...any) error }) (OrgRequestRow, error) {
	var x OrgRequestRow
	r := &x.R
	err := row.Scan(&r.ID, &x.Host, &r.Host, &r.Address, &r.Slug, &r.Title, &r.Reason, &r.Create, &r.Status, &r.Created, &r.Expires, &r.Org, &r.OrgCreated)
	if len(r.ID) > 6 {
		r.Ref = r.ID[len(r.ID)-6:]
	}
	return x, err
}

// NewOrgRequest stores a pending request.
func (q *Q) NewOrgRequest(ctx context.Context, host int64, r api.OrgRequest) error {
	return one(q.q.ExecContext(ctx, `INSERT INTO org_requests(id,host,host_name,peer,slug,title,reason,create_org,status,created,expires) VALUES(?,?,?,?,?,?,?,?,'pending',?,?)`,
		r.ID, host, r.Host, r.Address, r.Slug, r.Title, r.Reason, r.Create, r.Created, r.Expires))
}

// OrgRequest loads one request in any state (ErrNotFound also when there is no table yet).
func (q *Q) OrgRequest(ctx context.Context, id string) (OrgRequestRow, error) {
	if !q.HasTable(ctx, "org_requests") {
		return OrgRequestRow{}, ErrNotFound
	}
	x, err := scanOrgRequest(q.q.QueryRowContext(ctx, `SELECT `+orgRequestCols+` WHERE id=?`, id))
	return x, notFound(err)
}

// PendingOrgRequests lists what waits for the owner, oldest first.
func (q *Q) PendingOrgRequests(ctx context.Context, now time.Time) ([]OrgRequestRow, error) {
	out := []OrgRequestRow{}
	if !q.HasTable(ctx, "org_requests") {
		return out, nil
	}
	err := q.rows(ctx, `SELECT `+orgRequestCols+` WHERE status='pending' AND expires>? ORDER BY id`, func(rs *sql.Rows) error {
		x, err := scanOrgRequest(rs)
		out = append(out, x)
		return err
	}, ms(now))
	return out, err
}

// OrgRequestsPending counts a host's requests that wait for the owner.
func (q *Q) OrgRequestsPending(ctx context.Context, host int64, now time.Time) (int, error) {
	if !q.HasTable(ctx, "org_requests") {
		return 0, nil
	}
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM org_requests WHERE host=? AND status='pending' AND expires>?`, host, ms(now)).Scan(&n)
	return n, err
}

// PendingOrgRequestFor reports whether the host already waits for the owner about slug.
func (q *Q) PendingOrgRequestFor(ctx context.Context, host int64, slug string, now time.Time) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM org_requests WHERE host=? AND slug=? AND status='pending' AND expires>?`, host, slug, ms(now)).Scan(&n)
	return n > 0, err
}

// EndOrgRequest moves a pending request to its final state (org: the organisation the host
// was admitted to, for approved; created: that organisation was created for this request).
// ErrConflict when it is no longer pending.
func (q *Q) EndOrgRequest(ctx context.Context, id, status, org string, created bool, now time.Time) error {
	var o any
	if org != "" {
		o = org
	}
	return one(q.q.ExecContext(ctx, `UPDATE org_requests SET status=?,org_id=?,org_created=? WHERE id=? AND status='pending' AND expires>?`, status, o, created, id, ms(now)))
}

// OrgRequestsSince counts the requests a host made since t, whatever became of them (ended
// rows are kept for a day after they expired).
func (q *Q) OrgRequestsSince(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM org_requests WHERE host=? AND created>?`, host, ms(t)).Scan(&n)
	return n, err
}

// ResolveOrgRequests marks the host's pending requests for the organisation's slug approved:
// the host was just admitted to it, from a request's card or from Hosts. It returns the IDs.
func (q *Q) ResolveOrgRequests(ctx context.Context, host int64, org string, now time.Time) ([]string, error) {
	var out []string
	if !q.HasTable(ctx, "org_requests") {
		return out, nil
	}
	err := q.rows(ctx, `UPDATE org_requests SET status='approved',org_id=?1 WHERE status='pending' AND expires>?2 AND host=?3 AND slug=(SELECT slug FROM organisations WHERE id=?1) RETURNING id`, func(rs *sql.Rows) error {
		var id string
		err := rs.Scan(&id)
		out = append(out, id)
		return err
	}, org, ms(now), host)
	return out, err
}

// SweepOrgRequests expires requests nobody decided (audited: nothing else records that) and
// forgets ended ones a day after they expired.
func (q *Q) SweepOrgRequests(ctx context.Context, now time.Time) (int, error) {
	if !q.HasTable(ctx, "org_requests") {
		return 0, nil
	}
	type gone struct{ id, detail string }
	var expired []gone
	if err := q.rows(ctx, `UPDATE org_requests SET status='expired' WHERE status='pending' AND expires<=? RETURNING id,'slug='||slug||' create='||CASE create_org WHEN 1 THEN 'true' ELSE 'false' END||' host='||host_name`, func(rs *sql.Rows) error {
		var g gone
		err := rs.Scan(&g.id, &g.detail)
		expired = append(expired, g)
		return err
	}, ms(now)); err != nil {
		return 0, err
	}
	for _, g := range expired {
		if err := q.Audit(ctx, now, "system", "org_request_expire", "org_request:"+g.id, g.detail); err != nil {
			return 0, err
		}
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM org_requests WHERE status!='pending' AND expires<=?`, ms(now.Add(-24*time.Hour)))
	return len(expired), err
}

// OrgSlug says what holds an organisation slug: "" (nothing), "active" or "archived", and the
// organisation's ID.
func (q *Q) OrgSlug(ctx context.Context, slug string) (state, id string, err error) {
	var archived bool
	err = q.q.QueryRowContext(ctx, `SELECT id,archived FROM organisations WHERE slug=?`, slug).Scan(&id, &archived)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	if archived {
		return "archived", id, nil
	}
	return "active", id, nil
}

// OrgIDFree reports whether no organisation has this ID.
func (q *Q) OrgIDFree(ctx context.Context, id string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM organisations WHERE id=?`, id).Scan(&n)
	return n == 0, err
}

// OrgTitles lists the titles of the organisations that are not archived.
func (q *Q) OrgTitles(ctx context.Context) ([]string, error) {
	var out []string
	err := q.rows(ctx, `SELECT title FROM organisations WHERE archived=0`, func(rs *sql.Rows) error {
		var t string
		err := rs.Scan(&t)
		out = append(out, t)
		return err
	})
	return out, err
}

// AdmittedTo reports whether the host holds an active admission to the (not archived)
// organisation with this slug.
func (q *Q) AdmittedTo(ctx context.Context, host int64, slug string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM org_hosts a JOIN organisations o ON o.id=a.org_id WHERE a.host_id=? AND a.active=1 AND o.archived=0 AND o.slug=?`, host, slug).Scan(&n)
	return n > 0, err
}

// HostOrgs lists the organisations the host is admitted to, with their listing and get
// switches at the current policy revision.
func (q *Q) HostOrgs(ctx context.Context, host int64) ([]api.HostOrg, error) {
	type row struct {
		o   api.HostOrg
		id  string
		rev int
	}
	var rows []row
	if err := q.rows(ctx, `SELECT o.slug,o.title,o.id,o.revision FROM org_hosts a JOIN organisations o ON o.id=a.org_id WHERE a.host_id=? AND a.active=1 AND o.archived=0 ORDER BY o.slug`, func(rs *sql.Rows) error {
		var r row
		err := rs.Scan(&r.o.Slug, &r.o.Title, &r.id, &r.rev)
		rows = append(rows, r)
		return err
	}, host); err != nil {
		return nil, err
	}
	out := []api.HostOrg{}
	for _, r := range rows {
		discovery, denyGet, err := q.OrgFlags(ctx, r.id, r.rev)
		if err != nil {
			return nil, err
		}
		r.o.Admitted, r.o.Discovery, r.o.DenyGet = true, &discovery, &denyGet
		out = append(out, r.o)
	}
	return out, nil
}

// OtherOrgs lists, by slug and title only, the organisations that are not archived and that
// the host is not actively admitted to.
func (q *Q) OtherOrgs(ctx context.Context, host int64) ([]api.HostOrg, error) {
	out := []api.HostOrg{}
	err := q.rows(ctx, `SELECT o.slug,o.title FROM organisations o WHERE o.archived=0 AND NOT EXISTS(SELECT 1 FROM org_hosts a WHERE a.org_id=o.id AND a.host_id=? AND a.active=1) ORDER BY o.slug`, func(rs *sql.Rows) error {
		var o api.HostOrg
		err := rs.Scan(&o.Slug, &o.Title)
		out = append(out, o)
		return err
	}, host)
	return out, err
}

// orgRequestSettingsDDL (0.14.0): the broker-wide settings of organisation requests, one row,
// created by the first replacement. An older binary ignores the table; a missing table or row
// means names hidden and no default policy.
const orgRequestSettingsDDL = `CREATE TABLE IF NOT EXISTS org_request_settings(singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision INTEGER NOT NULL CHECK(revision>0),hosts_see_names INTEGER NOT NULL CHECK(hosts_see_names IN (0,1)),default_policy TEXT) STRICT`

// OrgRequestSettings reads the settings (revision 0 and the zero value when never set).
func (q *Q) OrgRequestSettings(ctx context.Context) (api.OrgRequestSettingsView, error) {
	var v api.OrgRequestSettingsView
	if !q.HasTable(ctx, "org_request_settings") {
		return v, nil
	}
	var pol sql.NullString
	err := q.q.QueryRowContext(ctx, `SELECT revision,hosts_see_names,default_policy FROM org_request_settings WHERE singleton=1`).Scan(&v.Revision, &v.HostsSeeNames, &pol)
	if errors.Is(err, sql.ErrNoRows) {
		return api.OrgRequestSettingsView{}, nil
	}
	if err != nil {
		return v, err
	}
	if pol.Valid {
		var p api.DurationPolicy
		if err := json.Unmarshal([]byte(pol.String), &p); err != nil {
			return v, err
		}
		v.DefaultPolicy = &p
	}
	return v, nil
}

// PutOrgRequestSettings stores a replacement at revision rev (the caller checked rev-1).
func (q *Q) PutOrgRequestSettings(ctx context.Context, rev int, s api.OrgRequestSettings) error {
	if _, err := q.q.ExecContext(ctx, orgRequestSettingsDDL); err != nil {
		return err
	}
	var pol any
	if s.DefaultPolicy != nil {
		b, err := json.Marshal(s.DefaultPolicy)
		if err != nil {
			return err
		}
		pol = string(b)
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO org_request_settings VALUES(1,?,?,?) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,hosts_see_names=excluded.hosts_see_names,default_policy=excluded.default_policy WHERE org_request_settings.revision=?`, rev, s.HostsSeeNames, pol, rev-1))
}

// OrgRequestHost is the host row as an admission to a new organisation signs it (not admitted,
// generation 0), while the host is live; ErrNotFound otherwise.
func (q *Q) OrgRequestHost(ctx context.Context, host int64, now time.Time) (api.CatalogueHost, error) {
	var h api.CatalogueHost
	err := q.q.QueryRowContext(ctx, `SELECT h.id,e.id,h.name,h.cert_sha256,e.class FROM hosts h JOIN enrollments e ON e.id=h.enrollment_id WHERE h.id=? AND h.revoked_at IS NULL AND h.not_after>?`, host, ms(now)).Scan(&h.ID, &h.Enrollment, &h.Name, &h.Fingerprint, &h.Class)
	return h, notFound(err)
}

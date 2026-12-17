package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
)

// Linear items and grant requests (docs/LINEAR.md). An item is a signer row whose scheme is
// LinearScheme (its public_key a random identifier, its sealed record the owner's personal API
// key) plus a linear_items row with the public metadata and the bounds. Additive tables,
// created on a sealed start like Forgejo's.

// LinearScheme is the signer_keys scheme of a Linear item's key record.
const LinearScheme = "linear-key"

// InitLinear creates the Linear tables (idempotent).
func (s *Store) InitLinear(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS linear_items(set_id TEXT PRIMARY KEY REFERENCES credential_sets(id),viewer_id TEXT NOT NULL,viewer_name TEXT NOT NULL,admin INTEGER NOT NULL,workspace TEXT NOT NULL,workspace_id TEXT NOT NULL,workspace_key TEXT NOT NULL,teams TEXT NOT NULL,digest TEXT NOT NULL,bounds TEXT NOT NULL,created INTEGER NOT NULL,checked INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS lin_requests(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),set_id TEXT NOT NULL REFERENCES credential_sets(id),binding TEXT NOT NULL,peer TEXT NOT NULL,reason TEXT NOT NULL,access TEXT NOT NULL,ttl INTEGER NOT NULL CHECK(ttl>0),created INTEGER NOT NULL,deadline INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','expired','cancelled','denied','revoked')),grant_id TEXT UNIQUE,granted TEXT,gttl INTEGER NOT NULL DEFAULT 0,until_ms INTEGER NOT NULL DEFAULT 0,standing_until INTEGER NOT NULL DEFAULT 0,rule TEXT,calls INTEGER NOT NULL DEFAULT 0,writes INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE INDEX IF NOT EXISTS lin_by_host_status ON lin_requests(host,status);
CREATE TRIGGER IF NOT EXISTS lin_end_admission AFTER UPDATE ON org_hosts BEGIN UPDATE lin_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND host=NEW.host_id AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.org_id);END;
CREATE TRIGGER IF NOT EXISTS lin_end_policy AFTER UPDATE ON organisations BEGIN UPDATE lin_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.id);END;
CREATE TRIGGER IF NOT EXISTS lin_end_set AFTER UPDATE ON credential_sets BEGIN UPDATE lin_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND set_id=NEW.id;END;`)
	return err
}

// LinItem is a Linear item's public metadata: who the key acts as, the workspace, the teams it
// reached when it was last recorded, the key's digest, and the bounds.
type LinItem struct {
	SetID        string
	ViewerID     string
	ViewerName   string
	Admin        bool
	Workspace    string
	WorkspaceID  string
	WorkspaceKey string
	Teams        []linaccess.Team
	Digest       string
	Bounds       linaccess.Bounds
	Created      int64
	Checked      int64
}

const linItemCols = `set_id,viewer_id,viewer_name,admin,workspace,workspace_id,workspace_key,teams,digest,bounds,created,checked`

func scanLinItem(row interface{ Scan(...any) error }) (LinItem, error) {
	var g LinItem
	var teams, bounds string
	if err := row.Scan(&g.SetID, &g.ViewerID, &g.ViewerName, &g.Admin, &g.Workspace, &g.WorkspaceID, &g.WorkspaceKey, &teams, &g.Digest, &bounds, &g.Created, &g.Checked); err != nil {
		return g, notFound(err)
	}
	return g, errors.Join(json.Unmarshal([]byte(teams), &g.Teams), json.Unmarshal([]byte(bounds), &g.Bounds))
}

// LinearItem reads an item's metadata.
func (q *Q) LinearItem(ctx context.Context, set string) (LinItem, error) {
	return scanLinItem(q.q.QueryRowContext(ctx, `SELECT `+linItemCols+` FROM linear_items WHERE set_id=?`, set))
}

// LinearItems reads every item's metadata, by set.
func (q *Q) LinearItems(ctx context.Context) (map[string]LinItem, error) {
	out := map[string]LinItem{}
	err := q.rows(ctx, `SELECT `+linItemCols+` FROM linear_items`, func(rs *sql.Rows) error {
		g, err := scanLinItem(rs)
		out[g.SetID] = g
		return err
	})
	return out, err
}

func linTeams(t []linaccess.Team) []linaccess.Team {
	if t == nil {
		return []linaccess.Team{}
	}
	return t
}

// CreateLinearItem inserts the set, its signer row (the sealed key record) and the metadata
// row.
func (q *Q) CreateLinearItem(ctx context.Context, t VaultTarget, r CipherRecord, g LinItem, now time.Time) error {
	t.Scheme, t.Origin = LinearScheme, "imported"
	if err := q.CreateSigner(ctx, t, r, now); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO linear_items(`+linItemCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, t.SetID, g.ViewerID, g.ViewerName, g.Admin, g.Workspace, g.WorkspaceID, g.WorkspaceKey, mustJSON(linTeams(g.Teams)), g.Digest, mustJSON(g.Bounds), ms(now), ms(now)))
}

// ReplaceLinearKey swaps the sealed record, the key digest and the recorded teams (and name),
// at revision rev.
func (q *Q) ReplaceLinearKey(ctx context.Context, set string, rev int, payload []byte, g LinItem, now time.Time) error {
	if err := q.bumpSet(ctx, set, rev); err != nil {
		return err
	}
	if err := one(q.q.ExecContext(ctx, `UPDATE signer_keys SET payload=? WHERE set_id=? AND scheme=?`, payload, set, LinearScheme)); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE linear_items SET viewer_name=?,admin=?,workspace=?,workspace_key=?,teams=?,digest=?,checked=? WHERE set_id=?`, g.ViewerName, g.Admin, g.Workspace, g.WorkspaceKey, mustJSON(linTeams(g.Teams)), g.Digest, ms(now), set))
}

// TouchLinearChecked records when Linear last confirmed an item's key.
func (q *Q) TouchLinearChecked(ctx context.Context, set string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE linear_items SET checked=? WHERE set_id=?`, ms(now), set))
}

// SetLinearBounds replaces the bounds, at revision rev.
func (q *Q) SetLinearBounds(ctx context.Context, set string, rev int, b linaccess.Bounds) error {
	if err := q.bumpSet(ctx, set, rev); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE linear_items SET bounds=? WHERE set_id=?`, mustJSON(b), set))
}

// LinearBinding resolves a Linear item for an admitted host. With path "" it is the one
// Linear item of the organisations admitting the host (ErrNotFound for none or several).
func (q *Q) LinearBinding(ctx context.Context, host int64, path string, now time.Time) (api.LinBinding, error) {
	var out []api.LinBinding
	err := q.rows(ctx, `SELECT o.slug||'/'||v.slug||'/'||s.slug,o.title||' / '||v.title||' / '||s.title,o.id,v.id,s.id,s.revision,v.revision,o.revision,a.generation,h.enrollment_id,h.name,e.class,p.default_seconds,p.soft_cap,g.viewer_id,g.viewer_name,g.workspace,g.workspace_key,g.teams,g.bounds FROM org_hosts a JOIN hosts h ON h.id=a.host_id JOIN enrollments e ON e.id=h.enrollment_id JOIN organisations o ON o.id=a.org_id JOIN services v ON v.org_id=o.id JOIN credential_sets s ON s.service_id=v.id JOIN signer_keys k ON k.set_id=s.id AND k.scheme='`+LinearScheme+`' JOIN linear_items g ON g.set_id=s.id JOIN org_policies p ON p.org_id=o.id AND p.revision=o.revision WHERE h.id=?1 AND (?2='' OR o.slug||'/'||v.slug||'/'||s.slug=?2) AND a.active AND NOT o.archived AND NOT s.archived AND NOT v.archived AND v.provider='application' AND h.revoked_at IS NULL AND h.not_after>?3 AND k.wrap IS NOT NULL ORDER BY 1 LIMIT 2`, func(rs *sql.Rows) error {
		var b api.LinBinding
		var teams, bounds string
		if err := rs.Scan(&b.Path, &b.Title, &b.Org, &b.Service, &b.Set, &b.Revision, &b.ServiceRevision, &b.PolicyRevision, &b.AdmissionGeneration, &b.Enrollment, &b.Host, &b.Class, &b.DefaultSeconds, &b.SoftCapSeconds, &b.ViewerID, &b.ViewerName, &b.Workspace, &b.WorkspaceKey, &teams, &bounds); err != nil {
			return err
		}
		if err := errors.Join(json.Unmarshal([]byte(teams), &b.Teams), json.Unmarshal([]byte(bounds), &b.Bounds)); err != nil {
			return err
		}
		out = append(out, b)
		return nil
	}, host, path, ms(now))
	if err != nil {
		return api.LinBinding{}, err
	}
	if len(out) != 1 {
		return api.LinBinding{}, ErrNotFound
	}
	return out[0], nil
}

// ---- grant requests (the GitHub shape, without repositories) ----

// LinReq is one Linear grant request row.
type LinReq struct {
	Binding       api.LinBinding
	ID            string
	HostID        int64
	Peer          string
	Reason        string
	Ask           linaccess.Access
	TTL           int
	Created       int64
	Deadline      int64
	Status        string
	Grant         string
	Granted       linaccess.Access
	GTTL          int
	Until         int64
	StandingUntil int64
	Rule          string
	Calls, Writes int
}

const linCols = `id,host,binding,peer,reason,access,ttl,created,deadline,status,coalesce(grant_id,''),coalesce(granted,'{}'),gttl,until_ms,standing_until,coalesce(rule,''),calls,writes`

func scanLinReq(row interface{ Scan(...any) error }) (LinReq, error) {
	var r LinReq
	var b, ask, granted string
	if err := row.Scan(&r.ID, &r.HostID, &b, &r.Peer, &r.Reason, &ask, &r.TTL, &r.Created, &r.Deadline, &r.Status, &r.Grant, &granted, &r.GTTL, &r.Until, &r.StandingUntil, &r.Rule, &r.Calls, &r.Writes); err != nil {
		return r, notFound(err)
	}
	return r, errors.Join(json.Unmarshal([]byte(b), &r.Binding), json.Unmarshal([]byte(ask), &r.Ask), json.Unmarshal([]byte(granted), &r.Granted))
}

// NewLinRequest inserts a pending request, or an approved one when rule is a live rule's
// request ID (then grant, until and granted are set).
func (q *Q) NewLinRequest(ctx context.Context, r LinReq) error {
	var grant, granted, rule any
	if r.Status == "approved" {
		grant, granted, rule = r.Grant, mustJSON(r.Granted), r.Rule
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO lin_requests(id,host,set_id,binding,peer,reason,access,ttl,created,deadline,status,grant_id,granted,gttl,until_ms,rule) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.HostID, r.Binding.Set, mustJSON(r.Binding), r.Peer, r.Reason, mustJSON(r.Ask), r.TTL, r.Created, r.Deadline, r.Status, grant, granted, r.GTTL, r.Until, rule))
}

// LinRequest reads a request by request ID, or by grant ID when grant is true.
func (q *Q) LinRequest(ctx context.Context, id string, grant bool) (LinReq, error) {
	col := "id"
	if grant {
		col = "grant_id"
	}
	return scanLinReq(q.q.QueryRowContext(ctx, `SELECT `+linCols+` FROM lin_requests WHERE `+col+`=?`, id))
}

// VisibleLinRequest hides a request from every other host and address, and a live one whose
// binding no longer matches the item as the host sees it now.
func (q *Q) VisibleLinRequest(ctx context.Context, host int64, peer, id string, grant bool, now time.Time) (LinReq, error) {
	r, err := q.LinRequest(ctx, id, grant)
	if err != nil || r.HostID != host || r.Peer != peer {
		return r, ErrNotFound
	}
	if r.Status == "approved" || r.Status == "pending" {
		b, err := q.LinearBinding(ctx, host, r.Binding.Path, now)
		if err != nil || !reflect.DeepEqual(b, r.Binding) {
			return r, ErrNotFound
		}
	}
	return r, nil
}

// SweepLinear expires overdue requests and grants, and forgets rows that ended 30 days ago.
func (q *Q) SweepLinear(ctx context.Context, now time.Time) error {
	if _, err := q.q.ExecContext(ctx, `UPDATE lin_requests SET status='expired' WHERE (status='pending' AND deadline<=?1) OR (status='approved' AND until_ms<=?1 AND standing_until<=?1)`, ms(now)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM lin_requests WHERE status NOT IN ('pending','approved') AND max(deadline,until_ms,standing_until)<?`, ms(now.Add(-30*24*time.Hour)))
	return err
}

// LinRecent counts a host's grant requests (any outcome) made after t.
func (q *Q) LinRecent(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM lin_requests WHERE host=? AND created>? AND rule IS NULL`, host, ms(t)).Scan(&n)
	return n, err
}

// LinPending counts a host's undecided grant requests.
func (q *Q) LinPending(ctx context.Context, host int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM lin_requests WHERE host=? AND status='pending' AND deadline>?`, host, ms(now)).Scan(&n)
	return n, err
}

// DecideLin approves (grant, granted access, ttl, until, standing until) or denies a pending
// request.
func (q *Q) DecideLin(ctx context.Context, id, status, grant string, granted linaccess.Access, gttl int, until, standingUntil int64) error {
	if status == "approved" {
		// The grant starts now and lasts gttl seconds: its rule lasts the ceiling from now at most.
		if err := q.standingWithin(until-int64(gttl)*1000, standingUntil); standingUntil > 0 && err != nil {
			return err
		}
		return one(q.q.ExecContext(ctx, `UPDATE lin_requests SET status='approved',grant_id=?,granted=?,gttl=?,until_ms=?,standing_until=? WHERE id=? AND status='pending'`, grant, mustJSON(granted), gttl, until, standingUntil, id))
	}
	return one(q.q.ExecContext(ctx, `UPDATE lin_requests SET status=? WHERE id=? AND status='pending'`, status, id))
}

// EndLin revokes an approved request's grant and its rule, and the grants its rule approved.
func (q *Q) EndLin(ctx context.Context, id string) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE lin_requests SET status='revoked',standing_until=0 WHERE id=? AND status='approved'`, id)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE lin_requests SET status='revoked' WHERE rule=? AND status='approved'`, id)
	return err
}

// EndLinGrant ends only the grant (the host's own early end): the rule it carries stays.
func (q *Q) EndLinGrant(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE lin_requests SET until_ms=min(until_ms,?2),status=CASE WHEN standing_until>?2 THEN status ELSE 'revoked' END WHERE id=?1 AND status='approved' AND until_ms>?2`, id, ms(now)))
}

// StopLinStanding ends a rule (and the grants it approved), keeping its own grant.
func (q *Q) StopLinStanding(ctx context.Context, id string, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE lin_requests SET standing_until=0,status=CASE WHEN until_ms>?2 THEN status ELSE 'expired' END WHERE id=?1 AND status='approved' AND standing_until>?2`, id, ms(now))); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE lin_requests SET status='revoked' WHERE rule=? AND status='approved'`, id)
	return err
}

// LinCancel withdraws a pending request.
func (q *Q) LinCancel(ctx context.Context, id string) error {
	return one(q.q.ExecContext(ctx, `UPDATE lin_requests SET status='cancelled' WHERE id=? AND status='pending'`, id))
}

func (q *Q) linList(ctx context.Context, where string, args ...any) ([]LinReq, error) {
	var out []LinReq
	err := q.rows(ctx, `SELECT `+linCols+` FROM lin_requests WHERE `+where, func(rs *sql.Rows) error {
		r, err := scanLinReq(rs)
		out = append(out, r)
		return err
	}, args...)
	return out, err
}

// LinLive lists the requests that are pending, have a live grant or a live rule.
func (q *Q) LinLive(ctx context.Context, now time.Time) ([]LinReq, error) {
	return q.linList(ctx, `(status='pending' AND deadline>?1) OR (status='approved' AND (until_ms>?1 OR standing_until>?1)) ORDER BY id`, ms(now))
}

// LinHostGrants lists a host's live grants on one set, the longest-lived first.
func (q *Q) LinHostGrants(ctx context.Context, host int64, set string, now time.Time) ([]LinReq, error) {
	return q.linList(ctx, `host=? AND set_id=? AND status='approved' AND until_ms>? ORDER BY until_ms DESC`, host, set, ms(now))
}

// LinRules lists live rules on a set (any host), for matching and re-arming.
func (q *Q) LinRules(ctx context.Context, set string, now time.Time) ([]LinReq, error) {
	return q.linList(ctx, `set_id=? AND status='approved' AND standing_until>? ORDER BY id`, set, ms(now))
}

// LinCount adds a proxied call (and its writes) to a grant's counters.
func (q *Q) LinCount(ctx context.Context, grant string, writes int) error {
	_, err := q.q.ExecContext(ctx, `UPDATE lin_requests SET calls=calls+1,writes=writes+? WHERE grant_id=?`, writes, grant)
	return err
}

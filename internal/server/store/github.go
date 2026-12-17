package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// GitHub items and requests (docs/GITHUB.md). An item is a signer row whose scheme is
// GitHubScheme (its public_key a random identifier, its sealed record the tokens) plus a
// github_items row with the public metadata and the bounds. The tables are additive and
// created on a sealed start; an earlier binary sees a signer with a scheme it does not know.

// GitHubScheme is the signer_keys scheme of a GitHub item's token record.
const GitHubScheme = "github-pat"

// InitGitHub creates the GitHub tables (idempotent).
func (s *Store) InitGitHub(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS github_items(set_id TEXT PRIMARY KEY REFERENCES credential_sets(id),login TEXT NOT NULL,user_id INTEGER NOT NULL,main TEXT NOT NULL,workflow TEXT NOT NULL,bounds TEXT NOT NULL,created INTEGER NOT NULL,checked INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS gh_requests(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),set_id TEXT NOT NULL REFERENCES credential_sets(id),binding TEXT NOT NULL,peer TEXT NOT NULL,reason TEXT NOT NULL,access TEXT NOT NULL,ttl INTEGER NOT NULL CHECK(ttl>0),created INTEGER NOT NULL,deadline INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','expired','cancelled','denied','revoked')),grant_id TEXT UNIQUE,granted TEXT,gttl INTEGER NOT NULL DEFAULT 0,until_ms INTEGER NOT NULL DEFAULT 0,standing_until INTEGER NOT NULL DEFAULT 0,rule TEXT,calls INTEGER NOT NULL DEFAULT 0,writes INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE INDEX IF NOT EXISTS gh_by_host_status ON gh_requests(host,status);
CREATE TABLE IF NOT EXISTS github_expiry_notices(set_id TEXT NOT NULL,digest TEXT NOT NULL,day TEXT NOT NULL,PRIMARY KEY(set_id,digest)) STRICT;
CREATE TRIGGER IF NOT EXISTS gh_end_admission AFTER UPDATE ON org_hosts BEGIN UPDATE gh_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND host=NEW.host_id AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.org_id);END;
CREATE TRIGGER IF NOT EXISTS gh_end_policy AFTER UPDATE ON organisations BEGIN UPDATE gh_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.id);END;
CREATE TRIGGER IF NOT EXISTS gh_end_set AFTER UPDATE ON credential_sets BEGIN UPDATE gh_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND set_id=NEW.id;END;`)
	return err
}

// GHItem is a GitHub item's public metadata.
type GHItem struct {
	SetID    string
	Login    string
	UserID   int64
	Main     api.GHTokenRecord
	Workflow api.GHTokenRecord
	Bounds   ghaccess.Bounds
	Created  int64
	Checked  int64
}

// WorkflowCapable reports whether the item can serve the workflows capability.
func (g GHItem) WorkflowCapable() bool {
	return g.Workflow.Digest != "" || hasScope(g.Main.Scopes, "workflow")
}
func hasScope(scopes []string, s string) bool {
	for _, x := range scopes {
		if x == s {
			return true
		}
	}
	return false
}

func scanGHItem(row interface{ Scan(...any) error }) (GHItem, error) {
	var g GHItem
	var main, wf, bounds string
	if err := row.Scan(&g.SetID, &g.Login, &g.UserID, &main, &wf, &bounds, &g.Created, &g.Checked); err != nil {
		return g, notFound(err)
	}
	err := errors.Join(json.Unmarshal([]byte(main), &g.Main), json.Unmarshal([]byte(wf), &g.Workflow), json.Unmarshal([]byte(bounds), &g.Bounds))
	return g, err
}

// GitHubItem reads an item's metadata (live or binned).
func (q *Q) GitHubItem(ctx context.Context, set string) (GHItem, error) {
	return scanGHItem(q.q.QueryRowContext(ctx, `SELECT set_id,login,user_id,main,workflow,bounds,created,checked FROM github_items WHERE set_id=?`, set))
}

// GitHubItems maps set ID → metadata, for the Vault listing.
func (q *Q) GitHubItems(ctx context.Context) (map[string]GHItem, error) {
	out := map[string]GHItem{}
	err := q.rows(ctx, `SELECT set_id,login,user_id,main,workflow,bounds,created,checked FROM github_items`, func(rs *sql.Rows) error {
		g, err := scanGHItem(rs)
		out[g.SetID] = g
		return err
	})
	return out, err
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// CreateGitHubItem inserts the set, its signer row (the sealed token record) and the
// metadata row.
func (q *Q) CreateGitHubItem(ctx context.Context, t VaultTarget, r CipherRecord, g GHItem, now time.Time) error {
	t.Scheme, t.Origin = GitHubScheme, "imported"
	if err := q.CreateSigner(ctx, t, r, now); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO github_items(set_id,login,user_id,main,workflow,bounds,created,checked) VALUES(?,?,?,?,?,?,?,?)`, t.SetID, g.Login, g.UserID, mustJSON(g.Main), mustJSON(g.Workflow), mustJSON(g.Bounds), ms(now), ms(now)))
}

// bumpSet moves a set to its next revision; the triggers end what was granted under the old.
func (q *Q) bumpSet(ctx context.Context, set string, rev int) error {
	return one(q.q.ExecContext(ctx, `UPDATE credential_sets SET revision=revision+1 WHERE id=? AND revision=? AND NOT archived`, set, rev))
}

// ReplaceGitHubTokens swaps the sealed record and the token metadata, at revision rev.
func (q *Q) ReplaceGitHubTokens(ctx context.Context, set string, rev int, payload []byte, main, wf api.GHTokenRecord, bounds ghaccess.Bounds, now time.Time) error {
	if err := q.bumpSet(ctx, set, rev); err != nil {
		return err
	}
	if err := one(q.q.ExecContext(ctx, `UPDATE signer_keys SET payload=? WHERE set_id=? AND scheme=?`, payload, set, GitHubScheme)); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE github_items SET main=?,workflow=?,bounds=?,checked=? WHERE set_id=?`, mustJSON(main), mustJSON(wf), mustJSON(bounds), ms(now), set))
}

// TouchGitHubChecked records when GitHub last confirmed an item's tokens (no revision change:
// nothing signed moves).
func (q *Q) TouchGitHubChecked(ctx context.Context, set string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE github_items SET checked=? WHERE set_id=?`, ms(now), set))
}

// ClaimGHExpiryNotice records that the expiry notice of a token (set and digest) goes out on
// day; false when it already went out that day.
func (q *Q) ClaimGHExpiryNotice(ctx context.Context, set, digest, day string) (bool, error) {
	r, err := q.q.ExecContext(ctx, `INSERT INTO github_expiry_notices(set_id,digest,day) VALUES(?,?,?) ON CONFLICT(set_id,digest) DO UPDATE SET day=excluded.day WHERE day<>excluded.day`, set, digest, day)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// SetGitHubBounds replaces the bounds, at revision rev.
func (q *Q) SetGitHubBounds(ctx context.Context, set string, rev int, b ghaccess.Bounds) error {
	if err := q.bumpSet(ctx, set, rev); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE github_items SET bounds=? WHERE set_id=?`, mustJSON(b), set))
}

// GitHubBinding resolves a GitHub item for an admitted host. With path "" it is the one
// GitHub item of the organisations admitting the host (ErrNotFound for none or several).
func (q *Q) GitHubBinding(ctx context.Context, host int64, path string, now time.Time) (api.GHBinding, error) {
	var out []api.GHBinding
	err := q.rows(ctx, `SELECT o.slug||'/'||v.slug||'/'||s.slug,o.title||' / '||v.title||' / '||s.title,o.id,v.id,s.id,s.revision,v.revision,o.revision,a.generation,h.enrollment_id,h.name,e.class,p.default_seconds,p.soft_cap,g.login,g.user_id,g.main,g.workflow,g.bounds FROM org_hosts a JOIN hosts h ON h.id=a.host_id JOIN enrollments e ON e.id=h.enrollment_id JOIN organisations o ON o.id=a.org_id JOIN services v ON v.org_id=o.id JOIN credential_sets s ON s.service_id=v.id JOIN signer_keys k ON k.set_id=s.id AND k.scheme='`+GitHubScheme+`' JOIN github_items g ON g.set_id=s.id JOIN org_policies p ON p.org_id=o.id AND p.revision=o.revision WHERE h.id=?1 AND (?2='' OR o.slug||'/'||v.slug||'/'||s.slug=?2) AND a.active AND NOT o.archived AND NOT s.archived AND NOT v.archived AND v.provider='application' AND h.revoked_at IS NULL AND h.not_after>?3 AND k.wrap IS NOT NULL ORDER BY 1 LIMIT 2`, func(rs *sql.Rows) error {
		var b api.GHBinding
		var main, wf, bounds string
		if err := rs.Scan(&b.Path, &b.Title, &b.Org, &b.Service, &b.Set, &b.Revision, &b.ServiceRevision, &b.PolicyRevision, &b.AdmissionGeneration, &b.Enrollment, &b.Host, &b.Class, &b.DefaultSeconds, &b.SoftCapSeconds, &b.Login, &b.UserID, &main, &wf, &bounds); err != nil {
			return err
		}
		var m, w api.GHTokenRecord
		if err := errors.Join(json.Unmarshal([]byte(main), &m), json.Unmarshal([]byte(wf), &w), json.Unmarshal([]byte(bounds), &b.Bounds)); err != nil {
			return err
		}
		b.WorkflowToken = w.Digest != ""
		out = append(out, b)
		return nil
	}, host, path, ms(now))
	if err != nil {
		return api.GHBinding{}, err
	}
	if len(out) != 1 {
		return api.GHBinding{}, ErrNotFound
	}
	return out[0], nil
}

// GHReq is one GitHub request row.
type GHReq struct {
	Binding       api.GHBinding
	ID            string
	HostID        int64
	Peer          string
	Reason        string
	Ask           ghaccess.Access
	TTL           int
	Created       int64
	Deadline      int64
	Status        string
	Grant         string
	Granted       ghaccess.Access
	GTTL          int
	Until         int64
	StandingUntil int64
	Rule          string
	Calls, Writes int
}

const ghCols = `id,host,binding,peer,reason,access,ttl,created,deadline,status,coalesce(grant_id,''),coalesce(granted,'{}'),gttl,until_ms,standing_until,coalesce(rule,''),calls,writes`

func scanGHReq(row interface{ Scan(...any) error }) (GHReq, error) {
	var r GHReq
	var b, ask, granted string
	if err := row.Scan(&r.ID, &r.HostID, &b, &r.Peer, &r.Reason, &ask, &r.TTL, &r.Created, &r.Deadline, &r.Status, &r.Grant, &granted, &r.GTTL, &r.Until, &r.StandingUntil, &r.Rule, &r.Calls, &r.Writes); err != nil {
		return r, notFound(err)
	}
	err := errors.Join(json.Unmarshal([]byte(b), &r.Binding), json.Unmarshal([]byte(ask), &r.Ask), json.Unmarshal([]byte(granted), &r.Granted))
	return r, err
}

// NewGHRequest inserts a pending request, or an approved one when rule is a live rule's
// request ID (then grant, until and granted are set).
func (q *Q) NewGHRequest(ctx context.Context, r GHReq) error {
	var grant, granted, rule any
	if r.Status == "approved" {
		grant, granted, rule = r.Grant, mustJSON(r.Granted), r.Rule
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO gh_requests(id,host,set_id,binding,peer,reason,access,ttl,created,deadline,status,grant_id,granted,gttl,until_ms,rule) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.HostID, r.Binding.Set, mustJSON(r.Binding), r.Peer, r.Reason, mustJSON(r.Ask), r.TTL, r.Created, r.Deadline, r.Status, grant, granted, r.GTTL, r.Until, rule))
}

// GHRequest reads a request by request ID, or by grant ID when grant is true.
func (q *Q) GHRequest(ctx context.Context, id string, grant bool) (GHReq, error) {
	col := "id"
	if grant {
		col = "grant_id"
	}
	return scanGHReq(q.q.QueryRowContext(ctx, `SELECT `+ghCols+` FROM gh_requests WHERE `+col+`=?`, id))
}

// VisibleGHRequest hides a request from every other host and address, and a live one whose
// binding no longer matches the item as the host sees it now.
func (q *Q) VisibleGHRequest(ctx context.Context, host int64, peer, id string, grant bool, now time.Time) (GHReq, error) {
	r, err := q.GHRequest(ctx, id, grant)
	if err != nil || r.HostID != host || r.Peer != peer {
		return r, ErrNotFound
	}
	if r.Status == "approved" || r.Status == "pending" {
		b, err := q.GitHubBinding(ctx, host, r.Binding.Path, now)
		if err != nil || !reflect.DeepEqual(b, r.Binding) {
			return r, ErrNotFound
		}
	}
	return r, nil
}

// SweepGitHub expires overdue requests and grants and forgets rows that ended 30 days ago.
func (q *Q) SweepGitHub(ctx context.Context, now time.Time) error {
	if _, err := q.q.ExecContext(ctx, `UPDATE gh_requests SET status='expired' WHERE (status='pending' AND deadline<=?1) OR (status='approved' AND until_ms<=?1 AND standing_until<=?1)`, ms(now)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM gh_requests WHERE status NOT IN ('pending','approved') AND max(deadline,until_ms,standing_until)<?`, ms(now.Add(-30*24*time.Hour)))
	return err
}

// GHRecent counts a host's requests (any outcome) made after t.
func (q *Q) GHRecent(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM gh_requests WHERE host=? AND created>? AND rule IS NULL`, host, ms(t)).Scan(&n)
	return n, err
}

// GHPending counts a host's undecided requests.
func (q *Q) GHPending(ctx context.Context, host int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM gh_requests WHERE host=? AND status='pending' AND deadline>?`, host, ms(now)).Scan(&n)
	return n, err
}

// DecideGH approves (grant, granted access, ttl, until, standing until) or denies a pending
// request.
func (q *Q) DecideGH(ctx context.Context, id, status, grant string, granted ghaccess.Access, gttl int, until, standingUntil int64) error {
	if status == "approved" {
		// The grant starts now and lasts gttl seconds: its rule lasts the ceiling from now at most.
		if err := q.standingWithin(until-int64(gttl)*1000, standingUntil); standingUntil > 0 && err != nil {
			return err
		}
		return one(q.q.ExecContext(ctx, `UPDATE gh_requests SET status='approved',grant_id=?,granted=?,gttl=?,until_ms=?,standing_until=? WHERE id=? AND status='pending'`, grant, mustJSON(granted), gttl, until, standingUntil, id))
	}
	return one(q.q.ExecContext(ctx, `UPDATE gh_requests SET status=? WHERE id=? AND status='pending'`, status, id))
}

// EndGH revokes an approved request's grant and its rule, and the grants its rule approved.
func (q *Q) EndGH(ctx context.Context, id string) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE gh_requests SET status='revoked',standing_until=0 WHERE id=? AND status='approved'`, id)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE gh_requests SET status='revoked' WHERE rule=? AND status='approved'`, id)
	return err
}

// EndGHGrant ends only the grant (the host's own early end): the rule it carries stays.
func (q *Q) EndGHGrant(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE gh_requests SET until_ms=min(until_ms,?2),status=CASE WHEN standing_until>?2 THEN status ELSE 'revoked' END WHERE id=?1 AND status='approved' AND until_ms>?2`, id, ms(now)))
}

// StopGHStanding ends a rule (and the grants it approved), keeping its own grant.
func (q *Q) StopGHStanding(ctx context.Context, id string, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE gh_requests SET standing_until=0,status=CASE WHEN until_ms>?2 THEN status ELSE 'expired' END WHERE id=?1 AND status='approved' AND standing_until>?2`, id, ms(now))); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE gh_requests SET status='revoked' WHERE rule=? AND status='approved'`, id)
	return err
}

// GHCancel withdraws a pending request.
func (q *Q) GHCancel(ctx context.Context, id string) error {
	return one(q.q.ExecContext(ctx, `UPDATE gh_requests SET status='cancelled' WHERE id=? AND status='pending'`, id))
}

// GHLive lists the requests that are pending, have a live grant or a live rule.
func (q *Q) GHLive(ctx context.Context, now time.Time) ([]GHReq, error) {
	var out []GHReq
	err := q.rows(ctx, `SELECT `+ghCols+` FROM gh_requests WHERE (status='pending' AND deadline>?1) OR (status='approved' AND (until_ms>?1 OR standing_until>?1)) ORDER BY id`, func(rs *sql.Rows) error {
		r, err := scanGHReq(rs)
		out = append(out, r)
		return err
	}, ms(now))
	return out, err
}

// GHHostGrants lists a host's live grants on one set.
func (q *Q) GHHostGrants(ctx context.Context, host int64, set string, now time.Time) ([]GHReq, error) {
	var out []GHReq
	err := q.rows(ctx, `SELECT `+ghCols+` FROM gh_requests WHERE host=? AND set_id=? AND status='approved' AND until_ms>? ORDER BY until_ms DESC`, func(rs *sql.Rows) error {
		r, err := scanGHReq(rs)
		out = append(out, r)
		return err
	}, host, set, ms(now))
	return out, err
}

// GHRules lists live rules on a set (any host), for matching and re-arming.
func (q *Q) GHRules(ctx context.Context, set string, now time.Time) ([]GHReq, error) {
	var out []GHReq
	err := q.rows(ctx, `SELECT `+ghCols+` FROM gh_requests WHERE set_id=? AND status='approved' AND standing_until>? ORDER BY id`, func(rs *sql.Rows) error {
		r, err := scanGHReq(rs)
		out = append(out, r)
		return err
	}, set, ms(now))
	return out, err
}

// GHCount adds a proxied call (and a write) to a grant's counters.
func (q *Q) GHCount(ctx context.Context, grant string, write bool) error {
	w := 0
	if write {
		w = 1
	}
	_, err := q.q.ExecContext(ctx, `UPDATE gh_requests SET calls=calls+1,writes=writes+? WHERE grant_id=?`, w, grant)
	return err
}

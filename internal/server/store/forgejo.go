package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// Forgejo items, grant requests and issue requests (docs/FORGEJO.md). An item is a signer
// row whose scheme is ForgejoScheme (its public_key a random identifier, its sealed record the
// bot's token) plus a forgejo_items row with the public metadata and the bounds. Additive
// tables, created on a sealed start like GitHub's.

// ForgejoScheme is the signer_keys scheme of a Forgejo item's token record.
const ForgejoScheme = "forgejo-token"

// InitForgejo creates the Forgejo tables (idempotent).
func (s *Store) InitForgejo(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS forgejo_items(set_id TEXT PRIMARY KEY REFERENCES credential_sets(id),base_url TEXT NOT NULL,login TEXT NOT NULL,user_id INTEGER NOT NULL,digest TEXT NOT NULL,clone_hosts TEXT NOT NULL,bounds TEXT NOT NULL,created INTEGER NOT NULL,checked INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS fj_requests(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),set_id TEXT NOT NULL REFERENCES credential_sets(id),binding TEXT NOT NULL,peer TEXT NOT NULL,reason TEXT NOT NULL,access TEXT NOT NULL,ttl INTEGER NOT NULL CHECK(ttl>0),created INTEGER NOT NULL,deadline INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','expired','cancelled','denied','revoked')),grant_id TEXT UNIQUE,granted TEXT,gttl INTEGER NOT NULL DEFAULT 0,until_ms INTEGER NOT NULL DEFAULT 0,standing_until INTEGER NOT NULL DEFAULT 0,rule TEXT,calls INTEGER NOT NULL DEFAULT 0,writes INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE INDEX IF NOT EXISTS fj_by_host_status ON fj_requests(host,status);
CREATE TABLE IF NOT EXISTS fj_issues(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),set_id TEXT NOT NULL REFERENCES credential_sets(id),binding TEXT NOT NULL,peer TEXT NOT NULL,reason TEXT NOT NULL,repository TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,labels TEXT NOT NULL,created INTEGER NOT NULL,deadline INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','approved','filed','failed','expired','cancelled','denied')),decided INTEGER NOT NULL DEFAULT 0,number INTEGER NOT NULL DEFAULT 0,url TEXT NOT NULL DEFAULT '',error TEXT NOT NULL DEFAULT '') STRICT;
CREATE INDEX IF NOT EXISTS fj_issues_by_host_status ON fj_issues(host,status);
CREATE TRIGGER IF NOT EXISTS fj_end_admission AFTER UPDATE ON org_hosts BEGIN UPDATE fj_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND host=NEW.host_id AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.org_id);UPDATE fj_issues SET status='expired' WHERE status='pending' AND host=NEW.host_id AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.org_id);END;
CREATE TRIGGER IF NOT EXISTS fj_end_policy AFTER UPDATE ON organisations BEGIN UPDATE fj_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.id);UPDATE fj_issues SET status='expired' WHERE status='pending' AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.id);END;
CREATE TRIGGER IF NOT EXISTS fj_end_set AFTER UPDATE ON credential_sets BEGIN UPDATE fj_requests SET status=CASE status WHEN 'pending' THEN 'expired' ELSE 'revoked' END,standing_until=0 WHERE status IN ('approved','pending') AND set_id=NEW.id;UPDATE fj_issues SET status='expired' WHERE status='pending' AND set_id=NEW.id;END;`)
	return err
}

// FJItem is a Forgejo item's public metadata.
type FJItem struct {
	SetID      string
	BaseURL    string
	Login      string
	UserID     int64
	Digest     string
	CloneHosts []string
	Bounds     fjaccess.Bounds
	Created    int64
	Checked    int64
}

const fjItemCols = `set_id,base_url,login,user_id,digest,clone_hosts,bounds,created,checked`

func scanFJItem(row interface{ Scan(...any) error }) (FJItem, error) {
	var g FJItem
	var hosts, bounds string
	if err := row.Scan(&g.SetID, &g.BaseURL, &g.Login, &g.UserID, &g.Digest, &hosts, &bounds, &g.Created, &g.Checked); err != nil {
		return g, notFound(err)
	}
	return g, errors.Join(json.Unmarshal([]byte(hosts), &g.CloneHosts), json.Unmarshal([]byte(bounds), &g.Bounds))
}

// ForgejoItem reads an item's metadata.
func (q *Q) ForgejoItem(ctx context.Context, set string) (FJItem, error) {
	return scanFJItem(q.q.QueryRowContext(ctx, `SELECT `+fjItemCols+` FROM forgejo_items WHERE set_id=?`, set))
}

// ForgejoItems reads every item's metadata, by set.
func (q *Q) ForgejoItems(ctx context.Context) (map[string]FJItem, error) {
	out := map[string]FJItem{}
	err := q.rows(ctx, `SELECT `+fjItemCols+` FROM forgejo_items`, func(rs *sql.Rows) error {
		g, err := scanFJItem(rs)
		out[g.SetID] = g
		return err
	})
	return out, err
}

// CreateForgejoItem inserts the set, its signer row (the sealed token record) and the
// metadata row.
func (q *Q) CreateForgejoItem(ctx context.Context, t VaultTarget, r CipherRecord, g FJItem, now time.Time) error {
	t.Scheme, t.Origin = ForgejoScheme, "imported"
	if err := q.CreateSigner(ctx, t, r, now); err != nil {
		return err
	}
	if g.CloneHosts == nil {
		g.CloneHosts = []string{}
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO forgejo_items(`+fjItemCols+`) VALUES(?,?,?,?,?,?,?,?,?)`, t.SetID, g.BaseURL, g.Login, g.UserID, g.Digest, mustJSON(g.CloneHosts), mustJSON(g.Bounds), ms(now), ms(now)))
}

// ReplaceForgejoToken swaps the sealed record and the token digest, at revision rev.
func (q *Q) ReplaceForgejoToken(ctx context.Context, set string, rev int, payload []byte, digest string, hosts []string, now time.Time) error {
	if err := q.bumpSet(ctx, set, rev); err != nil {
		return err
	}
	if err := one(q.q.ExecContext(ctx, `UPDATE signer_keys SET payload=? WHERE set_id=? AND scheme=?`, payload, set, ForgejoScheme)); err != nil {
		return err
	}
	if hosts == nil {
		hosts = []string{}
	}
	return one(q.q.ExecContext(ctx, `UPDATE forgejo_items SET digest=?,clone_hosts=?,checked=? WHERE set_id=?`, digest, mustJSON(hosts), ms(now), set))
}

// TouchForgejoChecked records when Forgejo last confirmed an item's token.
func (q *Q) TouchForgejoChecked(ctx context.Context, set string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE forgejo_items SET checked=? WHERE set_id=?`, ms(now), set))
}

// SetForgejoBounds replaces the bounds, at revision rev.
func (q *Q) SetForgejoBounds(ctx context.Context, set string, rev int, b fjaccess.Bounds) error {
	if err := q.bumpSet(ctx, set, rev); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE forgejo_items SET bounds=? WHERE set_id=?`, mustJSON(b), set))
}

// ForgejoBinding resolves a Forgejo item for an admitted host. With path "" it is the one
// Forgejo item of the organisations admitting the host (ErrNotFound for none or several).
func (q *Q) ForgejoBinding(ctx context.Context, host int64, path string, now time.Time) (api.FJBinding, error) {
	var out []api.FJBinding
	err := q.rows(ctx, `SELECT o.slug||'/'||v.slug||'/'||s.slug,o.title||' / '||v.title||' / '||s.title,o.id,v.id,s.id,s.revision,v.revision,o.revision,a.generation,h.enrollment_id,h.name,e.class,p.default_seconds,p.soft_cap,g.base_url,g.login,g.user_id,g.clone_hosts,g.bounds FROM org_hosts a JOIN hosts h ON h.id=a.host_id JOIN enrollments e ON e.id=h.enrollment_id JOIN organisations o ON o.id=a.org_id JOIN services v ON v.org_id=o.id JOIN credential_sets s ON s.service_id=v.id JOIN signer_keys k ON k.set_id=s.id AND k.scheme='`+ForgejoScheme+`' JOIN forgejo_items g ON g.set_id=s.id JOIN org_policies p ON p.org_id=o.id AND p.revision=o.revision WHERE h.id=?1 AND (?2='' OR o.slug||'/'||v.slug||'/'||s.slug=?2) AND a.active AND NOT o.archived AND NOT s.archived AND NOT v.archived AND v.provider='application' AND h.revoked_at IS NULL AND h.not_after>?3 AND k.wrap IS NOT NULL ORDER BY 1 LIMIT 2`, func(rs *sql.Rows) error {
		var b api.FJBinding
		var hosts, bounds string
		if err := rs.Scan(&b.Path, &b.Title, &b.Org, &b.Service, &b.Set, &b.Revision, &b.ServiceRevision, &b.PolicyRevision, &b.AdmissionGeneration, &b.Enrollment, &b.Host, &b.Class, &b.DefaultSeconds, &b.SoftCapSeconds, &b.BaseURL, &b.Login, &b.UserID, &hosts, &bounds); err != nil {
			return err
		}
		if err := errors.Join(json.Unmarshal([]byte(hosts), &b.CloneHosts), json.Unmarshal([]byte(bounds), &b.Bounds)); err != nil {
			return err
		}
		out = append(out, b)
		return nil
	}, host, path, ms(now))
	if err != nil {
		return api.FJBinding{}, err
	}
	if len(out) != 1 {
		return api.FJBinding{}, ErrNotFound
	}
	return out[0], nil
}

// ---- grant requests (the GitHub shape) ----

// FJReq is one Forgejo grant request row.
type FJReq struct {
	Binding       api.FJBinding
	ID            string
	HostID        int64
	Peer          string
	Reason        string
	Ask           fjaccess.Access
	TTL           int
	Created       int64
	Deadline      int64
	Status        string
	Grant         string
	Granted       fjaccess.Access
	GTTL          int
	Until         int64
	StandingUntil int64
	Rule          string
	Calls, Writes int
}

const fjCols = `id,host,binding,peer,reason,access,ttl,created,deadline,status,coalesce(grant_id,''),coalesce(granted,'{}'),gttl,until_ms,standing_until,coalesce(rule,''),calls,writes`

func scanFJReq(row interface{ Scan(...any) error }) (FJReq, error) {
	var r FJReq
	var b, ask, granted string
	if err := row.Scan(&r.ID, &r.HostID, &b, &r.Peer, &r.Reason, &ask, &r.TTL, &r.Created, &r.Deadline, &r.Status, &r.Grant, &granted, &r.GTTL, &r.Until, &r.StandingUntil, &r.Rule, &r.Calls, &r.Writes); err != nil {
		return r, notFound(err)
	}
	return r, errors.Join(json.Unmarshal([]byte(b), &r.Binding), json.Unmarshal([]byte(ask), &r.Ask), json.Unmarshal([]byte(granted), &r.Granted))
}

// NewFJRequest inserts a pending request, or an approved one when rule is a live rule's
// request ID (then grant, until and granted are set).
func (q *Q) NewFJRequest(ctx context.Context, r FJReq) error {
	var grant, granted, rule any
	if r.Status == "approved" {
		grant, granted, rule = r.Grant, mustJSON(r.Granted), r.Rule
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO fj_requests(id,host,set_id,binding,peer,reason,access,ttl,created,deadline,status,grant_id,granted,gttl,until_ms,rule) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.HostID, r.Binding.Set, mustJSON(r.Binding), r.Peer, r.Reason, mustJSON(r.Ask), r.TTL, r.Created, r.Deadline, r.Status, grant, granted, r.GTTL, r.Until, rule))
}

// FJRequest reads a request by request ID, or by grant ID when grant is true.
func (q *Q) FJRequest(ctx context.Context, id string, grant bool) (FJReq, error) {
	col := "id"
	if grant {
		col = "grant_id"
	}
	return scanFJReq(q.q.QueryRowContext(ctx, `SELECT `+fjCols+` FROM fj_requests WHERE `+col+`=?`, id))
}

// VisibleFJRequest hides a request from every other host and address, and a live one whose
// binding no longer matches the item as the host sees it now.
func (q *Q) VisibleFJRequest(ctx context.Context, host int64, peer, id string, grant bool, now time.Time) (FJReq, error) {
	r, err := q.FJRequest(ctx, id, grant)
	if err != nil || r.HostID != host || r.Peer != peer {
		return r, ErrNotFound
	}
	if r.Status == "approved" || r.Status == "pending" {
		b, err := q.ForgejoBinding(ctx, host, r.Binding.Path, now)
		if err != nil || !reflect.DeepEqual(b, r.Binding) {
			return r, ErrNotFound
		}
	}
	return r, nil
}

// SweepForgejo expires overdue requests, grants and issue requests, and forgets rows that
// ended 30 days ago.
func (q *Q) SweepForgejo(ctx context.Context, now time.Time) error {
	if _, err := q.q.ExecContext(ctx, `UPDATE fj_requests SET status='expired' WHERE (status='pending' AND deadline<=?1) OR (status='approved' AND until_ms<=?1 AND standing_until<=?1)`, ms(now)); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, `UPDATE fj_issues SET status='expired' WHERE status='pending' AND deadline<=?`, ms(now)); err != nil {
		return err
	}
	// Approved but never recorded as filed (the broker stopped while filing): say so rather
	// than leave the host waiting; it may have been created.
	if _, err := q.q.ExecContext(ctx, `UPDATE fj_issues SET status='failed',error='filing was interrupted: check the repository for this Ref before asking again' WHERE status='approved' AND decided<=?`, ms(now.Add(-10*time.Minute))); err != nil {
		return err
	}
	old := ms(now.Add(-30 * 24 * time.Hour))
	if _, err := q.q.ExecContext(ctx, `DELETE FROM fj_requests WHERE status NOT IN ('pending','approved') AND max(deadline,until_ms,standing_until)<?`, old); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM fj_issues WHERE status NOT IN ('pending','approved') AND max(deadline,decided)<?`, old)
	return err
}

// FJRecent counts a host's grant requests (any outcome) made after t.
func (q *Q) FJRecent(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM fj_requests WHERE host=? AND created>? AND rule IS NULL`, host, ms(t)).Scan(&n)
	return n, err
}

// FJPending counts a host's undecided grant and issue requests.
func (q *Q) FJPending(ctx context.Context, host int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM fj_requests WHERE host=?1 AND status='pending' AND deadline>?2)+(SELECT count(*) FROM fj_issues WHERE host=?1 AND status='pending' AND deadline>?2)`, host, ms(now)).Scan(&n)
	return n, err
}

// DecideFJ approves (grant, granted access, ttl, until, standing until) or denies a pending
// request.
func (q *Q) DecideFJ(ctx context.Context, id, status, grant string, granted fjaccess.Access, gttl int, until, standingUntil int64) error {
	if status == "approved" {
		// The grant starts now and lasts gttl seconds: its rule lasts the ceiling from now at most.
		if err := q.standingWithin(until-int64(gttl)*1000, standingUntil); standingUntil > 0 && err != nil {
			return err
		}
		return one(q.q.ExecContext(ctx, `UPDATE fj_requests SET status='approved',grant_id=?,granted=?,gttl=?,until_ms=?,standing_until=? WHERE id=? AND status='pending'`, grant, mustJSON(granted), gttl, until, standingUntil, id))
	}
	return one(q.q.ExecContext(ctx, `UPDATE fj_requests SET status=? WHERE id=? AND status='pending'`, status, id))
}

// EndFJ revokes an approved request's grant and its rule, and the grants its rule approved.
func (q *Q) EndFJ(ctx context.Context, id string) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE fj_requests SET status='revoked',standing_until=0 WHERE id=? AND status='approved'`, id)); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE fj_requests SET status='revoked' WHERE rule=? AND status='approved'`, id)
	return err
}

// EndFJGrant ends only the grant (the host's own early end): the rule it carries stays.
func (q *Q) EndFJGrant(ctx context.Context, id string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE fj_requests SET until_ms=min(until_ms,?2),status=CASE WHEN standing_until>?2 THEN status ELSE 'revoked' END WHERE id=?1 AND status='approved' AND until_ms>?2`, id, ms(now)))
}

// StopFJStanding ends a rule (and the grants it approved), keeping its own grant.
func (q *Q) StopFJStanding(ctx context.Context, id string, now time.Time) error {
	if err := one(q.q.ExecContext(ctx, `UPDATE fj_requests SET standing_until=0,status=CASE WHEN until_ms>?2 THEN status ELSE 'expired' END WHERE id=?1 AND status='approved' AND standing_until>?2`, id, ms(now))); err != nil {
		return err
	}
	_, err := q.q.ExecContext(ctx, `UPDATE fj_requests SET status='revoked' WHERE rule=? AND status='approved'`, id)
	return err
}

// FJCancel withdraws a pending request.
func (q *Q) FJCancel(ctx context.Context, id string) error {
	return one(q.q.ExecContext(ctx, `UPDATE fj_requests SET status='cancelled' WHERE id=? AND status='pending'`, id))
}

func (q *Q) fjList(ctx context.Context, where string, args ...any) ([]FJReq, error) {
	var out []FJReq
	err := q.rows(ctx, `SELECT `+fjCols+` FROM fj_requests WHERE `+where, func(rs *sql.Rows) error {
		r, err := scanFJReq(rs)
		out = append(out, r)
		return err
	}, args...)
	return out, err
}

// FJLive lists the requests that are pending, have a live grant or a live rule.
func (q *Q) FJLive(ctx context.Context, now time.Time) ([]FJReq, error) {
	return q.fjList(ctx, `(status='pending' AND deadline>?1) OR (status='approved' AND (until_ms>?1 OR standing_until>?1)) ORDER BY id`, ms(now))
}

// FJHostGrants lists a host's live grants on one set, the longest-lived first.
func (q *Q) FJHostGrants(ctx context.Context, host int64, set string, now time.Time) ([]FJReq, error) {
	return q.fjList(ctx, `host=? AND set_id=? AND status='approved' AND until_ms>? ORDER BY until_ms DESC`, host, set, ms(now))
}

// FJRules lists live rules on a set (any host), for matching and re-arming.
func (q *Q) FJRules(ctx context.Context, set string, now time.Time) ([]FJReq, error) {
	return q.fjList(ctx, `set_id=? AND status='approved' AND standing_until>? ORDER BY id`, set, ms(now))
}

// FJCount adds a proxied call (and a write) to a grant's counters.
func (q *Q) FJCount(ctx context.Context, grant string, write bool) error {
	w := 0
	if write {
		w = 1
	}
	_, err := q.q.ExecContext(ctx, `UPDATE fj_requests SET calls=calls+1,writes=writes+? WHERE grant_id=?`, w, grant)
	return err
}

// ---- issues filed with their exact text ----

// FJIssueReq is one issue request row. Body includes the footer. Status: pending; approved
// (being filed); filed; failed; expired; cancelled; denied.
type FJIssueReq struct {
	Binding  api.FJBinding
	ID       string
	HostID   int64
	Peer     string
	Reason   string
	Issue    fjaccess.Issue
	Created  int64
	Deadline int64
	Status   string
	Decided  int64
	Number   int64
	URL      string
	Error    string
}

const fjIssueCols = `id,host,binding,peer,reason,repository,title,body,labels,created,deadline,status,decided,number,url,error`

func scanFJIssue(row interface{ Scan(...any) error }) (FJIssueReq, error) {
	var r FJIssueReq
	var b, labels string
	if err := row.Scan(&r.ID, &r.HostID, &b, &r.Peer, &r.Reason, &r.Issue.Repository, &r.Issue.Title, &r.Issue.Body, &labels, &r.Created, &r.Deadline, &r.Status, &r.Decided, &r.Number, &r.URL, &r.Error); err != nil {
		return r, notFound(err)
	}
	return r, errors.Join(json.Unmarshal([]byte(b), &r.Binding), json.Unmarshal([]byte(labels), &r.Issue.Labels))
}

// NewFJIssue inserts a pending issue request.
func (q *Q) NewFJIssue(ctx context.Context, r FJIssueReq) error {
	labels := r.Issue.Labels
	if labels == nil {
		labels = []string{}
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO fj_issues(id,host,set_id,binding,peer,reason,repository,title,body,labels,created,deadline,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'pending')`,
		r.ID, r.HostID, r.Binding.Set, mustJSON(r.Binding), r.Peer, r.Reason, r.Issue.Repository, r.Issue.Title, r.Issue.Body, mustJSON(labels), r.Created, r.Deadline))
}

// FJIssue reads an issue request.
func (q *Q) FJIssue(ctx context.Context, id string) (FJIssueReq, error) {
	return scanFJIssue(q.q.QueryRowContext(ctx, `SELECT `+fjIssueCols+` FROM fj_issues WHERE id=?`, id))
}

// VisibleFJIssue hides an issue request from every other host and address.
func (q *Q) VisibleFJIssue(ctx context.Context, host int64, peer, id string) (FJIssueReq, error) {
	r, err := q.FJIssue(ctx, id)
	if err != nil || r.HostID != host || r.Peer != peer {
		return r, ErrNotFound
	}
	return r, nil
}

// FJIssuesRecent counts a host's issue requests made after t.
func (q *Q) FJIssuesRecent(ctx context.Context, host int64, t time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM fj_issues WHERE host=? AND created>?`, host, ms(t)).Scan(&n)
	return n, err
}

// DecideFJIssue moves a pending issue request to approved (to be filed) or denied.
func (q *Q) DecideFJIssue(ctx context.Context, id, status string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE fj_issues SET status=?,decided=? WHERE id=? AND status='pending'`, status, ms(now), id))
}

// FiledFJIssue records the outcome of filing an approved issue: its number and URL, or the
// error (number 0).
func (q *Q) FiledFJIssue(ctx context.Context, id string, number int64, url, failure string) error {
	status := "filed"
	if number == 0 {
		status = "failed"
	}
	return one(q.q.ExecContext(ctx, `UPDATE fj_issues SET status=?,number=?,url=?,error=? WHERE id=? AND status='approved'`, status, number, url, failure, id))
}

// FJIssueCancel withdraws a pending issue request.
func (q *Q) FJIssueCancel(ctx context.Context, id string) error {
	return one(q.q.ExecContext(ctx, `UPDATE fj_issues SET status='cancelled' WHERE id=? AND status='pending'`, id))
}

// FJIssuesOpen lists the issue requests waiting for the owner or being filed.
func (q *Q) FJIssuesOpen(ctx context.Context, now time.Time) ([]FJIssueReq, error) {
	var out []FJIssueReq
	err := q.rows(ctx, `SELECT `+fjIssueCols+` FROM fj_issues WHERE (status='pending' AND deadline>?) OR status='approved' ORDER BY id`, func(rs *sql.Rows) error {
		r, err := scanFJIssue(rs)
		out = append(out, r)
		return err
	}, ms(now))
	return out, err
}

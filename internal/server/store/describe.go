package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/describe"
)

// Descriptions (0.18.0; docs/API.md "Descriptions on Vault items"). item_descriptions keeps
// every revision of every item's description; describe_proposals holds what hosts propose
// until the owner decides. Both are additive and created on a sealed start with the Vault
// tables: an earlier binary ignores them. Nothing here is read to decide anything.
//
// written_by is a JSON object: {} for the owner, {"host","enrollment","proposal","edited"}
// for an accepted proposal.
const describeDDL = `CREATE TABLE IF NOT EXISTS item_descriptions(set_id TEXT NOT NULL REFERENCES credential_sets(id),revision INTEGER NOT NULL CHECK(revision>0),text TEXT NOT NULL,url TEXT NOT NULL,facts TEXT NOT NULL,written_by TEXT NOT NULL,accepted_at INTEGER NOT NULL,PRIMARY KEY(set_id,revision)) STRICT;
CREATE TABLE IF NOT EXISTS describe_proposals(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),host_name TEXT NOT NULL,set_id TEXT NOT NULL REFERENCES credential_sets(id),org_id TEXT NOT NULL,path TEXT NOT NULL,title TEXT NOT NULL,kind TEXT NOT NULL,peer TEXT NOT NULL,reason TEXT NOT NULL,sent TEXT NOT NULL,base_revision INTEGER NOT NULL CHECK(base_revision>=0),status TEXT NOT NULL CHECK(status IN ('pending','accepted','discarded','cancelled','expired')),end_note TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL,expires INTEGER NOT NULL,result_revision INTEGER NOT NULL DEFAULT 0,edited INTEGER NOT NULL DEFAULT 0 CHECK(edited IN (0,1))) STRICT;
CREATE INDEX IF NOT EXISTS describe_proposals_by_set ON describe_proposals(set_id,status);
CREATE INDEX IF NOT EXISTS describe_proposals_by_host ON describe_proposals(host,created);
INSERT INTO item_descriptions(set_id,revision,text,url,facts,written_by,accepted_at) SELECT z.set_id,1,z.note,z.url,'[]','{}',z.created FROM secret_sets z WHERE (z.note!='' OR z.url!='') AND NOT EXISTS(SELECT 1 FROM item_descriptions d WHERE d.set_id=z.set_id);`

// InitDescriptions creates the tables and gives every secret with a note or a link that
// has no description yet its revision 1 (a secret's note and link are its description).
func (s *Store) InitDescriptions(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, describeDDL); err != nil {
		return err
	}
	return s.Tx(ctx, func(q *Q) error { return q.reconcileSecretNotes(ctx) })
}

// reconcileSecretNotes takes, after a downgrade and upgrade, a secret's note and link that an
// earlier binary wrote (it converted an env set that already had a description, so its
// columns are newer than the description and say something else) as the description's next
// revision, written by the owner at the time of that conversion; the facts are kept, and the
// text too when its first line is the note.
func (q *Q) reconcileSecretNotes(ctx context.Context) error {
	type row struct {
		set, note, link string
		created         int64
		cur             describe.Item
	}
	var rows []row
	if err := q.rows(ctx, `SELECT z.set_id,z.note,z.url,z.created,d.set_id,d.revision,d.text,d.url,d.facts,d.written_by,d.accepted_at FROM secret_sets z JOIN item_descriptions d ON d.set_id=z.set_id WHERE d.revision=(SELECT max(revision) FROM item_descriptions x WHERE x.set_id=d.set_id)`, func(rs *sql.Rows) error {
		var r row
		var set, facts, by string
		if err := rs.Scan(&r.set, &r.note, &r.link, &r.created, &set, &r.cur.Revision, &r.cur.Text, &r.cur.URL, &facts, &by, &r.cur.AcceptedAt); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(facts), &r.cur.Facts); err != nil {
			return err
		}
		rows = append(rows, r)
		return nil
	}); err != nil {
		return err
	}
	for _, r := range rows {
		if r.created <= r.cur.AcceptedAt || (r.note == "" && r.link == "") || (describe.Note(r.cur.Text) == r.note && r.cur.URL == r.link) {
			continue
		}
		d := describe.Description{Text: r.note, URL: r.link, Facts: r.cur.Facts}
		if describe.Note(r.cur.Text) == r.note {
			d.Text = r.cur.Text
		}
		facts, err := json.Marshal(d.Normal().Facts)
		if err != nil {
			return err
		}
		if _, err = q.q.ExecContext(ctx, `INSERT INTO item_descriptions(set_id,revision,text,url,facts,written_by,accepted_at) VALUES(?,?,?,?,?,'{}',?)`, r.set, r.cur.Revision+1, d.Text, d.URL, string(facts), r.created); err != nil {
			return err
		}
	}
	return nil
}

// describeKind names an item's kind as descriptions do.
const describeKind = `CASE WHEN v.provider='fleet' THEN 'ssh-target' WHEN v.provider='cloudflare' THEN s.kind WHEN EXISTS(SELECT 1 FROM cf_items c WHERE c.set_id=s.id) THEN '` + KindCFItem + `' WHEN k.scheme='` + GitHubScheme + `' THEN 'github' WHEN k.scheme='` + ForgejoScheme + `' THEN 'forgejo' WHEN k.scheme='` + LinearScheme + `' THEN 'linear' WHEN y.set_id IS NOT NULL THEN 'ssh-key' WHEN k.set_id IS NOT NULL THEN 'signer' WHEN z.set_id IS NOT NULL THEN 'secret' ELSE 'env-set' END`

const describeJoins = ` JOIN services v ON v.org_id=o.id JOIN credential_sets s ON s.service_id=v.id LEFT JOIN signer_keys k ON k.set_id=s.id LEFT JOIN secret_sets z ON z.set_id=s.id LEFT JOIN ssh_keys y ON y.set_id=s.id`

const describeLive = ` NOT o.archived AND NOT v.archived AND NOT s.archived`

// DescribeTarget is one item a description can be written for: the Vault's target fields
// (kind as descriptions name it) and its current description.
type DescribeTarget struct {
	VaultTarget
	Path        string         `json:"path"`
	Description *describe.Item `json:"description"`
}

const describeTargetCols = `o.id,o.slug,o.title,v.id,v.slug,v.title,s.id,s.slug,s.title,` + describeKind + `,s.revision`

func scanDescribeTarget(row interface{ Scan(...any) error }, extra ...any) (DescribeTarget, error) {
	var t DescribeTarget
	if err := row.Scan(append([]any{&t.OrgID, &t.OrgSlug, &t.OrgTitle, &t.ServiceID, &t.ServiceSlug, &t.ServiceTitle, &t.SetID, &t.SetSlug, &t.SetTitle, &t.Kind, &t.Revision}, extra...)...); err != nil {
		return t, err
	}
	t.Path, t.Names = t.VaultTarget.Path(), []string{}
	return t, nil
}

// DescribeTargets lists every live item of every live organisation with its description,
// by path.
func (q *Q) DescribeTargets(ctx context.Context) ([]DescribeTarget, error) {
	out := []DescribeTarget{}
	err := q.rows(ctx, `SELECT `+describeTargetCols+` FROM organisations o`+describeJoins+` WHERE`+describeLive+` ORDER BY o.slug,v.slug,s.slug`, func(rs *sql.Rows) error {
		t, err := scanDescribeTarget(rs)
		out = append(out, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	all, err := q.CurrentDescriptions(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if d, ok := all[out[i].SetID]; ok {
			out[i].Description = &d
		}
	}
	return out, nil
}

// DescribeTarget is one live item by set ID (ErrNotFound otherwise).
func (q *Q) DescribeTarget(ctx context.Context, set string) (DescribeTarget, error) {
	t, err := scanDescribeTarget(q.q.QueryRowContext(ctx, `SELECT `+describeTargetCols+` FROM organisations o`+describeJoins+` WHERE`+describeLive+` AND s.id=?`, set))
	if err != nil {
		return t, notFound(err)
	}
	d, err := q.CurrentDescription(ctx, set)
	if err != nil {
		return t, err
	}
	if d.Revision > 0 {
		t.Description = &d
	}
	return t, nil
}

// HostDescribeTarget resolves an exact path for a host actively admitted to the item's
// organisation; listing says whether that organisation lets hosts list. ErrNotFound for
// everything else, as every host route answers.
func (q *Q) HostDescribeTarget(ctx context.Context, host int64, org, service, set string, now time.Time) (t DescribeTarget, listing bool, err error) {
	t, err = scanDescribeTarget(q.q.QueryRowContext(ctx, `SELECT `+describeTargetCols+`,coalesce((SELECT f.discovery FROM org_flags f WHERE f.org_id=o.id AND f.revision=o.revision),0) FROM org_hosts a JOIN hosts h ON h.id=a.host_id JOIN organisations o ON o.id=a.org_id`+describeJoins+` WHERE`+describeLive+` AND h.id=? AND a.active=1 AND h.revoked_at IS NULL AND h.not_after>? AND o.slug=? AND v.slug=? AND s.slug=?`, host, ms(now), org, service, set), &listing)
	if err != nil {
		return t, false, notFound(err)
	}
	d, err := q.CurrentDescription(ctx, t.SetID)
	if err == nil && d.Revision > 0 {
		t.Description = &d
	}
	return t, listing, err
}

type writtenBy struct {
	Host       string `json:"host,omitempty"`
	Enrollment string `json:"enrollment,omitempty"`
	Proposal   string `json:"proposal,omitempty"`
	Edited     bool   `json:"edited,omitempty"`
}

const descriptionCols = `d.set_id,d.revision,d.text,d.url,d.facts,d.written_by,d.accepted_at FROM item_descriptions`

func scanDescription(row interface{ Scan(...any) error }) (string, describe.Item, error) {
	var set, facts, by string
	var d describe.Item
	if err := row.Scan(&set, &d.Revision, &d.Text, &d.URL, &facts, &by, &d.AcceptedAt); err != nil {
		return "", d, err
	}
	var w writtenBy
	if err := json.Unmarshal([]byte(facts), &d.Facts); err != nil {
		return "", d, err
	}
	if err := json.Unmarshal([]byte(by), &w); err != nil {
		return "", d, err
	}
	d.Description = d.Description.Normal()
	d.Host, d.Edited = w.Host, w.Edited
	return set, d, nil
}

// CurrentDescription is an item's newest description; Revision 0 (and empty) when it has
// none.
func (q *Q) CurrentDescription(ctx context.Context, set string) (describe.Item, error) {
	_, d, err := scanDescription(q.q.QueryRowContext(ctx, `SELECT `+descriptionCols+` d WHERE d.set_id=? ORDER BY d.revision DESC LIMIT 1`, set))
	if errors.Is(err, sql.ErrNoRows) {
		return describe.Item{Description: describe.Description{}.Normal()}, nil
	}
	return d, err
}

// CurrentDescriptions is every item's newest description, by set ID (items without one are
// absent).
func (q *Q) CurrentDescriptions(ctx context.Context) (map[string]describe.Item, error) {
	out := map[string]describe.Item{}
	err := q.rows(ctx, `SELECT `+descriptionCols+` d WHERE revision=(SELECT max(revision) FROM item_descriptions x WHERE x.set_id=d.set_id)`, func(rs *sql.Rows) error {
		set, d, err := scanDescription(rs)
		out[set] = d
		return err
	})
	return out, err
}

// DescriptionAuthor is who wrote a revision: the owner (zero value) or the host whose
// proposal the owner accepted.
type DescriptionAuthor struct {
	Host, Enrollment, Proposal string
	Edited                     bool
}

// WriteDescription stores the next revision of an item's description (rev must be the
// current one plus one: a concurrent write fails on the key), keeps a secret's old note and
// link columns in step, and ends every other pending proposal for the item. It returns the
// IDs of the proposals it ended.
func (q *Q) WriteDescription(ctx context.Context, set string, rev int, d describe.Description, by DescriptionAuthor, now time.Time) ([]string, error) {
	cur, err := q.CurrentDescription(ctx, set)
	if err != nil {
		return nil, err
	}
	if rev != cur.Revision+1 {
		return nil, ErrConflict
	}
	facts, err := json.Marshal(d.Normal().Facts)
	if err != nil {
		return nil, err
	}
	who, err := json.Marshal(writtenBy{by.Host, by.Enrollment, by.Proposal, by.Edited})
	if err != nil {
		return nil, err
	}
	if _, err = q.q.ExecContext(ctx, `INSERT INTO item_descriptions(set_id,revision,text,url,facts,written_by,accepted_at) VALUES(?,?,?,?,?,?,?)`, set, rev, d.Text, d.URL, string(facts), string(who), ms(now)); err != nil {
		return nil, err
	}
	if _, err = q.q.ExecContext(ctx, `UPDATE secret_sets SET note=?,url=? WHERE set_id=?`, describe.Note(d.Text), d.URL, set); err != nil {
		return nil, err
	}
	var ended []string
	err = q.rows(ctx, `UPDATE describe_proposals SET status='expired',end_note=? WHERE set_id=? AND status='pending' AND id!=? RETURNING id`, func(rs *sql.Rows) error {
		var id string
		err := rs.Scan(&id)
		ended = append(ended, id)
		return err
	}, describe.EndChanged, set, by.Proposal)
	return ended, err
}

// StagedDescribe is a description proposal with what only the broker reads.
type StagedDescribe struct {
	P          describe.Proposal
	HostID     int64
	SetID      string
	OrgID      string
	Enrollment string
}

func (q *Q) NewDescribeProposal(ctx context.Context, x StagedDescribe) error {
	raw, err := json.Marshal(x.P.Sent)
	if err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO describe_proposals(id,host,host_name,set_id,org_id,path,title,kind,peer,reason,sent,base_revision,status,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?)`, x.P.ID, x.HostID, x.P.Host, x.SetID, x.OrgID, x.P.Path, x.P.Title, x.P.Kind, x.P.Address, x.P.Reason, string(raw), x.P.BaseRevision, x.P.Created, x.P.Expires))
}

const describeProposalCols = `p.id,p.host,p.host_name,p.set_id,p.org_id,p.path,p.title,p.kind,p.peer,p.reason,p.sent,p.base_revision,p.status,p.end_note,p.created,p.expires,p.result_revision,p.edited,coalesce(h.enrollment_id,'') FROM describe_proposals p LEFT JOIN hosts h ON h.id=p.host`

func scanDescribeProposal(row interface{ Scan(...any) error }) (StagedDescribe, error) {
	var x StagedDescribe
	var sent string
	err := row.Scan(&x.P.ID, &x.HostID, &x.P.Host, &x.SetID, &x.OrgID, &x.P.Path, &x.P.Title, &x.P.Kind, &x.P.Address, &x.P.Reason, &sent, &x.P.BaseRevision, &x.P.Status, &x.P.EndNote, &x.P.Created, &x.P.Expires, &x.P.Result, &x.P.Edited, &x.Enrollment)
	if err != nil {
		return x, err
	}
	if err = json.Unmarshal([]byte(sent), &x.P.Sent); err != nil {
		return x, err
	}
	x.P.Ref = refOf(x.P.ID)
	return x, nil
}

// refOf is the Ref the CLI prints and the card shows: the ID's last six characters, upper case.
func refOf(id string) string {
	if len(id) > 6 {
		id = id[len(id)-6:]
	}
	b := []byte(id)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// DescribeProposal loads one proposal in any state.
func (q *Q) DescribeProposal(ctx context.Context, id string) (StagedDescribe, error) {
	x, err := scanDescribeProposal(q.q.QueryRowContext(ctx, `SELECT `+describeProposalCols+` WHERE p.id=?`, id))
	return x, notFound(err)
}

// PendingDescribeProposals lists what waits for the owner, newest first.
func (q *Q) PendingDescribeProposals(ctx context.Context, now time.Time) ([]StagedDescribe, error) {
	out := []StagedDescribe{}
	err := q.rows(ctx, `SELECT `+describeProposalCols+` WHERE p.status='pending' AND p.expires>? ORDER BY p.id DESC`, func(rs *sql.Rows) error {
		x, err := scanDescribeProposal(rs)
		out = append(out, x)
		return err
	}, ms(now))
	return out, err
}

// EndDescribeProposal moves a pending proposal to its final state.
func (q *Q) EndDescribeProposal(ctx context.Context, id, status, note string, result int, edited bool) error {
	return one(q.q.ExecContext(ctx, `UPDATE describe_proposals SET status=?,end_note=?,result_revision=?,edited=? WHERE id=? AND status='pending'`, status, note, result, edited, id))
}

// ReplaceDescribeProposals ends a host's pending proposals for an item (a newer one replaces
// them) and returns their IDs.
func (q *Q) ReplaceDescribeProposals(ctx context.Context, host int64, set string) ([]string, error) {
	var ids []string
	err := q.rows(ctx, `UPDATE describe_proposals SET status='expired',end_note=? WHERE host=? AND set_id=? AND status='pending' RETURNING id`, func(rs *sql.Rows) error {
		var id string
		err := rs.Scan(&id)
		ids = append(ids, id)
		return err
	}, describe.EndReplaced, host, set)
	return ids, err
}

// DescribePending counts a host's proposals that wait for the owner.
func (q *Q) DescribePending(ctx context.Context, host int64, now time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM describe_proposals WHERE host=? AND status='pending' AND expires>?`, host, ms(now)).Scan(&n)
	return n, err
}

// DescribeProposedSince counts the proposals a host made since a time, whatever became of
// them.
func (q *Q) DescribeProposedSince(ctx context.Context, host int64, since time.Time) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM describe_proposals WHERE host=? AND created>?`, host, ms(since)).Scan(&n)
	return n, err
}

// SweepDescribe ends pending proposals nobody can decide any more (audited, with why), and
// forgets ended ones a day after they would have expired (the hourly count needs the last
// hour's).
func (q *Q) SweepDescribe(ctx context.Context, now time.Time) error {
	type gone struct{ id, detail string }
	var ended []gone
	collect := func(rs *sql.Rows) error {
		var g gone
		err := rs.Scan(&g.id, &g.detail)
		ended = append(ended, g)
		return err
	}
	nowMS := ms(now)
	for _, c := range []struct {
		note, where string
		args        []any
	}{
		{describe.EndTimeout, `expires<=?`, []any{nowMS}},
		{describe.EndRemoved, `NOT EXISTS(SELECT 1 FROM credential_sets s JOIN services v ON v.id=s.service_id JOIN organisations o ON o.id=v.org_id WHERE s.id=describe_proposals.set_id AND` + describeLive + `)`, nil},
		{describe.EndAdmission, `NOT EXISTS(SELECT 1 FROM org_hosts a JOIN hosts h ON h.id=a.host_id WHERE a.host_id=describe_proposals.host AND a.org_id=describe_proposals.org_id AND a.active=1 AND h.revoked_at IS NULL AND h.not_after>?)`, []any{nowMS}},
		{describe.EndChanged, `base_revision!=coalesce((SELECT max(revision) FROM item_descriptions d WHERE d.set_id=describe_proposals.set_id),0)`, nil},
	} {
		if err := q.rows(ctx, `UPDATE describe_proposals SET status='expired',end_note=? WHERE status='pending' AND `+c.where+` RETURNING id,path||' host='||host_name||' note='||end_note`, collect, append([]any{c.note}, c.args...)...); err != nil {
			return err
		}
	}
	for _, g := range ended {
		if err := q.Audit(ctx, now, "system", "describe_proposal_expire", "describe:"+g.id, g.detail); err != nil {
			return err
		}
	}
	_, err := q.q.ExecContext(ctx, `DELETE FROM describe_proposals WHERE status!='pending' AND expires<=?`, ms(now.Add(-24*time.Hour)))
	return err
}

// HostInOrg reports whether a host is still actively admitted to an organisation.
func (q *Q) HostInOrg(ctx context.Context, host int64, org string, now time.Time) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM org_hosts a JOIN hosts h ON h.id=a.host_id JOIN organisations o ON o.id=a.org_id WHERE a.host_id=? AND a.org_id=? AND a.active=1 AND NOT o.archived AND h.revoked_at IS NULL AND h.not_after>?`, host, org, ms(now)).Scan(&n)
	return n > 0, err
}

// HostEnrollment is the enrolment a host row was issued for.
func (q *Q) HostEnrollment(ctx context.Context, host int64) (string, error) {
	var e string
	err := q.q.QueryRowContext(ctx, `SELECT enrollment_id FROM hosts WHERE id=?`, host).Scan(&e)
	return e, notFound(err)
}

// SyncSecretNote writes a secret's old note and link columns.
func (q *Q) SyncSecretNote(ctx context.Context, set, note, link string) error {
	_, err := q.q.ExecContext(ctx, `UPDATE secret_sets SET note=?,url=? WHERE set_id=?`, note, link, set)
	return err
}

// ForgetDescriptions forgets what was written about a removed Cloudflare item (decision
// 261205-093808-01: removal ends the item; nothing purges it later as the bin does): its
// descriptions are deleted and its pending proposals end ("the item was removed"). It returns
// the ended proposals' audit lines (id, detail).
func (q *Q) ForgetDescriptions(ctx context.Context, set string) ([][2]string, error) {
	var ended [][2]string
	err := q.rows(ctx, `UPDATE describe_proposals SET status='expired',end_note=? WHERE status='pending' AND set_id=? RETURNING id,path||' host='||host_name||' note='||end_note`, func(rs *sql.Rows) error {
		var g [2]string
		err := rs.Scan(&g[0], &g[1])
		ended = append(ended, g)
		return err
	}, describe.EndRemoved, set)
	if err != nil {
		return nil, err
	}
	_, err = q.q.ExecContext(ctx, `DELETE FROM item_descriptions WHERE set_id=?`, set)
	return ended, err
}

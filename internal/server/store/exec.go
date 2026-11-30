package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Exec requests and command templates (docs/EXEC.md) live in tables of their own, created on
// a scoped store: a previous binary never reads them, and the generic requests, grants and
// standing tables carry the kind "exec" rows (scope_params holds the command's digest).
const execDDL = `CREATE TABLE IF NOT EXISTS exec_requests(
	request_id        TEXT PRIMARY KEY REFERENCES requests(id),
	argv              TEXT NOT NULL,
	cwd               TEXT NOT NULL,
	env               TEXT NOT NULL,
	stdin             BLOB NOT NULL,
	flags             TEXT NOT NULL,
	helper            TEXT NOT NULL,
	template_id       TEXT NOT NULL,
	template_revision INTEGER NOT NULL,
	template_note     TEXT NOT NULL,
	decided_by        TEXT NOT NULL DEFAULT '',
	force_command     TEXT NOT NULL DEFAULT '',
	delivered_at      INTEGER
) STRICT;
CREATE TABLE IF NOT EXISTS exec_templates(
	org_id      TEXT NOT NULL REFERENCES organisations(id),
	revision    INTEGER NOT NULL CHECK(revision>0),
	templates   TEXT NOT NULL,
	plan_sha256 TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	PRIMARY KEY(org_id,revision)
) STRICT`

func noTable(err error) bool { return err != nil && strings.Contains(err.Error(), "no such table") }

// personalRequestsView binds exec requests to their target's ssh-ca set like SSH requests. A
// store cut over by an earlier binary has the view without "exec"; upgradeRequestsView
// replaces it (an earlier binary reads the new view as before: it never writes exec rows).
const personalRequestsView = `CREATE VIEW personal_requests AS
 SELECT r.id AS request_id,p.* FROM requests r JOIN request_bindings b ON b.request_id=r.id
 JOIN personal_resources p ON p.host_id=r.host_id AND p.set_id=b.set_id AND p.set_revision=b.set_revision
 AND p.policy_revision=b.policy_revision AND p.service_revision=b.service_revision AND p.generation=b.generation
 WHERE (p.kind='ssh-ca' AND r.kind IN ('ssh','exec') AND p.alias=r.target_host)
 OR (r.kind='cloudflare' AND ((p.kind='cloudflare-proxy' AND r.mode='proxy') OR (p.kind='cloudflare-mint' AND r.mode='token')))`

func upgradeRequestsView(ctx context.Context, db *sql.DB) error {
	var text string
	err := db.QueryRowContext(ctx, `SELECT sql FROM sqlite_schema WHERE type='view' AND name='personal_requests'`).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) || err == nil && strings.Contains(text, "'exec'") {
		return nil
	}
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP VIEW personal_requests`); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(ctx, personalRequestsView); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// EnsureExecTables creates the exec tables (idempotent).
func (q *Q) EnsureExecTables(ctx context.Context) error {
	_, err := q.q.ExecContext(ctx, execDDL)
	return err
}

// ExecRecord is the exec part of a request of kind "exec".
type ExecRecord struct {
	RequestID        string
	Argv             []string
	Cwd              string
	Env              []string
	Stdin            []byte
	Flags            []string
	Helper           string
	TemplateID       string
	TemplateRevision int
	TemplateNote     string
	DecidedBy        string
	ForceCommand     string
	DeliveredAt      *time.Time
}

// InsertExecRecord stores the exec part of a request (in the request's transaction).
func (q *Q) InsertExecRecord(ctx context.Context, e *ExecRecord) error {
	if err := q.EnsureExecTables(ctx); err != nil {
		return err
	}
	argv, _ := json.Marshal(e.Argv)
	env, _ := json.Marshal(append([]string{}, e.Env...))
	stdin := e.Stdin
	if stdin == nil {
		stdin = []byte{}
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO exec_requests(request_id,argv,cwd,env,stdin,flags,helper,template_id,template_revision,template_note,decided_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		e.RequestID, string(argv), e.Cwd, string(env), stdin, strings.Join(e.Flags, ","), e.Helper, e.TemplateID, e.TemplateRevision, e.TemplateNote, e.DecidedBy)
	return err
}

// ExecRecordOf loads the exec part of a request.
func (q *Q) ExecRecordOf(ctx context.Context, requestID string) (*ExecRecord, error) {
	var e ExecRecord
	var argv, env, flags string
	var delivered sql.NullInt64
	err := q.q.QueryRowContext(ctx, `SELECT request_id,argv,cwd,env,stdin,flags,helper,template_id,template_revision,template_note,decided_by,force_command,delivered_at FROM exec_requests WHERE request_id=?`, requestID).
		Scan(&e.RequestID, &argv, &e.Cwd, &env, &e.Stdin, &flags, &e.Helper, &e.TemplateID, &e.TemplateRevision, &e.TemplateNote, &e.DecidedBy, &e.ForceCommand, &delivered)
	if noTable(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, notFound(err)
	}
	if json.Unmarshal([]byte(argv), &e.Argv) != nil || json.Unmarshal([]byte(env), &e.Env) != nil {
		return nil, errors.New("store: corrupt exec record")
	}
	e.Flags = []string{}
	if flags != "" {
		e.Flags = strings.Split(flags, ",")
	}
	e.DeliveredAt = fromNullMS(delivered)
	return &e, nil
}

// SetExecIssued records how the request was decided and the forced command of its certificate.
func (q *Q) SetExecIssued(ctx context.Context, requestID, decidedBy, forceCommand string) error {
	return one(q.q.ExecContext(ctx, `UPDATE exec_requests SET decided_by=?,force_command=? WHERE request_id=? AND force_command=''`, decidedBy, forceCommand, requestID))
}

// MarkExecDelivered hands the certificate out once.
func (q *Q) MarkExecDelivered(ctx context.Context, requestID string, now time.Time) error {
	return one(q.q.ExecContext(ctx, `UPDATE exec_requests SET delivered_at=? WHERE request_id=? AND delivered_at IS NULL`, ms(now), requestID))
}

// CountExecTemplateUses counts this host's exec requests decided by one template since a time.
func (q *Q) CountExecTemplateUses(ctx context.Context, hostID int64, templateID string, since time.Time) (int, error) {
	var n int
	query := `SELECT count(*) FROM exec_requests e JOIN requests r ON r.id=e.request_id WHERE r.host_id=? AND r.created_at>=? AND e.decided_by LIKE 'template:%'`
	args := []any{hostID, ms(since)}
	if templateID != "" {
		query += ` AND e.template_id=?`
		args = append(args, templateID)
	}
	err := q.q.QueryRowContext(ctx, query, args...).Scan(&n)
	if noTable(err) {
		return 0, nil
	}
	return n, err
}

// CountExecTemplateUsesAll counts uses per template id since a time (all hosts).
func (q *Q) CountExecTemplateUsesAll(ctx context.Context, since time.Time) (map[string]int, error) {
	out := map[string]int{}
	err := q.rows(ctx, `SELECT e.template_id,count(*) FROM exec_requests e JOIN requests r ON r.id=e.request_id WHERE r.created_at>=? AND e.decided_by LIKE 'template:%' GROUP BY e.template_id`, func(rs *sql.Rows) error {
		var id string
		var n int
		err := rs.Scan(&id, &n)
		out[id] = n
		return err
	}, ms(since))
	if noTable(err) {
		return out, nil
	}
	return out, err
}

// ExecTemplates returns an organisation's current template list and its revision (0 and an
// empty list when it never had one).
func (q *Q) ExecTemplates(ctx context.Context, org string) ([]api.ExecTemplate, int, error) {
	var text string
	var rev int
	err := q.q.QueryRowContext(ctx, `SELECT templates,revision FROM exec_templates WHERE org_id=? ORDER BY revision DESC LIMIT 1`, org).Scan(&text, &rev)
	if noTable(err) || errors.Is(err, sql.ErrNoRows) {
		return []api.ExecTemplate{}, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var l []api.ExecTemplate
	if err := json.Unmarshal([]byte(text), &l); err != nil || l == nil {
		return nil, 0, errors.New("store: corrupt exec templates")
	}
	return l, rev, nil
}

// PutExecTemplates appends a new revision of an organisation's template list.
func (q *Q) PutExecTemplates(ctx context.Context, org string, rev int, l []api.ExecTemplate, planSHA string, now time.Time) error {
	if err := q.EnsureExecTables(ctx); err != nil {
		return err
	}
	text, err := json.Marshal(l)
	if err != nil {
		return err
	}
	_, err = q.q.ExecContext(ctx, `INSERT INTO exec_templates VALUES(?,?,?,?,?)`, org, rev, string(text), planSHA, ms(now))
	return err
}

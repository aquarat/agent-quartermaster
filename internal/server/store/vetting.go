package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// LLM vetting, shadow mode (docs/LLM-VETTING.md). The broker keeps only the owner's settings
// and a small ledger of the objects it handed to the vetting service, for labels and for the
// bounded history in later inputs. The votes themselves live in the vetting service's own
// database. Created idempotently at start, like the bastion tables.

// InitVetting creates the vetting tables.
func (s *Store) InitVetting(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS vet_settings(scope TEXT PRIMARY KEY,label TEXT NOT NULL,mode TEXT NOT NULL CHECK(mode IN ('off','shadow')),vetters TEXT NOT NULL,withheld TEXT NOT NULL,retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 3650),revision INTEGER NOT NULL,updated_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS vet_caps(provider TEXT PRIMARY KEY,month_usd INTEGER NOT NULL CHECK(month_usd>=0),updated_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS vet_state(key TEXT PRIMARY KEY,value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS vet_objects(kind TEXT NOT NULL,object_id TEXT NOT NULL,host_id INTEGER NOT NULL,scope TEXT NOT NULL,object TEXT NOT NULL,ttl INTEGER NOT NULL,created_at INTEGER NOT NULL,final INTEGER NOT NULL DEFAULT 0,outcome TEXT NOT NULL DEFAULT '',decided_by TEXT NOT NULL DEFAULT '',watch_until INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(kind,object_id)) STRICT;
CREATE INDEX IF NOT EXISTS vet_objects_host ON vet_objects(host_id,created_at);
CREATE INDEX IF NOT EXISTS vet_objects_open ON vet_objects(final,created_at);
CREATE INDEX IF NOT EXISTS audit_object_action ON audit(object,action);`)
	return err
}

// VetOwnerRevoked reports whether the owner revoked the object (an audit row by the owner whose
// action ends in "revoke"), through the audit_object_action index.
func (q *Q) VetOwnerRevoked(ctx context.Context, object string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM audit INDEXED BY audit_object_action WHERE object=? AND action LIKE '%revoke' AND actor='owner'`, object).Scan(&n)
	return n > 0, err
}

// VetAuditDetail returns the detail of the newest audit row with this object and action
// ("" when there is none). It uses the audit_object_action index; it never scans the log.
func (q *Q) VetAuditDetail(ctx context.Context, object, action, actor string) (string, bool, error) {
	var d string
	err := q.q.QueryRowContext(ctx, `SELECT detail FROM audit INDEXED BY audit_object_action WHERE object=? AND action=? AND (?='' OR actor=?) ORDER BY id DESC LIMIT 1`, object, action, actor, actor).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return d, err == nil, err
}

// VetSetting is one stored scope setting (vetters and withheld are JSON arrays).
type VetSetting struct {
	Scope, Label, Mode string
	Vetters, Withheld  []string
	RetentionDays      int
	Revision           int
}

// VetSettings returns every stored scope setting.
func (q *Q) VetSettings(ctx context.Context) (map[string]VetSetting, error) {
	out := map[string]VetSetting{}
	err := q.rows(ctx, `SELECT scope,label,mode,vetters,withheld,retention_days,revision FROM vet_settings`, func(rs *sql.Rows) error {
		var v VetSetting
		var vs, ws string
		if err := rs.Scan(&v.Scope, &v.Label, &v.Mode, &vs, &ws, &v.RetentionDays, &v.Revision); err != nil {
			return err
		}
		if json.Unmarshal([]byte(vs), &v.Vetters) != nil || json.Unmarshal([]byte(ws), &v.Withheld) != nil {
			return errors.New("store: invalid vetting setting")
		}
		out[v.Scope] = v
		return nil
	})
	return out, err
}

// PutVetSetting stores a scope's setting if its revision is still expected (0: no row yet).
func (q *Q) PutVetSetting(ctx context.Context, v VetSetting, expected int, now time.Time) error {
	vs, _ := json.Marshal(v.Vetters)
	ws, _ := json.Marshal(v.Withheld)
	if expected == 0 {
		return one(q.q.ExecContext(ctx, `INSERT INTO vet_settings(scope,label,mode,vetters,withheld,retention_days,revision,updated_at) VALUES(?,?,?,?,?,?,1,?) ON CONFLICT(scope) DO NOTHING`,
			v.Scope, v.Label, v.Mode, string(vs), string(ws), v.RetentionDays, ms(now)))
	}
	return one(q.q.ExecContext(ctx, `UPDATE vet_settings SET label=?,mode=?,vetters=?,withheld=?,retention_days=?,revision=revision+1,updated_at=? WHERE scope=? AND revision=?`,
		v.Label, v.Mode, string(vs), string(ws), v.RetentionDays, ms(now), v.Scope, expected))
}

// VetCaps returns the spending caps the owner set (provider → USD per month; absent = none).
func (q *Q) VetCaps(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	err := q.rows(ctx, `SELECT provider,month_usd FROM vet_caps`, func(rs *sql.Rows) error {
		var p string
		var n int
		if err := rs.Scan(&p, &n); err != nil {
			return err
		}
		out[p] = n
		return nil
	})
	return out, err
}

// SetVetCap stores a provider's cap (0 = none).
func (q *Q) SetVetCap(ctx context.Context, provider string, usd int, now time.Time) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO vet_caps(provider,month_usd,updated_at) VALUES(?,?,?) ON CONFLICT(provider) DO UPDATE SET month_usd=excluded.month_usd,updated_at=excluded.updated_at`, provider, usd, ms(now))
	return err
}

// VetState reads a vetting state value ("" when unset).
func (q *Q) VetState(ctx context.Context, key string) (string, error) {
	var v string
	err := q.q.QueryRowContext(ctx, `SELECT value FROM vet_state WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetVetState writes a vetting state value.
func (q *Q) SetVetState(ctx context.Context, key, value string) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO vet_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// VetObject is one object handed to the vetting service.
type VetObject struct {
	Kind, ObjectID string
	HostID         int64
	Scope, Object  string
	TTL            int
	CreatedAt      time.Time
	Final          bool
	Outcome        string
	DecidedBy      string
	WatchUntil     time.Time
}

// AddVetObject records an object (a second record of the same object is ignored).
func (q *Q) AddVetObject(ctx context.Context, o VetObject) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO vet_objects(kind,object_id,host_id,scope,object,ttl,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(kind,object_id) DO NOTHING`,
		o.Kind, o.ObjectID, o.HostID, o.Scope, o.Object, o.TTL, ms(o.CreatedAt))
	return err
}

// UpdateVetObject stores an object's outcome; final ends the watch.
func (q *Q) UpdateVetObject(ctx context.Context, kind, id, outcome, decidedBy string, final bool, watchUntil time.Time) error {
	_, err := q.q.ExecContext(ctx, `UPDATE vet_objects SET outcome=?,decided_by=?,final=?,watch_until=? WHERE kind=? AND object_id=?`, outcome, decidedBy, final, ms(watchUntil), kind, id)
	return err
}

const vetObjectCols = `kind,object_id,host_id,scope,object,ttl,created_at,final,outcome,decided_by,watch_until`

func scanVetObject(rs *sql.Rows) (VetObject, error) {
	var o VetObject
	var created, watch int64
	err := rs.Scan(&o.Kind, &o.ObjectID, &o.HostID, &o.Scope, &o.Object, &o.TTL, &created, &o.Final, &o.Outcome, &o.DecidedBy, &watch)
	o.CreatedAt, o.WatchUntil = fromMS(created), fromMS(watch)
	return o, err
}

// OpenVetObjects lists objects whose outcome is not final yet, oldest first.
func (q *Q) OpenVetObjects(ctx context.Context, limit int) ([]VetObject, error) {
	var out []VetObject
	err := q.rows(ctx, `SELECT `+vetObjectCols+` FROM vet_objects WHERE final=0 ORDER BY created_at LIMIT ?`, func(rs *sql.Rows) error {
		o, err := scanVetObject(rs)
		out = append(out, o)
		return err
	}, limit)
	return out, err
}

// HostVetObjects lists a host's objects created in [since, until], newest first, without the
// object (selfKind, selfID) itself.
func (q *Q) HostVetObjects(ctx context.Context, host int64, since, until time.Time, selfKind, selfID string) ([]VetObject, error) {
	var out []VetObject
	err := q.rows(ctx, `SELECT `+vetObjectCols+` FROM vet_objects WHERE host_id=? AND created_at>=? AND created_at<=? AND NOT (kind=? AND object_id=?) ORDER BY created_at DESC, rowid DESC`, func(rs *sql.Rows) error {
		o, err := scanVetObject(rs)
		out = append(out, o)
		return err
	}, host, ms(since), ms(until), selfKind, selfID)
	return out, err
}

// HostVetSeen reports whether the host has another object of kind (and, when object is not "",
// of that object) created at or before t.
func (q *Q) HostVetSeen(ctx context.Context, host int64, kind, object string, t time.Time, selfID string) (bool, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM vet_objects WHERE host_id=? AND kind=? AND (?='' OR object=?) AND created_at<=? AND object_id<>?`, host, kind, object, object, ms(t), selfID).Scan(&n)
	return n > 0, err
}

// PruneVetObjects deletes ledger rows created before t.
func (q *Q) PruneVetObjects(ctx context.Context, t time.Time) error {
	_, err := q.q.ExecContext(ctx, `DELETE FROM vet_objects WHERE created_at<?`, ms(t))
	return err
}

// HasTable reports whether a table exists (vetting reads tables that exist only in some modes).
func (q *Q) HasTable(ctx context.Context, name string) bool {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return err == nil && n > 0
}

// VetRows runs a read-only query for the vetting input builder and labeler, which read across
// many tables. It is not for anything that decides.
func (q *Q) VetRows(ctx context.Context, query string, visit func(*sql.Rows) error, args ...any) error {
	return q.rows(ctx, query, visit, args...)
}

// VetRow runs a read-only single-row query for the vetting input builder.
func (q *Q) VetRow(ctx context.Context, query string, args ...any) *sql.Row {
	return q.q.QueryRowContext(ctx, query, args...)
}

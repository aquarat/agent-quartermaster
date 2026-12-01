package vet

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

// tsFormat is how every time is stored: fixed width UTC, so text order is time order.
const tsFormat = "2006-01-02T15:04:05.000Z"

func ts(t time.Time) string { return t.UTC().Format(tsFormat) }

const schemaSQL = `
CREATE TABLE IF NOT EXISTS runs(
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL CHECK(kind IN ('shadow','replay','synthetic')),
	started_at TEXT NOT NULL,
	started_by TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	config_json TEXT NOT NULL,
	state TEXT NOT NULL CHECK(state IN ('running','done','stopped'))
) STRICT;
CREATE TABLE IF NOT EXISTS inputs(
	id TEXT PRIMARY KEY,
	schema TEXT NOT NULL,
	builder TEXT NOT NULL,
	kind TEXT NOT NULL,
	event TEXT NOT NULL,
	object_id TEXT NOT NULL,
	scope TEXT NOT NULL,
	scope_label TEXT NOT NULL,
	created_at TEXT NOT NULL,
	received_at TEXT NOT NULL,
	input_json TEXT NOT NULL,
	input_sha256 TEXT NOT NULL,
	synthetic_label TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS inputs_created ON inputs(created_at);
CREATE INDEX IF NOT EXISTS inputs_object ON inputs(kind, object_id);
CREATE INDEX IF NOT EXISTS inputs_scope ON inputs(scope, created_at);
CREATE TABLE IF NOT EXISTS calls(
	id TEXT PRIMARY KEY,
	input_id TEXT NOT NULL,
	run_id TEXT NOT NULL,
	vetter TEXT NOT NULL,
	prompt TEXT NOT NULL,
	prompt_sha256 TEXT NOT NULL,
	queued_at TEXT NOT NULL,
	started_at TEXT NOT NULL,
	latency_ms INTEGER NOT NULL DEFAULT 0,
	model_requested TEXT NOT NULL,
	model_returned TEXT NOT NULL DEFAULT '',
	model_digest TEXT NOT NULL DEFAULT '',
	params_json TEXT NOT NULL,
	request_json TEXT NOT NULL DEFAULT '',
	response_json TEXT NOT NULL DEFAULT '',
	http_status INTEGER NOT NULL DEFAULT 0,
	provider_request_id TEXT NOT NULL DEFAULT '',
	input_tokens INTEGER NOT NULL DEFAULT 0,
	output_tokens INTEGER NOT NULL DEFAULT 0,
	cache_read_tokens INTEGER NOT NULL DEFAULT 0,
	cache_write_tokens INTEGER NOT NULL DEFAULT 0,
	cost_microusd INTEGER NOT NULL DEFAULT 0,
	cost_unknown INTEGER NOT NULL DEFAULT 0 CHECK(cost_unknown IN (0,1)),
	price_version TEXT NOT NULL DEFAULT '',
	stop_reason TEXT NOT NULL DEFAULT '',
	outcome TEXT NOT NULL CHECK(outcome IN ('ok','refusal','schema','truncated','model-mismatch','timeout','http','skipped')),
	skip_reason TEXT NOT NULL DEFAULT '',
	risk TEXT NOT NULL DEFAULT '',
	concerns_json TEXT NOT NULL DEFAULT '',
	story TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	tls_peer_sha256 TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX IF NOT EXISTS calls_input ON calls(input_id);
CREATE INDEX IF NOT EXISTS calls_run ON calls(run_id);
CREATE TABLE IF NOT EXISTS labels(
	object_kind TEXT NOT NULL,
	object_id TEXT NOT NULL,
	outcome TEXT NOT NULL,
	decided_by TEXT NOT NULL,
	ttl_granted_seconds INTEGER NOT NULL,
	decided_at TEXT NOT NULL,
	source TEXT NOT NULL,
	PRIMARY KEY(object_kind, object_id, outcome)
) STRICT;
-- Spend per provider and UTC day. Not request data: a purge leaves it, so deleting shadow data
-- never resets a spending cap.
CREATE TABLE IF NOT EXISTS spend(
	vetter TEXT NOT NULL,
	day TEXT NOT NULL,
	cost_microusd INTEGER NOT NULL,
	PRIMARY KEY(vetter, day)
) STRICT;
`

// openDB opens (creating) the vetting log: WAL, secure_delete, file mode 0600.
func openDB(path string) (*sql.DB, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	v := url.Values{}
	v.Add("_pragma", "journal_mode(WAL)")
	v.Add("_pragma", "busy_timeout(10000)")
	v.Add("_pragma", "synchronous(NORMAL)")
	v.Add("_pragma", "secure_delete(1)")
	v.Add("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+v.Encode())
	if err != nil {
		return nil, err
	}
	// One connection: serialises writers, no SQLITE_BUSY between our own goroutines.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("vet db schema: %w", err)
	}
	if err := migrateDB(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("vet db schema: %w", err)
	}
	var sd int
	if err := db.QueryRow("PRAGMA secure_delete").Scan(&sd); err != nil || sd != 1 {
		db.Close()
		return nil, errors.New("vet db: secure_delete is not on")
	}
	for _, p := range []string{path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
	return db, nil
}

// migrateDB adds what a database made by an earlier version lacks. calls.cost_unknown (newer
// than 0.13.0): earlier versions never made a cloud call without a price, so every earlier row's
// cost is known and the default 0 is right for them.
func migrateDB(db *sql.DB) error {
	has := func() (bool, error) {
		var n int
		err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('calls') WHERE name = 'cost_unknown'`).Scan(&n)
		return n > 0, err
	}
	if err := addCostUnknown(db, has, has); err != nil {
		return err
	}
	// Health counts this month's calls of unknown cost on every call: a small partial index.
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS calls_cost_unknown ON calls(vetter, started_at) WHERE cost_unknown = 1`)
	return err
}

// addCostUnknown adds calls.cost_unknown when before says it is missing. Another process (the
// service and an operator command opening an older log at once) may add it between the check
// and the ALTER: a failed ALTER is an error only when after says the column is still missing.
func addCostUnknown(db *sql.DB, before, after func() (bool, error)) error {
	ok, err := before()
	if err != nil || ok {
		return err
	}
	if _, err := db.Exec(`ALTER TABLE calls ADD COLUMN cost_unknown INTEGER NOT NULL DEFAULT 0 CHECK(cost_unknown IN (0,1))`); err != nil {
		if ok, herr := after(); herr != nil || !ok {
			return err
		}
	}
	return nil
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newRunID(now time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return now.UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// callRow is one row of `calls`.
type callRow struct {
	ID, InputID, RunID, Vetter, Prompt, PromptSHA256 string
	QueuedAt, StartedAt                              string
	LatencyMS                                        int
	ModelRequested, ModelReturned, ModelDigest       string
	ParamsJSON, RequestJSON, ResponseJSON            string
	HTTPStatus                                       int
	ProviderRequestID                                string
	InputTokens, OutputTokens                        int
	CacheReadTokens, CacheWriteTokens                int
	CostMicroUSD                                     int64
	CostUnknown                                      bool // no price: CostMicroUSD is not the cost and is never summed
	PriceVersion, StopReason, Outcome, SkipReason    string
	Risk, ConcernsJSON, Story, Note, TLSPeerSHA256   string
}

func insertCall(ctx context.Context, db *sql.DB, c *callRow) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO calls(id, input_id, run_id, vetter, prompt, prompt_sha256, queued_at, started_at,
		latency_ms, model_requested, model_returned, model_digest, params_json, request_json, response_json, http_status,
		provider_request_id, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_microusd, cost_unknown, price_version,
		stop_reason, outcome, skip_reason, risk, concerns_json, story, note, tls_peer_sha256)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.InputID, c.RunID, c.Vetter, c.Prompt, c.PromptSHA256, c.QueuedAt, c.StartedAt,
		c.LatencyMS, c.ModelRequested, c.ModelReturned, c.ModelDigest, c.ParamsJSON, c.RequestJSON, c.ResponseJSON, c.HTTPStatus,
		c.ProviderRequestID, c.InputTokens, c.OutputTokens, c.CacheReadTokens, c.CacheWriteTokens, c.CostMicroUSD, c.CostUnknown, c.PriceVersion,
		c.StopReason, c.Outcome, c.SkipReason, c.Risk, c.ConcernsJSON, c.Story, c.Note, c.TLSPeerSHA256)
	if err != nil {
		return err
	}
	if c.CostMicroUSD > 0 && !c.CostUnknown {
		_, err = tx.ExecContext(ctx, `INSERT INTO spend(vetter, day, cost_microusd) VALUES(?,?,?)
			ON CONFLICT(vetter, day) DO UPDATE SET cost_microusd = cost_microusd + excluded.cost_microusd`,
			c.Vetter, c.StartedAt[:10], c.CostMicroUSD)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// spendMicro returns a provider's spend this calendar month and today (UTC), in micro-USD.
func spendMicro(ctx context.Context, db *sql.DB, vetter string, now time.Time) (month, day int64, err error) {
	now = now.UTC()
	err = db.QueryRowContext(ctx, `SELECT COALESCE(SUM(cost_microusd),0), COALESCE(SUM(CASE WHEN day = ? THEN cost_microusd END),0)
		FROM spend WHERE vetter = ? AND day >= ?`, now.Format("2006-01-02"), vetter, now.Format("2006-01")+"-01").Scan(&month, &day)
	return
}

// unknownCostCalls counts a provider's calls this calendar month (UTC) whose cost is unknown.
// A purge removes them from this count (unlike spend, which no unknown cost ever reaches).
func unknownCostCalls(ctx context.Context, db *sql.DB, vetter string, now time.Time) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM calls WHERE vetter = ? AND cost_unknown = 1 AND started_at >= ?`,
		vetter, now.UTC().Format("2006-01")+"-01").Scan(&n)
	return n, err
}

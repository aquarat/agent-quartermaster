package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/signer"
)

// "Don't ask again" for keys that stay in aqmas (issue #23, docs/SSH-KEYS.md and
// docs/SIGNING.md "Don't ask again"): SSH logins with an SSH key, and single-use signing
// requests with a signing key (the "oracle" rule the owner asked for on 2026-12-17). A rule is
// made by the owner's tap on a request, under the key's own limit (key_standing, 0 = off, the
// default); while it lives and the key's bucket is open, the same host from the same address
// asking for the same key at the same binding gets a grant no larger than the rule allows,
// without a tap. The rule's ID is the ID of the request whose approval made it. A change of
// the key, its revision, the host's admission or the organisation's policy ends it (the
// triggers below), like every other rule.

const sshStandingDDL = `CREATE TABLE IF NOT EXISTS sign_standing(id TEXT PRIMARY KEY,host INTEGER NOT NULL REFERENCES hosts(id),set_id TEXT NOT NULL REFERENCES credential_sets(id),binding TEXT NOT NULL,peer TEXT NOT NULL,max_ttl INTEGER NOT NULL CHECK(max_ttl>0),max_signatures INTEGER NOT NULL CHECK(max_signatures>0),created INTEGER NOT NULL,expires INTEGER NOT NULL,revoked_at INTEGER,uses INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE INDEX IF NOT EXISTS sign_standing_by_set ON sign_standing(set_id,host);
CREATE TRIGGER IF NOT EXISTS sign_standing_end_admission AFTER UPDATE ON org_hosts BEGIN UPDATE sign_standing SET revoked_at=CAST(unixepoch('subsec')*1000 AS INTEGER) WHERE revoked_at IS NULL AND host=NEW.host_id AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.org_id);END;
CREATE TRIGGER IF NOT EXISTS sign_standing_end_policy AFTER UPDATE ON organisations BEGIN UPDATE sign_standing SET revoked_at=CAST(unixepoch('subsec')*1000 AS INTEGER) WHERE revoked_at IS NULL AND set_id IN(SELECT s.id FROM credential_sets s JOIN services v ON v.id=s.service_id WHERE v.org_id=NEW.id);END;
CREATE TRIGGER IF NOT EXISTS sign_standing_end_set AFTER UPDATE ON credential_sets BEGIN UPDATE sign_standing SET revoked_at=CAST(unixepoch('subsec')*1000 AS INTEGER) WHERE revoked_at IS NULL AND set_id=NEW.id;END;`

// keyStandingDDL is the per-key limit of SSH keys and signing keys, in seconds (no row or 0:
// off). Its upper bound is the broker's configured ceiling ([ttl] rule_max_hours), checked
// where the owner sets it.
const keyStandingDDL = `CREATE TABLE IF NOT EXISTS key_standing(set_id TEXT PRIMARY KEY REFERENCES credential_sets(id),cap_seconds INTEGER NOT NULL CHECK(cap_seconds>=0)) STRICT`

// initSSHStanding creates the rule table, the per-key limits and the columns they need
// (idempotent; 0.24.0): the rule that approved a grant without a tap, and a signing rule's
// hourly cap on signatures. A previous binary ignores them all; see docs/UPDATES.md for what a
// rollback means.
func (s *Store) initSSHStanding(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, sshStandingDDL); err != nil {
		return err
	}
	has := func(table, col string) (bool, error) {
		var n int
		err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name=?`, table, col).Scan(&n)
		return n > 0, err
	}
	for _, c := range []struct{ table, col, ddl string }{
		{"sign_requests", "rule", `ALTER TABLE sign_requests ADD COLUMN rule TEXT`},
		{"sign_standing", "per_hour", `ALTER TABLE sign_standing ADD COLUMN per_hour INTEGER NOT NULL DEFAULT 0 CHECK(per_hour>=0)`},
	} {
		ok, err := has(c.table, c.col)
		if err != nil {
			return err
		}
		if !ok {
			if _, err := s.db.ExecContext(ctx, c.ddl); err != nil {
				return err
			}
		}
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='key_standing'`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, keyStandingDDL); err != nil {
		return err
	}
	// A pre-release 0.24.0 build kept an SSH key's limit in ssh_keys.standing_cap (24 hours at
	// most): carry it over once, when this table is made.
	if old, err := has("ssh_keys", "standing_cap"); err != nil || !old {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO key_standing(set_id,cap_seconds) SELECT set_id,standing_cap FROM ssh_keys WHERE standing_cap>0`)
	return err
}

// Kinds of key rules.
const (
	KeyRuleSSHLogin = "ssh-login" // logins through `aqmas ssh-agent` with an SSH key
	KeyRuleSign     = "sign"      // single-use signing requests with a signing key
)

// SSHStanding is one "don't ask again" rule for a key: SSH logins (KeyRuleSSHLogin) or
// single-use signing requests (KeyRuleSign).
type SSHStanding struct {
	ID            string         `json:"id"` // the request whose approval made it
	HostID        int64          `json:"-"`
	Binding       signer.Binding `json:"-"`
	Kind          string         `json:"kind"`
	Set           string         `json:"set"`
	Path          string         `json:"path"`
	Host          string         `json:"host"`
	Enrollment    string         `json:"enrollment"`
	Peer          string         `json:"address"`
	MaxTTL        int            `json:"max_ttl_seconds"`
	MaxSignatures int            `json:"max_signatures"`
	// PerHour is a signing rule's cap on the signatures it approves in an hour (0 for an SSH
	// login rule, which approves at most a fixed number of grants an hour).
	PerHour int   `json:"signatures_per_hour,omitempty"`
	Created int64 `json:"created_at"`
	Expires int64 `json:"expires_at"`
	Uses    int   `json:"uses"`
}

const sshStandingCols = `id,host,binding,peer,max_ttl,max_signatures,per_hour,created,expires,uses FROM sign_standing`

func scanSSHStanding(row interface{ Scan(...any) error }) (st SSHStanding, err error) {
	var b string
	if err = row.Scan(&st.ID, &st.HostID, &b, &st.Peer, &st.MaxTTL, &st.MaxSignatures, &st.PerHour, &st.Created, &st.Expires, &st.Uses); err != nil {
		return st, notFound(err)
	}
	if err = json.Unmarshal([]byte(b), &st.Binding); err != nil {
		return st, err
	}
	st.Set, st.Path, st.Host, st.Enrollment = st.Binding.Set, st.Binding.Path, st.Binding.Host, st.Binding.Enrollment
	st.Kind = KeyRuleSign
	if signer.IsSSH(st.Binding.Scheme) {
		st.Kind = KeyRuleSSHLogin
	}
	return st, nil
}

// NewSSHStanding records a rule. It refuses one longer than the configured ceiling.
func (q *Q) NewSSHStanding(ctx context.Context, st SSHStanding) error {
	if err := q.standingWithin(st.Created, st.Expires); err != nil {
		return err
	}
	b, err := json.Marshal(st.Binding)
	if err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `INSERT INTO sign_standing(id,host,set_id,binding,peer,max_ttl,max_signatures,per_hour,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?)`, st.ID, st.HostID, st.Binding.Set, string(b), st.Peer, st.MaxTTL, st.MaxSignatures, st.PerHour, st.Created, st.Expires))
}

// SSHStandingRule loads one live rule (not revoked, not expired).
func (q *Q) SSHStandingRule(ctx context.Context, id string, now time.Time) (SSHStanding, error) {
	return scanSSHStanding(q.q.QueryRowContext(ctx, `SELECT `+sshStandingCols+` WHERE id=? AND revoked_at IS NULL AND expires>?`, id, ms(now)))
}

// ActiveSSHStanding lists live rules: of one host and key (0 and "": all).
func (q *Q) ActiveSSHStanding(ctx context.Context, host int64, set string, now time.Time) ([]SSHStanding, error) {
	out := []SSHStanding{}
	err := q.rows(ctx, `SELECT `+sshStandingCols+` WHERE revoked_at IS NULL AND expires>?1 AND (?2=0 OR host=?2) AND (?3='' OR set_id=?3) ORDER BY id`, func(rs *sql.Rows) error {
		st, err := scanSSHStanding(rs)
		out = append(out, st)
		return err
	}, ms(now), host, set)
	return out, err
}

// SSHStandingRecent counts the grants a rule approved whose pending deadline is after t (an
// hour's worth, as SignRecent counts), and the signatures they allow.
func (q *Q) SSHStandingRecent(ctx context.Context, rule string, t time.Time) (grants, signatures int, err error) {
	err = q.q.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(max),0) FROM sign_requests WHERE rule=? AND deadline>?`, rule, ms(t)).Scan(&grants, &signatures)
	return grants, signatures, err
}

// ApproveSignBy records a new request approved by a rule, in one step.
func (q *Q) ApproveSignBy(ctx context.Context, host int64, r signer.Request, rule string) error {
	if err := q.NewSignRequest(ctx, host, r); err != nil {
		return err
	}
	if err := one(q.q.ExecContext(ctx, `UPDATE sign_requests SET status='approved',grant_id=?,until_ms=?,rule=? WHERE id=? AND status='pending'`, r.Grant, r.Until, rule, r.ID)); err != nil {
		return err
	}
	return one(q.q.ExecContext(ctx, `UPDATE sign_standing SET uses=uses+1 WHERE id=? AND revoked_at IS NULL`, rule))
}

// EndSSHStanding ends rules (by ID, or every rule of a key when set is given) and revokes the
// grants they approved that are still live. It returns those grants' request IDs, for their
// holds.
func (q *Q) EndSSHStanding(ctx context.Context, now time.Time, set string, ids ...string) (grants []string, err error) {
	if set != "" {
		if err = q.rows(ctx, `UPDATE sign_standing SET revoked_at=?1 WHERE set_id=?2 AND revoked_at IS NULL RETURNING id`, func(rs *sql.Rows) error {
			var id string
			err := rs.Scan(&id)
			ids = append(ids, id)
			return err
		}, ms(now), set); err != nil {
			return nil, err
		}
	}
	for _, id := range ids {
		if _, err = q.q.ExecContext(ctx, `UPDATE sign_standing SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, ms(now), id); err != nil {
			return nil, err
		}
		if err = q.rows(ctx, `UPDATE sign_requests SET status='revoked' WHERE rule=? AND status='approved' RETURNING id`, func(rs *sql.Rows) error {
			var g string
			err := rs.Scan(&g)
			grants = append(grants, g)
			return err
		}, id); err != nil {
			return nil, err
		}
	}
	return grants, nil
}

// KeyStandingCap is an SSH key's or signing key's "longest don't ask again" in seconds (0:
// off, the default).
func (q *Q) KeyStandingCap(ctx context.Context, set string) (int, error) {
	var n int
	err := q.q.QueryRowContext(ctx, `SELECT coalesce((SELECT cap_seconds FROM key_standing WHERE set_id=?),0)`, set).Scan(&n)
	return n, err
}

// SetKeyStandingCap changes a key's limit. The caller ends the key's rules.
func (q *Q) SetKeyStandingCap(ctx context.Context, set string, seconds int) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO key_standing(set_id,cap_seconds) VALUES(?1,?2) ON CONFLICT(set_id) DO UPDATE SET cap_seconds=?2`, set, seconds)
	return err
}

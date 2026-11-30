package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Fleet CLI upgrades (docs/UPDATES.md "Automatic fleet upgrades"). Two additive tables: what
// each host's CLI last said about itself, and the owner's standing order. A broker of 0.12.0
// or earlier ignores both.

// InitFleet creates the fleet tables (normal serving only).
func (s *Store) InitFleet(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS fleet_clients(host_id INTEGER PRIMARY KEY REFERENCES hosts(id),version TEXT NOT NULL DEFAULT '',os TEXT NOT NULL DEFAULT '',arch TEXT NOT NULL DEFAULT '',install TEXT NOT NULL DEFAULT '',autoupgrade TEXT NOT NULL DEFAULT '',seen_at INTEGER NOT NULL,checkin_at INTEGER,result TEXT NOT NULL DEFAULT '' CHECK(result IN ('','upgraded','failed')),result_from TEXT NOT NULL DEFAULT '',result_to TEXT NOT NULL DEFAULT '',result_error TEXT NOT NULL DEFAULT '',result_at INTEGER) STRICT;
CREATE TABLE IF NOT EXISTS fleet_order(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL CHECK(mode IN ('off','follow')),version TEXT NOT NULL DEFAULT '',set_at INTEGER NOT NULL,passkey_id INTEGER,revision INTEGER NOT NULL) STRICT;`)
	return err
}

// FleetSeen records what a CLI said in the headers of an ordinary request. info is nil when
// the request carried no (valid) client header: an older CLI. Its version is recorded then,
// and the platform fields are cleared only when the version changed (a CLI replaced by an
// older one no longer reports them).
func (q *Q) FleetSeen(ctx context.Context, hostID int64, version string, info *api.ClientInfo, now time.Time) error {
	if info != nil {
		_, err := q.q.ExecContext(ctx, `INSERT INTO fleet_clients(host_id,version,os,arch,install,autoupgrade,seen_at) VALUES(?,?,?,?,?,?,?)
ON CONFLICT(host_id) DO UPDATE SET version=excluded.version,os=excluded.os,arch=excluded.arch,install=excluded.install,autoupgrade=excluded.autoupgrade,seen_at=excluded.seen_at`,
			hostID, version, info.OS, info.Arch, info.Install, info.AutoUpgrade, ms(now))
		return err
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO fleet_clients(host_id,version,seen_at) VALUES(?,?,?)
ON CONFLICT(host_id) DO UPDATE SET os=CASE WHEN version=excluded.version THEN os ELSE '' END,arch=CASE WHEN version=excluded.version THEN arch ELSE '' END,
install=CASE WHEN version=excluded.version THEN install ELSE '' END,autoupgrade=CASE WHEN version=excluded.version THEN autoupgrade ELSE '' END,
version=excluded.version,seen_at=excluded.seen_at`, hostID, version, ms(now))
	return err
}

// FleetCheckin records a check-in (POST /v1/fleet/checkin) and, when it carries one, the
// outcome of an upgrade attempt.
func (q *Q) FleetCheckin(ctx context.Context, hostID int64, in api.FleetCheckin, now time.Time) error {
	if err := q.FleetSeen(ctx, hostID, in.Version, &in.ClientInfo, now); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, `UPDATE fleet_clients SET checkin_at=? WHERE host_id=?`, ms(now), hostID); err != nil {
		return err
	}
	if r := in.Result; r != nil {
		_, err := q.q.ExecContext(ctx, `UPDATE fleet_clients SET result=?,result_from=?,result_to=?,result_error=?,result_at=? WHERE host_id=?`,
			r.Outcome, r.From, r.To, r.Error, ms(now), hostID)
		return err
	}
	return nil
}

// FleetLastResult is the last reported upgrade attempt of a host (zero values for none).
func (q *Q) FleetLastResult(ctx context.Context, hostID int64) (api.FleetResult, *time.Time, error) {
	var r api.FleetResult
	var at sql.NullInt64
	err := q.q.QueryRowContext(ctx, `SELECT result,result_from,result_to,result_error,result_at FROM fleet_clients WHERE host_id=?`, hostID).Scan(&r.Outcome, &r.From, &r.To, &r.Error, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil, nil
	}
	return r, fromNullMS(at), err
}

// FleetOrder is the owner's standing order.
type FleetOrder struct {
	Mode      string // api.FleetOff or api.FleetFollow
	Version   string // the target the owner saw when turning it on
	SetAt     *time.Time
	PasskeyID int64
	Revision  int
}

// GetFleetOrder returns the order; with none stored, mode off at revision 0.
func (q *Q) GetFleetOrder(ctx context.Context) (FleetOrder, error) {
	o := FleetOrder{Mode: api.FleetOff}
	var set int64
	var pk sql.NullInt64
	err := q.q.QueryRowContext(ctx, `SELECT mode,version,set_at,passkey_id,revision FROM fleet_order WHERE id=1`).Scan(&o.Mode, &o.Version, &set, &pk, &o.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	t := fromMS(set)
	o.SetAt, o.PasskeyID = &t, pk.Int64
	return o, nil
}

// SetFleetOrder stores a new order if the stored one is still at revision expected.
func (q *Q) SetFleetOrder(ctx context.Context, mode, version string, passkeyID int64, expected int, now time.Time) error {
	var pk any
	if passkeyID != 0 {
		pk = passkeyID
	}
	if expected == 0 {
		_, err := q.q.ExecContext(ctx, `INSERT INTO fleet_order(id,mode,version,set_at,passkey_id,revision) VALUES(1,?,?,?,?,1)`, mode, version, ms(now), pk)
		if err != nil {
			return ErrConflict
		}
		return nil
	}
	return one(q.q.ExecContext(ctx, `UPDATE fleet_order SET mode=?,version=?,set_at=?,passkey_id=?,revision=revision+1 WHERE id=1 AND revision=?`, mode, version, ms(now), pk, expected))
}

// FleetHosts lists every active (not revoked) host with what its CLI last reported.
func (q *Q) FleetHosts(ctx context.Context) ([]api.FleetHost, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT h.enrollment_id,h.name,(SELECT class FROM enrollments WHERE id=h.enrollment_id),
COALESCE(f.version,''),COALESCE(f.os,''),COALESCE(f.arch,''),COALESCE(f.install,''),COALESCE(f.autoupgrade,''),f.seen_at,f.checkin_at,
COALESCE(f.result,''),COALESCE(f.result_from,''),COALESCE(f.result_to,''),COALESCE(f.result_error,''),f.result_at
FROM hosts h LEFT JOIN fleet_clients f ON f.host_id=h.id WHERE h.revoked_at IS NULL ORDER BY h.name,h.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.FleetHost{}
	for rows.Next() {
		var h api.FleetHost
		var class sql.NullString
		var seen, checkin, result sql.NullInt64
		if err := rows.Scan(&h.ID, &h.Name, &class, &h.Version, &h.OS, &h.Arch, &h.Install, &h.AutoUpgrade, &seen, &checkin,
			&h.Result, &h.ResultFrom, &h.ResultTo, &h.ResultError, &result); err != nil {
			return nil, err
		}
		h.Class = class.String
		h.SeenAt, h.CheckinAt, h.ResultAt = fromNullMS(seen), fromNullMS(checkin), fromNullMS(result)
		out = append(out, h)
	}
	return out, rows.Err()
}

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// MaxAppleDevices bounds the Apple device registrations of one channel.
const MaxAppleDevices = 16

// No migration or extra tables for operators not using APNs.
//
// id is the registration's opaque id, the only handle the owner's device list gets (the
// installation id is the app's own capability and is never shown). created and updated are
// when the installation was registered and when its token last changed (unix ms; NULL for a
// row an earlier build stored), origin where it was registered from, as the broker saw it.
func (s *Store) InitApple() error {
	db := s.DB()
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS apple_devices (
			channel TEXT NOT NULL, installation TEXT NOT NULL, token TEXT NOT NULL,
			id TEXT, created INTEGER, updated INTEGER, origin TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(channel,installation), UNIQUE(channel,token)) STRICT;
		CREATE TABLE IF NOT EXISTS apple_sent (
			channel TEXT NOT NULL, installation TEXT NOT NULL, request TEXT NOT NULL, until_ms INTEGER NOT NULL,
			PRIMARY KEY(channel,installation,request)) STRICT;`); err != nil {
		return err
	}
	// A table an earlier build of the Apple alerts branch created has no list columns.
	for _, c := range []struct{ col, ddl string }{
		{"id", `TEXT`}, {"created", `INTEGER`}, {"updated", `INTEGER`}, {"origin", `TEXT NOT NULL DEFAULT ''`},
	} {
		var has int
		if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('apple_devices') WHERE name=?`, c.col).Scan(&has); err != nil {
			return err
		}
		if has == 0 {
			if _, err := db.Exec(`ALTER TABLE apple_devices ADD COLUMN "` + c.col + `" ` + c.ddl); err != nil {
				return err
			}
		}
	}
	_, err := db.Exec(`UPDATE apple_devices SET id=lower(hex(randomblob(16))) WHERE id IS NULL OR id='';
		CREATE UNIQUE INDEX IF NOT EXISTS apple_devices_id ON apple_devices(id);`)
	return err
}

// AppleDevice is one registration as the owner's list shows it: never the token.
type AppleDevice struct {
	ID           string
	Channel      string
	Installation string
	Created      *time.Time
	Updated      *time.Time
	Origin       string
}

// AppleDevices lists every registration, of every channel, oldest first.
func (q *Q) AppleDevices(ctx context.Context) ([]*AppleDevice, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT id,channel,installation,created,updated,origin FROM apple_devices ORDER BY coalesce(created,0), id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AppleDevice
	for rows.Next() {
		var d AppleDevice
		var created, updated sql.NullInt64
		if err := rows.Scan(&d.ID, &d.Channel, &d.Installation, &created, &updated, &d.Origin); err != nil {
			return nil, err
		}
		d.Created, d.Updated = fromNullMS(created), fromNullMS(updated)
		out = append(out, &d)
	}
	return out, rows.Err()
}

// AppleDeviceByID loads one registration by its list id, or ErrNotFound.
func (q *Q) AppleDeviceByID(ctx context.Context, id string) (*AppleDevice, error) {
	var d AppleDevice
	var created, updated sql.NullInt64
	err := q.q.QueryRowContext(ctx, `SELECT id,channel,installation,created,updated,origin FROM apple_devices WHERE id=?`, id).
		Scan(&d.ID, &d.Channel, &d.Installation, &created, &updated, &d.Origin)
	if err != nil {
		return nil, notFound(err)
	}
	d.Created, d.Updated = fromNullMS(created), fromNullMS(updated)
	return &d, nil
}

// AppleRegistration is what ReplaceAppleDevice stores. An empty Token removes the installation.
// A new installation gets NewID, now as both times and Origin; a known one keeps its id,
// registration time and origin, and only its token and update time change.
type AppleRegistration struct {
	Channel, Installation, Token string
	NewID, Origin                string
	Now                          time.Time
}

// ReplaceAppleDevice runs inside the transaction that records the owner audit. It removes
// the installation's delivery records, so a new token gets every request still waiting.
// A restore can give an existing token a new installation id.
func (q *Q) ReplaceAppleDevice(ctx context.Context, r AppleRegistration) error {
	if _, err := q.q.ExecContext(ctx, "DELETE FROM apple_sent WHERE channel=? AND installation=?", r.Channel, r.Installation); err != nil {
		return err
	}
	if r.Token == "" {
		_, err := q.q.ExecContext(ctx, "DELETE FROM apple_devices WHERE channel=? AND installation=?", r.Channel, r.Installation)
		return err
	}
	if _, err := q.q.ExecContext(ctx, "DELETE FROM apple_devices WHERE channel=? AND token=? AND installation<>?", r.Channel, r.Token, r.Installation); err != nil {
		return err
	}
	res, err := q.q.ExecContext(ctx, "UPDATE apple_devices SET token=?,updated=? WHERE channel=? AND installation=?", r.Token, ms(r.Now), r.Channel, r.Installation)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	var n int
	if err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM apple_devices WHERE channel=?", r.Channel).Scan(&n); err != nil {
		return err
	}
	if n >= MaxAppleDevices {
		return errors.New("too many Apple devices")
	}
	_, err = q.q.ExecContext(ctx, "INSERT INTO apple_devices(channel,installation,token,id,created,updated,origin) VALUES(?,?,?,?,?,?,?)",
		r.Channel, r.Installation, r.Token, r.NewID, ms(r.Now), ms(r.Now), r.Origin)
	return err
}

// RetireAppleDevice removes an installation whose token Apple no longer accepts, only while it
// still has that token (the app may have registered a new one meanwhile). It reports whether
// it removed one.
func (q *Q) RetireAppleDevice(ctx context.Context, channel, id, token string) (bool, error) {
	res, err := q.q.ExecContext(ctx, "DELETE FROM apple_devices WHERE channel=? AND installation=? AND token=?", channel, id, token)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

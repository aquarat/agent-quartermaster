package store

import (
	"context"
	"errors"
)

// No migration or extra tables for operators not using APNs.
func (s *Store) InitApple() error {
	_, err := s.DB().Exec(`
		CREATE TABLE IF NOT EXISTS apple_devices (
			channel TEXT NOT NULL, installation TEXT NOT NULL, token TEXT NOT NULL,
			PRIMARY KEY(channel,installation), UNIQUE(channel,token)) STRICT;
		CREATE TABLE IF NOT EXISTS apple_sent (
			channel TEXT NOT NULL, installation TEXT NOT NULL, request TEXT NOT NULL, until_ms INTEGER NOT NULL,
			PRIMARY KEY(channel,installation,request)) STRICT;`)
	return err
}

// ReplaceAppleDevice runs inside the transaction that records the owner audit.
// A restore can give an existing token a new installation id.
func (q *Q) ReplaceAppleDevice(ctx context.Context, channel, id, token string) error {
	if _, err := q.q.ExecContext(ctx, "DELETE FROM apple_devices WHERE channel=? AND (installation=? OR token=?)", channel, id, token); err != nil {
		return err
	}
	if _, err := q.q.ExecContext(ctx, "DELETE FROM apple_sent WHERE channel=? AND installation=?", channel, id); err != nil {
		return err
	}
	if token == "" {
		return nil
	}
	var n int
	if err := q.q.QueryRowContext(ctx, "SELECT count(*) FROM apple_devices WHERE channel=?", channel).Scan(&n); err != nil {
		return err
	}
	if n >= 16 {
		return errors.New("too many Apple devices")
	}
	_, err := q.q.ExecContext(ctx, "INSERT INTO apple_devices(channel,installation,token) VALUES(?,?,?)", channel, id, token)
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

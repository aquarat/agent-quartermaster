package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// A store cut over by an earlier binary has personal_requests without exec; opening it
// replaces the view once, and leaves a current one alone.
func TestUpgradeRequestsView(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := strings.Replace(personalRequestsView, "r.kind IN ('ssh','exec')", "r.kind='ssh'", 1)
	for _, q := range []string{
		`CREATE TABLE requests(id TEXT, host_id INTEGER, kind TEXT, mode TEXT, target_host TEXT)`,
		`CREATE TABLE request_bindings(request_id TEXT, set_id TEXT, set_revision INTEGER, service_revision INTEGER, policy_revision INTEGER, generation INTEGER)`,
		`CREATE TABLE personal_resources(set_id TEXT, set_revision INTEGER, service_revision INTEGER, policy_revision INTEGER, generation INTEGER, host_id INTEGER, kind TEXT, alias TEXT)`,
		old,
		`INSERT INTO requests VALUES('r1',1,'exec','','web-1')`,
		`INSERT INTO request_bindings VALUES('r1','s',1,1,1,1)`,
		`INSERT INTO personal_resources VALUES('s',1,1,1,1,1,'ssh-ca','web-1')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM personal_requests`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 0 {
		t.Fatal("old view already binds exec")
	}
	for range 2 {
		if err := upgradeRequestsView(t.Context(), db); err != nil {
			t.Fatal(err)
		}
	}
	if count() != 1 {
		t.Fatal("upgraded view does not bind exec")
	}
}

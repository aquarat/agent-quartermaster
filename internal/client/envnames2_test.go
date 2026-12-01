package client

import (
	"context"
	"strings"
	"testing"
)

// A shell checkout made before a name was blocked is checked in: the unset statements name
// it too, and the grant ends.
func TestShellCheckinWithABlockedName(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	const path = "acme/app/old"
	cfg, _, err := e.authedClient()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := e.envSlot(cfg, path, "shell")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.saveShell(slot, checkoutRecord{Path: path, Mode: "shell", Grant: "GRANT0001abcdef", Names: []string{"APP_TOKEN", "PIP_INDEX_URL"}}); err != nil {
		t.Fatal(err)
	}
	e.StdoutIsTTY = false
	if err := e.EnvCheckin(context.Background(), path, "shell"); err != nil {
		t.Fatalf("checkin: %v", err)
	}
	if !strings.Contains(e.stdout.String(), "builtin unset -v PIP_INDEX_URL") || len(f.iface.checkins) != 1 {
		t.Fatalf("stdout %q, checkins %v", e.stdout, f.iface.checkins)
	}
}

// set check names the settings the card will list apart.
func TestSetCheckSettings(t *testing.T) {
	_, e := proposalEnv(t)
	if err := e.SetCheck(context.Background(), writeEnvFile(t, "APP_TOKEN=a\nDB_HOST=db.internal\nRAILS_ENV=x\nSTRIPE_KEY=k\n"), ""); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 setting(s), not credential-shaped", "DB_HOST, RAILS_ENV", "4 key(s), 0 blocked, 2 setting(s)"} {
		if !strings.Contains(e.stderr.String(), want) {
			t.Errorf("lacks %q:\n%s", want, e.stderr)
		}
	}
}

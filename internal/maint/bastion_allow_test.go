package maint

import (
	"os"
	"strings"
	"testing"
)

// "Set who may ask for root" reports a list it could not write as a failure, and leaves
// nobody allowed: neither root's own list nor the admin account's principals file stays.
func TestBastionAllowReportsWriteFailure(t *testing.T) {
	b := newBastionLab(t)
	if st, err := b.run(TaskBastionAccess, b.access()); err != nil {
		t.Fatalf("%v: %+v", err, st)
	}
	hosts := []AllowedHost{{ID: "01HZZZZZZZZZZZZZZZZZZZZZZA", Name: "dev-1", Address: "192.0.2.21"}}
	admin := b.path("sysroot", "etc", "ssh", "aqmas_principals", "alice")
	nobody := func(why string, st *TaskStatus, err error) {
		t.Helper()
		if err == nil || st.State != "failed" || !strings.Contains(st.Message, "could not be written; nobody may ask for root now") {
			t.Fatalf("%s: reported as %q %q (%v)", why, st.State, st.Message, err)
		}
		if _, ok := st.Result["hosts"]; ok {
			t.Fatalf("%s: a failed run carries a result: %+v", why, st.Result)
		}
		if _, err := os.Stat(admin); err == nil {
			t.Fatalf("%s: the admin account's principals file was left behind", why)
		}
		if !ReadAllow(AllowPath(b.l.ConfigDir)).Empty() {
			t.Fatalf("%s: root's list is not empty", why)
		}
	}

	// Root's own list cannot be written: the principals file written just before is withdrawn.
	if err := os.Chmod(b.l.ConfigDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(b.l.ConfigDir, 0700) })
	st, err := b.run(TaskBastionAllow, BastionAllowParams{Hosts: hosts})
	nobody("allowlist not writable", st, err)
	if err := os.Chmod(b.l.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}

	// The principals file cannot be written: root's list is not written either.
	if err := os.RemoveAll(b.l.principalsDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(b.l.sshDir(), 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(b.l.sshDir(), 0755) })
	st, err = b.run(TaskBastionAllow, BastionAllowParams{Hosts: hosts})
	nobody("principals file not writable", st, err)
	if err := os.Chmod(b.l.sshDir(), 0755); err != nil {
		t.Fatal(err)
	}

	// With both writable again the same request succeeds.
	if st, err = b.run(TaskBastionAllow, BastionAllowParams{Hosts: hosts}); err != nil || st.State != "done" || !strings.Contains(st.Message, "dev-1 (192.0.2.21)") {
		t.Fatalf("%v: %+v", err, st)
	}
	if got := b.ssh("aqmas_principals", "alice"); got != "from=\"192.0.2.21\" alice@bastion\n" {
		t.Fatalf("admin principals: %q", got)
	}
}

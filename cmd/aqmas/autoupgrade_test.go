package main

import (
	"os"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/client"
)

// The command line of `aqmas autoupgrade`: the system timer's flags (--uid, --gid,
// --config-dir, --server, --ca-pin) come all together, only to `run`, and only as root;
// everything else is refused as a usage error before anything happens.
func TestAutoUpgradeUsage(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run as root")
	}
	t.Setenv("AQMAS_CONFIG_DIR", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	pin := "sha256:" + "ab"
	for i := 0; i < 31; i++ {
		pin += "ab"
	}
	full := []string{"autoupgrade", "run", "--uid", "1000", "--gid", "1000", "--config-dir", "/home/alice/.config/aqmas", "--server", "https://bastion.example.net:8443", "--ca-pin", pin}
	for _, args := range [][]string{
		{"autoupgrade"},
		{"autoupgrade", "bogus"},
		{"autoupgrade", "enable", "extra"},
		{"autoupgrade", "status", "--print"},
		{"autoupgrade", "enable", "--verbose"},
		{"autoupgrade", "status", "--uid", "1000", "--gid", "1000"},
		{"autoupgrade", "enable", "--config-dir", "/tmp"},
		{"autoupgrade", "disable", "--server", "https://x"},
		{"autoupgrade", "run", "--uid", "1000"},
		{"autoupgrade", "run", "--uid", "1000", "--gid", "1000"},         // no pin
		{"autoupgrade", "run", "--server", "https://x", "--ca-pin", pin}, // no user
		{"autoupgrade", "run", "--config-dir", ""},
		full, // not root
		append(append([]string{}, full[:8]...), "--server", "http://bastion:8443", "--ca-pin", pin),
	} {
		if got := run(args); got != client.ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, got, client.ExitUsage)
		}
	}
	// Removing a timer resolves nobody's enrolment: nothing installed, nothing to do. A host
	// that has a real system timer (a developer machine opted in) answers "run it with sudo"
	// instead, which is right there and not what this checks.
	if _, err := os.Stat("/etc/systemd/system/aqmas-autoupgrade.service"); err == nil {
		t.Log("this host has a system timer: the disable-without-a-timer check is skipped")
	} else if got := run([]string{"autoupgrade", "disable"}); got != 0 {
		t.Errorf("disable without a timer: exit %d", got)
	}
}

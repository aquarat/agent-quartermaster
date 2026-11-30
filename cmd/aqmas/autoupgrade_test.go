package main

import (
	"os"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/client"
)

// The command line of `aqmas autoupgrade`: --uid and --gid belong to the system timer only,
// which runs as root; everything else is refused as a usage error before anything happens.
func TestAutoUpgradeUsage(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run as root")
	}
	t.Setenv("AQMAS_CONFIG_DIR", t.TempDir())
	for _, args := range [][]string{
		{"autoupgrade"},
		{"autoupgrade", "bogus"},
		{"autoupgrade", "enable", "extra"},
		{"autoupgrade", "status", "--print"},
		{"autoupgrade", "enable", "--verbose"},
		{"autoupgrade", "status", "--uid", "1000", "--gid", "1000"},
		{"autoupgrade", "run", "--uid", "1000"},
		{"autoupgrade", "run", "--uid", "x", "--gid", "1"},
		{"autoupgrade", "run", "--uid", "1000", "--gid", "1000"}, // not root
	} {
		if got := run(args); got != client.ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, got, client.ExitUsage)
		}
	}
}

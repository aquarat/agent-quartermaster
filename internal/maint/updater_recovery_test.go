package maint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// updaterLab runs the two parts of updater.sh that replace the broker and put it back (the
// recovery and activate blocks) without root: the parts between them, which need root and the
// build sandbox, are left out, and systemd, the health request, sleep and sync are shell
// functions. "systemctl restart" starts whatever file is installed at $bin, so the installer's
// check that the main process runs the installed file is the real one. The two builds of the
// broker are two copies of bash that differ in a trailing comment.
type updaterLab struct {
	t                   *testing.T
	dir, script         string
	oldSum, newSum      string
	oldRecord, approved string // latest.json of the installed release; the approved metadata
}

const updaterStubs = `set -euo pipefail
cache=$CACHE
bin=$BIN
systemctl() {
  case $1 in
  show) cat "$LAB/pid" 2>/dev/null || echo 0 ;;
  is-active) [[ -e $LAB/pid ]] && kill -0 "$(cat "$LAB/pid")" 2>/dev/null ;;
  restart)
    echo restart >> "$LAB/restarts"
    if [[ -e $LAB/pid ]]; then kill -KILL "$(cat "$LAB/pid")" 2>/dev/null || true; rm -f "$LAB/pid"; fi
    "$bin" -c 'read -r -t 300 _ <> "$1"' broker "$LAB/fifo" < /dev/null > /dev/null 2>&1 &
    echo $! > "$LAB/pid"; disown $!
    for _ in {1..500}; do [[ /proc/$!/exe -ef $bin ]] && break; command sleep 0.01; done ;;
  esac
}
curl() { [[ ! -e $LAB/unhealthy-$(sha256sum "$bin" | cut -d' ' -f1) ]] && echo ok; }
sleep() { :; }
sync() { :; }
`

// What the skipped middle of the script leaves behind for the activate block: the approved
// metadata and the checked, root-owned copies of the rebuilt binaries.
const updaterBuilt = `
install -m 0600 "$METADATA" "$out/metadata"
v=$(jq -er .version "$out/metadata"); sha=$(jq -er .commit "$out/metadata")
mkdir "$out/assets"
cp "$NEW" "$out/assets/aqmasd-linux-arm64"
echo "cli of $v" > "$out/assets/aqmas-linux-arm64"
`

func newUpdaterLab(t *testing.T) *updaterLab {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the installer runs on Linux only")
	}
	for _, tool := range []string{"bash", "jq", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	block := func(from, to string) string {
		begin := strings.Index(updaterScript, from)
		end := len(updaterScript)
		if to != "" {
			end = strings.Index(updaterScript, to)
		}
		if begin < 0 || end < begin {
			t.Fatalf("markers %q %q missing from updater.sh", from, to)
		}
		return updaterScript[begin:end]
	}
	u := &updaterLab{t: t, dir: t.TempDir()}
	u.script = updaterStubs + block("# BEGIN recovery", "# END recovery")
	if !strings.Contains(u.script, "trap cleanup EXIT") || !strings.Contains(block("# BEGIN activate", ""), "rollback=1; mv -T") {
		t.Fatal("the recovery and activate blocks of updater.sh are not where the test expects them")
	}
	for _, d := range []string{"cache", "state", "bin", "tmp", "lab"} {
		if err := os.Mkdir(u.path(d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(u.path("lab", "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	if bash, err = filepath.EvalSymlinks(bash); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(bash)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	newer := append(append([]byte{}, old...), "\n# another build\n"...)
	u.oldSum, u.newSum = sum(old), sum(newer)
	u.write(0755, old, "old-build")
	u.write(0755, newer, "new-build")
	u.oldRecord = `{"version":"0.3.0","commit":"` + strings.Repeat("c", 40) + `","github":{"aqmasd-linux-arm64":"` + u.oldSum + `"}}` + "\n"
	u.approved = `{"version":"0.3.1","commit":"` + strings.Repeat("d", 40) + `","github":{"aqmasd-linux-arm64":"` + u.newSum + `"}}` + "\n"
	u.write(0644, []byte(u.oldRecord), "cache", "latest.json")
	u.write(0600, []byte(u.approved), "approved.json")
	t.Cleanup(func() {
		if pid, err := strconv.Atoi(strings.TrimSpace(u.read("lab", "pid"))); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return u
}

func (u *updaterLab) path(p ...string) string {
	return filepath.Join(append([]string{u.dir}, p...)...)
}

func (u *updaterLab) write(mode os.FileMode, data []byte, p ...string) {
	u.t.Helper()
	if err := os.WriteFile(u.path(p...), data, mode); err != nil {
		u.t.Fatal(err)
	}
	if err := os.Chmod(u.path(p...), mode); err != nil {
		u.t.Fatal(err)
	}
}

func (u *updaterLab) read(p ...string) string {
	b, _ := os.ReadFile(u.path(p...))
	return string(b)
}

func (u *updaterLab) exists(p ...string) bool {
	_, err := os.Lstat(u.path(p...))
	return err == nil
}

// sum is the SHA-256 of a file in the lab ("" when it is missing).
func (u *updaterLab) sum(p ...string) string {
	b, err := os.ReadFile(u.path(p...))
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// installed puts a build ("old-build" or "new-build") at the broker's path or its .prev.
func (u *updaterLab) installed(build, name string) {
	u.t.Helper()
	_ = os.Remove(u.path("bin", name))
	b, err := os.ReadFile(u.path(build))
	if err != nil {
		u.t.Fatal(err)
	}
	u.write(0755, b, "bin", name)
}

func (u *updaterLab) unhealthy(sum string) { u.write(0600, nil, "lab", "unhealthy-"+sum) }

func (u *updaterLab) restarts() int { return strings.Count(u.read("lab", "restarts"), "restart\n") }

// run runs the recovery block, and with install also the activate block, as the installer
// does for an approved release. It returns the script's output and exit error.
func (u *updaterLab) run(install bool) (string, error) {
	u.t.Helper()
	_ = os.Remove(u.path("lab", "restarts"))
	script, metadata := u.script, ""
	if install {
		begin := strings.Index(updaterScript, "# BEGIN activate")
		script += updaterBuilt + updaterScript[begin:]
		metadata = u.path("approved.json")
	}
	c := exec.Command("bash", "-c", script)
	c.Env = append(os.Environ(), "CACHE="+u.path("cache"), "BIN="+u.path("bin", "aqmasd"), "STATE="+u.path("state"), "TOOLS="+u.path("tools"),
		"HEALTH_URL=http://127.0.0.1:1/healthz", "METADATA="+metadata, "LAB="+u.path("lab"), "NEW="+u.path("new-build"), "TMPDIR="+u.path("tmp"))
	out, err := c.CombinedOutput()
	// Whatever happened, the installer leaves no staging directory behind.
	for _, pattern := range []string{u.path("cache", ".stage.*"), u.path("bin", ".aqmasd.*"), u.path("tmp", "*")} {
		if left, _ := filepath.Glob(pattern); len(left) != 0 {
			u.t.Errorf("staging left behind: %v", left)
		}
	}
	return string(out), err
}

const (
	statusRestored = "Update failed; restored previous binary and verified health.\n"
	statusUrgent   = "URGENT: automatic rollback failed; inspect aqmasd and its database.\n"
)

// The last steps of an install: the new broker replaces the old one by rename behind a
// rollback journal; an unhealthy one is replaced by the previous binary again; and when that
// one is unhealthy too the installer says so, fails and keeps the journal.
func TestUpdaterActivatesAndRollsBack(t *testing.T) {
	t.Run("a healthy release is installed", func(t *testing.T) {
		u := newUpdaterLab(t)
		u.installed("old-build", "aqmasd")
		if out, err := u.run(true); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if u.sum("bin", "aqmasd") != u.newSum || u.sum("bin", "aqmasd.prev") != u.oldSum {
			t.Fatal("the new broker is not installed with the old one beside it")
		}
		if u.exists("state", "pending-rollback.json") || u.read("cache", "latest.json") != u.approved {
			t.Fatalf("journal left or installed record not updated: %q", u.read("cache", "latest.json"))
		}
		if got := u.read("cache", "status"); got != "Installed and health-checked 0.3.1 ("+strings.Repeat("d", 40)+").\n" {
			t.Fatalf("status %q", got)
		}
		if u.read("cache", "0.3.1", "aqmas-linux-arm64") != "cli of 0.3.1\n" || u.exists("cache", "0.3.1", "aqmasd-linux-arm64") {
			t.Fatal("the release cache does not hold the CLI builds only")
		}
		if u.restarts() != 1 {
			t.Fatalf("%d restarts", u.restarts())
		}
	})
	t.Run("after an earlier rollback the broker and its .prev are one file", func(t *testing.T) {
		u := newUpdaterLab(t)
		u.installed("old-build", "aqmasd")
		if err := os.Link(u.path("bin", "aqmasd"), u.path("bin", "aqmasd.prev")); err != nil {
			t.Fatal(err)
		}
		if out, err := u.run(true); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if u.sum("bin", "aqmasd") != u.newSum || u.sum("bin", "aqmasd.prev") != u.oldSum {
			t.Fatal("the new broker is not installed with the old one beside it")
		}
	})
	t.Run("an unhealthy release is rolled back", func(t *testing.T) {
		u := newUpdaterLab(t)
		u.installed("old-build", "aqmasd")
		u.unhealthy(u.newSum)
		out, err := u.run(true)
		if err == nil {
			t.Fatalf("an unhealthy release was reported as installed\n%s", out)
		}
		a, _ := os.Stat(u.path("bin", "aqmasd"))
		b, _ := os.Stat(u.path("bin", "aqmasd.prev"))
		if u.sum("bin", "aqmasd") != u.oldSum || a == nil || b == nil || !os.SameFile(a, b) {
			t.Fatal("the previous broker was not put back")
		}
		if u.exists("state", "pending-rollback.json") || u.read("cache", "latest.json") != u.oldRecord || u.exists("cache", "0.3.1") {
			t.Fatal("journal left, or the release cache names the release that was rolled back")
		}
		if got := u.read("cache", "status"); got != statusRestored {
			t.Fatalf("status %q", got)
		}
		if u.restarts() != 2 {
			t.Fatalf("%d restarts", u.restarts())
		}
	})
	t.Run("a rollback that fails is reported and keeps the journal", func(t *testing.T) {
		u := newUpdaterLab(t)
		u.installed("old-build", "aqmasd")
		u.unhealthy(u.newSum)
		u.unhealthy(u.oldSum)
		out, err := u.run(true)
		if err == nil {
			t.Fatalf("a failed rollback ended as a success\n%s", out)
		}
		if got := u.read("cache", "status"); got != statusUrgent {
			t.Fatalf("status %q", got)
		}
		if u.read("state", "pending-rollback.json") != u.oldRecord || u.read("cache", "latest.json") != u.oldRecord || u.sum("bin", "aqmasd") != u.oldSum {
			t.Fatal("the journal, the installed record or the previous binary is not in place for the next attempt")
		}
	})
}

// The recovery pass: the runner starts the installer with no metadata because the rollback
// journal of an interrupted install exists. The installer's exit status is what the runner
// records, so it is zero only when the previous broker is back and the journal is gone.
func TestUpdaterRecoveryPass(t *testing.T) {
	interrupted := func(t *testing.T) *updaterLab {
		u := newUpdaterLab(t)
		u.installed("new-build", "aqmasd")
		u.installed("old-build", "aqmasd.prev")
		u.write(0600, []byte(u.oldRecord), "state", "pending-rollback.json")
		return u
	}
	t.Run("the previous broker is restored", func(t *testing.T) {
		u := interrupted(t)
		if out, err := u.run(false); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if u.sum("bin", "aqmasd") != u.oldSum || u.exists("state", "pending-rollback.json") || u.read("cache", "latest.json") != u.oldRecord {
			t.Fatal("the previous broker is not back, or the journal is still there")
		}
		if got := u.read("cache", "status"); got != statusRestored || u.restarts() != 1 {
			t.Fatalf("status %q, %d restarts", got, u.restarts())
		}
	})
	t.Run("a restore that fails is a failure every time", func(t *testing.T) {
		u := interrupted(t)
		u.unhealthy(u.oldSum)
		for pass := 1; pass <= 2; pass++ {
			out, err := u.run(false)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Fatalf("pass %d: a failed restore exited cleanly (%v)\n%s", pass, err, out)
			}
			if got := u.read("cache", "status"); got != statusUrgent {
				t.Fatalf("pass %d: status %q", pass, got)
			}
			if u.read("state", "pending-rollback.json") != u.oldRecord {
				t.Fatalf("pass %d: the journal is gone although nothing was restored", pass)
			}
		}
	})
	t.Run("a previous binary that is not the recorded one is not installed", func(t *testing.T) {
		u := interrupted(t)
		u.write(0755, []byte("#!/bin/sh\nexit 0\n"), "bin", "aqmasd.prev")
		out, err := u.run(false)
		if err == nil {
			t.Fatalf("a restore that was refused exited cleanly\n%s", out)
		}
		if u.sum("bin", "aqmasd") != u.newSum || u.restarts() != 0 || !u.exists("state", "pending-rollback.json") {
			t.Fatalf("the broker was touched (%d restarts) or the journal removed", u.restarts())
		}
		if got := u.read("cache", "status"); got != statusUrgent {
			t.Fatalf("status %q", got)
		}
	})
}

// The runner's side of the same pass: a journal that is still there afterwards is a failed
// restore whatever the installer's exit status says; the attempts are counted, and after
// maxRecoveries the journal is set aside so that the broker is no longer restarted, and
// nothing new runs until a person has dealt with it.
func TestUpgradeRecoveryRetriesAreBounded(t *testing.T) {
	b := newLab(t)
	if err := os.Rename(b.path("hook"), b.path("hook.orig")); err != nil {
		t.Fatal(err)
	}
	b.write(0755, `#!/bin/sh
d='`+b.dir+`'
if [ "$1" = upgrade ] && [ -z "$2" ]; then
  echo recover >> "$d/recover.log"
  if [ -e "$d/restore-works" ]; then
    rm "$STATE/pending-rollback.json"
    echo 'Update failed; restored previous binary and verified health.' > "$CACHE/status"
    exit 0
  fi
  echo 'URGENT: automatic rollback failed; inspect aqmasd and its database.' > "$CACHE/status"
  [ -e "$d/exit-0" ] && exit 0
  exit 1
fi
exec "$d/hook.orig" "$@"
`, "hook")
	pending := filepath.Join(b.l.State, "pending-rollback.json")
	interrupted := func() {
		t.Helper()
		if err := os.WriteFile(pending, []byte("{}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	interrupted()
	var handledErr *Handled

	// An installer that exits 0 with the journal still there (as releases before this one
	// did after a failed restore) is not believed.
	b.write(0600, "", "exit-0")
	err := b.runner().Run(context.Background())
	if st := b.last(TaskUpgrade); err == nil || errors.As(err, &handledErr) || st.State != "failed" || !strings.Contains(st.Message, "did not restore the previous broker") {
		t.Fatalf("attempt 1: %v %+v", err, st)
	}
	_ = os.Remove(b.path("exit-0"))
	for i := 2; i < maxRecoveries; i++ {
		err = b.runner().Run(context.Background())
		if st := b.last(TaskUpgrade); err == nil || errors.As(err, &handledErr) || st.State != "failed" || !strings.Contains(st.Message, "URGENT") {
			t.Fatalf("attempt %d: an unfinished restore must ask to be started again: %v %+v", i, err, st)
		}
		if _, e := os.Stat(pending); e != nil {
			t.Fatal("journal gone while nothing is restored")
		}
	}
	err = b.runner().Run(context.Background())
	if st := b.last(TaskUpgrade); !errors.As(err, &handledErr) || !strings.Contains(st.Message, "URGENT") || !strings.Contains(st.Message, "Automatic retries stopped. On the machine: sudo mv "+pending+".stuck "+pending) {
		t.Fatalf("retries not bounded: %v %+v", err, st)
	}
	if _, e := os.Stat(pending); e == nil {
		t.Fatal("journal still triggers the runner")
	}
	if got := strings.Count(b.read("recover.log"), "recover\n"); got != maxRecoveries {
		t.Fatalf("%d restore attempts, want %d", got, maxRecoveries)
	}
	// Nothing is left to start the runner, and nothing new runs on top of a broker that may
	// be neither release.
	if err = b.runner().Run(context.Background()); err != nil || strings.Count(b.read("recover.log"), "recover\n") != maxRecoveries {
		t.Fatalf("a start without a journal did something: %v", err)
	}
	b.queue(b.sign(TaskCutover, CutoverParams{}, nil))
	if err = b.runner().Run(context.Background()); !errors.As(err, &handledErr) || !strings.Contains(ReadStatus(b.l.status()).Refused.Reason, "did not finish") {
		t.Fatalf("a new request ran over a failed restore: %v", err)
	}
	if _, e := os.Lstat(b.l.request()); e == nil {
		t.Fatal("refused request left in the spool")
	}
	// Put back by a person at the machine, with the cause fixed, it finishes.
	b.write(0600, "", "restore-works")
	if e := os.Rename(pending+".stuck", pending); e != nil {
		t.Fatal(e)
	}
	if err = b.runner().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := b.last(TaskUpgrade); st.State != "done" || st.Message != "Previous broker restored after an interrupted upgrade." {
		t.Fatalf("%+v", st)
	}
	if _, e := os.Stat(pending + ".attempts"); e == nil {
		t.Fatal("the count of attempts outlived the restore")
	}
	// A later interrupted install gets the full number of attempts again.
	_ = os.Remove(b.path("restore-works"))
	interrupted()
	if err = b.runner().Run(context.Background()); err == nil || errors.As(err, &handledErr) || strings.TrimSpace(b.read("maint", "pending-rollback.json.attempts")) != "1" {
		t.Fatalf("a later interrupted install did not start a new count: %v %q", err, b.read("maint", "pending-rollback.json.attempts"))
	}
}

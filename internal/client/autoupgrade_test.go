package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/release"
)

// fakeFleet is the bastion's side of fleet upgrades in the fake agent API.
type fakeFleet struct {
	absent   bool // a bastion before 0.13.0: no check-in route
	order    api.FleetOrder
	latest   release.Metadata
	binary   string
	checkins []api.FleetCheckin
	headers  []string
	assets   int
}

func (f *fakeServer) setupFleet(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/fleet/checkin", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fleet.absent {
			http.NotFound(w, r)
			return
		}
		var in api.FleetCheckin
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiErr(w, 400, "bad_request", err.Error())
			return
		}
		f.fleet.checkins = append(f.fleet.checkins, in)
		f.fleet.headers = append(f.fleet.headers, r.Header.Get(api.ClientHeader))
		writeJSON(w, 200, f.fleet.order)
	})
	mux.HandleFunc("GET /v1/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		b, _ := f.fleet.latest.LegacyJSON()
		w.Write(b)
	})
	mux.HandleFunc("GET /v1/releases/{version}/{asset}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.fleet.assets++
		fmt.Fprint(w, f.fleet.binary)
	})
}

// fakeGitHub publishes SHA256SUMS for version v.
func fakeGitHub(t *testing.T, v string, sums func() string) *httptest.Server {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/tags/v" + v:
			fmt.Fprint(w, `{"tag_name":"v`+v+`","assets":[{"name":"SHA256SUMS","id":1}]}`)
		case "/releases/assets/1":
			fmt.Fprint(w, sums())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(gh.Close)
	return gh
}

// fleetHost is an enrolled test host whose executable lives in a directory it owns.
func fleetHost(t *testing.T) (*fakeServer, *testEnv) {
	t.Helper()
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	e.exe = filepath.Join(bin, "aqmas")
	if err := os.WriteFile(e.exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	units := t.TempDir()
	e.autoDirs = &autoDirs{goos: "linux", user: filepath.Join(units, "user"), system: filepath.Join(units, "system")}
	e.goos, e.goarch = "linux", "arm64"
	return f, e
}

func withVersion(t *testing.T, v string) {
	old := Version
	Version = v
	t.Cleanup(func() { Version = old })
}

func TestAutoUpgradeRun(t *testing.T) {
	withVersion(t, "0.1.9")
	f, e := fleetHost(t)
	const binary = "new executable"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))
	sums := release.Sums{}
	for _, a := range release.Assets {
		sums[a] = digest
	}
	published := sums.Text()
	gh := fakeGitHub(t, "0.2.0", func() string { return published })
	cfg, err := LoadConfig(e.Paths)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GitHub = release.Source{API: gh.URL}
	if err = SaveConfig(e.Paths, cfg); err != nil {
		t.Fatal(err)
	}
	f.fleet.latest = release.Metadata{Version: "0.2.0", Commit: strings.Repeat("b", 40), GitHub: sums}
	f.fleet.binary = binary
	ctx := context.Background()
	read := func() string { b, _ := os.ReadFile(e.exe); return string(b) }

	// A bastion before 0.13.0: nothing happens, nothing fails.
	f.fleet.absent = true
	if err := e.AutoUpgradeRun(ctx, true); err != nil || !strings.Contains(e.stderr.String(), "before 0.13.0") {
		t.Fatalf("old bastion: %v %s", err, e.stderr)
	}
	f.fleet.absent = false
	// Off: a check-in and nothing else.
	f.fleet.order = api.FleetOrder{Mode: api.FleetOff, IntervalSeconds: 300}
	if err := e.AutoUpgradeRun(ctx, false); err != nil || f.fleet.assets != 0 || read() != "old" {
		t.Fatalf("off: %v", err)
	}
	if n := len(f.fleet.checkins); n != 1 || f.fleet.checkins[0].Version != "0.1.9" || f.fleet.checkins[0].OS != "linux" || f.fleet.checkins[0].Install != api.InstallUser || f.fleet.checkins[0].Result != nil {
		t.Fatalf("check-in: %+v", f.fleet.checkins)
	}
	if !strings.HasPrefix(f.fleet.headers[0], "os=") {
		t.Fatalf("client header %q", f.fleet.headers[0])
	}

	// Ordered, but GitHub disagrees: refused, reported, and not tried again at once.
	f.fleet.order = api.FleetOrder{Mode: api.FleetFollow, Version: "0.2.0", Asset: "aqmas-linux-arm64", SHA256: digest}
	published = strings.Replace(sums.Text(), digest, strings.Repeat("a", 64), 1)
	if err := e.AutoUpgradeRun(ctx, false); err == nil || read() != "old" || f.fleet.assets != 0 {
		t.Fatalf("GitHub disagrees: %v", err)
	}
	last := f.fleet.checkins[len(f.fleet.checkins)-1]
	if last.Result == nil || last.Result.Outcome != api.FleetFailed || last.Result.To != "0.2.0" || !strings.Contains(last.Result.Error, "disagree") {
		t.Fatalf("failure report: %+v", last)
	}
	n := len(f.fleet.checkins)
	if err := e.AutoUpgradeRun(ctx, true); err != nil || len(f.fleet.checkins) != n+1 || !strings.Contains(e.stderr.String(), "next try after") {
		t.Fatalf("backoff: %v %d", err, len(f.fleet.checkins))
	}
	if st, ok := e.readAutoState(); !ok || st.Failures != 1 || st.Version != "0.2.0" {
		t.Fatalf("state: %+v", st)
	}

	// The bastion vouches for another digest than the release has: refused.
	published = sums.Text()
	e.Now = func() time.Time { return time.Now().Add(time.Hour) }
	f.fleet.order.SHA256 = strings.Repeat("c", 64)
	if err := e.AutoUpgradeRun(ctx, false); err == nil || read() != "old" || !strings.Contains(err.Error(), "expected SHA-256 differs") {
		t.Fatalf("wrong digest: %v", err)
	}

	// Everything agrees: upgraded through the verified path, and reported.
	e.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	f.fleet.order.SHA256 = digest
	if err := e.AutoUpgradeRun(ctx, false); err != nil || read() != binary {
		t.Fatalf("upgrade: %v %s", err, e.stderr)
	}
	last = f.fleet.checkins[len(f.fleet.checkins)-1]
	if last.Result == nil || last.Result.Outcome != api.FleetUpgraded || last.Result.From != "0.1.9" || last.Result.To != "0.2.0" || last.Version != "0.2.0" {
		t.Fatalf("success report (it names the version installed now): %+v", last)
	}
	if st, _ := e.readAutoState(); st.Failures != 0 {
		t.Fatalf("state after success: %+v", st)
	}
	if b, _ := os.ReadFile(e.exe + ".prev"); string(b) != "old" {
		t.Fatal("no rollback copy")
	}

	// Never a downgrade, and no download when up to date.
	withVersion(t, "0.2.0")
	assets := f.fleet.assets
	if err := e.AutoUpgradeRun(ctx, true); err != nil || f.fleet.assets != assets || !strings.Contains(e.stderr.String(), "up to date") {
		t.Fatalf("up to date: %v", err)
	}
	withVersion(t, "0.3.0")
	if err := e.AutoUpgradeRun(ctx, false); err != nil || f.fleet.assets != assets || read() != binary {
		t.Fatalf("downgrade: %v", err)
	}
	// A record without this platform's digest is a failure the owner sees, not a guess.
	withVersion(t, "0.1.0")
	f.fleet.order.SHA256 = ""
	if err := e.AutoUpgradeRun(ctx, false); err == nil || !strings.Contains(err.Error(), "no verified digest") || f.fleet.assets != assets {
		t.Fatalf("no digest: %v", err)
	}
}

func TestAutoUpgradeEnableDisableLinux(t *testing.T) {
	withVersion(t, "0.13.0")
	f, e := fleetHost(t)
	f.fleet.order = api.FleetOrder{Mode: api.FleetFollow, Version: "0.13.0"}
	var ran []string
	e.Command = func(name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if name == "loginctl" {
			return "no", nil
		}
		if name == "systemctl" && len(args) > 1 && args[1] == "is-active" {
			return "active", nil
		}
		return "", nil
	}
	ctx := context.Background()
	if err := e.AutoUpgradeEnable(ctx, true, false); err != nil || !strings.Contains(e.stdout.String(), "ExecStart="+e.exe+" autoupgrade run --config-dir "+e.Paths.ConfigDir+"\n") {
		t.Fatalf("print: %v\n%s", err, e.stdout)
	}
	if _, err := os.Stat(e.autoDirs.user); !os.IsNotExist(err) || len(ran) != 0 {
		t.Fatal("--print changed something")
	}
	if err := e.AutoUpgradeEnable(ctx, false, false); err != nil {
		t.Fatalf("enable: %v\n%s", err, e.stderr)
	}
	service, _ := os.ReadFile(filepath.Join(e.autoDirs.user, AutoLabel+".service"))
	timer, _ := os.ReadFile(filepath.Join(e.autoDirs.user, AutoLabel+".timer"))
	if !strings.Contains(string(service), "ExecStart="+e.exe+" autoupgrade run --config-dir "+e.Paths.ConfigDir+"\n") || strings.Contains(string(service), "HOME=/root") || !strings.Contains(string(timer), "OnUnitActiveSec=5min") {
		t.Fatalf("units:\n%s\n%s", service, timer)
	}
	want := []string{"systemctl --user daemon-reload", "systemctl --user enable --now " + AutoLabel + ".timer", "loginctl show-user " + strconv.Itoa(os.Geteuid()) + " --property=Linger --value"}
	if strings.Join(ran, "|") != strings.Join(want, "|") {
		t.Fatalf("ran %q", ran)
	}
	if !strings.Contains(e.stderr.String(), "loginctl enable-linger") || !strings.Contains(e.stderr.String(), "follow the bastion's release, now 0.13.0") {
		t.Fatalf("enable said:\n%s", e.stderr)
	}
	if last := f.fleet.checkins[len(f.fleet.checkins)-1]; last.AutoUpgrade != api.InstallUser {
		t.Fatalf("enable's check-in: %+v", last)
	}
	e.stdout.Reset()
	if err := e.AutoUpgradeStatus(ctx); err != nil || !strings.Contains(e.stdout.String(), "automatic upgrades: on (user timer") || !strings.Contains(e.stdout.String(), "timer: active") || !strings.Contains(e.stdout.String(), "up to date") {
		t.Fatalf("status: %v\n%s", err, e.stdout)
	}
	ran = nil
	if err := e.AutoUpgradeDisable(ctx); err != nil {
		t.Fatal(err)
	}
	if e.autoDirs.enabled() != "" || strings.Join(ran, "|") != "systemctl --user disable --now "+AutoLabel+".timer|systemctl --user daemon-reload" {
		t.Fatalf("disable: %q", ran)
	}
	e.stdout.Reset()
	if err := e.AutoUpgradeStatus(ctx); err != nil || !strings.Contains(e.stdout.String(), "automatic upgrades: off on this host (turn on with: aqmas autoupgrade enable)") {
		t.Fatalf("status after disable: %v\n%s", err, e.stdout)
	}
	// A system timer installed by root cannot be removed by the user.
	if err := os.MkdirAll(e.autoDirs.system, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range e.autoDirs.files(true) {
		os.WriteFile(p, []byte("x"), 0o644)
	}
	if err := e.AutoUpgradeDisable(ctx); err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("user disabling the system timer: %v", err)
	}
}

func TestAutoUpgradeEnableMac(t *testing.T) {
	withVersion(t, "0.13.0")
	f, e := fleetHost(t)
	f.fleet.order = api.FleetOrder{Mode: api.FleetOff}
	e.autoDirs.goos = "darwin"
	e.autoDirs.logs = filepath.Join(t.TempDir(), "Logs")
	var ran []string
	e.Command = func(name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if args[0] == "bootout" {
			return "not loaded", fmt.Errorf("exit status 3")
		}
		return "", nil
	}
	if err := e.AutoUpgradeEnable(context.Background(), false, false); err != nil {
		t.Fatalf("enable: %v\n%s", err, e.stderr)
	}
	plist := filepath.Join(e.autoDirs.user, AutoLabel+".plist")
	b, _ := os.ReadFile(plist)
	for _, s := range []string{"<string>" + e.exe + "</string>", "<string>autoupgrade</string>", "<integer>300</integer>", e.autoDirs.logs} {
		if !strings.Contains(string(b), s) {
			t.Fatalf("plist lacks %q:\n%s", s, b)
		}
	}
	gui := "gui/" + strconv.Itoa(os.Geteuid())
	if strings.Join(ran, "|") != "launchctl bootout "+gui+"/"+AutoLabel+"|launchctl bootstrap "+gui+" "+plist {
		t.Fatalf("ran %q", ran)
	}
	if !strings.Contains(e.stderr.String(), "the owner's order: off") {
		t.Fatalf("said:\n%s", e.stderr)
	}
}

// The system timer's files, as `sudo aqmas autoupgrade enable` writes them: root runs the
// check, with the enrolment of the user who enabled it, named by uid, gid and directory, and
// trusts only the bastion and CA pin that enrolment had when it was enabled.
func TestAutoUpgradeSystemUnits(t *testing.T) {
	pin := "sha256:" + strings.Repeat("ab", 32)
	cfg := &Config{Server: "https://bastion.example.net:8443", ServerCASHA256: pin}
	e := &Env{Paths: Paths{ConfigDir: "/root/.config/aqmas"}, Invoker: &Invoker{UID: 1000, GID: 1000, Name: "alice", Home: "/home/alice", ConfigDir: "/home/alice/.config/aqmas"}}
	args, err := e.runArgs(true, cfg)
	if err != nil {
		t.Fatal(err)
	}
	service, timer, err := systemdUnits("/usr/local/bin/aqmas", args, true)
	if err != nil {
		t.Fatal(err)
	}
	want := "ExecStart=/usr/local/bin/aqmas autoupgrade run --uid 1000 --gid 1000 --config-dir /home/alice/.config/aqmas --server https://bastion.example.net:8443 --ca-pin " + pin + "\n"
	if !strings.Contains(service, want) || !strings.Contains(service, "Environment=HOME=/root\n") || !strings.Contains(service, "After=network-online.target") || !strings.Contains(timer, "WantedBy=timers.target") || !strings.Contains(timer, "RandomizedDelaySec=4min") {
		t.Fatalf("units:\n%s\n%s", service, timer)
	}
	// A root timer takes no [github] setting from the user's configuration.
	if _, err := e.runArgs(true, &Config{Server: cfg.Server, ServerCASHA256: pin, GitHub: release.Source{API: "https://gh.example.net"}}); err == nil || !strings.Contains(err.Error(), "[github]") {
		t.Fatalf("[github] accepted: %v", err)
	}
	if _, err := e.runArgs(true, nil); err == nil {
		t.Fatal("a system timer without an enrolment to pin")
	}
	// Root's own enrolment, and a user timer: the directory is always named.
	root := &Env{Paths: Paths{ConfigDir: "/srv/aqmas-root"}}
	if args, _ := root.runArgs(true, cfg); strings.Join(args, " ") != "autoupgrade run --config-dir /srv/aqmas-root" {
		t.Fatalf("root's own args %q", args)
	}
	user := &Env{Paths: Paths{ConfigDir: "/home/alice/.config/aqmas"}}
	if args, _ := user.runArgs(false, cfg); strings.Join(args, " ") != "autoupgrade run --config-dir /home/alice/.config/aqmas" {
		t.Fatalf("user args %q", args)
	}
	userService, _, _ := systemdUnits("/home/alice/.local/bin/aqmas", []string{"autoupgrade", "run"}, false)
	if strings.Contains(userService, "network-online") {
		t.Fatalf("user unit names network-online.target:\n%s", userService)
	}
	if _, _, err := systemdUnits("/home/a b/aqmas", []string{"autoupgrade", "run"}, false); err == nil {
		t.Fatal("unsafe path written into a unit")
	}
	if _, _, err := systemdUnits("/usr/local/bin/aqmas", []string{"--server", "https://x/$HOME%i"}, true); err == nil {
		t.Fatal("systemd specifiers written into a unit")
	}
	p, err := launchdPlist("/usr/local/bin/aqmas", args, true, "/Library/Logs/aqmas-autoupgrade.log")
	if err != nil || !strings.Contains(p, "<string>/var/root</string>") || !strings.Contains(p, "<string>--ca-pin</string>") {
		t.Fatalf("plist: %v\n%s", err, p)
	}
	if p, _ := launchdPlist("/Users/a&b/aqmas", nil, false, "/tmp/x.log"); !strings.Contains(p, "/Users/a&amp;b/aqmas") {
		t.Fatalf("plist escaping:\n%s", p)
	}
}

// A root timer of a user's enrolment (e.Pinned): it trusts the bastion and CA pin root wrote
// into the unit, never what the user's configuration says now; it takes only the client
// certificate and key from there. Anything running as the user can rewrite that
// configuration, so a change is refused (and told to the pinned bastion), not followed.
func TestAutoUpgradePinned(t *testing.T) {
	withVersion(t, "0.1.9")
	f, e := fleetHost(t)
	const binary = "new executable"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))
	sums := release.Sums{}
	for _, a := range release.Assets {
		sums[a] = digest
	}
	gh := fakeGitHub(t, "0.2.0", func() string { return sums.Text() })
	f.fleet.latest = release.Metadata{Version: "0.2.0", Commit: strings.Repeat("b", 40), GitHub: sums}
	f.fleet.binary = binary
	f.fleet.order = api.FleetOrder{Mode: api.FleetFollow, Version: "0.2.0", Asset: "aqmas-linux-arm64", SHA256: digest}
	good, err := LoadConfig(e.Paths)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := LoadTrust(good)
	if err != nil {
		t.Fatal(err)
	}
	e.Pinned = &TimerPin{Server: good.Server, Pin: trust.Pin}
	e.timerGitHub = release.Source{API: gh.URL}
	ctx := context.Background()
	read := func() string { b, _ := os.ReadFile(e.exe); return string(b) }
	edit := func(change func(*Config)) {
		c := *good
		change(&c)
		if err := SaveConfig(e.Paths, &c); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(what, says string) {
		t.Helper()
		n := len(f.fleet.checkins)
		err := e.AutoUpgradeRun(ctx, false)
		if err == nil || !strings.Contains(err.Error(), says) || read() != "old" || f.fleet.assets != 0 {
			t.Fatalf("%s: %v", what, err)
		}
		// Reported to the pinned bastion (the fake one), as one failed check-in.
		if len(f.fleet.checkins) != n+1 || f.fleet.checkins[n].Result == nil || !strings.Contains(f.fleet.checkins[n].Result.Error, says) {
			t.Fatalf("%s: report %+v", what, f.fleet.checkins[n:])
		}
	}
	// The user (or an agent running as the user) points the enrolment elsewhere.
	edit(func(c *Config) { c.Server = "https://attacker.example.net:8443" })
	refused("changed server", "server changed")
	edit(func(c *Config) { c.ServerCA, c.ServerCASHA256 = "", "sha256:"+strings.Repeat("cd", 32) })
	refused("changed CA pin", "CA pin changed")
	edit(func(c *Config) { c.GitHub = release.Source{API: "http://127.0.0.1:1"} })
	refused("[github] added", "[github] changed")

	// The pin, not the user's CA file, decides whom the timer talks to: with a pin that is
	// not the bastion's CA, nothing is reached and nothing installed. That is a failure of
	// trust (logged once, exit 1), never a quiet "unreachable".
	zero := FormatPin(make([]byte, 32))
	edit(func(c *Config) { c.ServerCASHA256 = zero; c.ServerCA = "" })
	e.Pinned = &TimerPin{Server: good.Server, Pin: make([]byte, 32)}
	n := len(f.fleet.checkins)
	e.stderr.Reset()
	for i := 0; i < 3; i++ {
		err := e.AutoUpgradeRun(ctx, false)
		var rep *ReportedError
		if !errors.As(err, &rep) || !strings.Contains(err.Error(), "TLS handshake failed on a certificate") || !strings.Contains(err.Error(), "pinned CA") || read() != "old" || len(f.fleet.checkins) != n {
			t.Fatalf("wrong pin, run %d: %v", i, err)
		}
	}
	if c := strings.Count(e.stderr.String(), "TLS handshake failed on a certificate"); c != 1 {
		t.Fatalf("logged %d times:\n%s", c, e.stderr)
	}
	if st, _ := e.readAutoState(); st.Problem == "" || st.Unreachable != "" {
		t.Fatalf("state: %+v", st)
	}
	edit(func(*Config) {})
	e.Pinned = &TimerPin{Server: good.Server, Pin: trust.Pin}

	// GitHub unreachable from the host: a failed attempt, never a single-source install.
	e.timerGitHub = release.Source{API: "http://127.0.0.1:1"}
	if err := e.AutoUpgradeRun(ctx, false); err == nil || !strings.Contains(err.Error(), "GitHub verification") || read() != "old" || f.fleet.assets != 0 {
		t.Fatalf("GitHub unreachable: %v", err)
	}
	// Everything as pinned: upgraded.
	e.timerGitHub = release.Source{API: gh.URL}
	e.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if err := e.AutoUpgradeRun(ctx, false); err != nil || read() != binary {
		t.Fatalf("pinned upgrade: %v %s", err, e.stderr)
	}

	// The enrolment is gone: refused, and root's own enrolment is not used instead.
	e.Paths.ConfigDir = filepath.Join(t.TempDir(), "gone")
	if err := e.AutoUpgradeRun(ctx, false); err == nil || !strings.Contains(err.Error(), "is gone") {
		t.Fatalf("enrolment gone: %v", err)
	}
}

// Whose enrolment a root timer uses: exactly the uid and directory in the unit, still owned
// by that uid; never root's own, never from the environment.
func TestTimerInvoker(t *testing.T) {
	old := lookupHome
	t.Cleanup(func() { lookupHome = old })
	lookupHome = func(uid int) (string, string, error) { return "alice", "/home/alice", nil }
	me := os.Getuid()
	if me == 0 {
		t.Skip("run as root")
	}
	dir := filepath.Join(t.TempDir(), "aqmas")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := TimerInvoker(me, os.Getgid(), dir, me); err == nil {
		t.Fatal("not root, accepted")
	}
	inv, err := TimerInvoker(me, os.Getgid(), dir, 0)
	if err != nil || inv.UID != me || inv.ConfigDir != dir || inv.Name != "alice" || inv.Paths().ConfigDir != dir {
		t.Fatalf("invoker: %+v %v", inv, err)
	}
	for name, c := range map[string]struct {
		uid  int
		dir  string
		says string
	}{
		"another uid":  {me + 1, dir, "not owned by uid"},
		"gone":         {me, filepath.Join(dir, "missing"), "is gone"},
		"relative":     {me, "aqmas", "absolute"},
		"unclean":      {me, dir + "/../aqmas", "absolute"},
		"root":         {0, dir, "--uid"},
		"not a dir":    {me, filepath.Join(dir, "file"), "not a directory"},
		"through link": {me, filepath.Join(dir, "link"), "not a directory"},
	} {
		os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o600)
		os.Symlink(dir, filepath.Join(dir, "link"))
		if _, err := TimerInvoker(c.uid, os.Getgid(), c.dir, 0); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseTimerPin("http://bastion:8443", "sha256:"+strings.Repeat("ab", 32)); err == nil {
		t.Error("plain http pinned")
	}
	if _, err := ParseTimerPin("https://bastion.example.net:8443", "sha256:xyz"); err == nil {
		t.Error("bad pin")
	}
}

// The root timer's identity for real: run only as root under sudo (`sudo ./client.test
// -test.run TestTimerInvokerAsRoot`), skipped otherwise. The directory named in the unit,
// owned by the user, is used after giving up root; a missing one is refused.
func TestTimerInvokerAsRoot(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SUDO_UID") == "" || os.Getenv("SUDO_UID") == "0" {
		t.Skip("needs root through sudo")
	}
	uid, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
	base := t.TempDir()
	// t.TempDir's parent is root's 0700: the dropped user must be able to reach the directory,
	// as they reach their own home in real use.
	for _, d := range []string{filepath.Dir(base), base} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(base, "aqmas")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := TimerInvoker(uid, gid, dir, 0); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("root-owned directory accepted: %v", err)
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	inv, err := TimerInvoker(uid, gid, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	elevate, err := inv.Drop()
	if err != nil {
		t.Fatal(err)
	}
	// A failure below must not leave the test running as the user (the cleanup needs root).
	defer func() {
		if os.Geteuid() != 0 {
			_ = elevate()
		}
	}()
	if os.Geteuid() != uid {
		t.Fatalf("euid %d", os.Geteuid())
	}
	if err := os.WriteFile(filepath.Join(dir, "probe"), []byte("x"), 0o600); err != nil {
		t.Fatalf("the user cannot write their own directory: %v", err)
	}
	if err := elevate(); err != nil || os.Geteuid() != 0 {
		t.Fatalf("root not restored: %v", err)
	}
	if _, err := TimerInvoker(uid, gid, filepath.Join(base, "gone"), 0); err == nil || !strings.Contains(err.Error(), "is gone") {
		t.Fatalf("missing enrolment: %v", err)
	}
}

// An unreachable bastion is logged once and does not fail the timer each time; a manual
// upgrade clears an old failure from `status`.
func TestAutoUpgradeUnreachableAndStale(t *testing.T) {
	withVersion(t, "0.2.0")
	f, e := fleetHost(t)
	f.fleet.order = api.FleetOrder{Mode: api.FleetFollow, Version: "0.2.0"}
	ctx := context.Background()
	st := autoState{Version: "0.2.0", Failures: 3, Next: time.Now().Add(time.Hour).Unix()}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(e.autoStatePath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.AutoUpgradeStatus(ctx); err != nil || strings.Contains(e.stdout.String(), "failed") {
		t.Fatalf("stale failure shown: %v\n%s", err, e.stdout)
	}
	if err := e.AutoUpgradeRun(ctx, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.readAutoState(); got.Failures != 0 || got.Version != "" {
		t.Fatalf("state after reaching the target: %+v", got)
	}
	f.srv.Close()
	e.stderr.Reset()
	for i := 0; i < 3; i++ {
		if err := e.AutoUpgradeRun(ctx, false); err != nil {
			t.Fatalf("unreachable run %d: %v", i, err)
		}
	}
	if n := strings.Count(e.stderr.String(), "cannot reach the bastion"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, e.stderr)
	}
	if got, _ := e.readAutoState(); got.Unreachable == "" || got.UnreachableSince == 0 {
		t.Fatalf("state: %+v", got)
	}
}

func TestAutoUpgradeRefusals(t *testing.T) {
	withVersion(t, "0.13.0")
	_, e := fleetHost(t)
	// A user install enabled with sudo would make root write into the user's directories.
	e.Elevate = func() error { return nil }
	if err := e.AutoUpgradeEnable(context.Background(), false, false); err == nil || !strings.Contains(err.Error(), "without sudo") {
		t.Fatalf("user install under sudo: %v", err)
	}
	if _, err := os.Stat(e.autoDirs.user); !os.IsNotExist(err) {
		t.Fatal("wrote the timer anyway")
	}
}

func TestBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: 5 * time.Minute, 2: 10 * time.Minute, 4: 40 * time.Minute, 7: 320 * time.Minute, 8: 6 * time.Hour, 50: 6 * time.Hour} {
		if got := backoff(n); got != want {
			t.Errorf("backoff(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestClientInfoHeader(t *testing.T) {
	c, ok := api.ParseClientHeader(api.ClientInfo{OS: "darwin", Arch: "arm64", Install: "system", AutoUpgrade: "system"}.Header())
	if !ok || c.OS != "darwin" || c.AutoUpgrade != "system" {
		t.Fatalf("round trip: %+v %v", c, ok)
	}
	if c, ok := api.ParseClientHeader("os=linux; arch=amd64; install=user; autoupgrade=off; future=x"); !ok || c.AutoUpgrade != "" || c.Install != "user" {
		t.Fatalf("unknown key: %+v %v", c, ok)
	}
	for _, bad := range []string{"", "os=Linux", "os=linux; os=linux", "install=root", "os", "os=linux;arch=a b"} {
		if _, ok := api.ParseClientHeader(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if v, ok := api.ClientVersion("aqmas/0.13.0"); !ok || v != "0.13.0" {
		t.Fatal("version")
	}
	for _, ua := range []string{"curl/8.0", "aqmas/", "aqmas/0.13.0 extra", "Go-http-client/1.1"} {
		if _, ok := api.ClientVersion(ua); ok {
			t.Errorf("version from %q", ua)
		}
	}
	if !strings.Contains(clientHeader(), "os="+runtime.GOOS) {
		t.Fatalf("header %q", clientHeader())
	}
}

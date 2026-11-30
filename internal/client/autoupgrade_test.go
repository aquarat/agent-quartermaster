package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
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
	if last.Result == nil || last.Result.Outcome != api.FleetUpgraded || last.Result.From != "0.1.9" || last.Result.To != "0.2.0" {
		t.Fatalf("success report: %+v", last)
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
	if err := e.AutoUpgradeEnable(ctx, true); err != nil || !strings.Contains(e.stdout.String(), "ExecStart="+e.exe+" autoupgrade run --config-dir "+e.Paths.ConfigDir+"\n") {
		t.Fatalf("print: %v\n%s", err, e.stdout)
	}
	if _, err := os.Stat(e.autoDirs.user); !os.IsNotExist(err) || len(ran) != 0 {
		t.Fatal("--print changed something")
	}
	if err := e.AutoUpgradeEnable(ctx, false); err != nil {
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
	if err := e.AutoUpgradeEnable(context.Background(), false); err != nil {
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
// check, with the enrolment of the user who enabled it, named by uid and gid.
func TestAutoUpgradeSystemUnits(t *testing.T) {
	e := &Env{Invoker: &Invoker{UID: 1000, GID: 1000, Name: "alice", Home: "/home/alice", ConfigDir: "/home/alice/.config/aqmas"}}
	service, timer, err := systemdUnits("/usr/local/bin/aqmas", e.runArgs(true), true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(service, "ExecStart=/usr/local/bin/aqmas autoupgrade run --uid 1000 --gid 1000\n") || !strings.Contains(service, "Environment=HOME=/root\n") || !strings.Contains(timer, "WantedBy=timers.target") {
		t.Fatalf("units:\n%s\n%s", service, timer)
	}
	e.Invoker.ConfigDir = "/srv/aqmas-config"
	if args := strings.Join(e.runArgs(true), " "); args != "autoupgrade run --uid 1000 --gid 1000 --config-dir /srv/aqmas-config" {
		t.Fatalf("args %q", args)
	}
	if args := strings.Join(e.runArgs(false), " "); args != "autoupgrade run" {
		t.Fatalf("user args %q", args)
	}
	if _, _, err := systemdUnits("/home/a b/aqmas", []string{"autoupgrade", "run"}, false); err == nil {
		t.Fatal("unsafe path written into a unit")
	}
	p, err := launchdPlist("/usr/local/bin/aqmas", e.runArgs(true), true, "/Library/Logs/aqmas-autoupgrade.log")
	if err != nil || !strings.Contains(p, "<string>/var/root</string>") || !strings.Contains(p, "<string>--config-dir</string>") {
		t.Fatalf("plist: %v\n%s", err, p)
	}
	if p, _ := launchdPlist("/Users/a&b/aqmas", nil, false, "/tmp/x.log"); !strings.Contains(p, "/Users/a&amp;b/aqmas") {
		t.Fatalf("plist escaping:\n%s", p)
	}
}

func TestAutoUpgradeRefusals(t *testing.T) {
	withVersion(t, "0.13.0")
	_, e := fleetHost(t)
	// A user install enabled with sudo would make root write into the user's directories.
	e.Elevate = func() error { return nil }
	if err := e.AutoUpgradeEnable(context.Background(), false); err == nil || !strings.Contains(err.Error(), "without sudo") {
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

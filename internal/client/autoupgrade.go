package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/release"
)

// Automatic fleet upgrades, the host's side (docs/UPDATES.md "Automatic fleet upgrades").
//
// The bastion never connects to a host. `aqmas autoupgrade enable` installs a timer on this
// machine (a systemd user timer or launchd agent for an install the user owns, a system
// timer or launchd daemon run as root for a root-owned install). Every few minutes the timer
// runs `aqmas autoupgrade run`, which checks in with the host's own enrolment and, when the
// owner has ordered fleet upgrades, runs exactly the verified path of `aqmas upgrade --yes
// --expect-sha256 <the digest the bastion vouches for>`: the bastion's verified record, the
// host's own check against GitHub's SHA256SUMS, the install directory checks, never a
// downgrade and never --allow-single-source. A root timer reads the enrolment of the user
// who enabled it exactly as `sudo aqmas upgrade` does (sudo.go): everything but the final
// replacement runs as that user.

// AutoLabel names the timer: the systemd units aqmas-autoupgrade.{service,timer} and the
// launchd job aqmas-autoupgrade.
const AutoLabel = "aqmas-autoupgrade"

// autoInterval is how often the timer runs.
const autoInterval = 5 * time.Minute

// autoBackoffMax caps the wait after repeated failures for one release.
const autoBackoffMax = 6 * time.Hour

// autoDirs are where the timer's files go on this machine.
type autoDirs struct {
	goos   string
	user   string // systemd user unit directory, or ~/Library/LaunchAgents
	system string // /etc/systemd/system, or /Library/LaunchDaemons
	logs   string // macOS: the user's ~/Library/Logs
}

func defaultAutoDirs(getenv func(string) string) (autoDirs, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return autoDirs{}, err
	}
	switch runtime.GOOS {
	case "linux":
		cfg := getenv("XDG_CONFIG_HOME")
		if cfg == "" || !filepath.IsAbs(cfg) {
			cfg = filepath.Join(home, ".config")
		}
		return autoDirs{goos: "linux", user: filepath.Join(cfg, "systemd", "user"), system: "/etc/systemd/system"}, nil
	case "darwin":
		return autoDirs{goos: "darwin", user: filepath.Join(home, "Library", "LaunchAgents"), system: "/Library/LaunchDaemons", logs: filepath.Join(home, "Library", "Logs")}, nil
	}
	return autoDirs{}, fmt.Errorf("automatic upgrades are not supported on %s", runtime.GOOS)
}

func (e *Env) dirs() (autoDirs, error) {
	if e.autoDirs != nil {
		return *e.autoDirs, nil
	}
	getenv := e.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	return defaultAutoDirs(getenv)
}

// files are the timer's files in dir, by kind.
func (d autoDirs) files(system bool) []string {
	dir := d.user
	if system {
		dir = d.system
	}
	if d.goos == "darwin" {
		return []string{filepath.Join(dir, AutoLabel+".plist")}
	}
	return []string{filepath.Join(dir, AutoLabel+".service"), filepath.Join(dir, AutoLabel+".timer")}
}

// enabled says which timer is installed: api.InstallSystem, api.InstallUser or "".
func (d autoDirs) enabled() string {
	present := func(system bool) bool {
		for _, f := range d.files(system) {
			if _, err := os.Lstat(f); err != nil {
				return false
			}
		}
		return true
	}
	switch {
	case d.system != "" && present(true):
		return api.InstallSystem
	case d.user != "" && present(false):
		return api.InstallUser
	}
	return ""
}

// installKind classifies the directory of the running executable: root-controlled (the
// condition `sudo aqmas upgrade` checks), the user's own, or anything else.
func installKind(path string) string {
	dir := filepath.Dir(path)
	st, err := os.Stat(dir)
	if err != nil {
		return api.InstallOther
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return api.InstallOther
	case sys.Uid == 0:
		if installCheck(dir) == nil {
			return api.InstallSystem
		}
		return api.InstallOther
	case int(sys.Uid) == os.Geteuid():
		return api.InstallUser
	}
	return api.InstallOther
}

func (e *Env) exePath() (string, error) {
	if e.exe != "" {
		return e.exe, nil
	}
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

func (e *Env) platform() (string, string) {
	if e.goos != "" {
		return e.goos, e.goarch
	}
	return runtime.GOOS, runtime.GOARCH
}

// clientInfo describes this CLI now.
func (e *Env) clientInfo(path string) api.ClientInfo {
	goos, goarch := e.platform()
	c := api.ClientInfo{OS: goos, Arch: goarch, Install: api.InstallOther}
	if path != "" {
		c.Install = installKind(path)
	}
	if d, err := e.dirs(); err == nil {
		c.AutoUpgrade = d.enabled()
	}
	if !c.Valid() {
		return api.ClientInfo{}
	}
	return c
}

var clientHeaderOnce = sync.OnceValue(func() string {
	e := &Env{Getenv: os.Getenv}
	path, err := e.exePath()
	if err != nil {
		path = ""
	}
	return e.clientInfo(path).Header()
})

// clientHeader is the api.ClientHeader value of this process (computed once).
func clientHeader() string { return clientHeaderOnce() }

func (e *Env) command(name string, args ...string) (string, error) {
	if e.Command != nil {
		return e.Command(name, args...)
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ---- the timer's files ----

// unitSafe is what this code writes into a systemd unit line unquoted.
var unitSafe = regexp.MustCompile(`^[A-Za-z0-9/._@+-]+$`)

const docsURL = "https://github.com/aquarat/agent-quartermaster/blob/main/docs/UPDATES.md"

// systemdUnits returns the service and timer. A system service runs as root with HOME set
// (systemd sets none for root services); it gives up root itself for everything but the
// replacement.
func systemdUnits(exe string, args []string, system bool) (service, timer string, err error) {
	for _, w := range append([]string{exe}, args...) {
		if !unitSafe.MatchString(w) {
			return "", "", fmt.Errorf("%q cannot be written into a systemd unit safely (only letters, digits and / . _ @ + - are); install aqmas in a plainer path", w)
		}
	}
	var b strings.Builder
	b.WriteString("# Written by `aqmas autoupgrade enable`; removed by `aqmas autoupgrade disable`.\n")
	b.WriteString("[Unit]\nDescription=aqmas: upgrade this CLI when the owner has ordered fleet upgrades\nDocumentation=" + docsURL + "\n")
	b.WriteString("Wants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\n")
	b.WriteString("ExecStart=" + strings.Join(append([]string{exe}, args...), " ") + "\n")
	if system {
		b.WriteString("Environment=HOME=/root\nPrivateTmp=yes\n")
	}
	b.WriteString("NoNewPrivileges=yes\nTimeoutStartSec=15min\n")
	timer = "# Written by `aqmas autoupgrade enable`; removed by `aqmas autoupgrade disable`.\n" +
		"[Unit]\nDescription=aqmas: check every 5 minutes whether the owner has ordered fleet upgrades\nDocumentation=" + docsURL + "\n\n" +
		"[Timer]\nOnActiveSec=1min\nOnUnitActiveSec=5min\nRandomizedDelaySec=1min\n\n[Install]\nWantedBy=timers.target\n"
	return b.String(), timer, nil
}

func xmlText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// launchdPlist is the launchd job: a LaunchAgent for a user install, a LaunchDaemon (run as
// root, HOME set) for a system-wide one.
func launchdPlist(exe string, args []string, system bool, logFile string) (string, error) {
	for _, w := range append([]string{exe, logFile}, args...) {
		if w == "" || strings.ContainsAny(w, "\x00\n\r") || !utf8Valid(w) {
			return "", fmt.Errorf("%q cannot be written into a launchd job", w)
		}
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<!-- Written by `aqmas autoupgrade enable`; removed by `aqmas autoupgrade disable`. -->\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	b.WriteString("\t<key>Label</key>\n\t<string>" + AutoLabel + "</string>\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range append([]string{exe}, args...) {
		b.WriteString("\t\t<string>" + xmlText(a) + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	b.WriteString(fmt.Sprintf("\t<key>StartInterval</key>\n\t<integer>%d</integer>\n", int(autoInterval/time.Second)))
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>ProcessType</key>\n\t<string>Background</string>\n")
	if system {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>HOME</key>\n\t\t<string>/var/root</string>\n\t</dict>\n")
	}
	b.WriteString("\t<key>StandardOutPath</key>\n\t<string>" + xmlText(logFile) + "</string>\n")
	b.WriteString("\t<key>StandardErrorPath</key>\n\t<string>" + xmlText(logFile) + "</string>\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.String(), nil
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }

// timerFiles are the files `enable` writes, by path, in the order they are written.
func timerFiles(d autoDirs, exe string, args []string, system bool) ([][2]string, error) {
	paths := d.files(system)
	if d.goos == "darwin" {
		log := filepath.Join(d.logs, AutoLabel+".log")
		if system {
			log = "/Library/Logs/" + AutoLabel + ".log"
		}
		p, err := launchdPlist(exe, args, system, log)
		if err != nil {
			return nil, err
		}
		return [][2]string{{paths[0], p}}, nil
	}
	service, timer, err := systemdUnits(exe, args, system)
	if err != nil {
		return nil, err
	}
	return [][2]string{{paths[0], service}, {paths[1], timer}}, nil
}

// runArgs is what the timer runs. A system timer of a user's enrolment names that user,
// as `sudo` did when it was enabled.
func (e *Env) runArgs(system bool) []string {
	args := []string{"autoupgrade", "run"}
	if inv := e.Invoker; system && inv != nil {
		args = append(args, "--uid", strconv.Itoa(inv.UID), "--gid", strconv.Itoa(inv.GID))
		if inv.Home == "" || inv.ConfigDir != filepath.Join(inv.Home, ".config", "aqmas") {
			args = append(args, "--config-dir", inv.ConfigDir)
		}
	} else if !system && e.Paths.ConfigDir != "" {
		// A timer does not see the shell's AQMAS_CONFIG_DIR or XDG_CONFIG_HOME: an enrolment
		// anywhere but ~/.config/aqmas is named.
		if home, err := os.UserHomeDir(); err != nil || e.Paths.ConfigDir != filepath.Join(home, ".config", "aqmas") {
			args = append(args, "--config-dir", e.Paths.ConfigDir)
		}
	}
	return args
}

func (e *Env) asRoot() bool { return e.Elevate != nil || os.Geteuid() == 0 }

// ---- enable, disable, status ----

// AutoUpgradeEnable installs and starts the timer for this install. printOnly prints the
// files instead and changes nothing.
func (e *Env) AutoUpgradeEnable(ctx context.Context, printOnly bool) error {
	path, err := e.exePath()
	if err != nil {
		return err
	}
	d, err := e.dirs()
	if err != nil {
		return err
	}
	kind := installKind(path)
	system := kind == api.InstallSystem
	switch {
	case kind == api.InstallOther:
		return fmt.Errorf("%s is neither in a directory you own nor in a root-controlled one (owned by root, writable by nobody else), so it cannot upgrade itself: install aqmas in ~/.local/bin (Help → Install aqmas) and enable automatic upgrades there", path)
	case !system && e.asRoot():
		return fmt.Errorf("%s is a user install (in a directory its user owns): enable automatic upgrades as that user, without sudo", path)
	case system && !e.asRoot() && !printOnly:
		return fmt.Errorf("%s is a system-wide install: run `sudo %s autoupgrade enable`. The timer then runs as root but uses your enrolment, as `sudo aqmas upgrade` does, and only the replacement runs as root", path, path)
	}
	files, err := timerFiles(d, path, e.runArgs(system), system)
	if err != nil {
		return err
	}
	if printOnly {
		for _, f := range files {
			fmt.Fprintf(e.Stdout, "# %s\n%s\n", f[0], f[1])
		}
		if system && e.Invoker == nil && !e.asRoot() {
			e.logf("run with sudo to see the timer as it will be written: it then names your uid and gid, whose enrolment it uses")
		}
		return nil
	}
	if d.goos == "linux" && e.Command == nil {
		if _, err := exec.LookPath("systemctl"); err != nil {
			return fmt.Errorf("this machine has no systemd (systemctl not found). Run `%s autoupgrade run` every 5 minutes from cron instead, for example: */5 * * * * %s autoupgrade run", path, path)
		}
	}
	// The timer is no use without an enrolment it can read: load it now, as this user.
	_, c, err := e.authedClient()
	if err != nil {
		return fmt.Errorf("automatic upgrades check in with this host's enrolment, which cannot be used: %w", err)
	}
	if system && e.Elevate != nil {
		// Everything so far ran as the user who called sudo. Writing the system timer is root's.
		if err = e.Elevate(); err != nil {
			return err
		}
		e.Elevate = nil
	}
	if err = e.installTimer(d, files, system); err != nil {
		return err
	}
	where := "a systemd user timer"
	switch {
	case d.goos == "darwin" && system:
		where = "a launchd daemon (run as root)"
	case d.goos == "darwin":
		where = "a launchd agent (runs while you are logged in)"
	case system:
		where = "a systemd system timer (run as root)"
	}
	e.logf("automatic upgrades enabled: %s runs `%s` every 5 minutes (%s)", where, strings.Join(append([]string{path}, e.runArgs(system)...), " "), files[0][0])
	if system && e.Invoker != nil {
		e.logf("it uses the enrolment of %s in %s; only the replacement of %s runs as root", e.Invoker.Name, e.Invoker.ConfigDir, path)
	}
	if d.goos == "linux" && !system {
		if out, err := e.command("loginctl", "show-user", strconv.Itoa(os.Geteuid()), "--property=Linger", "--value"); err != nil || strings.TrimSpace(out) != "yes" {
			e.logf("note: a user timer runs only while you are logged in. To run it always: loginctl enable-linger %s", e.userName())
		}
	}
	e.reportOrder(ctx, c, path)
	return nil
}

// installTimer writes the files and starts the timer.
func (e *Env) installTimer(d autoDirs, files [][2]string, system bool) error {
	if !system {
		if err := os.MkdirAll(filepath.Dir(files[0][0]), 0o755); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := writeFileAtomic(f[0], []byte(f[1]), 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", f[0], err)
		}
	}
	steps := e.activate(d, files, system)
	for _, s := range steps {
		if out, err := e.command(s[0], s[1:]...); err != nil && !(s[0] == "launchctl" && s[1] == "bootout") {
			return fmt.Errorf("%s failed: %v %s (the files are written: run it by hand, or `aqmas autoupgrade disable` to remove them)", strings.Join(s, " "), err, sanitize(out))
		}
	}
	return nil
}

func (e *Env) activate(d autoDirs, files [][2]string, system bool) [][]string {
	if d.goos == "darwin" {
		domain := "system"
		if !system {
			domain = "gui/" + strconv.Itoa(os.Geteuid())
		}
		return [][]string{{"launchctl", "bootout", domain + "/" + AutoLabel}, {"launchctl", "bootstrap", domain, files[0][0]}}
	}
	sc := []string{"systemctl"}
	if !system {
		sc = append(sc, "--user")
	}
	return [][]string{append(sc[:len(sc):len(sc)], "daemon-reload"), append(sc[:len(sc):len(sc)], "enable", "--now", AutoLabel+".timer")}
}

func (e *Env) deactivate(d autoDirs, system bool) [][]string {
	if d.goos == "darwin" {
		domain := "system"
		if !system {
			domain = "gui/" + strconv.Itoa(os.Geteuid())
		}
		return [][]string{{"launchctl", "bootout", domain + "/" + AutoLabel}}
	}
	sc := []string{"systemctl"}
	if !system {
		sc = append(sc, "--user")
	}
	return [][]string{append(sc[:len(sc):len(sc)], "disable", "--now", AutoLabel+".timer")}
}

// AutoUpgradeDisable stops and removes the timer.
func (e *Env) AutoUpgradeDisable(ctx context.Context) error {
	path, err := e.exePath()
	if err != nil {
		return err
	}
	d, err := e.dirs()
	if err != nil {
		return err
	}
	kind := d.enabled()
	switch {
	case kind == "":
		e.logf("automatic upgrades are not enabled on this host")
		return nil
	case kind == api.InstallSystem && !e.asRoot():
		return fmt.Errorf("the system timer is enabled: run `sudo %s autoupgrade disable`", path)
	case kind == api.InstallUser && e.asRoot():
		return errors.New("the timer of a user install is disabled by that user, without sudo")
	}
	system := kind == api.InstallSystem
	if system && e.Elevate != nil {
		if err = e.Elevate(); err != nil {
			return err
		}
		e.Elevate = nil
	}
	for _, s := range e.deactivate(d, system) {
		if out, err := e.command(s[0], s[1:]...); err != nil {
			e.logf("%s: %v %s (continuing)", strings.Join(s, " "), err, sanitize(out))
		}
	}
	for _, f := range d.files(system) {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if d.goos == "linux" {
		reload := []string{"systemctl", "daemon-reload"}
		if !system {
			reload = []string{"systemctl", "--user", "daemon-reload"}
		}
		if out, err := e.command(reload[0], reload[1:]...); err != nil {
			e.logf("%s: %v %s", strings.Join(reload, " "), err, sanitize(out))
		}
	}
	if !system {
		_ = os.Remove(filepath.Join(e.Paths.ConfigDir, "autoupgrade-state"))
	}
	e.logf("automatic upgrades disabled (%s timer removed)", kind)
	if system && d.user != "" {
		if d2 := (autoDirs{goos: d.goos, user: d.user}); d2.enabled() != "" {
			e.logf("a user timer is installed too: run `%s autoupgrade disable` without sudo to remove it", path)
		}
	}
	return nil
}

// AutoUpgradeStatus prints what this host does and what the owner ordered.
func (e *Env) AutoUpgradeStatus(ctx context.Context) error {
	path, err := e.exePath()
	if err != nil {
		return err
	}
	goos, goarch := e.platform()
	kind := installKind(path)
	words := map[string]string{api.InstallUser: "a user install (upgrades without sudo)", api.InstallSystem: "a system-wide install (upgraded as root)", api.InstallOther: "in a directory that is neither yours nor root-controlled (cannot upgrade itself)"}
	fmt.Fprintf(e.Stdout, "aqmas %s (%s/%s) at %s: %s\n", Version, goos, goarch, path, words[kind])
	d, derr := e.dirs()
	enabled := ""
	if derr == nil {
		enabled = d.enabled()
	}
	switch enabled {
	case "":
		hint := "aqmas autoupgrade enable"
		if kind == api.InstallSystem {
			hint = "sudo " + path + " autoupgrade enable"
		}
		fmt.Fprintf(e.Stdout, "automatic upgrades: off on this host (turn on with: %s)\n", hint)
	default:
		fmt.Fprintf(e.Stdout, "automatic upgrades: on (%s timer, %s)\n", enabled, d.files(enabled == api.InstallSystem)[0])
		if d.goos == "linux" {
			args := []string{"is-active", AutoLabel + ".timer"}
			if enabled == api.InstallUser {
				args = append([]string{"--user"}, args...)
			}
			out, _ := e.command("systemctl", args...)
			fmt.Fprintf(e.Stdout, "timer: %s\n", sanitize(firstLine(out)))
		}
	}
	if st, ok := e.readAutoState(); ok && st.Failures > 0 {
		fmt.Fprintf(e.Stdout, "last attempt: upgrading to %s failed %d time(s); next try after %s\n", st.Version, st.Failures, time.Unix(st.Next, 0).Format(time.RFC3339))
	}
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	order, err := e.checkin(ctx, c, path, nil)
	switch {
	case plainNotFound(err):
		fmt.Fprintln(e.Stdout, "the owner's order: unknown (the bastion runs a version before 0.13.0, which has no fleet upgrades)")
		return nil
	case err != nil:
		return err
	}
	fmt.Fprintln(e.Stdout, "the owner's order: "+orderWords(order))
	return nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if s == "" {
		return "unknown"
	}
	return s
}

func orderWords(o *api.FleetOrder) string {
	switch {
	case o.Mode != api.FleetFollow:
		return "off (hosts are upgraded by hand: aqmas upgrade)"
	case o.Version == "":
		return "follow the bastion's release; " + sanitize(o.Note)
	case release.Newer(o.Version, Version):
		return fmt.Sprintf("follow the bastion's release, now %s (newer than this %s: the timer upgrades it)", o.Version, Version)
	}
	return fmt.Sprintf("follow the bastion's release, now %s (this host is up to date)", o.Version)
}

// reportOrder checks in once and says what the owner ordered (enable's last word).
func (e *Env) reportOrder(ctx context.Context, c *APIClient, path string) {
	order, err := e.checkin(ctx, c, path, nil)
	switch {
	case plainNotFound(err):
		e.logf("the bastion runs a version before 0.13.0, which has no fleet upgrades: the timer does nothing until it is upgraded")
	case err != nil:
		e.logf("could not check in with the bastion now (%v); the timer keeps trying", err)
	default:
		e.logf("the owner's order: %s", orderWords(order))
	}
}

func (e *Env) checkin(ctx context.Context, c *APIClient, path string, res *api.FleetResult) (*api.FleetOrder, error) {
	in := api.FleetCheckin{Version: Version, ClientInfo: e.clientInfo(path), Result: res}
	var out api.FleetOrder
	if err := c.do(ctx, "POST", "/v1/fleet/checkin", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- run ----

// autoState is the local record of failed attempts, so that a release that cannot be
// installed is not downloaded every five minutes.
type autoState struct {
	Version  string `json:"version"`
	Failures int    `json:"failures"`
	Next     int64  `json:"next"`
}

func (e *Env) autoStatePath() string { return filepath.Join(e.Paths.ConfigDir, "autoupgrade-state") }

func (e *Env) readAutoState() (autoState, bool) {
	var st autoState
	f, err := os.OpenFile(e.autoStatePath(), os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return st, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	return st, err == nil && json.Unmarshal(b, &st) == nil
}

func backoff(failures int) time.Duration {
	d := autoInterval
	for i := 1; i < failures && d < autoBackoffMax; i++ {
		d *= 2
	}
	return min(d, autoBackoffMax)
}

// AutoUpgradeRun checks in once and, when the owner has ordered fleet upgrades and a newer
// verified release is the target, upgrades this executable through the verified path.
// verbose also says when there is nothing to do (the timer runs quietly).
func (e *Env) AutoUpgradeRun(ctx context.Context, verbose bool) error {
	say := func(format string, args ...any) {
		if verbose {
			e.logf(format, args...)
		}
	}
	cfg, c, err := e.authedClient()
	if err != nil {
		return err
	}
	path, err := e.exePath()
	if err != nil {
		return err
	}
	// One run at a time: the lock is the state file itself, in the enrolment's directory.
	f, err := os.OpenFile(e.autoStatePath(), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		say("another run is in progress")
		return nil
	}
	order, err := e.checkin(ctx, c, path, nil)
	switch {
	case plainNotFound(err):
		say("the bastion runs a version before 0.13.0, which has no fleet upgrades")
		return nil
	case err != nil:
		return err
	}
	switch {
	case order.Mode != api.FleetFollow:
		say("automatic fleet upgrades are off (the owner turns them on under Hosts)")
		return nil
	case order.Version == "":
		say("%s", sanitize(order.Note))
		return nil
	case !release.ValidVersion(Version):
		say("this is a development build (%s): not upgrading it", sanitize(Version))
		return nil
	case !release.Newer(order.Version, Version):
		say("up to date: running %s, the fleet target is %s", Version, order.Version)
		return nil
	}
	var st autoState
	if b, err := io.ReadAll(io.LimitReader(f, 4096)); err == nil && len(b) > 0 {
		_ = json.Unmarshal(b, &st)
	}
	if st.Version != order.Version {
		st = autoState{Version: order.Version}
	}
	if now := e.now(); st.Failures > 0 && now.Unix() < st.Next {
		say("upgrading to %s failed %d time(s); next try after %s", st.Version, st.Failures, time.Unix(st.Next, 0).Format(time.RFC3339))
		return nil
	}
	e.logf("the owner ordered fleet upgrades: upgrading %s from %s to %s", path, Version, order.Version)
	var installed string
	if !release.ValidHash(order.SHA256) {
		goos, goarch := e.platform()
		err = fmt.Errorf("the bastion has no verified digest of aqmas-%s-%s for %s", goos, goarch, order.Version)
	} else {
		installed, err = e.upgradeRelease(ctx, c, cfg.GitHub, path, Version, false, true, false, order.SHA256, false)
		if err == nil && installed == "" {
			err = errors.New("the bastion offers no newer verified release than this one")
		}
	}
	res := &api.FleetResult{Outcome: api.FleetUpgraded, From: Version, To: order.Version}
	if err != nil {
		st.Failures++
		st.Next = e.now().Add(backoff(st.Failures)).Unix()
		res.Outcome, res.Error = api.FleetFailed, reportText(err.Error())
		e.logf("upgrade failed (attempt %d; next try after %s): %v", st.Failures, time.Unix(st.Next, 0).Format(time.RFC3339), err)
	} else {
		st = autoState{}
		res.To = installed
		e.logf("upgraded %s from %s to %s", path, Version, installed)
	}
	if b, merr := json.Marshal(st); merr == nil {
		_ = f.Truncate(0)
		_, _ = f.WriteAt(b, 0)
	}
	if _, rerr := e.checkin(ctx, c, path, res); rerr != nil {
		e.logf("could not report the outcome to the bastion: %v", rerr)
	}
	return err
}

// reportText is an error as one bounded line for the bastion.
func reportText(s string) string {
	s = strings.Join(strings.Fields(sanitize(s)), " ")
	for len(s) > api.MaxFleetError {
		s = s[:len(s)-1]
	}
	return strings.ToValidUTF8(s, "")
}

package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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

func defaultAutoDirs() (autoDirs, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return autoDirs{}, err
	}
	switch runtime.GOOS {
	case "linux":
		// Always ~/.config/systemd/user: the user manager does not see an XDG_CONFIG_HOME
		// set only in a shell, and reads this directory by default.
		return autoDirs{goos: "linux", user: filepath.Join(home, ".config", "systemd", "user"), system: "/etc/systemd/system"}, nil
	case "darwin":
		return autoDirs{goos: "darwin", user: filepath.Join(home, "Library", "LaunchAgents"), system: "/Library/LaunchDaemons", logs: filepath.Join(home, "Library", "Logs")}, nil
	}
	return autoDirs{}, fmt.Errorf("automatic upgrades are not supported on %s", runtime.GOOS)
}

func (e *Env) dirs() (autoDirs, error) {
	if e.autoDirs != nil {
		return *e.autoDirs, nil
	}
	return defaultAutoDirs()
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
	if systemInstall(dir) {
		return api.InstallSystem
	}
	st, err := os.Stat(dir)
	if err != nil {
		return api.InstallOther
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 && int(sys.Uid) == os.Geteuid() {
		return api.InstallUser
	}
	return api.InstallOther
}

// systemInstall: dir and every parent belong to root and nobody else can rename things in
// them (a variable so that tests can stand in for root).
var systemInstall = func(dir string) bool {
	st, err := os.Stat(dir)
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == 0 && installCheck(dir) == nil
}

// rootExecutable is the condition on the executable itself that a root timer runs: a regular
// file (not a link) owned by root that nobody else can write. A root-controlled directory
// alone is not enough: a user-owned or group-writable /usr/local/bin/aqmas could be rewritten
// by its owner and then be run as root by the timer.
func rootExecutable(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file; a timer that runs it as root needs a root-owned executable", path)
	case !ok || sys.Uid != 0:
		return fmt.Errorf("%s is not owned by root: whoever owns it could change what the root timer runs. Fix it with: sudo chown root:root %s && sudo chmod 755 %s", path, path, path)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s (mode %04o) is writable by its group or by everyone, who could change what the root timer runs. Fix it with: sudo chmod 755 %s", path, fi.Mode().Perm(), path)
	}
	return nil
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

// systemBinaries are the only programs `autoupgrade` starts, by absolute path: never found
// through PATH, which under sudo may be the user's.
var systemBinaries = map[string][]string{
	"systemctl": {"/usr/bin/systemctl", "/bin/systemctl"},
	"loginctl":  {"/usr/bin/loginctl", "/bin/loginctl"},
	"launchctl": {"/bin/launchctl"},
}

func systemBinary(name string) (string, error) {
	for _, p := range systemBinaries[name] {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed where aqmas looks for it (%s)", name, strings.Join(systemBinaries[name], ", "))
}

// dropAgain gives up root again after withRoot (a variable so that tests can stand in for
// root).
var dropAgain = func(inv *Invoker) (func() error, error) { return inv.Drop() }

// dropped: root given up for the user who ran sudo (or a root timer's user), with the real
// uid still root's. A child started now could take root back with setuid(0).
func (e *Env) dropped() bool { return e.Invoker != nil && e.Elevate != nil }

// withRoot runs f with root taken back when the process has dropped to a user, and drops
// again afterwards: for children (which must not inherit a real uid of root under the user's
// identity) and for work that reads nothing of the user's. Failing to drop again ends the
// process rather than continuing as root.
func (e *Env) withRoot(f func()) {
	if !e.dropped() {
		f()
		return
	}
	if err := e.Elevate(); err != nil {
		panic("aqmas: could not take root back: " + err.Error())
	}
	f()
	elevate, err := dropAgain(e.Invoker)
	if err != nil {
		panic("aqmas: could not give up root again: " + err.Error())
	}
	e.Elevate = elevate
}

func (e *Env) command(name string, args ...string) (out string, err error) {
	e.withRoot(func() {
		if e.Command != nil {
			out, err = e.Command(name, args...)
			return
		}
		var path string
		if path, err = systemBinary(name); err != nil {
			return
		}
		cmd := exec.Command(path, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
		if os.Geteuid() != 0 {
			// A user timer's own session bus and runtime directory.
			for _, k := range []string{"HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
				if v := os.Getenv(k); v != "" {
					cmd.Env = append(cmd.Env, k+"="+v)
				}
			}
		}
		b, cerr := cmd.CombinedOutput()
		out, err = strings.TrimSpace(string(b)), cerr
	})
	return out, err
}

// ---- the timer's files ----

// unitSafe is what this code writes into a systemd unit line unquoted (no %, $, quotes,
// backslashes or spaces, which systemd would interpret).
var unitSafe = regexp.MustCompile(`^[A-Za-z0-9/._@+:\[\]-]+$`)

const docsURL = "https://github.com/aquarat/agent-quartermaster/blob/main/docs/UPDATES.md"

// systemdUnits returns the service and timer. A system service runs as root with HOME set
// (systemd sets none for root services); it gives up root itself for everything but the
// replacement.
func systemdUnits(exe string, args []string, system bool) (service, timer string, err error) {
	for _, w := range append([]string{exe}, args...) {
		if !unitSafe.MatchString(w) {
			return "", "", fmt.Errorf("%q cannot be written into a systemd unit safely (only letters, digits and / . _ @ + : [ ] - are); use a plainer path", w)
		}
	}
	var b strings.Builder
	b.WriteString("# Written by `aqmas autoupgrade enable`; removed by `aqmas autoupgrade disable`.\n")
	b.WriteString("[Unit]\nDescription=aqmas: upgrade this CLI when the owner has ordered fleet upgrades\nDocumentation=" + docsURL + "\n")
	if system {
		// The user manager has no network-online.target.
		b.WriteString("Wants=network-online.target\nAfter=network-online.target\n")
	}
	b.WriteString("\n[Service]\nType=oneshot\n")
	b.WriteString("ExecStart=" + strings.Join(append([]string{exe}, args...), " ") + "\n")
	if system {
		b.WriteString("Environment=HOME=/root\nPrivateTmp=yes\n")
	}
	b.WriteString("NoNewPrivileges=yes\nTimeoutStartSec=15min\n")
	timer = "# Written by `aqmas autoupgrade enable`; removed by `aqmas autoupgrade disable`.\n" +
		"[Unit]\nDescription=aqmas: check every 5 minutes whether the owner has ordered fleet upgrades\nDocumentation=" + docsURL + "\n\n" +
		// Up to 4 minutes of jitter: hosts behind one address do not all ask GitHub (60
		// anonymous calls an hour) in the same minute after the order is turned on.
		"[Timer]\nOnActiveSec=1min\nOnUnitActiveSec=5min\nRandomizedDelaySec=4min\n\n[Install]\nWantedBy=timers.target\n"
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

// TimerPin is what a root timer of a user's enrolment trusts, fixed by root when it was
// enabled and written into the root-owned unit: the bastion's agent API address and its CA
// pin. The user's own configuration (which anything running as that user can rewrite)
// supplies only the client certificate and key, and a run refuses when it no longer agrees.
// GitHub is always the public API: a root timer takes no [github] setting.
type TimerPin struct {
	Server string
	Pin    []byte
}

var serverRE = regexp.MustCompile(`^https://[A-Za-z0-9.\[\]:-]{1,255}/?$`)

// ParseTimerPin checks the --server and --ca-pin of a system timer.
func ParseTimerPin(server, pin string) (*TimerPin, error) {
	if !serverRE.MatchString(server) {
		return nil, fmt.Errorf("--server %q is not an https://HOST[:PORT] address", sanitize(server))
	}
	p, err := ParsePin(pin)
	if err != nil {
		return nil, err
	}
	return &TimerPin{Server: server, Pin: p}, nil
}

// runArgs is what the timer runs. The enrolment directory is always named (a timer sees no
// AQMAS_CONFIG_DIR and, for root, no sudo HOME). A system timer of a user's enrolment also
// names that user, as sudo did when it was enabled, and pins the bastion that enrolment
// trusts now (cfg, loaded as that user): see TimerPin.
func (e *Env) runArgs(system bool, cfg *Config) ([]string, error) {
	dir, err := filepath.Abs(e.Paths.ConfigDir)
	if err != nil || e.Paths.ConfigDir == "" {
		return nil, errors.New("cannot tell where this host's enrolment is")
	}
	args := []string{"autoupgrade", "run"}
	inv := e.Invoker
	if inv != nil {
		if dir, err = filepath.Abs(inv.ConfigDir); err != nil {
			return nil, err
		}
	}
	if !system || inv == nil {
		return append(args, "--config-dir", dir), nil
	}
	if cfg == nil {
		return nil, errors.New("a system timer pins the bastion of your enrolment, which cannot be read")
	}
	if cfg.GitHub != (release.Source{}) {
		return nil, fmt.Errorf("the enrolment in %s sets [github] (api or token_file); a timer that installs as root checks the public GitHub API only. Remove [github] from its config.toml, or install aqmas in ~/.local/bin instead", dir)
	}
	t, err := LoadTrust(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := ParseTimerPin(cfg.Server, FormatPin(t.Pin)); err != nil {
		return nil, err
	}
	return append(args, "--uid", strconv.Itoa(inv.UID), "--gid", strconv.Itoa(inv.GID), "--config-dir", dir, "--server", cfg.Server, "--ca-pin", FormatPin(t.Pin)), nil
}

func (e *Env) asRoot() bool { return e.Elevate != nil || os.Geteuid() == 0 }

// ---- enable, disable, status ----

// AutoUpgradeEnable installs and starts the timer for this install. printOnly prints the
// files instead and changes nothing.
//
// For a root timer of a user's enrolment it shows the bastion and CA pin it will trust and
// asks before installing (yes: already confirmed, for scripts): that pin comes from the
// user's configuration as it is now, so it is only as good as that configuration.
func (e *Env) AutoUpgradeEnable(ctx context.Context, printOnly, yes bool) error {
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
		return fmt.Errorf("%s is a system-wide install: run `sudo %s autoupgrade enable`. The timer then runs as root with your enrolment's client certificate, trusts only the bastion and CA pin it is enabled with, and takes root only for the replacement", path, path)
	}
	if system {
		// The timer runs this very file as root.
		if err := rootExecutable(path); err != nil {
			return err
		}
	}
	// The timer is no use without an enrolment it can read: load it now, as this user. A
	// system timer pins what it trusts from it (runArgs).
	cfg, c, err := e.authedClient()
	if err != nil && !(printOnly && !system) {
		return fmt.Errorf("automatic upgrades check in with this host's enrolment, which cannot be used: %w", err)
	}
	if printOnly && system && e.Invoker == nil && !e.asRoot() {
		// What `sudo aqmas autoupgrade enable` would write for this user.
		e.Invoker = &Invoker{UID: os.Getuid(), GID: os.Getgid(), Name: e.userName(), ConfigDir: e.Paths.ConfigDir}
		defer func() { e.Invoker = nil }()
	}
	args, err := e.runArgs(system, cfg)
	if err != nil {
		return err
	}
	files, err := timerFiles(d, path, args, system)
	if err != nil {
		return err
	}
	if printOnly {
		for _, f := range files {
			fmt.Fprintf(e.Stdout, "# %s\n%s\n", f[0], f[1])
		}
		return nil
	}
	if d.goos == "linux" && e.Command == nil {
		if _, err := systemBinary("systemctl"); err != nil {
			return fmt.Errorf("this machine has no systemd (systemctl not found). Run `%s autoupgrade run` every 5 minutes from cron instead, for example: */5 * * * * %s autoupgrade run", path, path)
		}
	}
	if system && e.Invoker != nil {
		if err := e.confirmPin(cfg, args, yes); err != nil {
			return err
		}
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
	e.logf("automatic upgrades enabled: %s runs `%s` every 5 minutes (%s)", where, strings.Join(append([]string{path}, args...), " "), files[0][0])
	if system && e.Invoker != nil {
		e.logf("it uses the client certificate of %s's enrolment in %s and trusts only the bastion %s with the CA pin written into the timer; only the replacement of %s runs as root. After re-enrolling with another bastion, run `sudo %s autoupgrade enable` again", e.Invoker.Name, e.Invoker.ConfigDir, cfg.Server, path, path)
	}
	if d.goos == "linux" && !system {
		if out, err := e.command("loginctl", "show-user", strconv.Itoa(os.Geteuid()), "--property=Linger", "--value"); err != nil || strings.TrimSpace(out) != "yes" {
			e.logf("note: a user timer runs only while you are logged in. To run it always: loginctl enable-linger %s", e.userName())
		}
	}
	e.reportOrder(ctx, c, path)
	return nil
}

// confirmPin shows what a root timer will trust and asks for it to be confirmed.
func (e *Env) confirmPin(cfg *Config, args []string, yes bool) error {
	pin := ""
	for i, a := range args {
		if a == "--ca-pin" && i+1 < len(args) {
			pin = args[i+1]
		}
	}
	fmt.Fprintf(e.Stderr, "\nThe root timer will trust exactly this bastion and CA, read now from %s:\n\n    server:  %s\n    CA pin:  %s\n\n"+
		"It is only as good as that file is now: compare the CA pin with the one on the bastion's Help page\n"+
		"(the enrolment command shows it) before you confirm. Later changes to the file are refused, not followed.\n",
		sanitize(e.Paths.ConfigFile()), sanitize(cfg.Server), pin)
	if yes {
		return nil
	}
	if !e.StdinIsTTY || e.agentSession() {
		return &UsageError{Msg: "not confirming outside an interactive terminal: check the server and CA pin above, then run again with --yes"}
	}
	fmt.Fprint(e.Stderr, "Install the root timer with this pin? [y/N] ")
	answer, _ := bufio.NewReader(e.Stdin).ReadString('\n')
	if a := strings.TrimSpace(answer); !strings.EqualFold(a, "y") && !strings.EqualFold(a, "yes") {
		return ErrCancelled
	}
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
	if st, ok := e.readAutoState(); ok {
		// A failure for a release this CLI has reached since (by hand, say) is history.
		if st.Failures > 0 && release.Newer(st.Version, Version) {
			fmt.Fprintf(e.Stdout, "last attempt: upgrading to %s failed %d time(s); next try after %s\n", st.Version, st.Failures, time.Unix(st.Next, 0).Format(time.RFC3339))
		}
		if st.Unreachable != "" {
			fmt.Fprintf(e.Stdout, "the timer could not reach the bastion since %s: %s\n", time.Unix(st.UnreachableSince, 0).Format(time.RFC3339), sanitize(st.Unreachable))
		}
		if st.Problem != "" {
			fmt.Fprintf(e.Stdout, "the timer stopped on a problem: %s\n", sanitize(st.Problem))
		}
	}
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	order, err := e.checkin(ctx, c, path, nil)
	switch {
	case plainNotFound(err):
		fmt.Fprintln(e.Stdout, "the owner's order: unknown ("+noFleetRoute+")")
		return nil
	case err != nil:
		return err
	}
	fmt.Fprintln(e.Stdout, "the owner's order: "+orderWords(order))
	return nil
}

// noFleetRoute explains a 404 from the check-in route.
const noFleetRoute = "the bastion runs a release before 0.13.0, which has no fleet upgrades"

// unavailable: the bastion cannot be reached or is in maintenance (fleet upgrades paused).
// A certificate the TLS handshake refused (ours or the bastion's) is not that, but a problem
// of trust (certificateProblem).
func unavailable(err error) bool {
	if certificateProblem(err) {
		return false
	}
	var ue *UnreachableError
	var ae *APIError
	return errors.As(err, &ue) || errors.As(err, &ae) && (ae.HTTPStatus == 502 || ae.HTTPStatus == 503 || ae.HTTPStatus == 504)
}

// certificateProblem: the handshake failed on a certificate, the bastion's (it is not the
// pinned CA's) or ours (the bastion refused it). A failure to report, never a quiet outage.
func certificateProblem(err error) bool {
	var te *TrustError
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	if errors.As(err, &te) || errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) {
		return true
	}
	// A TLS alert from the bastion about our certificate ("bad certificate", "unknown
	// certificate authority", "certificate required", "revoked", "expired").
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "remote error" && oe.Err != nil && strings.Contains(oe.Err.Error(), "certificate")
}

// ReportedError is an error the run has already logged (once, until it changes): the
// command line exits 1 without printing it again every five minutes.
type ReportedError struct{ Err error }

func (e *ReportedError) Error() string { return e.Err.Error() }
func (e *ReportedError) Unwrap() error { return e.Err }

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
		e.logf("%s: the timer does nothing until it is upgraded", noFleetRoute)
	case err != nil:
		e.logf("could not check in with the bastion now (%v); the timer keeps trying", err)
	default:
		e.logf("the owner's order: %s", orderWords(order))
	}
}

func (e *Env) checkin(ctx context.Context, c *APIClient, path string, res *api.FleetResult) (*api.FleetOrder, error) {
	return e.checkinAs(ctx, c, path, Version, res)
}

// checkinAs checks in as version: after an upgrade, the release now installed.
func (e *Env) checkinAs(ctx context.Context, c *APIClient, path, version string, res *api.FleetResult) (*api.FleetOrder, error) {
	in := api.FleetCheckin{Version: version, ClientInfo: e.clientInfo(path), Result: res}
	var out api.FleetOrder
	if err := c.do(ctx, "POST", "/v1/fleet/checkin", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- run ----

// autoState is the timer's local record: failed attempts, so that a release that cannot be
// installed is not downloaded every five minutes; an unreachable bastion and a standing
// problem (a configuration that no longer matches the pin, a certificate refused, an
// executable root must not run), so that each is logged once and not every five minutes.
type autoState struct {
	Version          string `json:"version"`
	Failures         int    `json:"failures"`
	Next             int64  `json:"next"`
	Unreachable      string `json:"unreachable,omitempty"`
	UnreachableSince int64  `json:"unreachable_since,omitempty"`
	Problem          string `json:"problem,omitempty"`
}

// autoRunTimeout bounds one run (launchd has no timeout of its own).
const autoRunTimeout = 10 * time.Minute

func (e *Env) autoStatePath() string { return filepath.Join(e.Paths.ConfigDir, "autoupgrade-state") }

// openState opens the state file without following a link or blocking on a FIFO, and refuses
// anything but a regular file.
func (e *Env) openState(flag int) (*os.File, error) {
	f, err := os.OpenFile(e.autoStatePath(), flag|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file; refusing to use it", e.autoStatePath())
	}
	return f, nil
}

func (e *Env) readAutoState() (autoState, bool) {
	var st autoState
	f, err := e.openState(os.O_RDONLY)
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

// runClient is the client and GitHub source a run uses. For a system timer of a user's
// enrolment (e.Pinned) trust comes only from the pin root wrote into the unit: the user's
// configuration supplies the client certificate and key, and mismatch says how it no longer
// agrees with the pin (the run then installs nothing and reports why).
func (e *Env) runClient() (src release.Source, c *APIClient, mismatch string, err error) {
	p := e.Pinned
	if p == nil {
		cfg, c, err := e.authedClient()
		if err != nil {
			return src, nil, "", err
		}
		return cfg.GitHub, c, "", nil
	}
	cfg, err := LoadConfig(e.Paths)
	if errors.Is(err, ErrNotEnrolled) {
		return src, nil, "", fmt.Errorf("the enrolment this root timer was enabled with is gone (%s): nothing is installed, and root's own enrolment is not used instead. Remove the timer with `sudo aqmas autoupgrade disable`, or enrol again and run `sudo aqmas autoupgrade enable`", e.Paths.ConfigDir)
	}
	if err != nil {
		return src, nil, "", err
	}
	pair, err := e.clientPair(cfg)
	if err != nil {
		return src, nil, "", err
	}
	var changed []string
	if cfg.Server != p.Server {
		changed = append(changed, "server")
	}
	// The trust anchor: the enrolment's CA certificate when it is exactly the pinned one,
	// else only the pin (matched against the presented chain).
	trust := &Trust{Pin: p.Pin}
	if t, err := LoadTrust(cfg); err != nil || !equalBytes(t.Pin, p.Pin) {
		changed = append(changed, "CA pin")
	} else if t.CA != nil {
		trust = &Trust{CA: t.CA, Pin: p.Pin}
	}
	if cfg.GitHub != (release.Source{}) {
		changed = append(changed, "[github]")
	}
	if c, err = NewAPIClient(p.Server, trust, &pair, e.now); err != nil {
		return src, nil, "", err
	}
	if len(changed) > 0 {
		mismatch = fmt.Sprintf("the enrolment's configuration (%s) no longer matches what this root timer was enabled with (%s changed): nothing is installed. If the change is yours, run `sudo aqmas autoupgrade enable` again", e.Paths.ConfigDir, strings.Join(changed, ", "))
	}
	// The public GitHub API, directly: no proxy from an environment nobody vetted.
	return e.timerGitHub.Direct(), c, mismatch, nil
}

// AutoUpgradeRun checks in once and, when the owner has ordered fleet upgrades and a newer
// verified release is the target, upgrades this executable through the verified path.
// verbose also says when there is nothing to do (the timer runs quietly).
func (e *Env) AutoUpgradeRun(ctx context.Context, verbose bool) error {
	ctx, cancel := context.WithTimeout(ctx, autoRunTimeout)
	defer cancel()
	say := func(format string, args ...any) {
		if verbose {
			e.logf(format, args...)
		}
	}
	src, c, mismatch, err := e.runClient()
	if err != nil {
		return err
	}
	path, err := e.exePath()
	if err != nil {
		return err
	}
	// One run at a time: the lock is the state file itself, in the enrolment's directory.
	f, err := e.openState(os.O_CREATE | os.O_RDWR)
	if err != nil {
		return err
	}
	defer f.Close()
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		say("another run is in progress")
		return nil
	}
	var st autoState
	if b, err := io.ReadAll(io.LimitReader(f, 4096)); err == nil && len(b) > 0 {
		_ = json.Unmarshal(b, &st)
	}
	saved := st
	defer func() {
		if st != saved {
			if b, merr := json.Marshal(st); merr == nil {
				_ = f.Truncate(0)
				_, _ = f.WriteAt(b, 0)
			}
		}
	}()
	// A standing problem is logged, and told to the bastion, when it first appears (or
	// changes), not on every run.
	problem := func(msg string, report bool) error {
		if st.Problem != msg || verbose {
			e.logf("%s", msg)
		}
		if report && st.Problem != msg {
			// Only ever to the bastion this run trusts (the pinned one for a root timer).
			if _, rerr := e.checkin(ctx, c, path, &api.FleetResult{Outcome: api.FleetFailed, From: Version, Error: reportText(msg)}); rerr != nil {
				e.logf("could not report this to the bastion: %v", rerr)
			}
		}
		st.Problem = msg
		return &ReportedError{errors.New(msg)}
	}
	if mismatch != "" {
		return problem(mismatch, true)
	}
	if e.asRoot() {
		// What root would run from now on, and what it replaces: root's alone.
		if err := rootExecutable(path); err != nil {
			return problem(err.Error()+"; nothing is installed", true)
		}
	}
	order, err := e.checkin(ctx, c, path, nil)
	switch {
	case plainNotFound(err):
		say("%s", noFleetRoute)
		return nil
	case certificateProblem(err):
		return problem("the bastion's TLS handshake failed on a certificate (the bastion's is not signed by the pinned CA, or it refused this host's): "+reportText(err.Error()), false)
	case unavailable(err):
		// Logged once, then quietly retried: an unreachable bastion is not this host's fault.
		msg := reportText(err.Error())
		if st.Unreachable == "" {
			e.logf("cannot reach the bastion (%s); the timer keeps trying every 5 minutes", msg)
			st.UnreachableSince = e.now().Unix()
		} else {
			say("still cannot reach the bastion: %s", msg)
		}
		st.Unreachable = msg
		return nil
	case err != nil:
		return err
	}
	if st.Unreachable != "" {
		e.logf("the bastion answers again")
		st.Unreachable, st.UnreachableSince = "", 0
	}
	if st.Problem != "" {
		e.logf("resolved: %s", st.Problem)
		st.Problem = ""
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
		// Reached the target (by hand, say): earlier failures are history.
		st.Version, st.Failures, st.Next = "", 0, 0
		say("up to date: running %s, the fleet target is %s", Version, order.Version)
		return nil
	}
	if st.Version != order.Version {
		st.Version, st.Failures, st.Next = order.Version, 0, 0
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
		// Never --allow-single-source: GitHub unreachable from here is a failed attempt.
		installed, err = e.upgradeRelease(ctx, c, src, path, Version, false, true, false, order.SHA256, false)
		if err == nil && installed == "" {
			err = errors.New("the bastion offers no newer verified release than this one")
		}
	}
	res := &api.FleetResult{Outcome: api.FleetUpgraded, From: Version, To: order.Version}
	now := Version
	if err != nil {
		st.Failures++
		st.Next = e.now().Add(backoff(st.Failures)).Unix()
		res.Outcome, res.Error = api.FleetFailed, reportText(err.Error())
		e.logf("upgrade failed (attempt %d; next try after %s): %v", st.Failures, time.Unix(st.Next, 0).Format(time.RFC3339), err)
	} else {
		st.Version, st.Failures, st.Next = "", 0, 0
		res.To, now = installed, installed
		e.logf("upgraded %s from %s to %s", path, Version, installed)
	}
	// The report names the version installed now, so the Hosts page does not show the
	// host behind until its next run.
	if _, rerr := e.checkinAs(ctx, c, path, now, res); rerr != nil {
		e.logf("could not report the outcome to the bastion: %v", rerr)
	}
	if err != nil {
		return &ReportedError{err}
	}
	return nil
}

// reportText is an error as one bounded line for the bastion.
func reportText(s string) string {
	s = strings.Join(strings.Fields(sanitize(s)), " ")
	for len(s) > api.MaxFleetError {
		s = s[:len(s)-1]
	}
	return strings.ToValidUTF8(s, "")
}

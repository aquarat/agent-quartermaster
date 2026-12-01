package maint

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/vet"
)

const (
	keyAnthropic = "sk-ant-SENTINELvetKEY0123456789"
	keyOpenAI    = "sk-proj-SENTINELvetKEY0123456789"
	keyLocal     = "local-SENTINELvetKEY0123456789"
	testPin      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// vetLab plays the machine for the vetting tasks: the account tools, systemctl and runuser
// (sys), and a broker that records, at every start, whether it reached the vetting socket the
// way the real one does (in the facts setup-facts prints): it does when systemd's broker socket
// unit is installed with the broker's group, unless "vet-unreachable" exists. "vet-flaky"
// makes the first record read an error (the broker's first try failed; it tries again).
type vetLab struct{ *lab }

const vetSysScript = `#!/bin/bash
d='DIR'
echo "$*" >> "$d/sys.log"
name=$1; shift
case $name in
getent) [[ $2 == aqmas-vet && -e $d/vet-user ]] || exit 2; cat "$d/vet-user" ;;
useradd) echo "aqmas-vet:x:$(cat "$d/vet-uid" 2>/dev/null || echo 981):981::/:/usr/sbin/nologin" > "$d/vet-user" ;;
userdel) rm -f "$d/vet-user" ;;
id) cat "$d/vet-groups" 2>/dev/null || echo "aqmas-vet" ;;
gpasswd) echo "aqmas-vet" > "$d/vet-groups" ;;
systemctl) [[ $1 == start && -e $d/vet-fails ]] && exit 1; exit 0 ;;
runuser) if [[ " $* " == *" chatgpt-logout "* ]]; then
    echo logout >> "$d/vet-logout"
    if [[ -e $d/logout-none ]]; then echo "NONE"; else echo "REVOKED The OpenAI vetter stops at once."; fi
    exit 0
  fi
  [[ -e $d/vet-unhealthy ]] && exit 1
  echo '{}' ;;
esac
exit 0
`

const vetHook = `#!/bin/sh
d='DIR'
echo "$*" >> "$d/hook.log"
case $1 in
stop) rm -f "$d/active" ;;
start) [ -e "$d/refuse-always" ] && exit 1
  [ -e "$d/refuse-once-$2" ] && { rm "$d/refuse-once-$2"; exit 1; }
  echo "$2" > "$d/active"
  [ -e "$d/systemd/aqmasd.service.d/50-aqmas-vetting.conf" ] && echo "drop-in present" >> "$d/hook.log"
  if [ "$2" = serve ]; then
    rm -f "$d/vetsock.json"
    if grep -q '^\[vetting\]' "$d/etc/config.toml"; then
      state=permission
      if grep -q '^SocketGroup=aqmas$' "$d/systemd/aqmas-vet.socket" 2>/dev/null && [ ! -e "$d/vet-unreachable" ]; then
        state=ok
      fi
      printf '{"state":"%s","at":"%s","detail":"connect: %s"}' "$state" "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$state" > "$d/vetsock.json"
    fi
  fi ;;
active) [ -e "$d/active" ] ;;
sys) shift; exec "$d/sys" "$@" ;;
esac
`

const vetFactsScript = `#!/bin/sh
d='DIR'
[ -e "$d/facts-fail" ] && exit 1
if [ -e "$d/vetsock.json" ]; then
  f=$(cat "$d/facts.json")
  s=$(cat "$d/vetsock.json")
  if [ -e "$d/vet-flaky" ]; then
    rm "$d/vet-flaky"
    s=$(echo "$s" | sed 's/"state":"ok"/"state":"error"/')
  fi
  printf '%s,"vetting_socket":%s}' "${f%\}}" "$s"
else
  cat "$d/facts.json"
fi
`

func newVetLab(t *testing.T) *vetLab {
	t.Helper()
	b := &vetLab{lab: newLab(t)}
	sys := strings.NewReplacer("DIR", b.dir, "REVOKED", vet.LogoutRevoked, "NONE", vet.LogoutNone).Replace(vetSysScript)
	b.write(0755, sys, "sys")
	b.write(0755, strings.ReplaceAll(vetHook, "DIR", b.dir), "hook")
	b.write(0755, strings.ReplaceAll(vetFactsScript, "DIR", b.dir), "aqmasd")
	return b
}

func (b *vetLab) run(task string, params any, secrets map[string]string) (*TaskStatus, error) {
	b.t.Helper()
	b.queue(b.sign(task, params, secrets))
	err := b.runner().Run(context.Background())
	return b.last(task), err
}

func (b *vetLab) sysLog() string { return b.read("sys.log") }

func (b *vetLab) clearSysLog() { _ = os.Remove(b.path("sys.log")) }

func (b *vetLab) vet(p ...string) string {
	return b.read(append([]string{"sysroot", "etc", "aqmas-vet"}, p...)...)
}

func vetParams() VettingParams {
	return VettingParams{
		Anthropic:     VetAnthropic{Enabled: true, Model: "claude-test-1", Effort: "low", Price: VetPrice{Input: "2", Output: "10", CacheRead: "0.1", CacheWrite: "2.5"}},
		OpenAI:        VetOpenAI{Enabled: true, Auth: "chatgpt", Model: "gpt-test-1", Effort: "low"},
		Local:         VetLocal{Enabled: true, BaseURL: "https://192.0.2.30:8443", Model: "qwen-test", TLSPin: testPin},
		RetentionDays: 365,
		AnthropicKey:  true,
		LocalKey:      true,
	}
}

func (b *vetLab) noKeysOutside() {
	b.t.Helper()
	_ = filepath.WalkDir(b.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(p, b.path("sysroot", "etc", "aqmas-vet")) {
			return nil
		}
		x, _ := os.ReadFile(p)
		if strings.Contains(string(x), "SENTINELvetKEY") {
			b.t.Errorf("a key leaked into %s", strings.TrimPrefix(p, b.dir))
		}
		return nil
	})
}

func TestVettingSetupAndRemove(t *testing.T) {
	b := newVetLab(t)
	before := b.read("etc", "config.toml")
	p := vetParams()
	st, err := b.run(TaskVetting, p, map[string]string{"anthropic_key": keyAnthropic, "local_key": keyLocal})
	if err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	// The configuration: generated, loadable by the service, root:aqmas-vet 0640, no key.
	cfgPath := b.path("sysroot", "etc", "aqmas-vet", "config.toml")
	cfg, err := vet.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OpenAI.Auth != vet.AuthChatGPT || cfg.Anthropic.Key != "anthropic.key" || cfg.Local.Key != "local.key" || cfg.OpenAI.Key != "" ||
		cfg.SocketGroup != "" || len(cfg.SocketUsers) != 1 || cfg.SocketUsers[0] != "aqmas" || cfg.Socket != vetSocket || cfg.OperatorSocket != vetOperatorSocket {
		t.Fatalf("config: %+v", cfg)
	}
	if pr := cfg.Prices["anthropic/claude-test-1"]; pr.Input != 2 || pr.Output != 10 || pr.CacheRead != 0.1 || pr.CacheWrite != 2.5 || !strings.HasPrefix(pr.Version, "setup-") {
		t.Fatalf("price: %+v", pr)
	}
	if mode(t, cfgPath) != 0640 || mode(t, b.path("sysroot", "etc", "aqmas-vet")) != 0750 {
		t.Fatal("modes of the configuration")
	}
	for name, want := range map[string]string{"anthropic.key": keyAnthropic, "local.key": keyLocal} {
		if b.vet(name) != want+"\n" || mode(t, b.path("sysroot", "etc", "aqmas-vet", name)) != 0600 {
			t.Fatalf("%s: %q", name, b.vet(name))
		}
	}
	if _, err := os.Stat(b.path("sysroot", "etc", "aqmas-vet", "openai.key")); err == nil {
		t.Fatal("an OpenAI key file on the plan")
	}
	// The unit: credential lines for the keys in use only, its sockets from systemd, no group.
	unit := b.read("systemd", "aqmas-vet.service")
	if !strings.Contains(unit, "LoadCredential=anthropic.key:"+b.path("sysroot", "etc", "aqmas-vet", "anthropic.key")+"\n") ||
		!strings.Contains(unit, "LoadCredential=local.key:") || strings.Contains(unit, "LoadCredential=openai.key") ||
		strings.Contains(unit, "SupplementaryGroups=") || strings.Contains(unit, "RuntimeDirectory=") || !strings.Contains(unit, "\nSockets=aqmas-vet.socket aqmas-vet-operator.socket\n") ||
		!strings.Contains(unit, "ExecStart="+b.l.Bin+" vet serve -config "+cfgPath+"\n") {
		t.Fatalf("unit:\n%s", unit)
	}
	sock := b.read("systemd", "aqmas-vet.socket")
	if !strings.Contains(sock, "\nListenStream=/run/aqmas-vet/vet.sock\n") || !strings.Contains(sock, "\nSocketUser=root\nSocketGroup=aqmas\nSocketMode=0660\n") || mode(t, b.path("systemd", "aqmas-vet.socket")) != 0644 {
		t.Fatalf("broker socket unit:\n%s", sock)
	}
	if op := b.read("systemd", "aqmas-vet-operator.socket"); !strings.Contains(op, "\nSocketUser=aqmas-vet\nSocketGroup=aqmas-vet\nSocketMode=0600\n") {
		t.Fatalf("operator socket unit:\n%s", op)
	}
	if _, err := os.Stat(b.path("systemd", "aqmasd.service.d", "50-aqmas-vetting.conf")); err == nil {
		t.Fatal("the broker got a drop-in")
	}
	// The broker: [vetting] socket appended, the rest of the file untouched, restarted.
	text := b.read("etc", "config.toml")
	if !strings.HasPrefix(text, before) || !strings.HasSuffix(text, "\n[vetting]\nsocket = \"/run/aqmas-vet/vet.sock\"\n") {
		t.Fatalf("broker config:\n%s", text)
	}
	if c, err := config.Load(b.l.Config); err != nil || c.Vetting.Socket != vetSocket {
		t.Fatalf("broker config: %v", err)
	}
	log := b.sysLog()
	for _, want := range []string{
		"useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin --user-group aqmas-vet\n",
		"systemctl daemon-reload\nsystemctl enable aqmas-vet.socket aqmas-vet-operator.socket aqmas-vet.service\nsystemctl stop aqmas-vet.service aqmas-vet.socket aqmas-vet-operator.socket\n" +
			"systemctl start aqmas-vet.socket aqmas-vet-operator.socket\nsystemctl start aqmas-vet.service\n",
		"runuser -u aqmas-vet -- " + b.l.Bin + " vet health -config " + cfgPath + "\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("sys log lacks %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "gpasswd") || strings.Contains(log, "chatgpt-logout") {
		t.Fatalf("sys log: %s", log)
	}
	if !strings.Contains(b.read("hook.log"), "stop\nstart serve\n") {
		t.Fatalf("broker not restarted: %s", b.read("hook.log"))
	}
	if !strings.Contains(st.Result["socket"], "socket activation") || !strings.Contains(st.Message, "Sign the OpenAI vetter in to ChatGPT") {
		t.Fatalf("status: %+v", st)
	}
	// The page starts from what is installed: the same settings, without keys.
	info := ReadStatus(b.l.status()).Runner.Vetting
	want := p
	want.AnthropicKey, want.LocalKey = false, false
	if info == nil || !info.Installed || info.Params == nil || *info.Params != want || !info.Keys["anthropic"] || info.Keys["openai"] || !info.Keys["local"] || info.Leftovers {
		t.Fatalf("published: %+v", info)
	}
	if raw, _ := json.Marshal(info); strings.Contains(string(raw), "SENTINEL") {
		t.Fatal("the published status carries a key")
	}

	// Again with an API key for OpenAI: the stored keys stay, the new one is added, the account
	// is reused, and the ChatGPT sign-in is ended (revoked and deleted).
	b.clearSysLog()
	b.write(0600, `{"client_id":"c","refresh_token":"r"}`, "sysroot", "var", "lib", "aqmas-vet", "chatgpt.json")
	p2 := vetParams()
	p2.OpenAI = VetOpenAI{Enabled: true, Auth: "key", Model: "gpt-test-1", Price: VetPrice{Input: "8", Output: "40", CacheRead: "0.4"}}
	p2.AnthropicKey, p2.LocalKey, p2.OpenAIKey = false, false, true
	if st, err = b.run(TaskVetting, p2, map[string]string{"openai_key": keyOpenAI}); err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	if !strings.Contains(b.sysLog(), "runuser -u aqmas-vet -- "+b.l.Bin+" vet chatgpt-logout --forget -config "+cfgPath+"\n") || st.Result["chatgpt"] != "signed out (revoked at OpenAI) and the sign-in deleted" {
		t.Fatalf("switch to a key: %s %+v", b.sysLog(), st.Result)
	}
	if _, err := os.Stat(b.path("sysroot", "var", "lib", "aqmas-vet", "chatgpt.json")); err == nil {
		t.Fatal("the sign-in file stayed")
	}
	if b.vet("anthropic.key") != keyAnthropic+"\n" || b.vet("openai.key") != keyOpenAI+"\n" {
		t.Fatal("keys after the second run")
	}
	if unit := b.read("systemd", "aqmas-vet.service"); !strings.Contains(unit, "LoadCredential=openai.key:") {
		t.Fatalf("unit: %s", unit)
	}
	if strings.Contains(b.sysLog(), "useradd") || strings.Count(b.read("etc", "config.toml"), "[vetting]") != 1 {
		t.Fatal("second run: account created again or [vetting] doubled")
	}
	if backups, _ := filepath.Glob(filepath.Join(b.l.Backups, "vet-config-*.toml")); len(backups) != 1 {
		t.Fatalf("backups of the vetting configuration: %v", backups)
	}

	// Disabled: a key already stored is kept, a vetter without any key is refused up front.
	p3 := p2
	p3.OpenAIKey = false
	p3.Local = VetLocal{Enabled: false}
	if st, err = b.run(TaskVetting, p3, nil); err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	if unit := b.read("systemd", "aqmas-vet.service"); strings.Contains(unit, "LoadCredential=local.key") {
		t.Fatalf("a disabled vetter's key is still loaded: %s", unit)
	}
	_ = os.Remove(b.path("sysroot", "etc", "aqmas-vet", "local.key"))
	p4 := p3
	p4.Local = vetParams().Local
	cfgBefore := b.vet("config.toml")
	if st, err = b.run(TaskVetting, p4, nil); err == nil || !strings.Contains(st.Message, "local is enabled but has no key") || b.vet("config.toml") != cfgBefore {
		t.Fatalf("missing key: %v %+v", err, st)
	}
	b.noKeysOutside()

	// Remove, keeping the votes: everything installed goes, the state and the account stay.
	b.clearSysLog()
	b.write(0600, "votes", "sysroot", "var", "lib", "aqmas-vet", "vet.db")
	if st, err = b.run(TaskVettingRemove, VettingRemoveParams{KeepData: true}, nil); err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	for _, p := range []string{"sysroot/etc/aqmas-vet", "systemd/aqmas-vet.service", "systemd/aqmas-vet.socket", "systemd/aqmas-vet-operator.socket"} {
		if _, err := os.Stat(b.path(p)); err == nil {
			t.Errorf("%s left behind", p)
		}
	}
	if b.read("sysroot", "var", "lib", "aqmas-vet", "vet.db") != "votes" || !strings.Contains(b.sysLog(), "systemctl disable --now aqmas-vet.service aqmas-vet.socket aqmas-vet-operator.socket\n") || strings.Contains(b.sysLog(), "userdel") {
		t.Fatalf("keep_data: %s", b.sysLog())
	}
	if got := b.read("etc", "config.toml"); strings.TrimRight(got, "\n") != strings.TrimRight(before, "\n") {
		t.Fatalf("broker config after removal:\n%s", got)
	}
	if info := ReadStatus(b.l.status()).Runner.Vetting; info == nil || info.Installed || !info.Leftovers {
		t.Fatalf("after keeping the votes: %+v", info)
	}
	b.noKeysOutside()

	// Running it again without keeping them finishes the job.
	b.clearSysLog()
	if st, err = b.run(TaskVettingRemove, VettingRemoveParams{}, nil); err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	if _, err := os.Stat(b.path("sysroot", "var", "lib", "aqmas-vet")); err == nil || !strings.Contains(b.sysLog(), "userdel aqmas-vet\n") {
		t.Fatalf("leftovers: %v %s", err, b.sysLog())
	}
	if ReadStatus(b.l.status()).Runner.Vetting != nil {
		t.Fatal("still published")
	}
}

func TestVettingRemoveSignsOutAndDeletes(t *testing.T) {
	b := newVetLab(t)
	if st, err := b.run(TaskVetting, vetParams(), map[string]string{"anthropic_key": keyAnthropic, "local_key": keyLocal}); err != nil {
		t.Fatalf("%v %+v", err, st)
	}
	b.write(0600, "votes", "sysroot", "var", "lib", "aqmas-vet", "vet.db")
	b.write(0600, `{"client_id":"c","host_id":"h"}`, "sysroot", "var", "lib", "aqmas-vet", "chatgpt.json")
	b.write(0600, "", "logout-none") // the file was a signed-out one
	b.write(0644, "[Service]\nSupplementaryGroups=aqmas-vet\n", "systemd", "aqmasd.service.d", "50-aqmas-vetting.conf")
	if err := os.MkdirAll(b.path("sysroot", "run", "aqmas-vet"), 0755); err != nil {
		t.Fatal(err)
	}
	b.clearSysLog()
	b.write(0600, "", "hook.log")
	// An aqmas-vet that is not a system account is not deleted: refused before anything.
	b.write(0600, "aqmas-vet:x:1001:1001::/home/aqmas-vet:/bin/bash\n", "vet-user")
	if st, err := b.run(TaskVettingRemove, VettingRemoveParams{}, nil); err == nil || !strings.Contains(st.Message, "not a system account") || strings.Contains(b.read("hook.log"), "start") {
		t.Fatalf("non-system account: %v %+v", err, st)
	}
	b.write(0600, "aqmas-vet:x:981:981::/:/usr/sbin/nologin\n", "vet-user")
	st, err := b.run(TaskVettingRemove, VettingRemoveParams{}, nil)
	if err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	if hl := b.read("hook.log"); !strings.Contains(hl, "start serve") || strings.Contains(hl, "drop-in present") {
		t.Fatalf("the broker restarted with the old drop-in: %s", hl)
	}
	if !strings.HasPrefix(st.Result["chatgpt"], "there was no live sign-in") {
		t.Fatalf("note: %+v", st.Result)
	}
	if _, err := os.Stat(b.path("sysroot", "run", "aqmas-vet")); err == nil {
		t.Fatal("/run/aqmas-vet stayed")
	}
	log := b.sysLog()
	logout := "runuser -u aqmas-vet -- " + b.l.Bin + " vet chatgpt-logout --forget -config " + b.path("sysroot", "etc", "aqmas-vet", "config.toml") + "\n"
	if !strings.Contains(log, logout) || !strings.Contains(log, "userdel aqmas-vet\n") || strings.Index(log, logout) > strings.Index(log, "systemctl disable") {
		t.Fatalf("removal: %s", log)
	}
	if _, err := os.Stat(b.path("sysroot", "var", "lib", "aqmas-vet")); err == nil {
		t.Fatal("votes kept")
	}
	// Nothing left to remove.
	if st, err := b.run(TaskVettingRemove, VettingRemoveParams{}, nil); err == nil || !strings.Contains(st.Message, "not installed") {
		t.Fatalf("second removal: %v %+v", err, st)
	}
}

// An installation made by the earlier variant (a broker drop-in, aqmas-vet in the broker's
// group, a self-made socket) converges to socket activation; the reach check only verifies, and
// a first failed try of the broker is tolerated.
func TestVettingConvergesAndChecks(t *testing.T) {
	b := newVetLab(t)
	b.write(0644, "[Service]\nSupplementaryGroups=aqmas-vet\n", "systemd", "aqmasd.service.d", "50-aqmas-vetting.conf")
	b.write(0644, "[Service]\nUser=aqmas-vet\nGroup=aqmas-vet\nSupplementaryGroups=aqmas\nRuntimeDirectory=aqmas-vet\n", "systemd", "aqmas-vet.service")
	b.write(0640, "socket_group = \"aqmas\"\n", "sysroot", "etc", "aqmas-vet", "config.toml")
	b.write(0600, "aqmas-vet:x:981:981::/:/usr/sbin/nologin\n", "vet-user")
	b.write(0600, "aqmas-vet aqmas\n", "vet-groups")
	b.write(0600, "", "vet-flaky")
	// The earlier RuntimeDirectory= left /run/aqmas-vet behind; here a link to elsewhere, which is
	// removed without following it.
	b.write(0600, "keep me", "elsewhere", "file")
	if err := os.MkdirAll(b.path("sysroot", "run"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(b.path("elsewhere"), b.path("sysroot", "run", "aqmas-vet")); err != nil {
		t.Fatal(err)
	}
	st, err := b.run(TaskVetting, vetParams(), map[string]string{"anthropic_key": keyAnthropic, "local_key": keyLocal})
	if err != nil || st.State != "done" {
		t.Fatalf("%v: %+v", err, st)
	}
	if _, err := os.Lstat(b.path("sysroot", "run", "aqmas-vet")); err == nil || b.read("elsewhere", "file") != "keep me" || st.Result["run_directory"] == "" {
		t.Fatalf("run directory: %v %q %+v", err, b.read("elsewhere", "file"), st.Result)
	}
	if _, err := os.Stat(b.path("systemd", "aqmasd.service.d", "50-aqmas-vetting.conf")); err == nil {
		t.Fatal("the old drop-in stayed")
	}
	if !strings.Contains(b.sysLog(), "gpasswd -d aqmas-vet aqmas\n") || st.Result["converged"] == "" {
		t.Fatalf("group membership: %s %+v", b.sysLog(), st.Result)
	}
	if unit := b.read("systemd", "aqmas-vet.service"); strings.Contains(unit, "SupplementaryGroups") || strings.Contains(unit, "RuntimeDirectory") {
		t.Fatalf("unit:\n%s", unit)
	}
	if strings.Contains(b.vet("config.toml"), "socket_group") {
		t.Fatal("config keeps socket_group")
	}
	if _, err := os.Stat(b.path("vet-flaky")); err == nil {
		t.Fatal("the transient record was never read")
	}
	// systemd's own directory (root's, here the test user's) is kept.
	if err := os.Mkdir(b.path("sysroot", "run", "aqmas-vet"), 0755); err != nil {
		t.Fatal(err)
	}
	p0 := vetParams()
	p0.AnthropicKey, p0.LocalKey = false, false
	if st, err = b.run(TaskVetting, p0, nil); err != nil || st.Result["run_directory"] != "" {
		t.Fatalf("second run: %v %+v", err, st)
	}
	if _, err := os.Stat(b.path("sysroot", "run", "aqmas-vet")); err != nil {
		t.Fatal("systemd's directory was removed")
	}

	// The broker cannot reach the socket: the task says so; nothing is put in another group.
	b.clearSysLog()
	b.write(0600, "", "vet-unreachable")
	p := vetParams()
	p.AnthropicKey, p.LocalKey = false, false
	st, err = b.run(TaskVetting, p, nil)
	if err == nil || !strings.Contains(st.Message, "does not reach its socket") {
		t.Fatalf("unreachable: %v %+v", err, st)
	}
	if strings.Contains(b.sysLog(), "gpasswd") || strings.Contains(b.read("systemd", "aqmas-vet.service"), "SupplementaryGroups") {
		t.Fatal("a group was added")
	}
}

func TestVettingFailures(t *testing.T) {
	b := newVetLab(t)
	before := b.read("etc", "config.toml")
	secrets := map[string]string{"anthropic_key": keyAnthropic, "local_key": keyLocal}

	// The service does not answer: nothing of the broker is touched.
	b.write(0600, "", "vet-unhealthy")
	starts := strings.Count(b.read("hook.log"), "start serve")
	st, err := b.run(TaskVetting, vetParams(), secrets)
	if err == nil || !strings.Contains(st.Message, "does not answer") || b.read("etc", "config.toml") != before || strings.Count(b.read("hook.log"), "start serve") != starts {
		t.Fatalf("unhealthy service: %v %+v", err, st)
	}
	_ = os.Remove(b.path("vet-unhealthy"))

	// The broker does not come up with [vetting]: its configuration is restored and it runs.
	b.write(0600, "", "refuse-once-serve")
	st, err = b.run(TaskVetting, vetParams(), secrets)
	if err == nil || !strings.Contains(st.Message, "previous configuration was restored") || b.read("etc", "config.toml") != before || strings.TrimSpace(b.read("active")) != "serve" {
		t.Fatalf("unhealthy broker: %v %+v\n%s", err, st, b.read("etc", "config.toml"))
	}

	// An existing aqmas-vet account in another group is refused.
	b.write(0600, "aqmas-vet:x:981:981::/:/usr/sbin/nologin\n", "vet-user")
	b.write(0600, "aqmas-vet wheel\n", "vet-groups")
	if st, err = b.run(TaskVetting, vetParams(), secrets); err == nil || !strings.Contains(st.Message, "other groups") {
		t.Fatalf("account in other groups: %v %+v", err, st)
	}
	_ = os.Remove(b.path("vet-groups"))

	// A [vetting] socket set by hand elsewhere is not taken over.
	b.write(0640, before+"\n[vetting]\nsocket = \"/run/other/vet.sock\"\n", "etc", "config.toml")
	if st, err = b.run(TaskVetting, vetParams(), secrets); err == nil || !strings.Contains(st.Message, "/run/other/vet.sock") {
		t.Fatalf("foreign socket: %v %+v", err, st)
	}
	b.write(0640, before, "etc", "config.toml")

	// Interrupted (the runner died with the broker stopped): the next start brings the broker
	// back and says so.
	if err := os.WriteFile(b.l.journal(), []byte(`{"task":"vetting-setup","backup":"","started_at":"2026-11-30T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(b.path("active"))
	_ = b.runner().Run(context.Background())
	if strings.TrimSpace(b.read("active")) != "serve" {
		t.Fatal("the broker was not started again")
	}
	if s := b.last(TaskVetting); s.State != "failed" || !strings.Contains(s.Message, "interrupted") {
		t.Fatalf("recovery: %+v", s)
	}
	if _, err := os.Stat(b.l.journal()); err == nil {
		t.Fatal("journal left")
	}
}

// A spending cap needs a price to count with: entered or built in (decision 261201-100000-03).
func TestVettingCapNeedsPrice(t *testing.T) {
	p := vetParams()
	p.Anthropic.Price = VetPrice{}
	caps := map[string]int{"anthropic": 5}
	if m := capWithoutPrice(p, caps); !strings.Contains(m, "USD 5") || !strings.Contains(m, "claude-test-1") || !strings.Contains(m, "Override prices") {
		t.Fatalf("anthropic without a price under a cap: %q", m)
	}
	for name, edit := range map[string]func(p *VettingParams){
		"no cap":           func(p *VettingParams) {},
		"entered price":    func(p *VettingParams) { p.Anthropic.Price = VetPrice{Input: "2", Output: "10"} },
		"built-in price":   func(p *VettingParams) { p.Anthropic.Model = "claude-sonnet-5-5" },
		"vetter off":       func(p *VettingParams) { p.Anthropic.Enabled = false },
		"openai plan only": func(p *VettingParams) { p.Anthropic.Price = VetPrice{Input: "2", Output: "10"} },
	} {
		q := p
		edit(&q)
		c := caps
		if name == "no cap" {
			c = map[string]int{"anthropic": 0}
		}
		if name == "openai plan only" {
			c = map[string]int{"openai": 5} // the plan has no money cost: nothing to count
		}
		if m := capWithoutPrice(q, c); m != "" {
			t.Errorf("%s: %q", name, m)
		}
	}
	q := p
	q.Anthropic.Price = VetPrice{Input: "2", Output: "10"}
	q.OpenAI.Auth, q.OpenAI.Model = "key", "gpt-test-1"
	if m := capWithoutPrice(q, map[string]int{"openai": 3}); !strings.HasPrefix(m, "OpenAI: a monthly spending cap of USD 3") {
		t.Fatalf("openai on a key: %q", m)
	}

	// The runner refuses it before anything changes, from the broker's facts; with a built-in
	// price the same settings install.
	b := newVetLab(t)
	b.facts.VetCaps = caps
	b.setFacts(b.facts.Schema, b.facts.Manifest)
	before := b.read("etc", "config.toml")
	secrets := map[string]string{"anthropic_key": keyAnthropic, "local_key": keyLocal}
	st, err := b.run(TaskVetting, p, secrets)
	if err == nil || !strings.Contains(st.Message, "spending cap") || b.read("etc", "config.toml") != before {
		t.Fatalf("capped without a price: %v %+v", err, st)
	}
	if _, err := os.Stat(b.path("sysroot", "etc", "aqmas-vet", "config.toml")); err == nil {
		t.Fatal("a configuration was written")
	}
	p.Anthropic.Model = "claude-sonnet-5-5"
	if st, err = b.run(TaskVetting, p, secrets); err != nil || st.State != "done" {
		t.Fatalf("built-in price: %v %+v", err, st)
	}
	cfg, err := vet.LoadConfig(b.path("sysroot", "etc", "aqmas-vet", "config.toml"))
	if err != nil || len(cfg.Prices) != 0 || cfg.Anthropic.Effort != "low" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
}

func TestVettingParams(t *testing.T) {
	ok := vetParams()
	if _, err := Canonical(TaskVetting, ok); err != nil {
		t.Fatal(err)
	}
	text, _ := Canonical(TaskVetting, ok)
	want := `{"anthropic":{"enabled":true,"model":"claude-test-1","effort":"low","price":{"input":"2","output":"10","cache_read":"0.1","cache_write":"2.5"}},` +
		`"openai":{"enabled":true,"auth":"chatgpt","model":"gpt-test-1","effort":"low","price":{"input":"","output":"","cache_read":"","cache_write":""}},` +
		`"local":{"enabled":true,"base_url":"https://192.0.2.30:8443","model":"qwen-test","tls_pin_sha256":"` + testPin + `","model_sha256":""},` +
		`"egress_proxy":"","retention_days":365,"anthropic_key":true,"openai_key":false,"local_key":true}`
	if text != want {
		t.Fatalf("canonical:\n%s\nwant\n%s", text, want)
	}
	if v, err := Parse(TaskVetting, text); err != nil || v.(VettingParams) != ok {
		t.Fatalf("parse: %v", err)
	}
	if names := SecretNames(TaskVetting, ok); strings.Join(names, ",") != "anthropic_key,local_key" {
		t.Fatalf("secret names: %v", names)
	}
	for name, edit := range map[string]func(p *VettingParams){
		"nothing on": func(p *VettingParams) {
			p.Anthropic.Enabled, p.OpenAI.Enabled, p.Local.Enabled, p.AnthropicKey, p.LocalKey = false, false, false, false, false
		},
		"trailing zero":       func(p *VettingParams) { p.Anthropic.Price.Input = "2.50" },
		"half a price":        func(p *VettingParams) { p.Anthropic.Price = VetPrice{Input: "2"} },
		"cache price only":    func(p *VettingParams) { p.Anthropic.Price = VetPrice{CacheRead: "0.1"} },
		"zero cache":          func(p *VettingParams) { p.Anthropic.Price.CacheRead = "0" },
		"plan with a price":   func(p *VettingParams) { p.OpenAI.Price.Input = "1" },
		"unknown auth":        func(p *VettingParams) { p.OpenAI.Auth = "sso" },
		"key on the plan":     func(p *VettingParams) { p.OpenAIKey = true },
		"key for disabled":    func(p *VettingParams) { p.Local.Enabled = false },
		"model with a quote":  func(p *VettingParams) { p.Anthropic.Model = `m"x` },
		"model newline":       func(p *VettingParams) { p.OpenAI.Model = "m\n[x]" },
		"http local":          func(p *VettingParams) { p.Local.BaseURL = "http://192.0.2.30:8443" },
		"local credentials":   func(p *VettingParams) { p.Local.BaseURL = "https://u:p@192.0.2.30:8443" },
		"local port":          func(p *VettingParams) { p.Local.BaseURL = "https://192.0.2.30:99999" },
		"short pin":           func(p *VettingParams) { p.Local.TLSPin = "abc" },
		"proxy with path":     func(p *VettingParams) { p.EgressProxy = "http://proxy.example:3128/x" },
		"proxy credentials":   func(p *VettingParams) { p.EgressProxy = "http://u:p@proxy.example:3128" },
		"retention":           func(p *VettingParams) { p.RetentionDays = 0 },
		"effort":              func(p *VettingParams) { p.Anthropic.Effort = "Low" },
		"price without model": func(p *VettingParams) { p.Anthropic.Enabled, p.AnthropicKey, p.Anthropic.Model = false, false, "" },
	} {
		p := vetParams()
		edit(&p)
		if _, err := Canonical(TaskVetting, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Prices are optional (the built-in table or unknown cost), also for OpenAI on a key.
	for name, edit := range map[string]func(p *VettingParams){
		"no anthropic price": func(p *VettingParams) { p.Anthropic.Price = VetPrice{} },
		"openai key, no price": func(p *VettingParams) {
			p.OpenAI.Auth, p.OpenAIKey, p.OpenAI.Price = "key", true, VetPrice{}
		},
		"default effort": func(p *VettingParams) { p.Anthropic.Effort, p.OpenAI.Effort = "", "" },
	} {
		p := vetParams()
		edit(&p)
		if _, err := Canonical(TaskVetting, p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Another key order or an unknown key is refused.
	if _, err := Parse(TaskVetting, strings.Replace(text, `"egress_proxy":"",`, ``, 1)); err == nil {
		t.Error("missing key accepted")
	}
	if _, err := Decode(TaskVetting, []byte(`{"anthropic":{},"extra":1}`)); err == nil {
		t.Error("unknown key accepted")
	}
	if text, err := Canonical(TaskVettingRemove, VettingRemoveParams{KeepData: true}); err != nil || text != `{"keep_data":true}` {
		t.Fatalf("remove: %q %v", text, err)
	}
	for _, id := range []string{TaskVetting, TaskVettingRemove} {
		if s, ok := Lookup(id); !ok || s.Group != GroupVetting {
			t.Errorf("%s not listed in the vetting group", id)
		}
	}
}

func TestVettingConfigEdits(t *testing.T) {
	b := newLab(t)
	raw := []byte(strings.Replace(b.read("etc", "config.toml"), "[[targets]]", "[vetting]   # by hand\nsocket = \"/run/old.sock\"\n\n[[targets]]", 1))
	out, err := setVetting(raw, vetSocket)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "[[targets]]\nname = \"db-1\"") || strings.Count(string(out), "[vetting]") != 1 || !strings.HasSuffix(string(out), "[vetting]\nsocket = \"/run/aqmas-vet/vet.sock\"\n") {
		t.Fatalf("set:\n%s", out)
	}
	again, err := setVetting(out, vetSocket)
	if err != nil || string(again) != string(out) {
		t.Fatalf("set twice: %v", err)
	}
	back, err := removeVetting(out)
	if err != nil || strings.Contains(string(back), "vetting") || !strings.Contains(string(back), "# owner's notes stay\n") {
		t.Fatalf("remove:\n%s %v", back, err)
	}
}

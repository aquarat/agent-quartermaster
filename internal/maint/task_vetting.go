package maint

// "Set up LLM vetting" and "Remove LLM vetting" (docs/LLM-VETTING.md §1): the vetting service's
// account, configuration, keys and units, the broker's [vetting] socket, and a check that the
// broker really reaches the socket. The configuration is generated from the validated
// parameters and proved by parsing it with the vetting service's own loader; nothing a request
// carries is written as free text.
//
// The broker reaches the service through systemd socket activation: aqmas-vet.socket is created
// by systemd as root:aqmas 0660 (the broker's own group, which its PrivateUsers=yes maps to
// itself) and handed to the service, so the vetting account joins no group and the broker needs
// no drop-in. An installation made by an earlier version of this task (a broker drop-in joining
// aqmas-vet, or aqmas-vet joining the broker's group) is converged to that.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/deploy/bastion"
	"github.com/aquarat/agent-quartermaster/internal/vet"
)

const (
	vetUser           = "aqmas-vet"
	vetSocket         = "/run/aqmas-vet/vet.sock"
	vetOperatorSocket = "/run/aqmas-vet/operator.sock"
	vetUnitName       = "aqmas-vet.service"
	vetSocketName     = "aqmas-vet.socket"
	vetOperatorName   = "aqmas-vet-operator.socket"
	// vetDropIn is the broker drop-in an earlier version installed (removed on every run).
	vetDropIn = "50-aqmas-vetting.conf"
)

// vetVetters are the vetters with a key file each.
var vetVetters = []string{"anthropic", "openai", "local"}

func (l Layout) vetDir() string    { return l.sysPath("etc", "aqmas-vet") }
func (l Layout) vetConfig() string { return filepath.Join(l.vetDir(), "config.toml") }
func (l Layout) vetKey(n string) string {
	return filepath.Join(l.vetDir(), n+".key")
}
func (l Layout) vetState() string     { return l.sysPath("var", "lib", "aqmas-vet") }
func (l Layout) vetTokenFile() string { return filepath.Join(l.vetState(), "chatgpt.json") }
func (l Layout) vetUnit() string      { return filepath.Join(l.UnitDir, vetUnitName) }
func (l Layout) vetSocketUnit() string {
	return filepath.Join(l.UnitDir, vetSocketName)
}
func (l Layout) vetOperatorUnit() string {
	return filepath.Join(l.UnitDir, vetOperatorName)
}
func (l Layout) vetDropIn() string { return filepath.Join(l.UnitDir, "aqmasd.service.d", vetDropIn) }
func (l Layout) brokerUser() string {
	if l.User != "" {
		return l.User
	}
	return "aqmas"
}

// VettingInfo is the installed LLM vetting configuration as the runner last read it, for the
// page to start from. It is public: no key, only whether one is stored.
type VettingInfo struct {
	Installed bool            `json:"installed"`
	Params    *VettingParams  `json:"params,omitempty"` // key flags always false
	Keys      map[string]bool `json:"keys"`             // anthropic, openai, local: a key file is stored
	// Leftovers: not installed, but files of an earlier installation remain (kept votes, an
	// interrupted removal): "Remove LLM vetting" can finish the job.
	Leftovers bool   `json:"leftovers,omitempty"`
	Problem   string `json:"problem,omitempty"`
}

func keyStored(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (l Layout) storedKeys() map[string]bool {
	out := map[string]bool{}
	for _, n := range vetVetters {
		out[n] = keyStored(l.vetKey(n))
	}
	return out
}

// readVetting describes the installed vetting service, or nil when nothing of it is there.
func (l Layout) readVetting() *VettingInfo {
	installed := exists(l.vetConfig()) || exists(l.vetUnit()) || exists(l.vetSocketUnit()) || exists(l.vetOperatorUnit())
	if !installed {
		if exists(l.vetDir()) || exists(l.vetState()) || exists(l.vetDropIn()) {
			return &VettingInfo{Leftovers: true, Keys: l.storedKeys()}
		}
		return nil
	}
	vi := &VettingInfo{Installed: true, Keys: l.storedKeys()}
	cfg, err := vet.LoadConfig(l.vetConfig())
	if err != nil {
		vi.Problem = clean("the vetting configuration cannot be read: " + err.Error())
		return vi
	}
	p, problem := paramsFromConfig(cfg)
	vi.Params, vi.Problem = &p, problem
	return vi
}

func isOn(b *bool) bool { return b == nil || *b }

// decimal writes a price the way the form takes it ("" for none).
func decimal(f float64, blank bool) string {
	if f == 0 && blank {
		return ""
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// paramsFromConfig is the configuration as task parameters (what the page starts from).
func paramsFromConfig(c *vet.Config) (VettingParams, string) {
	p := VettingParams{RetentionDays: c.RetentionDays, EgressProxy: c.EgressProxy, OpenAI: VetOpenAI{Auth: "key"}}
	problem := ""
	if p.EgressProxy != "" && (!vetProxyRE.MatchString(p.EgressProxy) || !portOK(p.EgressProxy)) {
		p.EgressProxy, problem = "", "egress_proxy is not shown: it is not a plain http://host:port"
	}
	price := func(vetter, model string) VetPrice {
		pr, ok := c.Prices[vetter+"/"+model]
		if !ok {
			return VetPrice{}
		}
		return VetPrice{Input: decimal(pr.Input, false), Output: decimal(pr.Output, false), CacheRead: decimal(pr.CacheRead, true), CacheWrite: decimal(pr.CacheWrite, true)}
	}
	if a := c.Anthropic; a != nil {
		p.Anthropic = VetAnthropic{Enabled: isOn(a.Enabled), Model: a.Model, Effort: a.Effort, Price: price("anthropic", a.Model)}
	}
	if o := c.OpenAI; o != nil {
		p.OpenAI = VetOpenAI{Enabled: isOn(o.Enabled), Auth: o.Auth, Model: o.Model, Effort: o.ReasoningEffort}
		if o.Auth != vet.AuthChatGPT {
			p.OpenAI.Auth, p.OpenAI.Price = "key", price("openai", o.Model)
		}
	}
	if l := c.Local; l != nil {
		p.Local = VetLocal{Enabled: isOn(l.Enabled), BaseURL: l.BaseURL, Model: l.Model, TLSPin: strings.ToLower(strings.TrimPrefix(l.TLSPinSHA256, "sha256:")), ModelSHA256: l.ModelSHA256}
	}
	return p, problem
}

// neededKeys: the vetters that are enabled and authenticate with a key.
func neededKeys(p VettingParams) []string {
	var out []string
	if p.Anthropic.Enabled {
		out = append(out, "anthropic")
	}
	if p.OpenAI.Enabled && p.OpenAI.Auth == "key" {
		out = append(out, "openai")
	}
	if p.Local.Enabled {
		out = append(out, "local")
	}
	return out
}

func tomlFloat(s string) string {
	if s == "" {
		return "0.0"
	}
	if !strings.Contains(s, ".") {
		return s + ".0"
	}
	return s
}

// renderVetConfig writes the vetting service's configuration for the parameters. Every value
// passed the task's patterns, so quoting cannot open a key or a table; the result is parsed
// back before it is used.
func (l Layout) renderVetConfig(p VettingParams) string {
	q := strconv.Quote
	var b strings.Builder
	b.WriteString("# Written by the aqmas maintenance runner (“Set up LLM vetting”, Settings → Shadow votes).\n")
	b.WriteString("# Running that task again rewrites this file: change the settings there. No key is in it.\n")
	b.WriteString("# The sockets come from systemd (aqmas-vet.socket, aqmas-vet-operator.socket).\n")
	fmt.Fprintf(&b, "enabled = true\nsocket = %s\noperator_socket = %s\nsocket_users = [%s]\ndb = %s\nretention_days = %d\negress_proxy = %s\n",
		q(vetSocket), q(vetOperatorSocket), q(l.brokerUser()), q("/var/lib/aqmas-vet/vet.db"), p.RetentionDays, q(p.EgressProxy))
	a, o, lo := p.Anthropic, p.OpenAI, p.Local
	fmt.Fprintf(&b, "\n[anthropic]\nenabled = %v\n", a.Enabled)
	if a.Model != "" {
		fmt.Fprintf(&b, "model = %s\n", q(a.Model))
	}
	if a.Effort != "" {
		fmt.Fprintf(&b, "effort = %s\n", q(a.Effort))
	}
	if a.Enabled {
		b.WriteString("key = \"anthropic.key\"\n")
	}
	fmt.Fprintf(&b, "\n[openai]\nenabled = %v\n", o.Enabled)
	if o.Model != "" {
		fmt.Fprintf(&b, "model = %s\n", q(o.Model))
	}
	if o.Effort != "" {
		fmt.Fprintf(&b, "reasoning_effort = %s\n", q(o.Effort))
	}
	if o.Auth == "chatgpt" {
		b.WriteString("auth = \"chatgpt\"\n")
	} else if o.Enabled {
		b.WriteString("key = \"openai.key\"\n")
	}
	fmt.Fprintf(&b, "\n[local]\nenabled = %v\n", lo.Enabled)
	for _, kv := range [][2]string{{"base_url", lo.BaseURL}, {"model", lo.Model}, {"model_sha256", lo.ModelSHA256}, {"tls_pin_sha256", lo.TLSPin}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "%s = %s\n", kv[0], q(kv[1]))
		}
	}
	if lo.Enabled {
		b.WriteString("key = \"local.key\"\n")
	}
	price := func(vetter, model string, pr VetPrice) {
		if model == "" || pr.empty() {
			return
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{vetter, model, pr.Input, pr.Output, pr.CacheRead, pr.CacheWrite}, "|")))
		fmt.Fprintf(&b, "\n[prices.%s]\nversion = %s\ninput = %s\noutput = %s\ncache_read = %s\ncache_write = %s\n",
			q(vetter+"/"+model), q("setup-"+hex.EncodeToString(sum[:6])), tomlFloat(pr.Input), tomlFloat(pr.Output), tomlFloat(pr.CacheRead), tomlFloat(pr.CacheWrite))
	}
	price("anthropic", a.Model, a.Price)
	if o.Auth == "key" {
		price("openai", o.Model, o.Price)
	}
	return b.String()
}

// provedVetConfig renders the configuration and parses it with the vetting service's loader:
// it must load, and read back as exactly these parameters.
func (r *Runner) provedVetConfig(p VettingParams) (string, error) {
	text := r.l.renderVetConfig(p)
	if err := os.MkdirAll(r.l.State, 0700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(r.l.State, "vet-config-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		return "", err
	}
	cfg, err := vet.LoadConfig(path)
	if err != nil {
		return "", errors.New(clean("the vetting configuration for these settings is not valid: " + err.Error()))
	}
	got, _ := paramsFromConfig(cfg)
	want := p
	want.AnthropicKey, want.OpenAIKey, want.LocalKey = false, false, false
	if got != want || cfg.SocketGroup != "" || cfg.OperatorSocket != vetOperatorSocket {
		return "", errors.New("the vetting configuration does not read back as the settings you signed")
	}
	return text, nil
}

// renderVetUnit is the shipped unit with exactly the credential lines of the keys in use.
func (l Layout) renderVetUnit(creds []string) ([]byte, error) {
	var out []string
	inserted := false
	for _, line := range strings.Split(strings.TrimSuffix(string(bastion.VetUnit), "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "LoadCredential="):
			if !inserted {
				for _, n := range creds {
					out = append(out, "LoadCredential="+n+".key:"+l.vetKey(n))
				}
				inserted = true
			}
			continue
		case strings.HasPrefix(line, "ExecStart="):
			line = "ExecStart=" + l.Bin + " vet serve -config " + l.vetConfig()
		case strings.HasPrefix(line, "SupplementaryGroups="), strings.HasPrefix(line, "PrivateUsers="):
			return nil, errors.New("the shipped vetting unit joins a group or maps users: refusing it")
		}
		out = append(out, line)
	}
	if !inserted {
		return nil, errors.New("the shipped vetting unit has no credential lines")
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

var groupNameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// brokerGroup is the broker account's primary group, looked up (a test layout's is "aqmas"):
// the group PrivateUsers=yes maps to itself inside the broker's unit.
func (l Layout) brokerGroup() (string, error) {
	if l.test {
		return "aqmas", nil
	}
	u, err := user.Lookup(l.brokerUser())
	if err != nil {
		return "", errors.New("the broker's account could not be found")
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil || !groupNameRE.MatchString(g.Name) {
		return "", errors.New("the broker account's primary group could not be resolved to a plain name")
	}
	return g.Name, nil
}

// renderVetSockets are the two socket units; the broker's socket gets the broker's primary group.
func (l Layout) renderVetSockets() (broker, operator []byte, err error) {
	b := string(bastion.VetSocket)
	if strings.Count(b, "\nSocketGroup=aqmas\n") != 1 || !strings.Contains(b, "\nListenStream="+vetSocket+"\n") ||
		!strings.Contains(string(bastion.VetOperatorSocket), "\nListenStream="+vetOperatorSocket+"\n") {
		return nil, nil, errors.New("the shipped vetting socket units are not the expected ones")
	}
	group, err := l.brokerGroup()
	if err != nil {
		return nil, nil, err
	}
	b = strings.Replace(b, "\nSocketGroup=aqmas\n", "\nSocketGroup="+group+"\n", 1)
	return []byte(b), bastion.VetOperatorSocket, nil
}

func (l Layout) vetRunDir() string { return l.sysPath("run", "aqmas-vet") }

// cleanVetRunDir removes /run/aqmas-vet unless it is the directory systemd made for the sockets
// (root's, not writable by others). An earlier version's RuntimeDirectory= left one owned by
// aqmas-vet that the socket units would otherwise reuse. The sockets and the service are stopped
// when this runs; os.RemoveAll follows no symbolic link.
func (r *Runner) cleanVetRunDir() error {
	dir := r.l.vetRunDir()
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	root := 0
	if r.l.test {
		root = os.Getuid()
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && st.IsDir() && int(sys.Uid) == root && st.Mode().Perm()&0o022 == 0 {
		return nil
	}
	r.result("run_directory", "an earlier /run/aqmas-vet (not systemd's) was removed")
	return os.RemoveAll(dir)
}

// vetSystemAccount reports whether aqmas-vet exists, and refuses one that is not a system account.
func (r *Runner) vetSystemAccount(ctx context.Context) (bool, error) {
	out, err := r.l.sysOut(ctx, "getent", "passwd", vetUser)
	if err != nil || strings.TrimSpace(out) == "" {
		return false, nil
	}
	f := strings.Split(strings.TrimSpace(out), ":")
	if len(f) < 7 || f[0] != vetUser {
		return true, errors.New("the aqmas-vet account's record could not be read")
	}
	if uid, err := strconv.Atoi(f[2]); err != nil || uid == 0 || uid >= 1000 {
		return true, errors.New("an account named aqmas-vet exists and is not a system account; it is not touched")
	}
	return true, nil
}

// installVetUnits writes the service and socket units and removes what an earlier version of
// this task gave the broker (its drop-in joining aqmas-vet).
func (r *Runner) installVetUnits(p VettingParams) error {
	unit, err := r.l.renderVetUnit(neededKeys(p))
	if err != nil {
		return err
	}
	sock, op, err := r.l.renderVetSockets()
	if err != nil {
		return err
	}
	for path, body := range map[string][]byte{r.l.vetUnit(): unit, r.l.vetSocketUnit(): sock, r.l.vetOperatorUnit(): op} {
		if err := writeOwned(path, body, 0, 0, 0644); err != nil {
			return err
		}
	}
	if err := os.Remove(r.l.vetDropIn()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// groupID resolves a group (the current one in a test layout).
func (l Layout) groupID(name string) (int, error) {
	if l.test {
		return os.Getgid(), nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}

// ensureVetUser creates the vetting service's account, or checks the one that exists: a system
// account in no group but its own. A membership in the broker's group (an earlier version's
// fallback) is removed.
func (r *Runner) ensureVetUser(ctx context.Context) error {
	there, err := r.vetSystemAccount(ctx)
	if err != nil {
		return err
	}
	if !there {
		if err := r.l.sys(ctx, "useradd", "--system", "--no-create-home", "--home-dir", "/", "--shell", "/usr/sbin/nologin", "--user-group", vetUser); err != nil {
			return errors.New("the aqmas-vet account could not be created")
		}
		return nil
	}
	groups, err := r.l.sysOut(ctx, "id", "-Gn", vetUser)
	if err != nil {
		return errors.New("the aqmas-vet account's groups could not be read")
	}
	for _, g := range strings.Fields(groups) {
		switch g {
		case vetUser:
		case r.l.brokerUser():
			if err := r.l.sys(ctx, "gpasswd", "-d", vetUser, g); err != nil {
				return errors.New("aqmas-vet could not be taken out of the broker's group")
			}
			r.result("converged", "aqmas-vet was taken out of the broker's group")
		default:
			return errors.New("the existing aqmas-vet account is in other groups (" + clean(g) + "); it may only be in its own")
		}
	}
	return nil
}

// vetAnswers waits until the vetting service answers its own user on the operator socket.
func (r *Runner) vetAnswers(ctx context.Context) error {
	for range 30 {
		if _, err := r.l.sysOut(ctx, "runuser", "-u", vetUser, "--", r.l.Bin, "vet", "health", "-config", r.l.vetConfig()); err == nil {
			return nil
		}
		time.Sleep(r.poll)
	}
	return errors.New("the vetting service did not start or does not answer (journalctl -u aqmas-vet says why)")
}

// startVet reloads the units and (re)starts the sockets and the service: the sockets are made
// again by systemd with their current owner and mode. Stopping the service saves (or revokes) a
// ChatGPT renewal it holds only in memory: the service does that on its way out.
func (r *Runner) startVet(ctx context.Context) error {
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", vetSocketName, vetOperatorName, vetUnitName},
		{"stop", vetUnitName, vetSocketName, vetOperatorName},
	} {
		if err := r.l.sys(ctx, "systemctl", args...); err != nil {
			return errors.New("systemctl " + args[0] + " failed for the vetting units (journalctl says why)")
		}
	}
	if err := r.cleanVetRunDir(); err != nil {
		return errors.New("an earlier /run/aqmas-vet could not be removed: " + clean(err.Error()))
	}
	if err := r.l.sys(ctx, "systemctl", "start", vetSocketName, vetOperatorName); err != nil {
		return errors.New("the vetting sockets did not start (journalctl says why)")
	}
	if err := r.l.sys(ctx, "systemctl", "start", vetUnitName); err != nil {
		return errors.New("the vetting service did not start (journalctl -u aqmas-vet says why)")
	}
	return r.vetAnswers(ctx)
}

// awaitVetReach waits for the broker's own record, made since `since`, that it reached the
// socket. A first error is tolerated (the broker tries again every minute); the last record
// made since then is returned when none says ok in time.
func (r *Runner) awaitVetReach(ctx context.Context, since time.Time) (string, string) {
	deadline := r.now().Add(90 * r.poll)
	state, detail := "", "the broker did not report whether it reached the vetting service"
	for {
		if f, err := r.l.facts(ctx); err == nil && f.Vetting != nil {
			if at, err := time.Parse(time.RFC3339Nano, f.Vetting.At); err == nil && !at.Before(since) {
				state, detail = f.Vetting.State, f.Vetting.Detail
				if state == "ok" {
					return state, detail
				}
			}
		}
		if !r.now().Before(deadline) {
			return state, detail
		}
		time.Sleep(r.poll)
	}
}

// restartAndReach restarts the broker and waits for its record of reaching the socket. Only a
// record made after the old process stopped counts.
func (r *Runner) restartAndReach(ctx context.Context) (string, string, error) {
	if err := r.l.stop(ctx); err != nil {
		return "", "", err
	}
	since := r.now()
	if err := r.l.start(ctx, "serve"); err != nil {
		return "", "", errors.New("the broker did not start")
	}
	if err := r.l.healthy(ctx, r.cfg.ListenWeb); err != nil {
		return "", "", err
	}
	state, detail := r.awaitVetReach(ctx, since)
	return state, detail, nil
}

// signOutChatGPT signs the plan vetter out (revoked at OpenAI) and deletes its sign-in file,
// whatever [openai] auth says now. It returns a note for the result ("" when there was none).
func (r *Runner) signOutChatGPT(ctx context.Context) string {
	if !exists(r.l.vetTokenFile()) {
		return ""
	}
	// The command goes through the running service when it answers (covering a renewal held
	// only in memory) and says "revoked" only when everything live was.
	out, err := r.l.sysOut(ctx, "runuser", "-u", vetUser, "--", r.l.Bin, "vet", "chatgpt-logout", "--forget", "-config", r.l.vetConfig())
	var note string
	switch {
	case err != nil:
		note = "the sign-in could not be revoked from here and was deleted: remove “aqmas vetting” under ChatGPT → Settings → Connected apps"
	case strings.Contains(out, vet.LogoutRevoked):
		note = "signed out (revoked at OpenAI) and the sign-in deleted"
	case strings.Contains(out, vet.LogoutNone):
		note = "there was no live sign-in (the file was a signed-out one); the file was deleted"
	default:
		note = "signed out; whether OpenAI revoked it is not known: check ChatGPT → Settings → Connected apps"
	}
	for _, p := range []string{r.l.vetTokenFile(), r.l.vetTokenFile() + ".lock"} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			note = "the sign-in file could not be deleted: " + clean(err.Error())
		}
	}
	return note
}

func (r *Runner) vettingSetup(ctx context.Context, p VettingParams, secrets map[string]string) (string, error) {
	r.step("Checking the settings and the keys")
	if s := r.cfg.Vetting.Socket; s != "" && s != vetSocket {
		return "", errors.New("the broker's [vetting] socket is " + s + ", not " + vetSocket + ": remove that line from its configuration by hand first")
	}
	stored := r.l.storedKeys()
	for _, n := range neededKeys(p) {
		if !stored[n] && secrets[n+"_key"] == "" {
			return "", errors.New(n + " is enabled but has no key: paste one (none is stored on this machine)")
		}
	}
	// The broker's spending caps, from its own facts. Should they not be readable, the vetting
	// service still makes no call a cap cannot count (skipped: price).
	if f, err := r.l.facts(ctx); err == nil {
		if m := capWithoutPrice(p, f.VetCaps); m != "" {
			return "", errors.New(m)
		}
	}
	text, err := r.provedVetConfig(p)
	if err != nil {
		return "", err
	}
	newRaw, err := setVetting(r.raw, vetSocket)
	if err != nil {
		return "", err
	}
	if _, err := r.l.renderVetUnit(neededKeys(p)); err != nil {
		return "", err
	}
	if _, _, err := r.l.renderVetSockets(); err != nil {
		return "", err
	}
	// From here the machine changes. An interruption leaves the broker running on its config.
	if err := r.writeJournal(journal{Task: TaskVetting}); err != nil {
		return "", err
	}
	defer r.clearJournal()

	r.step("Creating the aqmas-vet account if it is missing")
	if err := r.ensureVetUser(ctx); err != nil {
		return "", err
	}
	gid, err := r.l.groupID(vetUser)
	if err != nil {
		return "", errors.New("the aqmas-vet group could not be found")
	}
	if p.OpenAI.Auth != "chatgpt" && exists(r.l.vetTokenFile()) {
		// No plan any more: a sign-in left from before is a live destination; end it.
		r.step("Signing the OpenAI vetter out of ChatGPT (it uses an API key now)")
		r.result("chatgpt", r.signOutChatGPT(ctx))
	}
	r.step("Writing the configuration and the keys to /etc/aqmas-vet")
	if err := os.MkdirAll(r.l.vetDir(), 0750); err != nil {
		return "", err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(r.l.vetDir(), 0, gid); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(r.l.vetDir(), 0750); err != nil {
		return "", err
	}
	if old, err := os.ReadFile(r.l.vetConfig()); err == nil {
		if err := os.MkdirAll(r.l.Backups, 0700); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(r.l.Backups, "vet-config-"+r.now().UTC().Format("20060102T150405.000000000Z")+".toml"), old, 0600); err != nil {
			return "", err
		}
	}
	var replaced []string
	for _, n := range vetVetters {
		v := secrets[n+"_key"]
		if v == "" {
			continue
		}
		if err := writeOwned(r.l.vetKey(n), []byte(v+"\n"), 0, 0, 0600); err != nil {
			return "", errors.New("the " + n + " key could not be written")
		}
		replaced = append(replaced, n)
	}
	if err := writeOwned(r.l.vetConfig(), []byte(text), 0, gid, 0640); err != nil {
		return "", err
	}
	r.step("Installing the service and its sockets and starting it")
	if err := r.installVetUnits(p); err != nil {
		return "", err
	}
	if err := r.startVet(ctx); err != nil {
		return "", err
	}

	r.step("Setting [vetting] socket and restarting the broker")
	oldRaw := slices.Clone(r.raw)
	if string(newRaw) != string(r.raw) {
		if err := r.swapConfig(newRaw, "vetting"); err != nil {
			return "", err
		}
	}
	r.step("Checking that the broker reaches the vetting service")
	state, detail, err := r.restartAndReach(ctx)
	if err != nil {
		if string(oldRaw) != string(r.raw) {
			if rerr := replaceFile(r.l.Config, oldRaw); rerr == nil {
				_ = r.loadConfig()
			}
		}
		_ = r.restartServe(ctx)
		return "", errors.New("the broker was not healthy with [vetting] set; its previous configuration was restored (the vetting service stays installed)")
	}
	if state != "ok" {
		if detail == "" {
			detail = state
		}
		return "", errors.New(clean("the vetting service is installed and running, but the broker does not reach its socket (" + detail + "). Check that the group in /etc/systemd/system/aqmas-vet.socket is the broker's own, then run this task again"))
	}
	var on []string
	for _, n := range vetVetters {
		switch {
		case n == "anthropic" && p.Anthropic.Enabled, n == "local" && p.Local.Enabled:
			on = append(on, n)
		case n == "openai" && p.OpenAI.Enabled:
			on = append(on, "openai ("+map[string]string{"key": "API key", "chatgpt": "ChatGPT plan"}[p.OpenAI.Auth]+")")
		}
	}
	r.result("vetters", strings.Join(on, ", "))
	r.result("socket", "systemd socket activation: "+vetSocket+" root:"+r.l.brokerUser()+" 0660")
	if len(replaced) > 0 {
		r.result("keys_stored", strings.Join(replaced, ", "))
	}
	msg := "LLM vetting is installed and the broker reaches it."
	if p.OpenAI.Enabled && p.OpenAI.Auth == "chatgpt" {
		msg += " Sign the OpenAI vetter in to ChatGPT on the Shadow votes page."
	}
	return msg, nil
}

// vettingRemove removes everything of LLM vetting that is there; run again after an
// interruption (or after keeping the votes) it finishes the job.
func (r *Runner) vettingRemove(ctx context.Context, p VettingRemoveParams) (string, error) {
	if s := r.cfg.Vetting.Socket; s != "" && s != vetSocket {
		return "", errors.New("the broker's [vetting] socket is " + s + ", not " + vetSocket + ": that installation was not made by this task; remove it by hand")
	}
	account, accountErr := r.vetSystemAccount(ctx)
	units := []string{r.l.vetUnit(), r.l.vetSocketUnit(), r.l.vetOperatorUnit(), r.l.vetDropIn()}
	anything := r.cfg.Vetting.Socket != "" || exists(r.l.vetDir()) || exists(r.l.vetTokenFile()) || exists(r.l.vetRunDir()) ||
		(!p.KeepData && (account || exists(r.l.vetState())))
	for _, u := range units {
		anything = anything || exists(u)
	}
	if !anything {
		return "", errors.New("LLM vetting is not installed")
	}
	if account && accountErr != nil && !p.KeepData {
		return "", accountErr // refused before anything changes
	}
	if err := r.writeJournal(journal{Task: TaskVettingRemove}); err != nil {
		return "", err
	}
	defer r.clearJournal()
	if exists(r.l.vetDropIn()) {
		// The broker's drop-in of an earlier version goes before the broker restarts.
		if err := os.Remove(r.l.vetDropIn()); err != nil {
			return "", err
		}
		if err := r.l.sys(ctx, "systemctl", "daemon-reload"); err != nil {
			return "", err
		}
	}
	if r.cfg.Vetting.Socket != "" {
		r.step("Removing [vetting] socket and restarting the broker")
		oldRaw := slices.Clone(r.raw)
		newRaw, err := removeVetting(r.raw)
		if err != nil {
			return "", err
		}
		if err := r.swapConfig(newRaw, "vetting-remove"); err != nil {
			return "", err
		}
		if err := r.restartServe(ctx); err != nil {
			if rerr := replaceFile(r.l.Config, oldRaw); rerr == nil {
				_ = r.loadConfig()
				_ = r.restartServe(ctx)
			}
			return "", errors.New("the broker was not healthy without [vetting]; the previous configuration was restored and nothing else was changed")
		}
	}
	if exists(r.l.vetTokenFile()) {
		r.step("Signing the OpenAI vetter out of ChatGPT")
		r.result("chatgpt", r.signOutChatGPT(ctx))
	}
	r.step("Stopping the service and removing its units")
	var present []string
	for _, n := range []string{vetUnitName, vetSocketName, vetOperatorName} {
		if exists(filepath.Join(r.l.UnitDir, n)) {
			present = append(present, n)
		}
	}
	if len(present) > 0 {
		if err := r.l.sys(ctx, "systemctl", append([]string{"disable", "--now"}, present...)...); err != nil {
			return "", errors.New("the vetting service could not be stopped; run this task again")
		}
	}
	for _, f := range units {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}
	if err := r.l.sys(ctx, "systemctl", "daemon-reload"); err != nil {
		return "", err
	}
	// RemoveOnStop= removes the sockets but leaves their directory.
	if err := os.RemoveAll(r.l.vetRunDir()); err != nil {
		return "", err
	}
	r.step("Deleting /etc/aqmas-vet (configuration and keys)")
	if old, err := os.ReadFile(r.l.vetConfig()); err == nil {
		if err := os.MkdirAll(r.l.Backups, 0700); err == nil {
			_ = os.WriteFile(filepath.Join(r.l.Backups, "vet-config-"+r.now().UTC().Format("20060102T150405.000000000Z")+"-removed.toml"), old, 0600)
		}
	}
	if err := os.RemoveAll(r.l.vetDir()); err != nil {
		return "", err
	}
	if p.KeepData {
		r.result("votes", "kept in /var/lib/aqmas-vet, with the aqmas-vet account")
		return "LLM vetting is removed. The recorded votes were kept.", nil
	}
	r.step("Deleting the recorded votes and the aqmas-vet account")
	if err := os.RemoveAll(r.l.vetState()); err != nil {
		return "", err
	}
	if account {
		if err := r.l.sys(ctx, "userdel", vetUser); err != nil {
			return "", errors.New("the aqmas-vet account could not be deleted; run this task again")
		}
	}
	return "LLM vetting is removed, with its recorded votes.", nil
}

// recoverVetting finishes an interrupted vetting task the safe way: the broker runs again on its
// configuration, and the owner runs the task again.
func (r *Runner) recoverVetting(ctx context.Context) (string, error) {
	if !r.l.active(ctx) {
		if err := r.l.start(ctx, "serve"); err != nil {
			return "", errors.New("the broker could not be started again; the runner keeps trying")
		}
		if err := r.l.healthy(ctx, r.cfg.ListenWeb); err != nil {
			return "", errors.New("the broker is not healthy yet; the runner keeps trying")
		}
	}
	r.clearJournal()
	return "", errors.New("changing LLM vetting was interrupted; the broker is running again on its configuration: run the task again")
}

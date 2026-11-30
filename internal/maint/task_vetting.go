package maint

// "Set up LLM vetting" and "Remove LLM vetting" (docs/LLM-VETTING.md §1): the vetting service's
// account, configuration, keys and unit, the broker's drop-in and [vetting] socket, and a check
// that the broker really reaches the socket. The configuration is generated from the validated
// parameters and proved by parsing it with the vetting service's own loader; nothing a request
// carries is written as free text.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/deploy/bastion"
	"github.com/aquarat/agent-quartermaster/internal/vet"
)

const (
	vetUser     = "aqmas-vet"
	vetSocket   = "/run/aqmas-vet/vet.sock"
	vetUnitName = "aqmas-vet.service"
	vetDropIn   = "50-aqmas-vetting.conf"
	// The two ways the broker may reach the socket (LLM-VETTING.md §1).
	VariantVetGroup    = "aqmas-vet-group" // the socket's group is aqmas-vet; the broker's unit joins it
	VariantBrokerGroup = "broker-group"    // the socket's group is the broker's own; aqmas-vet joins that
)

// vetVetters are the vetters and the name of each one's key file and secret.
var vetVetters = []string{"anthropic", "openai", "local"}

func (l Layout) vetDir() string    { return l.sysPath("etc", "aqmas-vet") }
func (l Layout) vetConfig() string { return filepath.Join(l.vetDir(), "config.toml") }
func (l Layout) vetKey(n string) string {
	return filepath.Join(l.vetDir(), n+".key")
}
func (l Layout) vetState() string  { return l.sysPath("var", "lib", "aqmas-vet") }
func (l Layout) vetUnit() string   { return filepath.Join(l.UnitDir, vetUnitName) }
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
	Variant   string          `json:"variant,omitempty"`
	Problem   string          `json:"problem,omitempty"`
}

func keyStored(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

func (l Layout) storedKeys() map[string]bool {
	out := map[string]bool{}
	for _, n := range vetVetters {
		out[n] = keyStored(l.vetKey(n))
	}
	return out
}

// readVetting describes the installed vetting service, or nil when there is none.
func (l Layout) readVetting() *VettingInfo {
	_, errC := os.Stat(l.vetConfig())
	_, errU := os.Stat(l.vetUnit())
	if errC != nil && errU != nil {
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
	vi.Variant = VariantVetGroup
	if cfg.SocketGroup == l.brokerUser() {
		vi.Variant = VariantBrokerGroup
	}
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
func (l Layout) renderVetConfig(p VettingParams, variant string) string {
	q := strconv.Quote
	var b strings.Builder
	b.WriteString("# Written by the aqmas maintenance runner (“Set up LLM vetting”, Settings → Shadow votes).\n")
	b.WriteString("# Running that task again rewrites this file: change the settings there. No key is in it.\n")
	group := ""
	if variant == VariantBrokerGroup {
		group = l.brokerUser()
	}
	fmt.Fprintf(&b, "enabled = true\nsocket = %s\nsocket_group = %s\nsocket_users = [%s]\ndb = %s\nretention_days = %d\negress_proxy = %s\n",
		q(vetSocket), q(group), q(l.brokerUser()), q("/var/lib/aqmas-vet/vet.db"), p.RetentionDays, q(p.EgressProxy))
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
func (r *Runner) provedVetConfig(p VettingParams, variant string) (string, error) {
	text := r.l.renderVetConfig(p, variant)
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
	if got != want {
		return "", errors.New("the vetting configuration does not read back as the settings you signed")
	}
	return text, nil
}

// renderVetUnit is the shipped unit with exactly the credential lines of the keys in use and,
// for the broker-group variant, the broker's group.
func (l Layout) renderVetUnit(creds []string, variant string) ([]byte, error) {
	var out []string
	out = append(out, "# Installed by the aqmas maintenance runner (“Set up LLM vetting”); running that task again rewrites it.")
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
		case line == "Group="+vetUser && variant == VariantBrokerGroup:
			out = append(out, line, "# The broker cannot open a socket of the aqmas-vet group under its PrivateUsers=yes:",
				"# the socket belongs to the broker's group instead, which this service joins.", "SupplementaryGroups="+l.brokerUser())
			continue
		}
		out = append(out, line)
	}
	if !inserted {
		return nil, errors.New("the shipped vetting unit has no credential lines")
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

const vetDropInText = `# Written by the aqmas maintenance runner (“Set up LLM vetting”): the broker reaches the
# vetting service's socket through that service's group.
[Service]
SupplementaryGroups=aqmas-vet
`

// applyVetVariant writes the unit and, for the aqmas-vet-group variant, the broker's drop-in.
func (r *Runner) applyVetVariant(p VettingParams, variant string) error {
	unit, err := r.l.renderVetUnit(neededKeys(p), variant)
	if err != nil {
		return err
	}
	if err := writeOwned(r.l.vetUnit(), unit, 0, 0, 0644); err != nil {
		return err
	}
	if variant == VariantVetGroup {
		if err := os.MkdirAll(filepath.Dir(r.l.vetDropIn()), 0755); err != nil {
			return err
		}
		return writeOwned(r.l.vetDropIn(), []byte(vetDropInText), 0, 0, 0644)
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
// account in no group but its own.
func (r *Runner) ensureVetUser(ctx context.Context) error {
	out, err := r.l.sysOut(ctx, "getent", "passwd", vetUser)
	if err != nil || strings.TrimSpace(out) == "" {
		if err := r.l.sys(ctx, "useradd", "--system", "--no-create-home", "--home-dir", "/", "--shell", "/usr/sbin/nologin", "--user-group", vetUser); err != nil {
			return errors.New("the aqmas-vet account could not be created")
		}
		return nil
	}
	f := strings.Split(strings.TrimSpace(out), ":")
	if len(f) < 7 || f[0] != vetUser {
		return errors.New("the aqmas-vet account's record could not be read")
	}
	if uid, err := strconv.Atoi(f[2]); err != nil || uid == 0 || uid >= 1000 {
		return errors.New("an account named aqmas-vet exists and is not a system account; remove it first")
	}
	groups, err := r.l.sysOut(ctx, "id", "-Gn", vetUser)
	if err != nil {
		return errors.New("the aqmas-vet account's groups could not be read")
	}
	if g := strings.Fields(groups); len(g) != 1 || g[0] != vetUser {
		return errors.New("the existing aqmas-vet account is in other groups (" + clean(strings.Join(g, " ")) + "); it may only be in its own")
	}
	return nil
}

// vetAnswers waits until the vetting service answers its own user on the socket.
func (r *Runner) vetAnswers(ctx context.Context) error {
	for range 30 {
		if _, err := r.l.sysOut(ctx, "runuser", "-u", vetUser, "--", r.l.Bin, "vet", "health", "-config", r.l.vetConfig()); err == nil {
			return nil
		}
		time.Sleep(r.poll)
	}
	return errors.New("the vetting service did not start or does not answer (journalctl -u aqmas-vet says why)")
}

// startVet reloads the units and (re)starts the vetting service.
func (r *Runner) startVet(ctx context.Context) error {
	if err := r.l.sys(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := r.l.sys(ctx, "systemctl", "enable", vetUnitName); err != nil {
		return err
	}
	if err := r.l.sys(ctx, "systemctl", "restart", vetUnitName); err != nil {
		return errors.New("the vetting service did not start (journalctl -u aqmas-vet says why)")
	}
	return r.vetAnswers(ctx)
}

// awaitVetReach waits for the broker's own record of reaching the socket, made since `since`.
func (r *Runner) awaitVetReach(ctx context.Context, since time.Time) (string, string) {
	deadline := r.now().Add(60 * r.poll)
	for {
		if f, err := r.l.facts(ctx); err == nil && f.Vetting != nil {
			if at, err := time.Parse(time.RFC3339Nano, f.Vetting.At); err == nil && !at.Before(since) {
				return f.Vetting.State, f.Vetting.Detail
			}
		}
		if !r.now().Before(deadline) {
			return "", "the broker did not report whether it reached the vetting service"
		}
		time.Sleep(r.poll)
	}
}

// brokerGroupExposure lists what joining the broker's group would let the vetting service's
// account read or write that it cannot now: group-readable files and group-writable
// directories under /etc/aqmas and the data directory (CA files included) that are not
// already open to everyone. The configuration (unless it still holds the ntfy topic URL), the
// bastion allowlist and the forge host keys hold nothing secret and are not counted.
func (r *Runner) brokerGroupExposure() []string {
	_, gid, err := r.l.serviceIDs()
	if err != nil {
		return []string{"the broker's group could not be resolved"}
	}
	allowed := map[string]bool{AllowPath(r.l.ConfigDir): true, r.l.KnownHosts: true, r.l.Config: r.cfg.Ntfy.TopicURL == ""}
	var out []string
	for _, root := range []string{r.l.ConfigDir, r.cfg.DataDir} {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if !(path == root && errors.Is(err, fs.ErrNotExist)) {
					out = append(out, path+" (could not be checked)")
				}
				return nil
			}
			info, err := os.Lstat(path)
			if err != nil {
				out = append(out, path+" (could not be checked)")
				return nil
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return nil
			}
			mode, ours := info.Mode().Perm(), int(st.Gid) == gid
			if info.IsDir() {
				if mode&0o001 == 0 && !(ours && mode&0o010 != 0) {
					return filepath.SkipDir // the group cannot enter it
				}
				if ours && mode&0o020 != 0 && mode&0o002 == 0 {
					out = append(out, path+" (writable by the group)")
				}
				return nil
			}
			readable := mode&0o040 != 0 && mode&0o004 == 0
			writable := mode&0o020 != 0 && mode&0o002 == 0
			if info.Mode().IsRegular() && ours && (readable || writable) && !allowed[path] {
				out = append(out, path)
			}
			return nil
		})
	}
	slices.Sort(out)
	return out
}

func otherVariant(v string) string {
	if v == VariantBrokerGroup {
		return VariantVetGroup
	}
	return VariantBrokerGroup
}

func variantWords(v string) string {
	if v == VariantBrokerGroup {
		return "the socket belongs to the broker's group, which aqmas-vet joins (SupplementaryGroups=aqmas on aqmas-vet)"
	}
	return "the socket belongs to the aqmas-vet group, which the broker joins (SupplementaryGroups=aqmas-vet on aqmasd)"
}

// switchVariant rewrites the configuration and units for a variant and restarts the service.
func (r *Runner) switchVariant(ctx context.Context, p VettingParams, variant string, gid int) error {
	text, err := r.provedVetConfig(p, variant)
	if err != nil {
		return err
	}
	if err := writeOwned(r.l.vetConfig(), []byte(text), 0, gid, 0640); err != nil {
		return err
	}
	if err := r.applyVetVariant(p, variant); err != nil {
		return err
	}
	return r.startVet(ctx)
}

// restartAndReach restarts the broker and returns its record of reaching the socket. Only a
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
	variant := VariantVetGroup
	if old := r.l.readVetting(); old != nil && old.Variant == VariantBrokerGroup {
		variant = VariantBrokerGroup // keep what worked; it is checked again below
	}
	text, err := r.provedVetConfig(p, variant)
	if err != nil {
		return "", err
	}
	newRaw, err := setVetting(r.raw, vetSocket)
	if err != nil {
		return "", err
	}
	if _, err := r.l.renderVetUnit(neededKeys(p), variant); err != nil {
		return "", err
	}
	if variant == VariantBrokerGroup {
		if exp := r.brokerGroupExposure(); len(exp) > 0 {
			return "", errors.New(clean("the installed variant puts aqmas-vet in the broker's group, which would now let it read or write: " + strings.Join(exp, ", ") + ". Fix those permissions, or remove LLM vetting and set it up again"))
		}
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
	r.step("Installing the service unit and starting the service")
	if err := r.applyVetVariant(p, variant); err != nil {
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
	restore := func() {
		if string(oldRaw) != string(r.raw) {
			if rerr := replaceFile(r.l.Config, oldRaw); rerr == nil {
				_ = r.loadConfig()
			}
		}
		_ = r.restartServe(ctx)
	}
	r.step("Checking that the broker reaches the vetting service")
	state, detail, err := r.restartAndReach(ctx)
	if err != nil {
		restore()
		return "", errors.New("the broker was not healthy with [vetting] set; its previous configuration was restored (the vetting service stays installed)")
	}
	if state == "permission" {
		other := otherVariant(variant)
		if other == VariantBrokerGroup {
			if exp := r.brokerGroupExposure(); len(exp) > 0 {
				return "", errors.New(clean("the broker cannot open the socket through the aqmas-vet group (its PrivateUsers=yes), and the fallback would put aqmas-vet in the broker's group, which would let it read or write: " +
					strings.Join(exp, ", ") + ". Make those files unreadable to the group (or remove the secret from the configuration), then run this task again"))
			}
		}
		r.step("The broker cannot open the socket this way: switching to " + variantWords(other))
		if err := r.switchVariant(ctx, p, other, gid); err != nil {
			return "", err
		}
		variant = other
		if state, detail, err = r.restartAndReach(ctx); err != nil {
			restore()
			return "", errors.New("the broker was not healthy after the switch; its previous configuration was restored")
		}
	}
	if state != "ok" {
		if detail == "" {
			detail = state
		}
		return "", errors.New(clean("the vetting service is installed and running, but the broker does not reach it: " + detail))
	}
	r.result("variant", variantWords(variant))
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
	if len(replaced) > 0 {
		r.result("keys_stored", strings.Join(replaced, ", "))
	}
	if variant == VariantBrokerGroup {
		r.result("note", "aqmas-vet is in the broker's group: it can also drop files in the maintenance spool, which the runner treats as hostile (a request there still needs your passkey)")
	}
	msg := "LLM vetting is installed and the broker reaches it."
	if p.OpenAI.Enabled && p.OpenAI.Auth == "chatgpt" {
		msg += " Sign the OpenAI vetter in to ChatGPT on the Shadow votes page."
	}
	return msg, nil
}

func (r *Runner) vettingRemove(ctx context.Context, p VettingRemoveParams) (string, error) {
	vi := r.l.readVetting()
	if s := r.cfg.Vetting.Socket; s != "" && s != vetSocket {
		return "", errors.New("the broker's [vetting] socket is " + s + ", not " + vetSocket + ": that installation was not made by this task; remove it by hand")
	}
	if vi == nil && r.cfg.Vetting.Socket == "" {
		return "", errors.New("LLM vetting is not installed")
	}
	if err := r.writeJournal(journal{Task: TaskVettingRemove}); err != nil {
		return "", err
	}
	defer r.clearJournal()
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
	if vi != nil && vi.Params != nil && vi.Params.OpenAI.Auth == "chatgpt" {
		r.step("Signing the OpenAI vetter out of ChatGPT")
		if _, err := r.l.sysOut(ctx, "runuser", "-u", vetUser, "--", r.l.Bin, "vet", "chatgpt-logout", "-config", r.l.vetConfig()); err != nil {
			r.result("chatgpt", "the sign-in could not be revoked from here: remove “aqmas vetting” under ChatGPT → Settings → Connected apps")
		} else {
			r.result("chatgpt", "signed out (revoked at OpenAI if it was signed in)")
		}
	}
	r.step("Stopping the service and removing its unit and the broker's drop-in")
	if _, err := os.Stat(r.l.vetUnit()); err == nil {
		if err := r.l.sys(ctx, "systemctl", "disable", "--now", vetUnitName); err != nil {
			return "", errors.New("the vetting service could not be stopped; nothing else was removed")
		}
	}
	for _, f := range []string{r.l.vetUnit(), r.l.vetDropIn()} {
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}
	if err := r.l.sys(ctx, "systemctl", "daemon-reload"); err != nil {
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
	if out, err := r.l.sysOut(ctx, "getent", "passwd", vetUser); err == nil && strings.TrimSpace(out) != "" {
		if err := r.l.sys(ctx, "userdel", vetUser); err != nil {
			r.result("account", "aqmas-vet could not be deleted")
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

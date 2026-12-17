// Package config loads and validates aqmasd's TOML configuration.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/sshtarget"
)

// DefaultPath is where aqmasd looks for its configuration unless -config is given.
const DefaultPath = "/etc/aqmas/config.toml"

// Config is the whole aqmasd configuration.
type Config struct {
	Seal               Seal     `toml:"seal"`
	Updates            Updates  `toml:"updates"`
	AgentAPIURL        string   `toml:"agent_api_url"`
	CLIDownloadBaseURL string   `toml:"cli_download_base_url"`
	ListenAgent        string   `toml:"listen_agent"`    // agent API (mTLS), default ":8443"
	ListenWeb          string   `toml:"listen_web"`      // web UI + API, default "127.0.0.1:8080"
	DataDir            string   `toml:"data_dir"`        // default "/var/lib/aqmas"
	PublicBaseURL      string   `toml:"public_base_url"` // e.g. https://approvals.example.com
	OwnerName          string   `toml:"owner_name"`      // display name of the owner
	TLSSANs            []string `toml:"tls_sans"`        // SANs for the agent-API server certificate
	// ClientCertDays is the validity of host client certificates issued at enrollment.
	ClientCertDays int `toml:"client_cert_days"`

	TTL     TTL      `toml:"ttl"`
	Ntfy    Ntfy     `toml:"ntfy"`
	APNS    APNS     `toml:"apns"`
	Access  Access   `toml:"access"`
	Targets []Target `toml:"targets"`
	// Cloudflare configures milestone 2 (docs/CLOUDFLARE.md section 6). Absent or
	// enabled=false: kind "cloudflare" requests are refused and /cf/ is not served.
	Cloudflare Cloudflare `toml:"cloudflare"`
	// Bastion, when set, lets aqmasd issue certificates for this machine's own sshd
	// (docs/BASTION-ACCESS.md). Written by the "bastion-access" Setup task, never by hand
	// from a request. It is not part of the personal catalogue's configuration fingerprint.
	Bastion Bastion `toml:"bastion"`
	// Vetting, when its socket is set, hands a description of every request to the LLM
	// vetting service for shadow votes (docs/LLM-VETTING.md). It never changes a decision. It is
	// not part of the personal catalogue's configuration fingerprint.
	Vetting Vetting `toml:"vetting"`
	// Linear holds the broker-wide limits of Linear access (docs/LINEAR.md §2.5): how many
	// calls, and how many estimated complexity points, one host may send to Linear in a rolling
	// hour, across all its grants and items. Absent or 0: the defaults. Like [vetting] it is not
	// part of the personal catalogue's configuration fingerprint: pinned, every change of a
	// number would be a configuration review that revises every set and ends every grant
	// (decision 261215-140000-02, "A per-host hourly cap").
	Linear Linear `toml:"linear"`

	// live, when set (Live), is the target list lookups answer from in a serving broker.
	live *LiveTargets
}

// Defaults of the [ttl] keys that are new in 0.24.0 (issue #23, decision 261217-120000-01).
// Each is left out of the configuration's JSON form while unset, so the pinned fingerprint of
// a configuration without it does not change at upgrade; setting one is a configuration change
// the owner reviews, as for every [ttl] key.
const (
	// DefaultRuleMaxHours is the longest "don't ask again" rule of every kind that has no
	// setting of its own: SSH keys, signing keys, env sets and secrets, GitHub, Forgejo,
	// Linear and tree reads. SSH and exec rules have max_standing_hours and
	// owner_max_standing_hours; Cloudflare rules have their organisation's policy.
	DefaultRuleMaxHours = 24
	// MaxRuleMaxHours bounds rule_max_hours: 30 days, what owner devices have by default.
	MaxRuleMaxHours = 720
	// DefaultSigningRulePerHour is how many signatures one signing rule approves in an hour.
	DefaultSigningRulePerHour = 30
	// MaxSigningRulePerHour bounds signing_rule_per_hour.
	MaxSigningRulePerHour = 1000
	// DefaultAutoApprovalHours is how long a policy automatic approval stays on after the
	// owner's tap (or after the upgrade that brought the limit) before it lapses.
	DefaultAutoApprovalHours = 24
	// MaxAutoApprovalHours bounds auto_approval_hours.
	MaxAutoApprovalHours = 720
)

// Linear is the [linear] table. A value of 0 (or a key left out) means the built-in default;
// there is no "off".
type Linear struct {
	HostCallsPerHour  int `toml:"host_calls_per_hour"`  // default 1000
	HostPointsPerHour int `toml:"host_points_per_hour"` // default 1,500,000
}

// normalize fills in the defaults and checks the ranges.
func (l *Linear) normalize() error {
	if l.HostCallsPerHour == 0 {
		l.HostCallsPerHour = linaccess.DefaultHostCallsPerHour
	}
	if l.HostPointsPerHour == 0 {
		l.HostPointsPerHour = linaccess.DefaultHostPointsPerHour
	}
	if l.HostCallsPerHour < 1 || l.HostCallsPerHour > linaccess.MaxHostCallsPerHour {
		return fmt.Errorf("config: linear.host_calls_per_hour is 1 to %d (0 or left out: %d)", linaccess.MaxHostCallsPerHour, linaccess.DefaultHostCallsPerHour)
	}
	if l.HostPointsPerHour < linaccess.MaxComplexity || l.HostPointsPerHour > linaccess.MaxHostPointsPerHour {
		return fmt.Errorf("config: linear.host_points_per_hour is %d (the largest estimate one call may have) to %d (0 or left out: %d)", linaccess.MaxComplexity, linaccess.MaxHostPointsPerHour, linaccess.DefaultHostPointsPerHour)
	}
	return nil
}

// Vetting configures the broker's side of LLM vetting (shadow mode).
type Vetting struct {
	Socket string `toml:"socket"` // the vetting service's Unix socket; "" = not installed
}

// InspectUser is the fixed name of the bastion's read-only account.
const InspectUser = "aqmas-inspect"

// Bastion levels.
const (
	LevelInspect = "inspect"
	LevelRoot    = "root"
)

// BastionRootMaxSeconds caps a root session certificate. It is not configurable.
const BastionRootMaxSeconds = 3600

// Bastion describes this machine as a destination. The zero value disables bastion access.
type Bastion struct {
	Name      string `toml:"name"`       // what agents type; principals are <user>@<name>
	Address   string `toml:"address"`    // where fleet hosts reach this machine's sshd
	Port      int    `toml:"port"`       // default 22
	AdminUser string `toml:"admin_user"` // the owner's account here (has sudo): level "root"
	HostKey   string `toml:"host_key"`   // this machine's own SSH host key
	// Exec lets agents ask to run exact commands as root on this machine (decision
	// 261206-160000-01): the broker then serves the bastion itself as the SSH target
	// ExecTarget, high risk, exec only. Written by the bastion-access Setup task.
	Exec bool `toml:"exec"`
}

// WithoutBastionTarget is targets without the derived bastion exec target (nil when none is
// left, as a file without [[targets]] parses).
func WithoutBastionTarget(targets []Target) []Target {
	out := slices.DeleteFunc(slices.Clone(targets), func(t Target) bool { return t.Source == SourceBastion })
	if len(out) == 0 {
		return nil
	}
	return out
}

// SourceBastion marks the SSH target the broker derives from [bastion] exec = true.
const SourceBastion = "bastion"

// BastionExecHelper is the bastion's own exec helper: aqmasd, root-owned (docs/EXEC.md).
const BastionExecHelper = "/usr/local/bin/aqmasd"

// ExecTarget is the SSH target that runs exact commands as root on the bastion: its name and
// address, root only, the pinned host key, high risk, exec only (its certificates are always
// command-bound), never a login.
func (b Bastion) ExecTarget() Target {
	return Target{Name: b.Name, Address: b.Address, Port: b.Port, Users: []string{"root"}, HostKey: b.HostKey, ExecHelper: BastionExecHelper, HighRisk: true, Source: SourceBastion}
}

// Enabled reports whether bastion access is configured.
func (b Bastion) Enabled() bool { return b.Name != "" }

// User returns the login user of a level ("" for an unknown level).
func (b Bastion) User(level string) string {
	switch level {
	case LevelInspect:
		return InspectUser
	case LevelRoot:
		return b.AdminUser
	}
	return ""
}

// Principal returns the certificate principal of a level.
func (b Bastion) Principal(level string) string { return b.User(level) + "@" + b.Name }

// ReservedBastionUser reports names that can never be the bastion's admin account.
func ReservedBastionUser(u string) bool {
	return u == "root" || u == InspectUser || u == "aqmas" || u == "aqmas-build"
}

// Seal is an operator pin. Its presence fences legacy serving even if the
// entire database was replaced with an older backup. Legacy binaries reject
// the unknown TOML keys. A staged pin is valid in maintenance only.
type Seal struct {
	RecoveryBackupSHA256 string `toml:"recovery_backup_sha256"`
	RecoverySerial       *int64 `toml:"recovery_serial_high_water"`
	Required             bool   `toml:"required"`
	Recipient            string `toml:"recipient"`
	Manifest             string `toml:"manifest_sha256"`
}

// TTL is the grant lifetime policy.
type TTL struct {
	OwnerMaxSeconds         int `toml:"owner_max_seconds"`
	OwnerMaxStandingHours   int `toml:"owner_max_standing_hours"`
	DefaultSeconds          int `toml:"default_seconds"`           // 1800
	MaxSeconds              int `toml:"max_seconds"`               // 28800
	MinSeconds              int `toml:"min_seconds"`               // 60
	PendingExpirySeconds    int `toml:"pending_expiry_seconds"`    // 600: undecided requests expire
	EnrollmentExpirySeconds int `toml:"enrollment_expiry_seconds"` // 3600: undecided enrollments expire
	MaxStandingHours        int `toml:"max_standing_hours"`        // 24
	// RuleMaxHours: the longest "don't ask again" of every kind without a setting of its own
	// (RuleMaxSeconds); 0 is DefaultRuleMaxHours.
	RuleMaxHours int `toml:"rule_max_hours" json:",omitempty"`
	// SigningRulePerHour: signatures one signing rule approves in an hour (SigningPerHour); 0
	// is DefaultSigningRulePerHour.
	SigningRulePerHour int `toml:"signing_rule_per_hour" json:",omitempty"`
	// AutoApprovalHours: how long a policy automatic approval stays on after a tap
	// (AutoApprovalSeconds); 0 is DefaultAutoApprovalHours.
	AutoApprovalHours int `toml:"auto_approval_hours" json:",omitempty"`
}

// RuleMaxSeconds is the longest "don't ask again" rule of every kind without a setting of its
// own, in seconds.
func (p TTL) RuleMaxSeconds() int { return orDefault(p.RuleMaxHours, DefaultRuleMaxHours) * 3600 }

// SigningPerHour is how many signatures one signing rule approves in an hour.
func (p TTL) SigningPerHour() int {
	return orDefault(p.SigningRulePerHour, DefaultSigningRulePerHour)
}

// AutoApprovalSeconds is how long a policy automatic approval stays on after a tap.
func (p TTL) AutoApprovalSeconds() int {
	return orDefault(p.AutoApprovalHours, DefaultAutoApprovalHours) * 3600
}

// StandingMaxSeconds is the longest finite SSH, exec or Cloudflare rule any host class may
// have: the store's last check of the standing table.
func (p TTL) StandingMaxSeconds() int {
	return max(p.MaxStandingHours, p.OwnerMaxStandingHours) * 3600
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// APNS is an optional, owner-provisioned Apple push provider.
type APNS struct {
	Team        string `toml:"team_id"`
	Key         string `toml:"key_id"`
	File        string `toml:"key_file"`
	Topic       string `toml:"topic"`
	Environment string `toml:"environment"`
}

// Ntfy configures push notifications. Empty TopicURL disables them.
type Ntfy struct {
	TopicURL string `toml:"topic_url"`
}

// Access configures Cloudflare Access JWT validation on the web listener (optional).
type Access struct {
	TeamDomain string `toml:"team_domain"` // e.g. "example.cloudflareaccess.com"
	AUD        string `toml:"aud"`
	// OwnerEmail, when set, must equal the Access token's email claim.
	OwnerEmail string `toml:"owner_email"`
}

// Enabled reports whether Access validation is configured.
func (a Access) Enabled() bool { return a.TeamDomain != "" && a.AUD != "" }

// Target is a host (or service) aqmasd may issue SSH certificates for.
type Target struct {
	Aliases []string `toml:"aliases"`
	Name    string   `toml:"name"`
	Address string   `toml:"address"`
	Port    int      `toml:"port"`
	Users   []string `toml:"users"`
	HostKey string   `toml:"host_key"` // pinned host key, emitted as a known_hosts line
	// PrincipalOverride replaces the "<login_user>@<name>" principal, e.g. for Forgejo, which
	// maps a principal registered on a user account ("Manage SSH Certificate Principals").
	PrincipalOverride string `toml:"principal"`
	ForgejoUser       string `toml:"forgejo_user"` // deprecated alias of principal (docs/HOSTS.md)
	// MaxTTLSeconds caps grants for this target below the global max (0: no extra cap).
	MaxTTLSeconds int  `toml:"max_ttl_seconds"`
	HighRisk      bool `toml:"high_risk"` // shown as risk "high" in the UI
	// SourceAddress = false leaves the source-address critical option out of this target's
	// certificates, for SSH servers that refuse a certificate carrying it (docs/HOSTS.md).
	// Such a certificate works from any address until it expires, so the target's
	// max_ttl_seconds may not exceed UnboundMaxTTLSeconds. Unset or true: bound, the default.
	// Validate keeps only false (true becomes unset), and the JSON form omits an unset value:
	// the organisations catalogue fingerprints that form, and a bound target's must not change.
	SourceAddress *bool `toml:"source_address" json:",omitempty"`
	// Exec (docs/EXEC.md): the target's aqmas binary that runs exec certificates' forced
	// command (relative to the login user's home unless absolute), and optionally the SSH CA
	// file it trusts and its replay-cache directory. Empty: the target offers no exec. Omitted
	// from the configuration fingerprint while unset, so existing pins stay valid.
	ExecHelper   string `toml:"exec_helper" json:",omitempty"`
	ExecCAFile   string `toml:"exec_ca_file" json:",omitempty"`
	ExecStateDir string `toml:"exec_state_dir" json:",omitempty"`
	// ExecHelperUserOwned accepts a helper the login account can replace (a path in its home,
	// or a binary it owns). Without it the helper must be an absolute path, and the helper
	// refuses to run unless it and its directories are root-owned and not group- or
	// other-writable (docs/EXEC.md §6, §9).
	ExecHelperUserOwned bool `toml:"exec_helper_user_owned" json:",omitempty"`
	// Source is "" for a target read from the configuration file and SourceWeb for one an
	// agent proposed and the owner approved on the approval page (decision
	// 261206-130000-01): that one lives in the configuration pin, never in the file (no TOML
	// key). Empty is left out of the JSON form, so every fingerprint made before the field
	// existed is unchanged.
	Source string `toml:"-" json:",omitempty"`
}

// Exec returns how the target starts its exec helper; ok is false when it offers no exec.
// Exec certificates are always bound to the requesting address (docs/EXEC.md §2), so a target
// with source_address = false offers no exec either.
func (t Target) Exec() (execspec.Helper, bool) {
	if t.ExecHelper == "" || t.PrincipalOverride != "" || t.ForgejoUser != "" || t.Unbound() {
		return execspec.Helper{}, false
	}
	return execspec.Helper{Path: t.ExecHelper, CAFile: t.ExecCAFile, StateDir: t.ExecStateDir, UserOwned: t.ExecHelperUserOwned}, true
}

// UnboundMaxTTLSeconds is the longest certificate a target with source_address = false gets.
// It is not configurable.
const UnboundMaxTTLSeconds = 3600

// Unbound reports whether this target's certificates carry no source-address option.
func (t Target) Unbound() bool { return t.SourceAddress != nil && !*t.SourceAddress }

// AllowsUser reports whether login user u is configured for t.
func (t Target) AllowsUser(u string) bool {
	for _, x := range t.Users {
		if x == u {
			return true
		}
	}
	return false
}

// Principal returns the certificate principal for login user u on this target.
func (t Target) Principal(u string) string {
	if t.PrincipalOverride != "" {
		return t.PrincipalOverride
	}
	if t.ForgejoUser != "" {
		return t.ForgejoUser
	}
	return u + "@" + t.Name
}

// LiveTargets is the target list a serving broker answers from once the owner approved or
// removed a target on the approval page (without a restart; every other part of the
// configuration stays what it was at start). Until then it is empty and c.Targets is used.
// Copies of a Config share it.
type LiveTargets struct {
	p atomic.Pointer[[]Target]
}

// Live starts an empty live list (call it before serving: a lookup never races with it). A
// list a previous server made with the same Config is dropped.
func (c *Config) Live() {
	c.live = &LiveTargets{}
}

// SameFile reports whether c and o hold the same configuration as read from a file: the live
// target list a serving broker keeps (Live) is not part of it.
func (c *Config) SameFile(o *Config) bool {
	a, b := *c, *o
	a.live, b.live = nil, nil
	return reflect.DeepEqual(a, b)
}

// TargetList is a copy of the targets served now.
func (c *Config) TargetList() []Target {
	if c.live != nil {
		if p := c.live.p.Load(); p != nil {
			return slices.Clone(*p)
		}
	}
	return slices.Clone(c.Targets)
}

// ReplaceTargets changes the served targets (after a re-pin that added or removed one).
func (c *Config) ReplaceTargets(t []Target) {
	if c.live == nil {
		c.Live()
	}
	t = slices.Clone(t)
	c.live.p.Store(&t)
}

// ValidateTargets checks a target list as Validate checks a file's (names, addresses, users,
// principals, aliases, host keys, exec helpers and the [bastion] name), against the given
// [ttl] and [bastion]. The targets are normalised in place (port 22 by default; the derived
// bastion exec target is left out of that).
func ValidateTargets(ttl TTL, bastion Bastion, targets []Target) error {
	c := Config{PublicBaseURL: "https://validate.invalid", DataDir: "/", ClientCertDays: 1, TTL: ttl, Bastion: bastion, Targets: targets}
	if err := c.Validate(); err != nil {
		return err
	}
	// Validate worked on a copy without the derived target: copy the normalised ones back.
	i := 0
	for j := range targets {
		if targets[j].Source == SourceBastion {
			continue
		}
		targets[j] = c.Targets[i]
		i++
	}
	return nil
}

// Target looks up a target by name.
func (c *Config) Target(name string) (Target, bool) {
	for _, t := range c.TargetList() {
		if t.Name == name {
			return t, true
		}
	}
	return Target{}, false
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var principalRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
var sanRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)
var userRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidName reports whether s is acceptable as a host or target name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidUser reports whether s is acceptable as a login user name.
func ValidUser(s string) bool { return userRE.MatchString(s) }

// Load reads and validates the configuration at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses and validates a TOML configuration.
func Parse(b []byte) (*Config, error) {
	c := Defaults()
	md, err := toml.Decode(string(b), c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, fmt.Errorf("config: unknown keys: %v", und)
	}
	if err := c.Updates.normalize(); err != nil {
		return nil, err
	}
	if s := c.Vetting.Socket; s != "" && (!filepath.IsAbs(s) || filepath.Clean(s) != s) {
		return nil, fmt.Errorf("config: vetting.socket must be a clean absolute path")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Defaults returns a configuration with every default filled in.
func Defaults() *Config {
	return &Config{
		ListenAgent:    ":8443",
		ListenWeb:      "127.0.0.1:8080",
		DataDir:        "/var/lib/aqmas",
		OwnerName:      "owner",
		ClientCertDays: 730,
		TTL: TTL{
			OwnerMaxSeconds: 86400, OwnerMaxStandingHours: 720,
			DefaultSeconds:          1800,
			MaxSeconds:              28800,
			MinSeconds:              60,
			PendingExpirySeconds:    600,
			EnrollmentExpirySeconds: 3600,
			MaxStandingHours:        24,
		},
	}
}

// Validate checks the configuration for consistency.
func (c *Config) Validate() error {
	if c.Seal != (Seal{}) && (!c.Seal.Required || c.Seal.Recipient == "" || c.Seal.Manifest != "" && !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(c.Seal.Manifest)) {
		return fmt.Errorf("config: invalid seal pin")
	}
	for key, v := range map[string]string{"agent_api_url": c.AgentAPIURL, "cli_download_base_url": c.CLIDownloadBaseURL} {
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || !sshtarget.ValidHost(u.Hostname()) || u.User != nil || strings.ContainsAny(v, "?#") || (key == "agent_api_url" && strings.Trim(u.Path, "/") != "") {
			return fmt.Errorf("config: invalid HTTPS URL for %s", key)
		}
	}
	u, err := url.Parse(c.PublicBaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("config: public_base_url must be https://<host> without port or path, got %q", c.PublicBaseURL)
	}
	c.PublicBaseURL = "https://" + u.Host
	if c.DataDir == "" {
		return fmt.Errorf("config: data_dir is required")
	}
	t := &c.TTL
	if t.OwnerMaxSeconds < t.DefaultSeconds || t.OwnerMaxStandingHours < 0 || int64(t.OwnerMaxSeconds) > int64((1<<63-1)/time.Second) || int64(t.OwnerMaxStandingHours) > int64((1<<63-1)/time.Hour) {
		return fmt.Errorf("config: invalid owner device limits")
	}
	if t.MinSeconds <= 0 || t.DefaultSeconds < t.MinSeconds || t.MaxSeconds < t.DefaultSeconds {
		return fmt.Errorf("config: ttl must satisfy 0 < min_seconds <= default_seconds <= max_seconds")
	}
	if t.PendingExpirySeconds <= 0 || t.EnrollmentExpirySeconds <= 0 || t.MaxStandingHours < 0 {
		return fmt.Errorf("config: ttl expiry values must be positive")
	}
	for _, k := range []struct {
		key    string
		v, max int
	}{{"rule_max_hours", t.RuleMaxHours, MaxRuleMaxHours}, {"signing_rule_per_hour", t.SigningRulePerHour, MaxSigningRulePerHour}, {"auto_approval_hours", t.AutoApprovalHours, MaxAutoApprovalHours}} {
		if k.v < 0 || k.v > k.max {
			return fmt.Errorf("config: [ttl] %s is 1 to %d", k.key, k.max)
		}
	}
	if c.ClientCertDays <= 0 {
		return fmt.Errorf("config: client_cert_days must be positive")
	}
	if a := c.APNS; a != (APNS{}) {
		id := regexp.MustCompile(`^[A-Z0-9]{10}$`)
		if !id.MatchString(a.Team) || !id.MatchString(a.Key) || !filepath.IsAbs(a.File) ||
			!regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$`).MatchString(a.Topic) ||
			(a.Environment != "production" && a.Environment != "sandbox") {
			return fmt.Errorf("config: apns requires team_id, key_id, absolute key_file, bundle topic and production or sandbox environment")
		}
	}
	if c.Ntfy.TopicURL != "" {
		nu, err := url.Parse(c.Ntfy.TopicURL)
		if err != nil || (nu.Scheme != "https" && nu.Scheme != "http") || nu.Host == "" {
			return fmt.Errorf("config: ntfy.topic_url must be an http(s) URL")
		}
	}
	if (c.Access.TeamDomain == "") != (c.Access.AUD == "") {
		return fmt.Errorf("config: access.team_domain and access.aud must be set together")
	}
	if err := c.Cloudflare.validate(); err != nil {
		return err
	}
	if err := c.Linear.normalize(); err != nil {
		return err
	}
	if c.Access.TeamDomain != "" && strings.ContainsAny(c.Access.TeamDomain, "/:") {
		return fmt.Errorf("config: access.team_domain is a bare host name, e.g. example.cloudflareaccess.com")
	}
	for _, san := range c.TLSSANs {
		if net.ParseIP(san) == nil && !sanRE.MatchString(san) {
			return fmt.Errorf("config: tls_sans entry %q is neither an IP nor a host name", san)
		}
	}
	// The bastion's own exec target is derived (ExecTarget), never configured: drop any copy
	// and add it back after every check, so Validate can run again on its own result.
	c.Targets = WithoutBastionTarget(c.Targets)
	seen := map[string]bool{}
	principals := map[string]string{} // principal -> target that issues it
	for i := range c.Targets {
		tg := &c.Targets[i]
		if !ValidName(tg.Name) {
			return fmt.Errorf("config: target name %q invalid", tg.Name)
		}
		if seen[tg.Name] {
			return fmt.Errorf("config: duplicate target %q", tg.Name)
		}
		seen[tg.Name] = true
		if !sshtarget.ValidHost(tg.Address) {
			return fmt.Errorf("config: target %q needs an address", tg.Name)
		}
		if tg.Port == 0 {
			tg.Port = 22
		}
		if tg.Port < 1 || tg.Port > 65535 {
			return fmt.Errorf("config: target %q port out of range", tg.Name)
		}
		if len(tg.Users) == 0 {
			return fmt.Errorf("config: target %q needs at least one user", tg.Name)
		}
		for _, u := range tg.Users {
			if !ValidUser(u) {
				return fmt.Errorf("config: target %q user %q invalid", tg.Name, u)
			}
		}
		if tg.SourceAddress != nil && *tg.SourceAddress {
			tg.SourceAddress = nil
		}
		if tg.Unbound() {
			if tg.MaxTTLSeconds > UnboundMaxTTLSeconds {
				return fmt.Errorf("config: target %q has source_address = false, so max_ttl_seconds may be at most %d", tg.Name, UnboundMaxTTLSeconds)
			}
			if tg.MaxTTLSeconds == 0 {
				tg.MaxTTLSeconds = UnboundMaxTTLSeconds
			}
		}
		if tg.MaxTTLSeconds < 0 || (tg.MaxTTLSeconds > 0 && tg.MaxTTLSeconds < t.MinSeconds) {
			return fmt.Errorf("config: target %q max_ttl_seconds must be 0 (no cap) or at least ttl.min_seconds", tg.Name)
		}
		if tg.PrincipalOverride != "" && tg.ForgejoUser != "" && tg.PrincipalOverride != tg.ForgejoUser {
			return fmt.Errorf("config: target %q sets both principal and forgejo_user", tg.Name)
		}
		// A bare principal equal to a Unix login name would also log in to any host whose sshd
		// trusts the CA without an AuthorizedPrincipalsFile; require "<name>@<something>".
		p := tg.PrincipalOverride
		if p == "" {
			p = tg.ForgejoUser
		}
		if p != "" && (!principalRE.MatchString(p) || !strings.Contains(p, "@")) {
			return fmt.Errorf("config: target %q principal must look like <name>@<service>, e.g. alice@forgejo", tg.Name)
		}
		// One certificate must never open two targets: every principal belongs to one target.
		for _, u := range tg.Users {
			pr := tg.Principal(u)
			if other, dup := principals[pr]; dup && other != tg.Name {
				return fmt.Errorf("config: targets %q and %q would both issue principal %q", other, tg.Name, pr)
			}
			principals[pr] = tg.Name
		}
		if tg.HostKey != "" {
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(tg.HostKey)); err != nil {
				return fmt.Errorf("config: target %q host_key: %v", tg.Name, err)
			}
		}
		if tg.ExecHelper == BastionExecHelper || path.Base(path.Clean(tg.ExecHelper)) == "aqmasd" {
			// Reserved for the bastion's own root target: the signed exec_helper then tells
			// the page that a command runs on aqmas itself.
			return fmt.Errorf("config: target %q: exec_helper %s is aqmasd on the bastion; set [bastion] exec instead (the bastion-access task)", tg.Name, BastionExecHelper)
		}
		if tg.ExecHelper != "" && !strings.HasPrefix(tg.ExecHelper, "/") && !tg.ExecHelperUserOwned {
			return fmt.Errorf("config: target %q: exec_helper %q is inside the login user's home, where the account itself (and so an approved command) can replace it; install aqmas root-owned (e.g. /usr/local/bin/aqmas) or set exec_helper_user_owned = true to accept that", tg.Name, tg.ExecHelper)
		}
		if tg.ExecHelper != "" || tg.ExecCAFile != "" || tg.ExecStateDir != "" || tg.ExecHelperUserOwned {
			if tg.ExecHelper == "" || !execspec.ValidConfigPath(tg.ExecHelper) || tg.ExecCAFile != "" && (!execspec.ValidConfigPath(tg.ExecCAFile) || !strings.HasPrefix(tg.ExecCAFile, "/")) ||
				tg.ExecStateDir != "" && !execspec.ValidConfigPath(tg.ExecStateDir) {
				return fmt.Errorf("config: target %q: exec_helper (required for exec_ca_file and exec_state_dir) and exec_state_dir are paths of [A-Za-z0-9._/+-]; exec_ca_file is absolute", tg.Name)
			}
			if p != "" {
				return fmt.Errorf("config: target %q: exec needs an OpenSSH server; a target with a principal override (Forgejo) cannot have exec_helper", tg.Name)
			}
			if tg.Unbound() {
				return fmt.Errorf("config: target %q: exec certificates are always bound to the requesting address; a target with source_address = false cannot have exec_helper", tg.Name)
			}
		}
	}
	if b := &c.Bastion; *b != (Bastion{}) {
		if b.Port == 0 {
			b.Port = 22
		}
		ip, ipErr := netip.ParseAddr(b.Address)
		if !ValidName(b.Name) || ipErr != nil || ip.String() != b.Address || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || b.Port < 1 || b.Port > 65535 || !ValidUser(b.AdminUser) || ReservedBastionUser(b.AdminUser) {
			return fmt.Errorf("config: [bastion] needs name, an IP address, a port and an admin_user that is not a reserved account")
		}
		key, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(b.HostKey))
		if err != nil || len(opts) != 0 || len(rest) != 0 || key.Type() != ssh.KeyAlgoED25519 {
			return fmt.Errorf("config: [bastion] host_key must be one ssh-ed25519 public key")
		}
		// root@<name> is reserved too, exec on or off: root's principals file on the bastion
		// accepts it ([bastion] exec), and a configured target issuing it (a principal
		// override) would be a login as root on aqmas (review finding, decision 261206-160000-01).
		for _, p := range []string{b.Principal(LevelInspect), b.Principal(LevelRoot), "root@" + b.Name} {
			if other, dup := principals[p]; dup {
				return fmt.Errorf("config: target %q would issue the bastion principal %q", other, p)
			}
		}
	}
	// Shared addresses are allowed; every other spelling must identify a single target.
	reserved := map[string]string{}
	for _, tg := range c.Targets {
		reserved[sshtarget.Key(tg.Address)] = tg.Name
	}
	for _, tg := range c.Targets {
		for _, other := range c.Targets {
			if other.Name != tg.Name && sshtarget.Key(other.Address) == tg.Name {
				return fmt.Errorf("config: name %s shadows target address", tg.Name)
			}
		}
		reserved[tg.Name] = tg.Name
	}
	if c.Bastion.Enabled() {
		if reserved[c.Bastion.Name] != "" {
			return fmt.Errorf("config: [bastion] name %q is also a target", c.Bastion.Name)
		}
		reserved[c.Bastion.Name] = c.Bastion.Name
		if c.Bastion.Exec {
			// The derived exec target answers at the bastion's address: no alias may take it.
			if k := sshtarget.Key(c.Bastion.Address); reserved[k] == "" {
				reserved[k] = c.Bastion.Name
			}
		}
	}
	for _, tg := range c.Targets {
		for _, alias := range tg.Aliases {
			k := sshtarget.Key(alias)
			if !sshtarget.ValidHost(alias) || reserved[k] != "" {
				return fmt.Errorf("config: invalid or shadowing alias %q for %s", alias, tg.Name)
			}
			reserved[k] = tg.Name
		}
	}
	if c.Bastion.Enabled() && c.Bastion.Exec {
		c.Targets = append(c.Targets, c.Bastion.ExecTarget())
	} else if c.Bastion.Exec {
		return fmt.Errorf("config: [bastion] exec needs the rest of [bastion]")
	}
	return nil
}

func (p TTL) ForHost(class string) TTL {
	if class == api.ClassOwner {
		p.MaxSeconds = p.OwnerMaxSeconds
		p.MaxStandingHours = p.OwnerMaxStandingHours
	}
	return p
}

func (c *Config) Resolve(selector, user string) (Target, error) {
	key, port, err := sshtarget.Split(selector)
	if err != nil {
		return Target{}, err
	}
	var matches []Target
	for _, t := range c.TargetList() {
		if port != 0 && port != t.Port {
			continue
		}
		if t.Name == key || sshtarget.Key(t.Address) == key || slices.ContainsFunc(t.Aliases, func(a string) bool { return sshtarget.Key(a) == key }) {
			matches = append(matches, t)
		}
	}
	if len(matches) == 0 {
		return Target{}, fmt.Errorf("unknown target_host or port")
	}
	var names []string
	var resolved Target
	for _, t := range matches {
		if t.AllowsUser(user) {
			names = append(names, t.Name)
			resolved = t
		}
	}
	switch len(names) {
	case 0:
		return Target{}, fmt.Errorf("login_user not allowed on this target")
	case 1:
		return resolved, nil
	}
	sort.Strings(names)
	return Target{}, fmt.Errorf("ambiguous target %q: %s; specify a target name or port", selector, strings.Join(names, ", "))
}

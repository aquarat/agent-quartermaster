package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

const example = `
public_base_url = "https://approvals.example.com"
owner_name = "alice"
tls_sans = ["192.0.2.60", "bastion"]

[ttl]
max_seconds = 14400

[[targets]]
name = "db-1"
address = "192.0.2.61"
users = ["alice"]

[[targets]]
name = "forgejo"
address = "192.0.2.50"
port = 2222
users = ["git"]
principal = "alice@forgejo"
`

func TestParse(t *testing.T) {
	c, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAgent != ":8443" || c.ListenWeb != "127.0.0.1:8080" || c.DataDir != "/var/lib/aqmas" || c.TTL.DefaultSeconds != 1800 || c.TTL.MaxSeconds != 14400 {
		t.Fatalf("defaults %+v", c)
	}
	n, _ := c.Target("db-1")
	f, _ := c.Target("forgejo")
	if n.Port != 22 || n.Principal("alice") != "alice@db-1" || f.Principal("git") != "alice@forgejo" {
		t.Fatal("targets")
	}
	for name, bad := range map[string]string{
		"unknown key":    example + "\nbogus = 1\n",
		"http base":      strings.Replace(example, "https://approvals", "http://approvals", 1),
		"base path":      strings.Replace(example, "example.com\"", "example.com/x\"", 1),
		"bad user":       strings.Replace(example, `users = ["git"]`, `users = ["Git;rm"]`, 1),
		"bare principal": strings.Replace(example, `principal = "alice@forgejo"`, `principal = "alice"`, 1),
		"access half":    example + "\n[access]\naud = \"x\"\n",
		"ttl inverted":   strings.Replace(example, "max_seconds = 14400", "max_seconds = 10", 1),
		"dup target":     example + "\n[[targets]]\nname = \"db-1\"\naddress = \"x\"\nusers = [\"a\"]\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExampleConfigParses(t *testing.T) {
	c, err := Load("../../../deploy/bastion/config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicBaseURL != "https://approvals.example.com" || len(c.Targets) == 0 || c.Access.Enabled() {
		t.Fatalf("example config %+v", c)
	}
}

func TestPrincipalCollisionAndTTLCap(t *testing.T) {
	collide := example + `
[[targets]]
name = "backdoor"
address = "192.0.2.71"
users = ["git"]
principal = "alice@db-1"
`
	if _, err := Parse([]byte(collide)); err == nil || !strings.Contains(err.Error(), "alice@db-1") {
		t.Fatalf("principal collision accepted: %v", err)
	}
	plain := example + `
[[targets]]
name = "fake"
address = "192.0.2.71"
users = ["alice"]
principal = "alice@forgejo"
`
	if _, err := Parse([]byte(plain)); err == nil {
		t.Fatal("two targets issuing alice@forgejo accepted")
	}
	low := strings.Replace(example, `principal = "alice@forgejo"`, "principal = \"alice@forgejo\"\nmax_ttl_seconds = 30", 1)
	if _, err := Parse([]byte(low)); err == nil {
		t.Fatal("max_ttl_seconds below ttl.min_seconds accepted")
	}
}

// source_address (docs/HOSTS.md): bound unless a target says false; false needs a short TTL
// cap; the bastion's own certificates cannot be configured unbound at all.
func TestTargetSourceAddress(t *testing.T) {
	forgejo := func(extra string) string {
		return strings.Replace(example, `principal = "alice@forgejo"`, "principal = \"alice@forgejo\"\n"+extra, 1)
	}
	parse := func(text string) Target {
		t.Helper()
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		tg, _ := c.Target("forgejo")
		return tg
	}
	if tg := parse(example); tg.Unbound() || tg.SourceAddress != nil || tg.MaxTTLSeconds != 0 {
		t.Fatalf("default must be bound with no extra cap: %+v", tg)
	}
	// An explicit true is the default: it must leave no trace (the catalogue fingerprint
	// covers the JSON form of every target).
	if tg := parse(forgejo("source_address = true")); tg.Unbound() || tg.SourceAddress != nil || tg.MaxTTLSeconds != 0 {
		t.Fatalf("explicit true: %+v", tg)
	}
	if tg := parse(forgejo("source_address = false")); !tg.Unbound() || tg.MaxTTLSeconds != UnboundMaxTTLSeconds {
		t.Fatalf("false without max_ttl_seconds must be capped at %d: %+v", UnboundMaxTTLSeconds, tg)
	}
	if tg := parse(forgejo("source_address = false\nmax_ttl_seconds = 900")); !tg.Unbound() || tg.MaxTTLSeconds != 900 {
		t.Fatalf("false with a shorter cap: %+v", tg)
	}
	if tg := parse(forgejo("source_address = false\nmax_ttl_seconds = 3600")); !tg.Unbound() || tg.MaxTTLSeconds != 3600 {
		t.Fatalf("false with the longest cap: %+v", tg)
	}
	if db, _ := mustParse(t, forgejo("source_address = false")).Target("db-1"); db.Unbound() {
		t.Fatal("source_address = false leaked to another target")
	}
	_, err := Parse([]byte(forgejo("source_address = false\nmax_ttl_seconds = 3601")))
	if err == nil || !strings.Contains(err.Error(), "source_address = false") {
		t.Fatalf("false with max_ttl_seconds above an hour accepted: %v", err)
	}
	// The cap cannot be satisfied when even the shortest grant is longer than an hour.
	long := strings.Replace(forgejo("source_address = false"), "max_seconds = 14400", "max_seconds = 14400\nmin_seconds = 7200\ndefault_seconds = 7200", 1)
	if _, err := Parse([]byte(long)); err == nil {
		t.Fatal("unbound target accepted although ttl.min_seconds exceeds the cap")
	}
	if _, err := Parse([]byte(forgejo(`source_address = "no"`))); err == nil {
		t.Fatal("non-boolean source_address accepted")
	}
	// Exec certificates are always bound: an unbound target cannot offer exec.
	db1 := func(extra string) string {
		return strings.Replace(example, `users = ["alice"]`, "users = [\"alice\"]\n"+extra, 1)
	}
	if db, _ := mustParse(t, db1(`exec_helper = "/usr/local/bin/aqmas"`)).Target("db-1"); !func() bool { _, ok := db.Exec(); return ok }() {
		t.Fatal("bound target with exec_helper offers no exec")
	}
	if _, err := Parse([]byte(db1("source_address = false\nexec_helper = \"/usr/local/bin/aqmas\""))); err == nil || !strings.Contains(err.Error(), "source_address = false") {
		t.Fatalf("exec_helper on an unbound target accepted: %v", err)
	}
	// The bastion is not a target and has no such key: its certificates are always bound.
	bastion := "\n[bastion]\nname = \"bastion\"\naddress = \"192.0.2.60\"\nadmin_user = \"alice\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGilJAtWZP1K8q90h5+KBdPRC0+wBFVVtHkOZQLmI9jB\"\n"
	mustParse(t, example+bastion)
	if _, err := Parse([]byte(example + bastion + "source_address = false\n")); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("[bastion] source_address accepted: %v", err)
	}
}

func mustParse(t *testing.T, text string) *Config {
	t.Helper()
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The organisations catalogue fingerprints the JSON form of each target: a bound target's
// must stay exactly what it was before source_address existed.
func TestTargetJSONFormIsStable(t *testing.T) {
	c := mustParse(t, strings.Replace(example, `principal = "alice@forgejo"`, "principal = \"alice@forgejo\"\nsource_address = true", 1))
	bound, _ := c.Target("forgejo")
	b, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"Aliases":null,"Name":"forgejo","Address":"192.0.2.50","Port":2222,"Users":["git"],"HostKey":"","PrincipalOverride":"alice@forgejo","ForgejoUser":"","MaxTTLSeconds":0,"HighRisk":false}`
	if string(b) != want {
		t.Fatalf("bound target JSON changed:\n got %s\nwant %s", b, want)
	}
	f := false
	bound.SourceAddress = &f
	if b, _ = json.Marshal(bound); !strings.HasSuffix(string(b), `,"SourceAddress":false}`) {
		t.Fatalf("unbound target JSON: %s", b)
	}
}

// A serving broker's live target list is not part of the file's configuration.
func TestSameFileIgnoresLive(t *testing.T) {
	a, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Parse([]byte(example))
	a.Live()
	if !a.SameFile(b) {
		t.Fatal("Live made the configuration differ from its file")
	}
	b.OwnerName = "someone else"
	if a.SameFile(b) {
		t.Fatal("a changed file compares equal")
	}
}

// The ceilings are settings again (the owner's answer on issue #23, 2026-12-17): limits above
// 24 hours are used as written, and the [ttl] keys new in 0.24.0 have defaults, ranges and no
// effect on the JSON form (the configuration fingerprint) while unset.
func TestStandingCeilingSettings(t *testing.T) {
	c, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if c.TTL.ForHost(api.ClassOwner).MaxStandingHours != 720 || c.TTL.ForHost(api.ClassAgent).MaxStandingHours != 24 {
		t.Fatalf("defaults: %+v", c.TTL)
	}
	if c.TTL.RuleMaxSeconds() != 24*3600 || c.TTL.SigningPerHour() != DefaultSigningRulePerHour || c.TTL.AutoApprovalSeconds() != 24*3600 {
		t.Fatalf("new defaults: %+v", c.TTL)
	}
	b, _ := json.Marshal(c.TTL)
	for _, k := range []string{"RuleMaxHours", "SigningRulePerHour", "AutoApprovalHours"} {
		if strings.Contains(string(b), k) {
			t.Fatalf("an unset %s is in the fingerprinted form: %s", k, b)
		}
	}
	set := "max_seconds = 14400\nowner_max_standing_hours = 720\nmax_standing_hours = 48\nrule_max_hours = 72\nsigning_rule_per_hour = 100\nauto_approval_hours = 8"
	c, err = Parse([]byte(strings.Replace(example, "max_seconds = 14400", set, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if c.TTL.ForHost(api.ClassOwner).MaxStandingHours != 720 || c.TTL.ForHost(api.ClassAgent).MaxStandingHours != 48 || c.TTL.RuleMaxSeconds() != 72*3600 || c.TTL.SigningPerHour() != 100 || c.TTL.AutoApprovalSeconds() != 8*3600 || c.TTL.StandingMaxSeconds() != 720*3600 {
		t.Fatalf("not as written: %+v", c.TTL)
	}
	for _, bad := range []string{"rule_max_hours = 721", "rule_max_hours = -1", "signing_rule_per_hour = 1001", "auto_approval_hours = 721"} {
		if _, err := Parse([]byte(strings.Replace(example, "max_seconds = 14400", "max_seconds = 14400\n"+bad, 1))); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// [linear] (decision 261215-140000-02, "A per-host hourly cap"): left out or 0 is the default,
// a value in range is kept, anything else refuses the file; unknown keys are refused as
// everywhere.
func TestLinearCaps(t *testing.T) {
	c, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if c.Linear.HostCallsPerHour != 1000 || c.Linear.HostPointsPerHour != 1_500_000 {
		t.Fatalf("defaults %+v", c.Linear)
	}
	c, err = Parse([]byte(example + "\n[linear]\nhost_calls_per_hour = 250\nhost_points_per_hour = 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Linear.HostCallsPerHour != 250 || c.Linear.HostPointsPerHour != 1_500_000 {
		t.Fatalf("set %+v", c.Linear)
	}
	for name, bad := range map[string]string{
		"negative calls":        "host_calls_per_hour = -1",
		"too many calls":        "host_calls_per_hour = 100001",
		"points below one call": "host_points_per_hour = 8999",
		"too many points":       "host_points_per_hour = 100000001",
		"unknown key":           "host_calls_per_minute = 10",
	} {
		if _, err := Parse([]byte(example + "\n[linear]\n" + bad + "\n")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A target-list check (no [linear] at all) still validates.
	if err := ValidateTargets(c.TTL, Bastion{}, nil); err != nil {
		t.Fatal(err)
	}
}

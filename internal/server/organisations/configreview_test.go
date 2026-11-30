package organisations_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

func publicOf(t *testing.T, cfg *config.Config) *organisations.PublicConfig {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p, err := organisations.CurrentConfig(cfg, []byte("handle"), "SHA256:ssh", "tls")
	if err != nil {
		t.Fatal(err)
	}
	// Detached from cfg (the plan points into it), as a pin read from the store is.
	b, _ := json.Marshal(p.Public())
	var out organisations.PublicConfig
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func reviewCfg() *config.Config {
	cfg := config.Defaults()
	cfg.DataDir = "/nonexistent"
	cfg.PublicBaseURL = "https://approvals.example.com"
	cfg.Targets = []config.Target{
		{Name: "a", Address: "192.0.2.1", Users: []string{"alice"}},
		{Name: "b", Address: "192.0.2.2", Users: []string{"git"}, PrincipalOverride: "alice@forge"},
		{Name: "c", Address: "192.0.2.3", Users: []string{"bob"}},
	}
	return cfg
}

// The fingerprint is unchanged by moving it into a named type: the cut-over's
// pin must still match a configuration that did not change.
func TestPublicConfigFingerprintStable(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	h1, _ := old.Fingerprint()
	h2, err := organisations.ConfigFingerprint(cfg, []byte("handle"), "SHA256:ssh", "tls")
	if err != nil || h1 != h2 {
		t.Fatalf("fingerprints differ: %s %s %v", h1, h2, err)
	}
}

func TestDiffTargets(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	pin, _ := old.Fingerprint()
	cfg = reviewCfg()
	cfg.Targets[0].Address = "192.0.2.9"           // a changed
	cfg.Targets[1].PrincipalOverride = "bob@forge" // b changed
	cfg.Targets = append(cfg.Targets[:2], config.Target{Name: "d", Address: "192.0.2.4", Users: []string{"carol"}, HighRisk: true})
	cur := publicOf(t, cfg)
	r, err := organisations.Diff(pin, old, true, cur)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]organisations.TargetChange{}
	for _, c := range r.Targets {
		got[c.Name] = c
	}
	if a := got["a"]; a.Change != "changed" || len(a.Fields) != 1 || a.Fields[0] != (organisations.FieldChange{Key: "address", Old: `"192.0.2.1"`, New: `"192.0.2.9"`}) {
		t.Fatalf("a: %+v", a)
	}
	if b := got["b"]; b.Change != "changed" || len(b.Fields) != 1 || b.Fields[0].Key != "principal" {
		t.Fatalf("b: %+v", b)
	}
	if c := got["c"]; c.Change != "removed" || !slices.ContainsFunc(c.Fields, func(f organisations.FieldChange) bool { return f.Key == "users" && f.Old == `["bob"]` && f.New == "" }) {
		t.Fatalf("c: %+v", c)
	}
	if d := got["d"]; d.Change != "added" || !slices.ContainsFunc(d.Fields, func(f organisations.FieldChange) bool { return f.Key == "high_risk" && f.Old == "" && f.New == "true" }) {
		t.Fatalf("d: %+v", d)
	}
	if !slices.Equal(r.Held.Targets, []string{"a", "b", "c", "d"}) || r.Held.AllTargets || r.Held.Cloudflare || len(r.Sections) != 0 {
		t.Fatalf("held %+v sections %+v", r.Held, r.Sections)
	}
	want := []organisations.SetEffect{{"personal/fleet/a", "revise"}, {"personal/fleet/b", "revise"}, {"personal/fleet/c", "archive"}, {"personal/fleet/d", "add"}}
	if !slices.Equal(r.Effects, want) {
		t.Fatalf("effects %+v", r.Effects)
	}
	if r.Pinned != pin || r.Config == pin {
		t.Fatal("fingerprints")
	}
}

// A key that is unset in the fingerprinted form (omitempty) reads as "" on
// that side; a key a later binary adds that way shows up with no change here.
func TestDiffUnsetKey(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	pin, _ := old.Fingerprint()
	cfg = reviewCfg()
	cfg.Targets[2].HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGilJAtWZP1K8q90h5+KBdPRC0+wBFVVtHkOZQLmI9jB"
	cfg.Targets[2].MaxTTLSeconds = 900
	r, err := organisations.Diff(pin, old, true, publicOf(t, cfg))
	if err != nil || len(r.Targets) != 1 {
		t.Fatal(err, r)
	}
	keys := []string{}
	for _, f := range r.Targets[0].Fields {
		keys = append(keys, f.Key)
	}
	if !slices.Equal(keys, []string{"host_key", "max_ttl_seconds"}) || r.Targets[0].Fields[1].Old != "0" {
		t.Fatalf("fields %+v", r.Targets[0].Fields)
	}
}

func TestDiffTTLHoldsEverything(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	pin, _ := old.Fingerprint()
	cfg = reviewCfg()
	cfg.TTL.MaxSeconds = 3600
	r, err := organisations.Diff(pin, old, true, publicOf(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Targets) != 0 || len(r.Sections) != 1 || r.Sections[0].Section != "ttl" || r.Sections[0].Fields[0].Key != "max_seconds" || !r.Held.AllTargets || !r.Held.Cloudflare {
		t.Fatalf("%+v", r)
	}
	if len(r.Effects) != 3 || r.Effects[0].Effect != "revise" {
		t.Fatalf("effects %+v", r.Effects)
	}
}

func TestDiffUnverifiedHoldsEverything(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	r, err := organisations.Diff("0000", old, false, old)
	if err != nil || !r.Held.AllTargets || !r.Held.Cloudflare || r.Verified || len(r.Effects) != 3 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestDiffNotReviewable(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	for name, edit := range map[string]func(*organisations.PublicConfig){
		"ssh ca":      func(p *organisations.PublicConfig) { p.SSH = "SHA256:other" },
		"internal ca": func(p *organisations.PublicConfig) { p.TLS = "other" },
		"origin":      func(p *organisations.PublicConfig) { p.Origin = "https://elsewhere.example.com" },
	} {
		cur := *old
		edit(&cur)
		if _, err := organisations.Diff("x", old, true, &cur); !errors.Is(err, organisations.ErrNotReviewable) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestDiffCloudflare(t *testing.T) {
	_, cfg, _ := fixture(t)
	old := publicOf(t, cfg)
	pin, _ := old.Fingerprint()
	cfg.Cloudflare.ProtectedDNSNames = []string{"safe.example.com", "also.example.com"}
	r, err := organisations.Diff(pin, old, true, publicOf(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Held.Cloudflare || r.Held.AllTargets || len(r.Held.Targets) != 0 || len(r.Sections) == 0 || r.Sections[0].Section != "cloudflare" {
		t.Fatalf("%+v", r)
	}
	for _, e := range r.Effects {
		if e.Effect != "revise" || e.Path == "personal/fleet/build" {
			t.Fatalf("effect %+v", e)
		}
	}
	// Disabling Cloudflare archives its service and sets.
	cfg.Cloudflare.Enabled = false
	r, err = organisations.Diff(pin, old, true, publicOf(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.Effects, organisations.SetEffect{Path: "personal/dns-cdn", Effect: "archive"}) || !slices.Contains(r.Effects, organisations.SetEffect{Path: "personal/dns-cdn/proxy", Effect: "archive"}) {
		t.Fatalf("effects %+v", r.Effects)
	}
}

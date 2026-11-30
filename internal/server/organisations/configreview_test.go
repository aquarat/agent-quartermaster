package organisations_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
)

var handle = []byte("handle")

func publicWith(t *testing.T, cfg *config.Config, h []byte, ssh, tls string) *organisations.PublicConfig {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p, err := organisations.CurrentConfig(cfg, h, ssh, tls)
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

func publicOf(t *testing.T, cfg *config.Config) *organisations.PublicConfig {
	return publicWith(t, cfg, handle, "SHA256:ssh", "tls")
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

func diff(t *testing.T, old, cur *organisations.PublicConfig, verified bool) *organisations.ConfigReview {
	t.Helper()
	pin, _ := old.Fingerprint()
	r, err := organisations.Diff(handle, pin, old, verified, cur)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The fingerprint is unchanged by moving it into a named type: the cut-over's
// pin must still match a configuration that did not change.
func TestPublicConfigFingerprintStable(t *testing.T) {
	cfg := reviewCfg()
	old := publicOf(t, cfg)
	h1, _ := old.Fingerprint()
	h2, err := organisations.ConfigFingerprint(cfg, handle, "SHA256:ssh", "tls")
	if err != nil || h1 != h2 {
		t.Fatalf("fingerprints differ: %s %s %v", h1, h2, err)
	}
}

func TestDiffTargets(t *testing.T) {
	old := publicOf(t, reviewCfg())
	cfg := reviewCfg()
	cfg.Targets[0].Address = "192.0.2.9"           // a changed
	cfg.Targets[1].PrincipalOverride = "bob@forge" // b changed
	cfg.Targets = append(cfg.Targets[:2], config.Target{Name: "d", Address: "192.0.2.4", Users: []string{"carol"}})
	r := diff(t, old, publicOf(t, cfg), true)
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
	// An added target shows its explicit false and 0 (not pinned host key and
	// null aliases say nothing and are left out).
	keys := []string{}
	for _, f := range got["d"].Fields {
		keys = append(keys, f.Key+"="+f.New)
	}
	if got["d"].Change != "added" || !slices.Equal(keys, []string{`address="192.0.2.4"`, "port=22", `users=["carol"]`, "max_ttl_seconds=0", "high_risk=false"}) {
		t.Fatalf("d: %v", keys)
	}
	if !r.Complete || !slices.Equal(r.Held.Targets, []string{"a", "b", "c", "d"}) || r.Held.AllTargets || r.Held.Cloudflare || r.Held.TTL || len(r.Sections) != 0 {
		t.Fatalf("held %+v sections %+v complete %t", r.Held, r.Sections, r.Complete)
	}
	want := []organisations.SetEffect{{"personal/fleet/a", "revise"}, {"personal/fleet/b", "revise"}, {"personal/fleet/c", "archive"}, {"personal/fleet/d", "add"}}
	if !slices.Equal(r.Effects, want) {
		t.Fatalf("effects %+v", r.Effects)
	}
	// The changed and the removed targets leave the command templates; the added one has none.
	if !slices.Equal(r.CommandTemplates, []string{"personal/fleet/a", "personal/fleet/b", "personal/fleet/c"}) {
		t.Fatalf("command templates %v", r.CommandTemplates)
	}
	if r.Config == r.Pinned {
		t.Fatal("fingerprints")
	}
}

func TestDiffUnsetKey(t *testing.T) {
	old := publicOf(t, reviewCfg())
	cfg := reviewCfg()
	cfg.Targets[2].HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGilJAtWZP1K8q90h5+KBdPRC0+wBFVVtHkOZQLmI9jB"
	cfg.Targets[2].MaxTTLSeconds = 900
	r := diff(t, old, publicOf(t, cfg), true)
	if len(r.Targets) != 1 || !r.Complete {
		t.Fatal(r)
	}
	keys := []string{}
	for _, f := range r.Targets[0].Fields {
		keys = append(keys, f.Key)
	}
	if !slices.Equal(keys, []string{"host_key", "max_ttl_seconds"}) || r.Targets[0].Fields[1].Old != "0" {
		t.Fatalf("fields %+v", r.Targets[0].Fields)
	}
}

// source_address (ws/target-source-address) is omitempty: true and unset are the
// same and show nothing; false shows under its TOML name, on a changed target
// and on an added one, and turning it back on shows the key going unset. Each
// review rebuilds the loaded fingerprint, so a re-pin can approve it.
func TestDiffSourceAddress(t *testing.T) {
	old := publicOf(t, reviewCfg())
	yes, no := true, false
	cfg := reviewCfg()
	cfg.Targets[1].SourceAddress = &yes
	if r := diff(t, old, publicOf(t, cfg), true); len(r.Targets) != 0 || !r.Complete || r.Config != r.Pinned {
		t.Fatalf("source_address = true is a change: %+v", r)
	}
	cfg = reviewCfg()
	cfg.Targets[1].SourceAddress = &no // Validate also caps max_ttl_seconds at an hour
	cfg.Targets = append(cfg.Targets, config.Target{Name: "d", Address: "192.0.2.4", Users: []string{"git"}, SourceAddress: &no})
	unbound := publicOf(t, cfg)
	r := diff(t, old, unbound, true)
	got := map[string]organisations.TargetChange{}
	for _, c := range r.Targets {
		got[c.Name] = c
	}
	keys := func(c organisations.TargetChange) []string {
		out := []string{}
		for _, f := range c.Fields {
			out = append(out, f.Key+":"+f.Old+">"+f.New)
		}
		return out
	}
	if b := got["b"]; b.Change != "changed" || !slices.Equal(keys(b), []string{"max_ttl_seconds:0>3600", "source_address:>false"}) {
		t.Fatalf("b: %v", keys(b))
	}
	if d := got["d"]; d.Change != "added" || !slices.Contains(keys(d), "source_address:>false") {
		t.Fatalf("d: %v", keys(d))
	}
	if !r.Complete || !slices.Equal(r.Held.Targets, []string{"b", "d"}) {
		t.Fatalf("held %+v complete %t", r.Held, r.Complete)
	}
	// And back: the key goes unset.
	r = diff(t, unbound, publicOf(t, reviewCfg()), true)
	got = map[string]organisations.TargetChange{}
	for _, c := range r.Targets {
		got[c.Name] = c
	}
	if b := got["b"]; b.Change != "changed" || !slices.Equal(keys(b), []string{"max_ttl_seconds:3600>0", "source_address:false>"}) || !r.Complete {
		t.Fatalf("b back: %v complete %t", keys(b), r.Complete)
	}
}

// The exec keys (ws/exec-kind) are omitempty too: unset, they leave the pin as it
// was; set, the review names them by TOML key (exec_helper_user_owned only when
// true), the change rebuilds the loaded fingerprint, and unsetting them shows
// the keys going unset.
func TestDiffExecKeys(t *testing.T) {
	old := publicOf(t, reviewCfg())
	if pin, _ := old.Fingerprint(); pin != diff(t, old, publicOf(t, reviewCfg()), true).Config {
		t.Fatal("unset exec keys moved the pin")
	}
	cfg := reviewCfg()
	cfg.Targets[0].ExecHelper = ".local/bin/aqmas"
	cfg.Targets[0].ExecHelperUserOwned = true
	cfg.Targets[2].ExecHelper = "/usr/local/bin/aqmas"
	cfg.Targets[2].ExecCAFile = "/etc/ssh/aqmas_user_ca.pub"
	withExec := publicOf(t, cfg)
	r := diff(t, old, withExec, true)
	got := map[string][]string{}
	for _, c := range r.Targets {
		for _, f := range c.Fields {
			got[c.Name] = append(got[c.Name], f.Key+":"+f.Old+">"+f.New)
		}
	}
	if !slices.Equal(got["a"], []string{`exec_helper:>".local/bin/aqmas"`, "exec_helper_user_owned:>true"}) ||
		!slices.Equal(got["c"], []string{`exec_helper:>"/usr/local/bin/aqmas"`, `exec_ca_file:>"/etc/ssh/aqmas_user_ca.pub"`}) || len(got) != 2 {
		t.Fatalf("fields %v", got)
	}
	if !r.Complete || !slices.Equal(r.Held.Targets, []string{"a", "c"}) {
		t.Fatalf("held %+v complete %t", r.Held, r.Complete)
	}
	r = diff(t, withExec, publicOf(t, reviewCfg()), true)
	if pin, _ := old.Fingerprint(); len(r.Targets) != 2 || !r.Complete || r.Config != pin {
		t.Fatalf("back: %+v", r)
	}
	for _, c := range r.Targets {
		for _, f := range c.Fields {
			if f.New != "" {
				t.Fatalf("%s: %s should go unset: %+v", c.Name, f.Key, f)
			}
		}
	}
}

// A changed [ttl] holds no target: the broker keeps the pinned [ttl]; every
// set is revised by the re-pin.
func TestDiffTTL(t *testing.T) {
	old := publicOf(t, reviewCfg())
	cfg := reviewCfg()
	cfg.TTL.MaxSeconds = 3600
	r := diff(t, old, publicOf(t, cfg), true)
	if len(r.Targets) != 0 || len(r.Sections) != 1 || r.Sections[0].Section != "ttl" || r.Sections[0].Fields[0].Key != "max_seconds" || !r.Held.TTL || r.Held.AllTargets || r.Held.Cloudflare || !r.Complete {
		t.Fatalf("%+v", r)
	}
	if len(r.Effects) != 3 || r.Effects[0].Effect != "revise" {
		t.Fatalf("effects %+v", r.Effects)
	}
	// Every set is revised, but no target's own definition changed: the command templates keep
	// them (lead decision, 2026-11-30).
	if len(r.CommandTemplates) != 0 {
		t.Fatalf("a [ttl] change drops sets from command templates: %v", r.CommandTemplates)
	}
}

func TestDiffUnverifiedHoldsEverything(t *testing.T) {
	old := publicOf(t, reviewCfg())
	r, err := organisations.Diff(handle, "0000", old, false, old)
	if err != nil || !r.Held.AllTargets || !r.Held.Cloudflare || r.Verified || len(r.Effects) != 3 {
		t.Fatalf("%+v %v", r, err)
	}
}

// A difference the review cannot show (here a catalogue object's title) is
// caught by rebuilding the loaded fingerprint from the shown changes.
func TestDiffIncomplete(t *testing.T) {
	old := publicOf(t, reviewCfg())
	cur := publicOf(t, reviewCfg())
	cur.Services[0].Sets[0].Title = "renamed"
	r := diff(t, old, cur, true)
	if r.Complete || len(r.Targets) != 0 || !r.Held.AllTargets || !r.Held.Cloudflare {
		t.Fatalf("%+v", r)
	}
	if r = diff(t, old, publicOf(t, reviewCfg()), true); !r.Complete {
		t.Fatal("an unchanged configuration reported incomplete")
	}
}

func TestDiffNotReviewable(t *testing.T) {
	old := publicOf(t, reviewCfg())
	for name, edit := range map[string]func(*organisations.PublicConfig){
		"ssh ca":      func(p *organisations.PublicConfig) { p.SSH = "SHA256:other" },
		"internal ca": func(p *organisations.PublicConfig) { p.TLS = "other" },
		"origin":      func(p *organisations.PublicConfig) { p.Origin = "https://elsewhere.example.com" },
	} {
		cur := *old
		edit(&cur)
		if _, err := organisations.Diff(handle, "x", old, true, &cur); !errors.Is(err, organisations.ErrNotReviewable) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestDiffCloudflare(t *testing.T) {
	_, cfg, _ := fixture(t)
	old := publicOf(t, cfg)
	cfg.Cloudflare.ProtectedDNSNames = []string{"safe.example.com", "also.example.com"}
	r := diff(t, old, publicOf(t, cfg), true)
	if !r.Complete || !r.Held.Cloudflare || r.Held.AllTargets || len(r.Held.Targets) != 0 || len(r.Sections) == 0 || r.Sections[0].Section != "cloudflare" {
		t.Fatalf("%+v", r)
	}
	for _, e := range r.Effects {
		if e.Effect != "revise" || e.Path == "personal/fleet/build" {
			t.Fatalf("effect %+v", e)
		}
	}
	cfg.Cloudflare.Enabled = false
	r = diff(t, old, publicOf(t, cfg), true)
	if !r.Complete || !slices.Contains(r.Effects, organisations.SetEffect{Path: "personal/dns-cdn", Effect: "archive"}) || !slices.Contains(r.Effects, organisations.SetEffect{Path: "personal/dns-cdn/proxy", Effect: "archive"}) {
		t.Fatalf("effects %+v", r.Effects)
	}
}

// Repin on the services: disabling Cloudflare archives its service and sets,
// enabling it again restores them; each step is a history row signed by the
// CA, and a row without a valid signature (or with another configuration) is
// refused when the pin is read.
func TestRepinServicesAndSignedHistory(t *testing.T) {
	s, cfg, bak := fixture(t)
	ctx := t.Context()
	db := s.DB()
	p, err := organisations.InspectBackup(ctx, bak, cfg, "ssh-pin", "tls-pin", instant)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(p)
	tx, _ := db.BeginTx(ctx, nil)
	if err := organisations.Backfill(ctx, tx, cfg, "ssh-pin", "tls-pin", instant, string(text)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil }
	verify := func(m, sig []byte) error {
		if !ed25519.Verify(pub, m, sig) {
			return errors.New("bad signature")
		}
		return nil
	}
	h := make([]byte, 32)
	repin := func(cfg *config.Config) *organisations.ConfigReview {
		t.Helper()
		pinned, err := organisations.LoadPinned(ctx, db, verify)
		if err != nil {
			t.Fatal(err)
		}
		cur, err := organisations.CurrentConfig(cfg, h, "ssh-pin", "tls-pin")
		if err != nil {
			t.Fatal(err)
		}
		r, err := organisations.Diff(h, pinned.SHA, pinned.Config, pinned.Verified, cur.Public())
		if err != nil || !r.Complete || !pinned.Verified {
			t.Fatalf("%v %+v", err, r)
		}
		tx, _ := db.BeginTx(ctx, nil)
		defer tx.Rollback()
		if err := organisations.Repin(ctx, tx, r, pinned.Config, cur, "signed", `{"assertion":1}`, 1, sign, instant); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	archived := func(q string) int {
		var n int
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	cfg.Cloudflare.Enabled = false
	repin(cfg)
	if archived(`SELECT archived FROM services WHERE slug='dns-cdn'`) != 1 || archived(`SELECT archived FROM credential_sets WHERE slug='proxy'`) != 1 {
		t.Fatal("Cloudflare not archived")
	}
	cfg.Cloudflare.Enabled = true
	repin(cfg)
	if archived(`SELECT archived FROM services WHERE slug='dns-cdn'`) != 0 || archived(`SELECT archived FROM credential_sets WHERE slug='proxy'`) != 0 || archived(`SELECT revision FROM services WHERE slug='dns-cdn'`) != 3 {
		t.Fatal("Cloudflare not restored")
	}
	pinned, err := organisations.LoadPinned(ctx, db, verify)
	if err != nil || pinned.Repins != 2 || len(pinned.Chain) != 3 {
		t.Fatalf("history: %v %+v", err, pinned)
	}
	if _, err := organisations.LoadPinned(ctx, db, func([]byte, []byte) error { return errors.New("another CA") }); !errors.Is(err, organisations.ErrForgedHistory) {
		t.Fatalf("history signed by another CA accepted: %v", err)
	}
	// A database writer appends a row and moves the pin, without the CA.
	forge := func(sig []byte, text string) error {
		t.Helper()
		var cur string
		_ = db.QueryRow(`SELECT config_sha256 FROM personal_cutover`).Scan(&cur)
		sum := sha256.Sum256([]byte(text))
		newSHA := hex.EncodeToString(sum[:])
		_, err := db.Exec(`DROP TRIGGER config_repins_no_delete`)
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, `INSERT INTO config_repins(seq,at,old_sha256,new_sha256,pinned,signed,signer,assertion,ca_signature) VALUES(3,1,?,?,?,'','0','',?)`, cur, newSHA, text, sig)
		mustExec(t, db, `UPDATE personal_cutover SET config_sha256=?`, newSHA)
		_, err = organisations.LoadPinned(ctx, db, verify)
		mustExec(t, db, `DELETE FROM config_repins WHERE seq=3`)
		mustExec(t, db, `UPDATE personal_cutover SET config_sha256=?`, cur)
		mustExec(t, db, `CREATE TRIGGER config_repins_no_delete BEFORE DELETE ON config_repins BEGIN SELECT RAISE(ABORT,'configuration pins are append-only'); END`)
		return err
	}
	// Its configuration hashes to its fingerprint; only the CA signature is missing.
	if err := forge([]byte("not a signature"), "{}"); !errors.Is(err, organisations.ErrForgedHistory) {
		t.Fatalf("forged row accepted: %v", err)
	}
	// Signed by another key.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := forge(ed25519.Sign(other, []byte("x")), "{}"); !errors.Is(err, organisations.ErrForgedHistory) {
		t.Fatalf("row signed by another key accepted: %v", err)
	}
	if _, err := organisations.LoadPinned(ctx, db, verify); err != nil {
		t.Fatalf("history after removing the forged row: %v", err)
	}
	var _ *sql.DB = db
}

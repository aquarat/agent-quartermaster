package maint

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// config-apply (decision 261206-150000-01): written only against the file it was made for,
// only when nothing locked changes, and rolled back when the broker is not healthy after it.
func TestConfigApply(t *testing.T) {
	b := newBastionLab(t)
	raw := b.read("etc", "config.toml")
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	added := raw + "\n[[targets]]\nname = \"frame-2\"\naddress = \"192.0.2.98\"\nusers = [\"root\"]\n"

	// Against another file: nothing written.
	if st, err := b.run(TaskConfigApply, ConfigApplyParams{OldSHA256: strings.Repeat("0", 64), Config: added}); err == nil || !strings.Contains(st.Message, "changed since the proposal") {
		t.Fatalf("stale: %v %+v", err, st)
	}
	// A locked part.
	locked := strings.Replace(raw, "public_base_url = ", "public_base_url = \"https://evil.example.com\"\n#", 1)
	if locked == raw {
		t.Fatal("fixture: no public_base_url line")
	}
	if st, err := b.run(TaskConfigApply, ConfigApplyParams{OldSHA256: sum(raw), Config: locked}); err == nil || !strings.Contains(st.Message, "public_base_url") {
		t.Fatalf("locked: %v %+v", err, st)
	}
	if b.read("etc", "config.toml") != raw {
		t.Fatal("a refused proposal was written")
	}
	// The broker is not healthy with it: the previous file comes back.
	b.write(0644, "", "unhealthy")
	if st, err := b.run(TaskConfigApply, ConfigApplyParams{OldSHA256: sum(raw), Config: added}); err == nil || !strings.Contains(st.Message, "written back") {
		t.Fatalf("unhealthy: %v %+v", err, st)
	}
	if b.read("etc", "config.toml") != raw {
		t.Fatal("the previous file was not restored")
	}
	if err := os.Remove(b.path("unhealthy")); err != nil {
		t.Fatal(err)
	}
	// Written, the broker restarted, the old file kept.
	st, err := b.run(TaskConfigApply, ConfigApplyParams{OldSHA256: sum(raw), Config: added})
	if err != nil || st.Result["new_sha256"] != sum(added) {
		t.Fatalf("apply: %v %+v", err, st)
	}
	if b.read("etc", "config.toml") != added || !strings.Contains(b.read("hook.log"), "stop\nstart serve\n") {
		t.Fatal("not written or not restarted")
	}
	// Agents may queue it; the parameters keep their one encoding.
	if err := AgentAllowed(TaskConfigApply, ConfigApplyParams{}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ConfigApplyParams{{OldSHA256: "x", Config: added}, {OldSHA256: sum(raw), Config: ""}, {OldSHA256: sum(raw), Config: added + "\r\n"}, {OldSHA256: sum(raw), Config: added + "‮"}, {OldSHA256: sum(raw), Config: "not = [toml"}, {OldSHA256: sum(raw), Config: strings.Repeat("#", ConfigApplyMax+1)}} {
		if _, err := Canonical(TaskConfigApply, bad); err == nil {
			t.Errorf("accepted %q", bad.Config[:min(len(bad.Config), 40)])
		}
	}
}

package maint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/release"
)

// The installer's check of the rebuilt binaries (the check-assets block of updater.sh), run
// on its own with the sandbox replaced by env: SHA256SUMS.extra cannot be dropped from the
// approved metadata of a release that builds one, and must match the rebuilt tree's own.
func TestUpdaterChecksExtraSums(t *testing.T) {
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	begin, end := strings.Index(updaterScript, "# BEGIN check-assets"), strings.Index(updaterScript, "# END check-assets")
	if begin < 0 || end < begin {
		t.Fatal("check-assets markers missing from updater.sh")
	}
	block := updaterScript[begin:end]
	hash := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

	run := func(t *testing.T, withExtraFile bool, extra map[string]string, builtExtra string) (string, error) {
		dir := t.TempDir()
		dist, out := filepath.Join(dir, "dist"), filepath.Join(dir, "out")
		for _, d := range []string{dist, out} {
			if err := os.Mkdir(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		gh := map[string]string{}
		for _, a := range append(release.Assets[:], release.DarwinAMD) {
			body := []byte("built " + a)
			if err := os.WriteFile(filepath.Join(dist, a), body, 0644); err != nil {
				t.Fatal(err)
			}
			if a != release.DarwinAMD {
				gh[a] = hash(body)
			}
		}
		if withExtraFile {
			if builtExtra == "" {
				builtExtra = release.Sums{release.DarwinAMD: hash([]byte("built " + release.DarwinAMD))}.ExtraText()
			}
			if err := os.WriteFile(filepath.Join(dist, release.ExtraSums), []byte(builtExtra), 0644); err != nil {
				t.Fatal(err)
			}
		}
		meta := map[string]any{"version": "0.9.3", "github": gh}
		if extra != nil {
			meta["extra"] = extra
		}
		b, _ := json.Marshal(meta)
		if err := os.WriteFile(filepath.Join(out, "metadata"), b, 0600); err != nil {
			t.Fatal(err)
		}
		prelude := "set -euo pipefail\nout=" + out + "\ndist=" + dist + "\nv=0.9.3\nbox=(env)\nstatus() { :; }\n"
		c := exec.Command("bash", "-c", prelude+block)
		o, err := c.CombinedOutput()
		return string(o), err
	}
	good := map[string]string{release.DarwinAMD: hash([]byte("built " + release.DarwinAMD))}

	if o, err := run(t, true, good, ""); err != nil {
		t.Fatalf("approved extra refused: %v %s", err, o)
	}
	if o, err := run(t, false, nil, ""); err != nil {
		t.Fatalf("a release without SHA256SUMS.extra (before 0.9.3) refused: %v %s", err, o)
	}
	if o, err := run(t, true, nil, ""); err == nil || !strings.Contains(o, "no extra digests") {
		t.Fatalf("metadata stripped of extra accepted: %v %s", err, o)
	}
	if o, err := run(t, true, map[string]string{release.DarwinAMD: strings.Repeat("0", 64)}, ""); err == nil {
		t.Fatalf("a different extra digest accepted: %s", o)
	}
	other := strings.Repeat("1", 64) + "  " + release.DarwinAMD + "\n"
	if o, err := run(t, true, good, other); err == nil || !strings.Contains(o, "differs from the approved") {
		t.Fatalf("a rebuilt SHA256SUMS.extra that differs accepted: %v %s", err, o)
	}
}

// The same block with SHA256SUMS.more (0.18.0 on): every build the installer knows that the
// rebuilt tree lists needs an approved digest, matching the tree's own line; builds it does
// not know (a later release's) are skipped, not refused.
func TestUpdaterChecksMoreSums(t *testing.T) {
	for _, tool := range []string{"bash", "jq", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	begin, end := strings.Index(updaterScript, "# BEGIN check-assets"), strings.Index(updaterScript, "# END check-assets")
	if begin < 0 || end < begin {
		t.Fatal("check-assets markers missing from updater.sh")
	}
	block := updaterScript[begin:end]
	hash := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	armHash := hash([]byte("built " + release.LinuxARM))
	armLine := armHash + "  " + release.LinuxARM + "\n"
	unknown := strings.Repeat("f", 64) + "  aqmas-linux-riscv64\n"

	// builtMore is the rebuilt tree's SHA256SUMS.more ("-": none); more the approved digests
	// (nil: no "more" member). It returns the cache's SHA256SUMS.more ("" when none).
	run := func(t *testing.T, builtMore string, more map[string]string) (string, string, error) {
		dir := t.TempDir()
		dist, out := filepath.Join(dir, "dist"), filepath.Join(dir, "out")
		for _, d := range []string{dist, out} {
			if err := os.Mkdir(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		gh, extra := map[string]string{}, map[string]string{}
		for _, a := range append(release.Assets[:], release.DarwinAMD, release.LinuxARM) {
			body := []byte("built " + a)
			if err := os.WriteFile(filepath.Join(dist, a), body, 0644); err != nil {
				t.Fatal(err)
			}
			switch a {
			case release.DarwinAMD:
				extra[a] = hash(body)
			case release.LinuxARM:
			default:
				gh[a] = hash(body)
			}
		}
		if err := os.WriteFile(filepath.Join(dist, release.ExtraSums), []byte(release.Sums(extra).ExtraText()), 0644); err != nil {
			t.Fatal(err)
		}
		if builtMore != "-" {
			if err := os.WriteFile(filepath.Join(dist, release.MoreSums), []byte(builtMore), 0644); err != nil {
				t.Fatal(err)
			}
		}
		meta := map[string]any{"version": "0.18.0", "github": gh, "extra": extra}
		if more != nil {
			meta["more"] = more
		}
		b, _ := json.Marshal(meta)
		if err := os.WriteFile(filepath.Join(out, "metadata"), b, 0600); err != nil {
			t.Fatal(err)
		}
		prelude := "set -euo pipefail\nout=" + out + "\ndist=" + dist + "\nv=0.18.0\nbox=(env)\nstatus() { :; }\n"
		o, err := exec.Command("bash", "-c", prelude+block).CombinedOutput()
		cached, _ := os.ReadFile(filepath.Join(out, "assets", release.MoreSums))
		if _, e := os.Stat(filepath.Join(out, "assets", release.LinuxARM)); (e == nil) != (len(cached) > 0) && err == nil {
			t.Fatalf("%s copied without SHA256SUMS.more or the reverse", release.LinuxARM)
		}
		return string(o), string(cached), err
	}
	good := map[string]string{release.LinuxARM: armHash}

	if o, cached, err := run(t, armLine, good); err != nil || cached != armLine {
		t.Fatalf("approved more refused: %v %s %q", err, o, cached)
	}
	// A later release's tree lists a build this installer does not know: skipped.
	if o, cached, err := run(t, armLine+unknown, good); err != nil || cached != armLine {
		t.Fatalf("an unknown build refused: %v %s %q", err, o, cached)
	}
	if o, cached, err := run(t, unknown, nil); err != nil || cached != "" {
		t.Fatalf("only unknown builds refused: %v %s %q", err, o, cached)
	}
	// A release before 0.18.0 has no SHA256SUMS.more.
	if o, cached, err := run(t, "-", nil); err != nil || cached != "" {
		t.Fatalf("a release without SHA256SUMS.more refused: %v %s", err, o)
	}
	if o, _, err := run(t, armLine, nil); err == nil || !strings.Contains(o, "no digest for it") {
		t.Fatalf("metadata stripped of more accepted: %v %s", err, o)
	}
	if o, _, err := run(t, armLine, map[string]string{release.LinuxARM: strings.Repeat("0", 64)}); err == nil {
		t.Fatalf("a different more digest accepted: %s", o)
	}
	for _, built := range []string{"-", "", strings.Repeat("1", 64) + "  " + release.LinuxARM + "\n", armLine + armLine, unknown} {
		if o, _, err := run(t, built, good); err == nil || !strings.Contains(o, "differs from the approved digest") {
			t.Fatalf("a rebuilt SHA256SUMS.more %q accepted: %v %s", built, err, o)
		}
	}
}

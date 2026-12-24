package client

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// aqmas config show --out FILE: FILE and FILE.base are private whatever was there before,
// and a link with one of those names is replaced, not written through.
func TestConfigShowOutFiles(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "aqmas.toml")
	elsewhere := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(out, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o644); err != nil { // whatever the umask made of it
		t.Fatal(err)
	}
	if err := os.WriteFile(elsewhere, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, out+".base"); err != nil {
		t.Fatal(err)
	}
	f := api.ConfigFile{Text: "[ttl]\ndefault = \"30m\"\n"}
	sum := sha256.Sum256([]byte(f.Text))
	f.SHA256 = hex.EncodeToString(sum[:])
	if err := writeConfigCopy(out, f); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{out: f.Text, out + ".base": f.SHA256 + "\n"} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", filepath.Base(path), fi.Mode())
		}
		if b, _ := os.ReadFile(path); string(b) != want {
			t.Errorf("%s: %q", filepath.Base(path), b)
		}
	}
	if b, _ := os.ReadFile(elsewhere); string(b) != "keep\n" {
		t.Errorf("the link's target was written: %q", b)
	}
}

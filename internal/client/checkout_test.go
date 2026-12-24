//go:build linux

package client

import (
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestShellSkipsAllExportsOnLocalAttributeCollision(t *testing.T) {
	values := []envset.Entry{{Name: "APP_FIRST", Value: "a'b\nvalue"}, {Name: "APP_SECOND", Value: "37"}}
	script := shellExports(values)
	for _, attr := range []string{"declare -i APP_SECOND", "declare -n APP_SECOND=target", "readonly APP_SECOND=original"} {
		cmd := exec.Command("bash", "--noprofile", "--norc", "-c", attr+"\n"+script+"\n[[ ! -v APP_FIRST && ! -v target ]]")
		if err := cmd.Run(); err != nil {
			t.Fatalf("unsafe partial export: %s", attr)
		}
	}
	if err := exec.Command("bash", "--noprofile", "--norc", "-c", script+"\n[[ $APP_FIRST == $'a\\'b\\nvalue' && $APP_SECOND == 37 ]]").Run(); err != nil {
		t.Fatal("literal quoting failed")
	}
}

// The checkout holder is given what locates aqmas's own directories and nothing else of the
// environment of the command that started it.
func TestHolderEnvironment(t *testing.T) {
	want := map[string]string{"HOME": "/home/alice", "USER": "alice", "XDG_RUNTIME_DIR": "/run/user/1000", "XDG_CONFIG_HOME": "/home/alice/.config", "AQMAS_CONFIG_DIR": "/srv/aqmas/config", "AQMAS_CACHE_DIR": "/srv/aqmas/cache"}
	for k, v := range want {
		t.Setenv(k, v)
	}
	// What an earlier checkout-shell exported, and what any shell carries.
	t.Setenv("APP_TOKEN", "sentinel-holder-0301")
	t.Setenv("SSH_AUTH_SOCK", "/run/user/1000/agent.sock")
	got := map[string]string{}
	for _, kv := range holderEnv() {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	if !maps.Equal(got, want) {
		t.Fatalf("holder environment: %v", got)
	}
	// A variable that is not set is not passed on as an empty one.
	os.Unsetenv("AQMAS_CACHE_DIR")
	if slices.ContainsFunc(holderEnv(), func(kv string) bool { return strings.HasPrefix(kv, "AQMAS_CACHE_DIR=") }) {
		t.Fatal("an unset variable was passed on")
	}
}

func TestRefuseSymlinkAndPersistentStorage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if d, err := trustedDir(link, true); err == nil {
		d.Close()
		t.Fatal("followed symlink directory")
	}
	t.Setenv("XDG_RUNTIME_DIR", link)
	if d, err := ramRoot(); err == nil {
		d.Close()
		t.Fatal("unverified runtime")
	}
	t.Setenv("XDG_RUNTIME_DIR", dir)
	d, err := trustedDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if verifyRAM(d) != nil {
		if d, err := ramRoot(); err == nil {
			d.Close()
			t.Fatal("accepted persistent storage")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeOurLink(d, ".env", "wrong"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".env")); string(b) != "keep" {
		t.Fatal("deleted replacement")
	}
}

//go:build linux

package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// ramDir points XDG_RUNTIME_DIR at a private directory on /dev/shm (tmpfs), or skips.
func ramDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "aqmas-test-")
	if err != nil {
		t.Skip("no /dev/shm:", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", dir)
	root, err := ramRoot()
	if err != nil {
		t.Skip("not a verified RAM directory:", err)
	}
	root.Close()
	return dir
}

// aqmas run --files: each file is written privately for as long as the command runs, its
// variable holds the path, and everything is removed afterwards; --only releases only the
// keys asked for.
func TestRunWithFiles(t *testing.T) {
	ram := ramDir(t)
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	key := string([]byte{0, 1, 0xff, '\n', 's', 'e', 'n', 't'})
	f.iface.sets["acme/tls/certs"] = []envset.Entry{
		{Name: "APP_URL", Value: "https://example.net/"},
		{Name: "SITE_A_CERT", Value: "cert-a", File: "a.crt"}, {Name: "SITE_A_KEY", Value: key, File: "a.key"},
		{Name: "SITE_B_CERT", Value: "sentinel-b", File: "b.crt"},
	}
	ctx := context.Background()
	var ue *UsageError
	// Without --files: refused before anything is asked.
	err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "process", Why: "deploy", Command: []string{"true"}})
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "--files") || len(f.iface.modes) != 0 {
		t.Fatalf("without --files: %v", err)
	}
	// --only that names no key of the set: refused before anything is asked.
	err = e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "process", Why: "deploy", Command: []string{"true"}, Only: []string{"NOPE"}, Files: true})
	if !errors.As(err, &ue) || len(f.iface.modes) != 0 {
		t.Fatalf("bad --only: %v", err)
	}

	var seen map[string]string
	var paths []string
	run := func(exe string, argv, env []string) error {
		seen = map[string]string{}
		for _, kv := range env {
			n, v, _ := strings.Cut(kv, "=")
			seen[n] = v
		}
		for _, n := range []string{"SITE_A_CERT", "SITE_A_KEY"} {
			p := seen[n]
			paths = append(paths, p)
			st, err := os.Lstat(p)
			if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !strings.HasPrefix(p, ram+"/") {
				t.Errorf("%s: %s %v %v", n, p, st, err)
			}
		}
		return nil
	}
	err = e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "process", Why: "deploy", Command: []string{"true"}, Only: []string{"SITE_A_CERT", "SITE_A_KEY"}, Files: true, Run: run})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := seen["SITE_B_CERT"]; ok || seen["APP_URL"] != "" {
		t.Fatalf("delivered more than asked: %v", seen)
	}
	if filepath.Base(paths[0]) != "a.crt" || filepath.Base(paths[1]) != "a.key" {
		t.Fatalf("file names: %v", paths)
	}
	// Gone after the command, with the grant checked in.
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still exists", p)
		}
	}
	if left, _ := os.ReadDir(filepath.Join(ram, "aqmas-env")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	if len(f.iface.checkins) != 1 {
		t.Fatalf("checkins: %v", f.iface.checkins)
	}
	// What the files held, byte for byte: read while the command runs.
	got := map[string][]byte{}
	err = e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "process", Why: "deploy", Command: []string{"true"}, Files: true, Run: func(exe string, argv, env []string) error {
		for _, kv := range env {
			if n, v, _ := strings.Cut(kv, "="); strings.HasPrefix(n, "SITE_") {
				got[n], _ = os.ReadFile(v)
			}
		}
		return nil
	}})
	if err != nil || !bytes.Equal(got["SITE_A_KEY"], []byte(key)) || string(got["SITE_A_CERT"]) != "cert-a" || string(got["SITE_B_CERT"]) != "sentinel-b" {
		t.Fatalf("contents: %v %q", err, got)
	}
	if strings.Contains(e.stderr.String(), "sentinel") {
		t.Fatal("a value was printed")
	}
}

// aqmas get of a file writes its bytes exactly; --only picks one key of a set.
func TestGetFile(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	bin := string([]byte{0, 0xfe, 'x'})
	f.iface.sets["acme/tls/certs"] = []envset.Entry{{Name: "APP_URL", Value: "u"}, {Name: "TLS_KEY", Value: bin, File: "k.der"}}
	ctx := context.Background()
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "get", Why: "x"}); err == nil {
		t.Fatal("get of a two-key set")
	}
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "get", Why: "x", Only: []string{"TLS_KEY"}}); err != nil {
		t.Fatal(err)
	}
	if e.stdout.String() != bin {
		t.Fatalf("%q", e.stdout.String())
	}
	e.stdout.Reset()
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/tls/certs", Mode: "get", Why: "x", Only: []string{"APP_URL"}}); err != nil || e.stdout.String() != "u\n" {
		t.Fatalf("text: %v %q", err, e.stdout.String())
	}
}

// A collection that delivers a file the release did not name as one, or a key outside
// only, is refused.
func TestCollectedFilesChecked(t *testing.T) {
	b := envset.Binding{Path: "a/b/c", Names: []string{"A_KEY", "B_KEY"}}
	rel := envset.Release{Binding: b, Only: []string{"A_KEY"}, Files: []string{"A_KEY"}}
	good := envset.Collection{Release: rel, Entries: []envset.Entry{{Name: "A_KEY", Value: "x", File: "a"}}}
	if _, err := checkCollected(b, rel, good); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]envset.Entry{
		"text where a file was named": {{Name: "A_KEY", Value: "x"}},
		"outside only":                {{Name: "A_KEY", Value: "x", File: "a"}, {Name: "B_KEY", Value: "y"}},
	} {
		if _, err := checkCollected(b, rel, envset.Collection{Release: rel, Entries: bad}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	rel2 := envset.Release{Binding: b}
	if _, err := checkCollected(b, rel2, envset.Collection{Release: rel2, Entries: []envset.Entry{{Name: "A_KEY", Value: "x", File: "a"}, {Name: "B_KEY", Value: "y"}}}); err == nil {
		t.Error("a file the release did not name accepted")
	}
}

// A file entry is never a checkout-file note: it is not written into a .env.
func TestFileNotesSkipFiles(t *testing.T) {
	q, p := fileNotes([]envset.Entry{{Name: "A_KEY", Value: "\r\n'$", File: "a.key"}, {Name: "B_KEY", Value: "a\nb"}})
	if len(q) != 0 || len(p) != 1 || !strings.HasPrefix(p[0], "B_KEY") {
		t.Fatalf("%v %v", q, p)
	}
}

// A file the command leaves beside the stored ones does not keep them on the mount.
func TestRunFilesStrayLeftovers(t *testing.T) {
	ram := ramDir(t)
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.sets["acme/tls/one"] = []envset.Entry{{Name: "TLS_KEY", Value: "k", File: "k.pem"}}
	err := e.EnvDeliver(context.Background(), EnvOptions{Path: "acme/tls/one", Mode: "process", Why: "x", Command: []string{"true"}, Files: true, Run: func(exe string, argv, env []string) error {
		for _, kv := range env {
			if n, v, _ := strings.Cut(kv, "="); n == "TLS_KEY" {
				if err := os.WriteFile(filepath.Join(filepath.Dir(v), ".k.pem.swp"), []byte("x"), 0600); err != nil {
					t.Error(err)
				}
			}
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(filepath.Join(ram, "aqmas-env")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

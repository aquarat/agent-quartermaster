package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The executable a root timer runs must be root's alone: a root-controlled directory is not
// enough when the file itself is the user's (or a link).
func TestRootExecutable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as root")
	}
	dir := t.TempDir()
	mine := filepath.Join(dir, "aqmas")
	os.WriteFile(mine, []byte("x"), 0o755)
	if err := rootExecutable(mine); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Fatalf("user-owned executable: %v", err)
	}
	link := filepath.Join(dir, "link")
	os.Symlink("/bin/sh", link)
	if err := rootExecutable(link); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("link: %v", err)
	}
	if fi, err := os.Stat("/bin/sh"); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o022 == 0 {
		if err := rootExecutable("/bin/sh"); err != nil && !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("a root-owned executable refused: %v", err)
		}
	}

	// enable: a system install whose executable is the user's is refused before anything.
	withVersion(t, "0.13.0")
	_, e := fleetHost(t)
	old := systemInstall
	t.Cleanup(func() { systemInstall = old })
	systemInstall = func(string) bool { return true }
	e.Elevate = func() error { t.Fatal("took root for a refused enable"); return nil }
	if err := e.AutoUpgradeEnable(context.Background(), false, true); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Fatalf("enable: %v", err)
	}
	if _, err := os.Stat(e.autoDirs.system); !os.IsNotExist(err) {
		t.Fatal("wrote the timer anyway")
	}
}

// run as root (a root timer, or sudo) refuses to replace or keep running an executable that
// is not root's, and says so to the bastion once.
func TestAutoUpgradeRunRefusesUserExecutableAsRoot(t *testing.T) {
	withVersion(t, "0.1.9")
	f, e := fleetHost(t)
	f.fleet.order = api.FleetOrder{Mode: api.FleetFollow, Version: "0.2.0", SHA256: strings.Repeat("a", 64)}
	e.Elevate = func() error { t.Fatal("took root"); return nil }
	for i := 0; i < 2; i++ {
		err := e.AutoUpgradeRun(context.Background(), false)
		var rep *ReportedError
		if !errors.As(err, &rep) || !strings.Contains(err.Error(), "not owned by root") || f.fleet.assets != 0 {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	var reports int
	for _, c := range f.fleet.checkins {
		if c.Result != nil && strings.Contains(c.Result.Error, "not owned by root") {
			reports++
		}
	}
	if reports != 1 {
		t.Fatalf("reported %d times: %+v", reports, f.fleet.checkins)
	}
}

// While dropped (euid the user, real uid root) a child could take root back: it runs with
// root taken back first, from an absolute path, and root is given up again after it.
func TestChildrenNotStartedWhileDropped(t *testing.T) {
	var log []string
	old := dropAgain
	t.Cleanup(func() { dropAgain = old })
	dropAgain = func(*Invoker) (func() error, error) {
		log = append(log, "drop")
		return func() error { log = append(log, "elevate2"); return nil }, nil
	}
	e := &Env{Invoker: &Invoker{UID: 1000, GID: 1000}, Elevate: func() error { log = append(log, "elevate"); return nil }}
	e.Command = func(name string, args ...string) (string, error) {
		log = append(log, "child "+name)
		return "active", nil
	}
	if out, err := e.command("systemctl", "is-active", AutoLabel+".timer"); err != nil || out != "active" {
		t.Fatal(out, err)
	}
	if strings.Join(log, ",") != "elevate,child systemctl,drop" {
		t.Fatalf("order %q", log)
	}
	// The new way back to root is the one from dropping again.
	log = nil
	e.Elevate()
	if strings.Join(log, ",") != "elevate2" {
		t.Fatalf("elevate %q", log)
	}
	// Not dropped: nothing changes hands.
	log = nil
	plain := &Env{Command: e.Command}
	plain.command("systemctl", "is-active")
	if strings.Join(log, ",") != "child systemctl" {
		t.Fatalf("plain %q", log)
	}
	// Only known programs, by absolute path, never through PATH.
	for name, paths := range systemBinaries {
		for _, p := range paths {
			if !filepath.IsAbs(p) {
				t.Errorf("%s: %s", name, p)
			}
		}
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := (&Env{}).command("sh", "-c", "true"); err == nil || !strings.Contains(err.Error(), "not installed where aqmas looks") {
		t.Fatalf("sh: %v", err)
	}
}

func TestCertificateProblems(t *testing.T) {
	trust := &UnreachableError{Err: &TrustError{errors.New("server certificate chain does not contain the pinned CA")}}
	alert := &UnreachableError{Err: &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}}
	refused := &UnreachableError{Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	unknown := &UnreachableError{Err: x509.UnknownAuthorityError{}}
	for name, c := range map[string]struct {
		err         error
		cert, quiet bool
	}{
		"pin":       {trust, true, false},
		"alert":     {alert, true, false},
		"x509":      {unknown, true, false},
		"refused":   {refused, false, true},
		"paused":    {&APIError{HTTPStatus: 503}, false, true},
		"forbidden": {&APIError{HTTPStatus: 403}, false, false},
	} {
		if certificateProblem(c.err) != c.cert || unavailable(c.err) != c.quiet {
			t.Errorf("%s: certificate %v unavailable %v", name, certificateProblem(c.err), unavailable(c.err))
		}
	}
}

// The bastion refusing this host's client certificate in the handshake is a failure of
// trust, logged, not a quiet outage.
func TestAutoUpgradeClientCertRefused(t *testing.T) {
	withVersion(t, "0.13.0")
	_, e := fleetHost(t)
	cfg, err := LoadConfig(e.Paths)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stranger := newTestCA(t, "another client CA").issue(t, "agenthost", &key.PublicKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(cfg.ClientKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	os.WriteFile(cfg.ClientCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stranger.Raw}), 0o600)
	err = e.AutoUpgradeRun(context.Background(), false)
	var rep *ReportedError
	if !errors.As(err, &rep) || !strings.Contains(err.Error(), "TLS handshake failed on a certificate") {
		t.Fatalf("refused client certificate: %v", err)
	}
}

// Files aqmas reads must be regular files: a FIFO would hang the reader (and launchd has no
// timeout of its own).
func TestRegularFilesOnly(t *testing.T) {
	withVersion(t, "0.13.0")
	_, e := fleetHost(t)
	state := e.autoStatePath()
	if err := unix.Mkfifo(state, 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	if err := e.AutoUpgradeRun(context.Background(), false); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("state FIFO: %v", err)
	}
	os.Remove(state)
	cfg, _ := LoadConfig(e.Paths)
	os.Remove(cfg.ClientKey)
	unix.Mkfifo(cfg.ClientKey, 0o600)
	if _, err := e.clientPair(cfg); err == nil || !strings.Contains(err.Error(), "unexpected file type") {
		t.Fatalf("key FIFO: %v", err)
	}
	os.Remove(e.Paths.ConfigFile())
	unix.Mkfifo(e.Paths.ConfigFile(), 0o600)
	if _, err := LoadConfig(e.Paths); err == nil || !strings.Contains(err.Error(), "unexpected file type") {
		t.Fatalf("config FIFO: %v", err)
	}
}

// A root timer's pin is shown and confirmed before it is written.
func TestConfirmPin(t *testing.T) {
	pin := "sha256:" + strings.Repeat("ab", 32)
	args := []string{"autoupgrade", "run", "--ca-pin", pin}
	cfg := &Config{Server: "https://bastion.example.net:8443"}
	for name, c := range map[string]struct {
		tty    bool
		answer string
		yes    bool
		ok     bool
	}{
		"--yes":            {false, "", true, true},
		"no terminal":      {false, "y\n", false, false},
		"declined":         {true, "n\n", false, false},
		"enter is no":      {true, "\n", false, false},
		"confirmed":        {true, "yes\n", false, true},
		"confirmed with y": {true, "y\n", false, true},
	} {
		te := newTestEnv(t)
		te.StdinIsTTY = c.tty
		te.Environ = func() []string { return nil }
		te.Stdin = strings.NewReader(c.answer)
		err := te.confirmPin(cfg, args, c.yes)
		if (err == nil) != c.ok || !strings.Contains(te.stderr.String(), "https://bastion.example.net:8443") || !strings.Contains(te.stderr.String(), pin) {
			t.Errorf("%s: %v\n%s", name, err, te.stderr)
		}
	}
}

func TestRootGroupRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "aqmas")
	os.Mkdir(dir, 0o700)
	if _, err := TimerInvoker(os.Getuid()+1, 0, dir, 0); err == nil {
		t.Fatal("gid 0 accepted for a timer")
	}
	env := map[string]string{"SUDO_UID": "1000", "SUDO_GID": "0"}
	if _, _, err := SudoInvoker(func(k string) string { return env[k] }, 0); err == nil || !strings.Contains(err.Error(), "group 0") {
		t.Fatalf("SUDO_GID 0: %v", err)
	}
}

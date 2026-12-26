package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

type helperFixture struct {
	t     *testing.T
	ca    ssh.Signer
	dir   string
	caArg string
	now   time.Time
	path  string // PATH for the command
}

func newHelperFixture(t *testing.T) *helperFixture {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(priv)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pub")
	// Another key first and the CA second: every ed25519 key is tried.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os2, _ := ssh.NewSignerFromKey(other)
	os.WriteFile(caFile, append(ssh.MarshalAuthorizedKey(os2.PublicKey()), ssh.MarshalAuthorizedKey(ca.PublicKey())...), 0o644)
	return &helperFixture{t: t, ca: ca, dir: dir, caArg: caFile, now: time.Now(), path: os.Getenv("PATH")}
}

func (f *helperFixture) ticket(mod func(*execspec.Ticket)) string {
	tk := execspec.Ticket{V: 1, Grant: "G1", Target: "web-1", User: "alice", Argv: []string{"printf", "[%s]", "a b", "$HOME;*"}, Env: []string{},
		NotAfter: f.now.Unix() + 60, Nonce: execspec.NewNonce()}
	if mod != nil {
		mod(&tk)
	}
	if tk.Tier == "" {
		tk.Tier = execspec.Tier(execspec.Flags(tk.User, false, tk.Argv, tk.Env, tk.StdinBytes > 0))
	}
	tok, err := execspec.SignTicket(tk, f.ca)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *helperFixture) env(stdin string) (ExecHelperEnv, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return ExecHelperEnv{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Now: func() time.Time { return f.now }, Home: f.dir, User: "alice",
		Environ: []string{"PATH=" + f.path, "HOME=" + f.dir, "SSH_ORIGINAL_COMMAND=rm -rf /", "LANG=xx_XX.UTF-8", "LC_ALL=C", "BASH_ENV=/tmp/evil", "SSH_CONNECTION=1 2 3 4"}}, &out, &errb
}

func (f *helperFixture) runWith(args []string, stdin string) (int, string, string) {
	h, out, errb := f.env(stdin)
	code := ExecHelper(args, h)
	return code, out.String(), errb.String()
}

func (f *helperFixture) run(tok string, stdin string) (int, string, string) {
	return f.runWith([]string{"--target", "web-1", "--ca", f.caArg, "--state", "state", "--user-owned", tok}, stdin)
}

func TestExecHelperRunsArgvOnce(t *testing.T) {
	f := newHelperFixture(t)
	tok := f.ticket(nil)
	code, out, errs := f.run(tok, "")
	if code != 0 || out != "[a b][$HOME;*]" {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
	if code, _, errs := f.run(tok, ""); code != execHelperRefused || !strings.Contains(errs, "already used") {
		t.Fatalf("replay: %d %q", code, errs)
	}
	if fi, err := os.Stat(filepath.Join(f.dir, "state")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatal("state directory", err)
	}
}

// Two logins with one certificate at the same moment: exactly one runs.
func TestExecHelperConcurrentReplay(t *testing.T) {
	f := newHelperFixture(t)
	tok := f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"true"} })
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i], _, _ = f.run(tok, "") }()
	}
	wg.Wait()
	ran := 0
	for _, c := range codes {
		if c == 0 {
			ran++
		} else if c != execHelperRefused {
			t.Fatalf("code %d", c)
		}
	}
	if ran != 1 {
		t.Fatalf("%d runs of one ticket", ran)
	}
}

func TestExecHelperRefusals(t *testing.T) {
	f := newHelperFixture(t)
	cases := map[string]string{
		"wrong user":  f.ticket(func(t *execspec.Ticket) { t.User = "bob" }),
		"expired":     f.ticket(func(t *execspec.Ticket) { t.NotAfter = f.now.Unix() - 120 }),
		"garbage":     "abc.def",
		"stdin":       f.ticket(func(t *execspec.Ticket) { t.StdinBytes, t.StdinSHA256 = 3, execspec.StdinSHA256([]byte("abc")) }),
		"extra stdin": f.ticket(func(t *execspec.Ticket) { t.StdinBytes, t.StdinSHA256 = 2, execspec.StdinSHA256([]byte("ab")) }),
		"wrong tgt":   f.ticket(func(t *execspec.Ticket) { t.Target = "web-2" }),
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv)
	forged, _ := execspec.SignTicket(execspec.Ticket{V: 1, Grant: "G", Target: "web-1", User: "alice", Tier: "ordinary", Argv: []string{"id"}, Env: []string{}, NotAfter: f.now.Unix() + 60, Nonce: "n"}, other)
	cases["other key"] = forged
	for name, tok := range cases {
		stdin := "abd"
		if name == "extra stdin" {
			stdin = "abc" // two approved bytes and one more
		}
		code, out, errs := f.run(tok, stdin)
		if code != execHelperRefused || out != "" || !strings.HasPrefix(errs, "aqmas exec-helper: ") {
			t.Errorf("%s: %d %q %q", name, code, out, errs)
		}
	}
	if code, _, _ := f.runWith([]string{"--ca", f.caArg, "--user-owned", f.ticket(nil)}, ""); code != execHelperRefused {
		t.Error("no --target accepted")
	}
}

// Without --user-owned the helper runs only from a root-owned, protected location.
func TestExecHelperOwnership(t *testing.T) {
	f := newHelperFixture(t)
	h, _, errb := f.env("")
	h.Executable = func() (string, error) { return filepath.Join(f.dir, "ca.pub"), nil }
	if code := ExecHelper([]string{"--target", "web-1", "--ca", f.caArg, "--state", "state", f.ticket(nil)}, h); code != execHelperRefused || !strings.Contains(errb.String(), "root-owned") {
		t.Fatalf("user-owned helper: %d %q", code, errb.String())
	}
	h, out, _ := f.env("")
	h.Executable = func() (string, error) { return "/x/aqmas", nil }
	h.Owner = func(string) (uint32, fs.FileMode, error) { return 0, 0o755, nil }
	exe := filepath.Join(f.dir, "exe")
	os.WriteFile(exe, nil, 0o755)
	h.Executable = func() (string, error) { return exe, nil }
	if code := ExecHelper([]string{"--target", "web-1", "--ca", f.caArg, "--state", "state", f.ticket(nil)}, h); code != 0 || out.String() == "" {
		t.Fatalf("root-owned helper: %d", code)
	}
	h, _, errb = f.env("")
	h.Executable = func() (string, error) { return exe, nil }
	h.Owner = func(p string) (uint32, fs.FileMode, error) {
		if p == f.dir {
			return 0, 0o777, nil // a world-writable directory above it
		}
		return 0, 0o755, nil
	}
	if code := ExecHelper([]string{"--target", "web-1", "--ca", f.caArg, "--state", "state", f.ticket(nil)}, h); code != execHelperRefused {
		t.Fatalf("writable parent: %d %q", code, errb.String())
	}
}

func TestExecHelperStdinEnvCwd(t *testing.T) {
	f := newHelperFixture(t)
	data := "line 1\nline 2\n"
	tok := f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.StdinBytes, t.StdinSHA256 = []string{"cat"}, len(data), execspec.StdinSHA256([]byte(data))
	})
	if code, out, errs := f.run(tok, data); code != 0 || out != data {
		t.Fatalf("stdin: %d %q %q", code, out, errs)
	}
	// Without stdin in the ticket the command reads nothing, whatever the client sends.
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"cat"} })
	if code, out, _ := f.run(tok, "sneaked in"); code != 0 || out != "" {
		t.Fatalf("stdin leaked: %d %q", code, out)
	}
	// Only the allowlisted variables of the helper's environment, plus the ticket's.
	envPath, err := exec.LookPath("env")
	if err != nil {
		t.Skip("no env program")
	}
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv, t.Env, t.Cwd = []string{envPath}, []string{"APP_X=1 2"}, "/" })
	code, out, errs := f.run(tok, "")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		n, _, _ := strings.Cut(l, "=")
		if n != "PATH" && n != "HOME" && n != "SSH_CONNECTION" && n != "APP_X" {
			t.Errorf("variable %s reached the command", n)
		}
	}
	if code != 0 || !strings.Contains(out, "APP_X=1 2\n") || !strings.Contains(out, "SSH_CONNECTION=1 2 3 4") {
		t.Fatalf("env: %d %q %q", code, out, errs)
	}
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv, t.Cwd = []string{"pwd"}, "/nonexistent-aqmas-dir" })
	if code, out, _ := f.run(tok, ""); code != execHelperRefused || out != "" {
		t.Fatalf("missing cwd: %d %q", code, out)
	}
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"aqmas-no-such-program"} })
	if code, _, _ := f.run(tok, ""); code != execHelperNotFound {
		t.Fatalf("not found: %d", code)
	}
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"false"} })
	if code, _, _ := f.run(tok, ""); code != 1 {
		t.Fatalf("exit status: %d", code)
	}
}

// What runs is classified after the PATH lookup and symlinks; "." and relative PATH entries
// are not searched; a file that cannot be executed is 126, a missing one 127.
func TestExecHelperResolution(t *testing.T) {
	f := newHelperFixture(t)
	bin := filepath.Join(f.dir, "bin")
	os.Mkdir(bin, 0o755)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	os.Symlink(sh, filepath.Join(bin, "status"))
	f.path = bin + ":" + f.path
	tok := f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"status", "-c", "echo pwned"} })
	if code, out, errs := f.run(tok, ""); code != execHelperRefused || out != "" || !strings.Contains(errs, "high tier") {
		t.Fatalf("link to a shell ran as ordinary: %d %q %q", code, out, errs)
	}
	// The same link with a ticket approved as high tier runs.
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Tier = []string{"status", "-c", "echo approved"}, execspec.TierHigh
	})
	if code, out, _ := f.run(tok, ""); code != 0 || out != "approved\n" {
		t.Fatalf("high-tier ticket: %d %q", code, out)
	}
	// The static analysis runs on the target too: an ordinary ticket for a command with a
	// high finding (a broker that left it out) is refused; a high-tier one runs.
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Tier = []string{"printf", "%s", "/home/alice/.ssh/id_ed25519"}, execspec.TierOrdinary
	})
	if code, out, errs := f.run(tok, ""); code != execHelperRefused || out != "" || !strings.Contains(errs, "credential.ssh-key") {
		t.Fatalf("ordinary ticket with a high finding: %d %q %q", code, out, errs)
	}
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Tier = []string{"printf", "%s", "/home/alice/.ssh/id_ed25519"}, execspec.TierHigh
	})
	if code, out, _ := f.run(tok, ""); code != 0 || out != "/home/alice/.ssh/id_ed25519" {
		t.Fatalf("high-tier ticket with the same finding: %d %q", code, out)
	}
	// The helper classifies the command as asked by its own lists (when it parses the ticket):
	// an ordinary ticket, from a broker with older lists, for a shell behind a program that is
	// in no list does not run.
	os.WriteFile(filepath.Join(bin, "frobnicate"), []byte("#!/bin/sh\nexec \"$@\"\n"), 0o755)
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Tier = []string{"frobnicate", "sh", "-c", "echo pwned"}, execspec.TierOrdinary
	})
	if code, out, errs := f.run(tok, ""); code != execHelperRefused || out != "" || !strings.Contains(errs, "its tier does not match its command") {
		t.Fatalf("a shell behind an unlisted wrapper ran as ordinary: %d %q %q", code, out, errs)
	}
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"frobnicate", "printf", "%s", "plain"} })
	if code, out, errs := f.run(tok, ""); code != 0 || out != "plain" {
		t.Fatalf("an unlisted program with plain words: %d %q %q", code, out, errs)
	}
	// A program the lists know may resolve to a file of another name (a multi-call binary, an
	// alternative): its arguments stay plain.
	os.WriteFile(filepath.Join(bin, "multicall"), []byte("#!/bin/sh\nprintf '%s' \"$1\"\n"), 0o755)
	os.Symlink(filepath.Join(bin, "multicall"), filepath.Join(bin, "basename"))
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"basename", "bash"} })
	if code, out, errs := f.run(tok, ""); code != 0 || out != "bash" {
		t.Fatalf("a listed plain program that resolves to another name: %d %q %q", code, out, errs)
	}
	// The analysis reads a relative path against the working directory the command runs in:
	// the home by default, or the ticket's cwd.
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Tier = []string{"printf", "%s", ".ssh/id_ed25519"}, execspec.TierOrdinary
	})
	if code, out, errs := f.run(tok, ""); code != execHelperRefused || out != "" || !strings.Contains(errs, "credential.ssh-key") {
		t.Fatalf("ordinary ticket, key by a path relative to the home: %d %q %q", code, out, errs)
	}
	keys := filepath.Join(f.dir, ".ssh")
	os.Mkdir(keys, 0o700)
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Cwd, t.Tier = []string{"printf", "%s", "id_ed25519"}, keys, execspec.TierOrdinary
	})
	if code, out, errs := f.run(tok, ""); code != execHelperRefused || out != "" || !strings.Contains(errs, "credential.ssh-key") {
		t.Fatalf("ordinary ticket, key by a path relative to cwd: %d %q %q", code, out, errs)
	}
	tok = f.ticket(func(t *execspec.Ticket) {
		t.Argv, t.Tier = []string{"printf", "%s", "notes/id.txt"}, execspec.TierOrdinary
	})
	if code, out, _ := f.run(tok, ""); code != 0 || out != "notes/id.txt" {
		t.Fatalf("ordinary ticket, a plain relative path: %d %q", code, out)
	}
	// A program in the working directory is not found through "." or an empty PATH entry.
	os.WriteFile(filepath.Join(f.dir, "here"), []byte("#!/bin/sh\necho here\n"), 0o755)
	f.path = ".::" + f.path
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv = []string{"here"} })
	if code, out, _ := f.run(tok, ""); code != execHelperNotFound || out != "" {
		t.Fatalf("PATH . searched: %d %q", code, out)
	}
	// ./here, relative to the working directory, is explicit and runs.
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv, t.Cwd = []string{"./here"}, f.dir })
	if code, out, _ := f.run(tok, ""); code != 0 || out != "here\n" {
		t.Fatalf("./here: %d %q", code, out)
	}
	os.WriteFile(filepath.Join(f.dir, "noexec"), []byte("x"), 0o644)
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv, t.Cwd = []string{"./noexec"}, f.dir })
	if code, _, _ := f.run(tok, ""); code != execHelperRefused {
		t.Fatalf("not executable: %d", code)
	}
}

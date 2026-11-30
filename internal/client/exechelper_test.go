package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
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
}

func newHelperFixture(t *testing.T) *helperFixture {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(priv)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pub")
	// A non-ed25519-looking first line and the CA second: every ed25519 key is tried.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os2, _ := ssh.NewSignerFromKey(other)
	os.WriteFile(caFile, append(ssh.MarshalAuthorizedKey(os2.PublicKey()), ssh.MarshalAuthorizedKey(ca.PublicKey())...), 0o644)
	return &helperFixture{t: t, ca: ca, dir: dir, caArg: caFile, now: time.Now()}
}

func (f *helperFixture) ticket(mod func(*execspec.Ticket)) string {
	tk := execspec.Ticket{V: 1, Grant: "G1", Target: "web-1", User: "alice", Argv: []string{"printf", "[%s]", "a b", "$HOME;*"}, Env: []string{},
		NotAfter: f.now.Unix() + 60, Nonce: execspec.NewNonce()}
	if mod != nil {
		mod(&tk)
	}
	tok, err := execspec.SignTicket(tk, f.ca)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *helperFixture) run(tok string, stdin string) (int, string, string) {
	var out, errb bytes.Buffer
	h := ExecHelperEnv{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Now: func() time.Time { return f.now }, Home: f.dir, User: "alice",
		Environ: []string{"PATH=" + os.Getenv("PATH"), "SSH_ORIGINAL_COMMAND=rm -rf /", "KEEP=1"}}
	code := ExecHelper([]string{"--ca", f.caArg, "--state", "state", tok}, h)
	return code, out.String(), errb.String()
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

func TestExecHelperRefusals(t *testing.T) {
	f := newHelperFixture(t)
	cases := map[string]string{
		"wrong user": f.ticket(func(t *execspec.Ticket) { t.User = "bob" }),
		"expired":    f.ticket(func(t *execspec.Ticket) { t.NotAfter = f.now.Unix() - 120 }),
		"garbage":    "abc.def",
		"stdin":      f.ticket(func(t *execspec.Ticket) { t.StdinBytes, t.StdinSHA256 = 3, execspec.StdinSHA256([]byte("abc")) }),
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv)
	forged, _ := execspec.SignTicket(execspec.Ticket{V: 1, Grant: "G", Target: "x", User: "alice", Argv: []string{"id"}, Env: []string{}, NotAfter: f.now.Unix() + 60, Nonce: "n"}, other)
	cases["other key"] = forged
	for name, tok := range cases {
		code, out, errs := f.run(tok, "abd")
		if code != execHelperRefused || out != "" || !strings.HasPrefix(errs, "aqmas exec-helper: ") {
			t.Errorf("%s: %d %q %q", name, code, out, errs)
		}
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
	tok = f.ticket(func(t *execspec.Ticket) { t.Argv, t.Env, t.Cwd = []string{"env"}, []string{"APP_X=1 2"}, "/" })
	code, out, _ := f.run(tok, "")
	if code != 0 || !strings.Contains(out, "APP_X=1 2\n") || !strings.Contains(out, "KEEP=1\n") || strings.Contains(out, "SSH_ORIGINAL_COMMAND") {
		t.Fatalf("env: %d %q", code, out)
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

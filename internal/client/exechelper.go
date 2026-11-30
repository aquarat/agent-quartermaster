package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// The exec helper is the forced command of an exec certificate on the target
// (docs/EXEC.md §2): `aqmas exec-helper [--ca FILE] [--state DIR] TICKET`. It needs no
// enrolment and no configuration of its own.
const (
	DefaultExecCAFile   = "/etc/ssh/aqmas_user_ca.pub"
	DefaultExecStateDir = ".local/state/aqmas/exec"
	execHelperRefused   = 126
	execHelperNotFound  = 127
	execReplayKeep      = 24 * time.Hour
	execClockSkew       = time.Minute
)

// ExecHelperEnv is what the helper reads from its surroundings (tests replace it).
type ExecHelperEnv struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Now            func() time.Time
	Home           string
	User           string
	Environ        []string
}

// DefaultExecHelperEnv is the real process's surroundings.
func DefaultExecHelperEnv() (ExecHelperEnv, error) {
	u, err := user.Current()
	if err != nil {
		return ExecHelperEnv{}, err
	}
	home := u.HomeDir
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		home = h
	}
	return ExecHelperEnv{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now, Home: home, User: u.Username, Environ: os.Environ()}, nil
}

// ExecHelper verifies the ticket and runs its argv. It returns the exit status: the command's,
// 126 when the ticket is refused, 127 when the program is not found.
func ExecHelper(args []string, h ExecHelperEnv) int {
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(h.Stderr, "aqmas exec-helper: "+format+"\n", a...)
		return execHelperRefused
	}
	caFile, stateDir, token := DefaultExecCAFile, DefaultExecStateDir, ""
	for len(args) > 0 {
		switch {
		case len(args) >= 2 && args[0] == "--ca":
			caFile, args = args[1], args[2:]
		case len(args) >= 2 && args[0] == "--state":
			stateDir, args = args[1], args[2:]
		case len(args) == 1 && !strings.HasPrefix(args[0], "-"):
			token, args = args[0], nil
		default:
			return refuse("usage: aqmas exec-helper [--ca FILE] [--state DIR] TICKET (run by sshd as an exec certificate's forced command)")
		}
	}
	if token == "" {
		return refuse("no ticket")
	}
	keys, err := readCAKeys(resolveHome(caFile, h.Home))
	if err != nil {
		return refuse("cannot read the trusted SSH CA: %v", err)
	}
	var t execspec.Ticket
	err = errors.New("no ssh-ed25519 key in the CA file")
	for _, k := range keys {
		if t, err = execspec.ParseTicket(token, k); err == nil {
			break
		}
	}
	if err != nil {
		return refuse("%v", err)
	}
	if t.User != h.User {
		return refuse("the ticket is for %s, this is %s", t.User, h.User)
	}
	if h.Now().After(time.Unix(t.NotAfter, 0).Add(execClockSkew)) {
		return refuse("the ticket expired at %s", time.Unix(t.NotAfter, 0).UTC().Format(time.RFC3339))
	}
	var stdin []byte
	if t.StdinBytes > 0 {
		stdin, err = io.ReadAll(io.LimitReader(h.Stdin, int64(t.StdinBytes)+1))
		if err != nil {
			return refuse("reading stdin: %v", err)
		}
		if len(stdin) != t.StdinBytes || execspec.StdinSHA256(stdin) != t.StdinSHA256 {
			return refuse("stdin is not the approved %d bytes", t.StdinBytes)
		}
	}
	if err := recordTicket(resolveHome(stateDir, h.Home), t, h.Now()); err != nil {
		return refuse("%v", err)
	}
	return runTicket(t, stdin, h)
}

func resolveHome(p, home string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(home, p)
}

func readCAKeys(path string) ([]ssh.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ssh.PublicKey
	for len(bytes.TrimSpace(b)) > 0 {
		k, _, _, rest, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			break
		}
		if k.Type() == ssh.KeyAlgoED25519 {
			out = append(out, k)
		}
		b = rest
	}
	return out, nil
}

// recordTicket makes the ticket single-use for this account: one file per nonce, created
// exclusively; records older than a day (long past any certificate) are removed.
func recordTicket(dir string, t execspec.Ticket, now time.Time) error {
	if err := ensurePrivateDir(dir); err != nil {
		return fmt.Errorf("replay cache: %v", err)
	}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > execReplayKeep {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	sum := sha256.Sum256([]byte(t.Nonce))
	f, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(sum[:])), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("this ticket (grant %s) was already used: an exec certificate runs its command once", t.Grant)
	}
	if err != nil {
		return fmt.Errorf("replay cache: %v", err)
	}
	_, err = fmt.Fprintf(f, "%s %s\n", t.Grant, now.UTC().Format(time.RFC3339))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// runTicket runs the argv as a child, without a shell, and returns its status.
func runTicket(t execspec.Ticket, stdin []byte, h ExecHelperEnv) int {
	env := make([]string, 0, len(h.Environ)+len(t.Env))
	drop := map[string]bool{"SSH_ORIGINAL_COMMAND": true}
	for _, e := range t.Env {
		n, _, _ := strings.Cut(e, "=")
		drop[n] = true
	}
	for _, e := range h.Environ {
		if n, _, _ := strings.Cut(e, "="); !drop[n] {
			env = append(env, e)
		}
	}
	env = append(env, t.Env...)
	name := t.Argv[0]
	if !strings.Contains(name, "/") {
		p, err := lookPathIn(name, env)
		if err != nil {
			fmt.Fprintf(h.Stderr, "aqmas exec-helper: %s: not found in PATH\n", name)
			return execHelperNotFound
		}
		name = p
	}
	cmd := &exec.Cmd{Path: name, Args: t.Argv, Env: env, Dir: t.Cwd, Stdout: h.Stdout, Stderr: h.Stderr}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer signal.Stop(sig)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(h.Stderr, "aqmas exec-helper: %v\n", err)
		if t.Cwd != "" {
			if _, serr := os.Stat(t.Cwd); serr != nil {
				return execHelperRefused
			}
		}
		return execHelperNotFound
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sig:
				_ = cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	if err != nil {
		fmt.Fprintf(h.Stderr, "aqmas exec-helper: %v\n", err)
		return 1
	}
	return 0
}

// lookPathIn is exec.LookPath against the PATH of env (the child's environment).
func lookPathIn(name string, env []string) (string, error) {
	path := ""
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			path = v
		}
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			dir = "."
		}
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

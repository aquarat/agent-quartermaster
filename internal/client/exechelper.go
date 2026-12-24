package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/cmdcheck"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// The exec helper is the forced command of an exec certificate on the target
// (docs/EXEC.md §2): `aqmas exec-helper --target NAME [--ca FILE] [--state DIR]
// [--user-owned] TICKET`. It needs no enrolment and no configuration of its own.
const (
	DefaultExecCAFile   = "/etc/ssh/aqmas_user_ca.pub"
	DefaultExecStateDir = ".local/state/aqmas/exec"
	execHelperRefused   = 126
	execHelperNotFound  = 127
	execReplayKeep      = 24 * time.Hour
	execClockSkew       = time.Minute
)

// execEnvKeep are the only variables of the helper's own environment (what sshd and the
// login shell set) that reach the command; everything else (AcceptEnv's LANG and LC_*,
// whatever startup files export) is dropped. The ticket's env is added on top.
var execEnvKeep = []string{"HOME", "USER", "LOGNAME", "PATH", "SHELL", "SSH_CONNECTION", "SSH_CLIENT"}

// ExecHelperEnv is what the helper reads from its surroundings (tests replace it).
type ExecHelperEnv struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Now            func() time.Time
	Home           string
	User           string
	Environ        []string
	// Executable is the helper's own path (os.Executable); Owner reports a path's owner uid
	// and mode (nil: the real file system).
	Executable func() (string, error)
	Owner      func(path string) (uid uint32, mode fs.FileMode, err error)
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
	return ExecHelperEnv{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now, Home: home, User: u.Username, Environ: os.Environ(), Executable: os.Executable}, nil
}

func fileOwner(path string) (uint32, fs.FileMode, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("no owner information")
	}
	return st.Uid, fi.Mode(), nil
}

// checkHelperOwned refuses a helper the login account (or anyone but root) could have
// replaced: the executable and every directory above it must be root-owned and not group- or
// other-writable.
func checkHelperOwned(h ExecHelperEnv) error {
	owner := h.Owner
	if owner == nil {
		owner = fileOwner
	}
	exe, err := h.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	for p := exe; ; p = filepath.Dir(p) {
		uid, mode, err := owner(p)
		if err != nil {
			return err
		}
		if uid != 0 || mode.Perm()&0o022 != 0 {
			return fmt.Errorf("%s is not root-owned and protected (uid %d, mode %04o), so this account could have replaced the helper; install aqmas root-owned (e.g. /usr/local/bin/aqmas), or the owner sets exec_helper_user_owned for this target", p, uid, mode.Perm())
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// ExecHelper verifies the ticket and runs its argv. It returns the exit status: the command's
// (128+signal when killed), 126 when the ticket is refused or the program cannot be run, 127
// when the program is not found.
func ExecHelper(args []string, h ExecHelperEnv) int {
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(h.Stderr, "aqmas exec-helper: "+format+"\n", a...)
		return execHelperRefused
	}
	caFile, stateDir, target, token, userOwned := DefaultExecCAFile, DefaultExecStateDir, "", "", false
	for len(args) > 0 {
		switch {
		case len(args) >= 2 && args[0] == "--target":
			target, args = args[1], args[2:]
		case len(args) >= 2 && args[0] == "--ca":
			caFile, args = args[1], args[2:]
		case len(args) >= 2 && args[0] == "--state":
			stateDir, args = args[1], args[2:]
		case len(args) >= 1 && args[0] == "--user-owned":
			userOwned, args = true, args[1:]
		case len(args) == 1 && !strings.HasPrefix(args[0], "-"):
			token, args = args[0], nil
		default:
			return refuse("usage: aqmas exec-helper --target NAME [--ca FILE] [--state DIR] [--user-owned] TICKET (run by sshd as an exec certificate's forced command)")
		}
	}
	if token == "" || target == "" {
		return refuse("no target or ticket")
	}
	if !userOwned {
		if h.Executable == nil {
			h.Executable = os.Executable
		}
		if err := checkHelperOwned(h); err != nil {
			return refuse("%v", err)
		}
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
	if t.Target != target {
		return refuse("the ticket is for target %s, this is %s", t.Target, target)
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
	env := execChildEnv(h.Environ, t.Env)
	dir := t.Cwd
	if dir == "" {
		dir = h.Home
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return refuse("the directory %s does not exist", dir)
	}
	prog, err := resolveProgram(t.Argv[0], dir, env)
	if err != nil {
		fmt.Fprintf(h.Stderr, "aqmas exec-helper: %s: not found\n", t.Argv[0])
		return execHelperNotFound
	}
	// What actually runs, after the PATH lookup and every symlink, is classified again: a
	// "status" that is a link to busybox, or a PATH entry the agent did not expect, cannot run
	// as an ordinary-tier command.
	real, err := filepath.EvalSymlinks(prog)
	if err != nil {
		real = prog
	}
	words := append([]string{real}, t.Argv[1:]...)
	// (The command as asked was classified when the ticket was parsed, by this helper's own
	// lists; here the resolved file is classified by its name, with the approved arguments.)
	if t.Tier == execspec.TierOrdinary && execspec.High(execspec.ResolvedFlags(t.User, false, words, t.Env, t.StdinBytes > 0)) {
		return refuse("%s resolves to %s, which needs an individual approval (high tier); this ticket was approved as ordinary", t.Argv[0], real)
	}
	// The static analysis too (docs/EXEC.md §5.1), on the command as asked and as it resolves:
	// an ordinary ticket runs nothing with a high or refused finding, also when the broker that
	// signed it left one out.
	if t.Tier == execspec.TierOrdinary {
		for _, argv := range [][]string{t.Argv, words} {
			r := cmdcheck.AnalyzeIn(t.Cwd, argv, t.Env, stdin)
			if r.Max().Rank() >= cmdcheck.High.Rank() {
				f := r.Findings[slices.IndexFunc(r.Findings, func(f cmdcheck.Finding) bool { return f.Severity.Rank() >= cmdcheck.High.Rank() })]
				return refuse("the command analysis finds what needs an individual approval (high tier): %s (%s); this ticket was approved as ordinary", f.Message, f.Code)
			}
		}
	}
	if err := recordTicket(resolveHome(stateDir, h.Home), t, h.Now()); err != nil {
		return refuse("%v", err)
	}
	return runTicket(t, prog, dir, env, stdin, h)
}

// execChildEnv keeps the allowlisted variables of the helper's environment and adds the
// ticket's (replacing a kept one of the same name).
func execChildEnv(environ, ticket []string) []string {
	set := map[string]bool{}
	for _, e := range ticket {
		n, _, _ := strings.Cut(e, "=")
		set[n] = true
	}
	var out []string
	for _, e := range environ {
		n, _, _ := strings.Cut(e, "=")
		if !set[n] && slices.Contains(execEnvKeep, n) {
			out = append(out, e)
			set[n] = true
		}
	}
	return append(out, ticket...)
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

// resolveProgram finds argv[0]: a name with a slash relative to the working directory, a bare
// name in the absolute directories of PATH only (an empty, "." or relative PATH entry would
// look in the working directory: ignored, as Go's exec.ErrDot does).
func resolveProgram(name, dir string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			name = filepath.Join(dir, name)
		}
		if _, err := os.Stat(name); err != nil {
			return "", err
		}
		return name, nil
	}
	path := ""
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			path = v
		}
	}
	for _, d := range filepath.SplitList(path) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// runTicket runs the program as a child, without a shell, and returns its status.
func runTicket(t execspec.Ticket, prog, dir string, env []string, stdin []byte, h ExecHelperEnv) int {
	cmd := &exec.Cmd{Path: prog, Args: t.Argv, Env: env, Dir: dir, Stdout: h.Stdout, Stderr: h.Stderr}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer signal.Stop(sig)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(h.Stderr, "aqmas exec-helper: %v\n", err)
		if errors.Is(err, fs.ErrNotExist) {
			return execHelperNotFound
		}
		return execHelperRefused // permission denied, exec format error, ...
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

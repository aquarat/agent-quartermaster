package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/cmdcheck"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// `aqmas exec`: one command on an SSH target, bound into the certificate (docs/EXEC.md). The
// certificate's forced command starts the target's own aqmas as the exec helper, which runs
// exactly the approved argv once. Nothing is cached: key and certificate live in a private
// directory for the one ssh and are removed afterwards.

const execTempPrefix = "exec-"

// ExecOptions are the flags of `aqmas exec` and the arguments of the MCP tool aqmas_exec.
type ExecOptions struct {
	Target Target
	Why    string
	Argv   []string
	Cwd    string
	Env    []string
	Stdin  []byte
}

// ExecRun is an approved exec ready to run: the ssh argv and what to clean up afterwards.
type ExecRun struct {
	Argv      []string
	Stdin     []byte
	Ref       string
	DecidedBy string
	dir       string
}

// Close removes the key and certificate.
func (r *ExecRun) Close() {
	if r != nil && r.dir != "" {
		os.RemoveAll(r.dir)
	}
}

func execWhy(why string) (string, error) {
	why = strings.TrimSpace(why)
	if why == "" {
		return "", &UsageError{Msg: "--why \"...\" is required (say what the command is for)"}
	}
	if len(why) > MaxReasonLen || !utf8.ValidString(why) || sanitize(why) != why {
		return "", &UsageError{Msg: fmt.Sprintf("--why must be plain single-line text of at most %d bytes", MaxReasonLen) + whyNote(why)}
	}
	return why, nil
}

func (o ExecOptions) spec() execspec.Spec {
	return execspec.Spec{Argv: o.Argv, Cwd: o.Cwd, Env: execspec.SortEnv(o.Env), Stdin: o.Stdin}
}

// ExecCheck prints what `aqmas exec` would ask for, sending no request.
func (e *Env) ExecCheck(ctx context.Context, o ExecOptions) error {
	s := o.spec()
	if err := s.Validate(); err != nil {
		return &UsageError{Msg: err.Error()}
	}
	high, known, offered := false, false, false
	var templates []api.HostExecTemplate
	if cat, err := e.Catalogue(ctx); err == nil {
		for _, t := range cat.Targets {
			if t.Name == o.Target.Host || slices.Contains(t.Aliases, o.Target.Host) {
				known, high, offered, templates = true, t.HighRisk, t.Exec, t.ExecTemplates
			}
		}
	}
	report := cmdcheck.AnalyzeIn(s.Cwd, s.Argv, s.Env, s.Stdin)
	flags := execspec.WithAnalysis(execspec.SpecFlags(o.Target.User, high, s), cmdcheck.AnyHigh(report.Signed()))
	w := e.Stdout
	fmt.Fprintf(w, "target    %s\n", o.Target)
	fmt.Fprintf(w, "argv      %s\n", execspec.EncodeArgv(s.Argv))
	if s.Cwd != "" {
		fmt.Fprintf(w, "cwd       %s\n", s.Cwd)
	}
	if len(s.Env) > 0 {
		fmt.Fprintf(w, "env       %s\n", execspec.EncodeEnv(s.Env))
	}
	if len(s.Stdin) > 0 {
		fmt.Fprintf(w, "stdin     %d bytes, sha256 %s\n", len(s.Stdin), execspec.StdinSHA256(s.Stdin))
	}
	tier := execspec.Tier(flags)
	fl := execspec.FlagText(flags)
	if fl == "" {
		fl = "none"
	}
	fmt.Fprintf(w, "flags     %s (%s tier)\n", fl, tier)
	printAnalysis(w, report, s)
	if report.Refused() {
		return &CommandRefusedError{Msg: report.RefusalMessage(s.Argv, s.Stdin)}
	}
	switch {
	case !known:
		fmt.Fprintln(w, "templates not listed (the owner has listing off, or the target is not one this host may see)")
	case !offered:
		fmt.Fprintln(w, "exec      this target has no exec helper configured: exec requests for it are refused")
	default:
		match := ""
		for _, t := range templates {
			if len(s.Env) == 0 && len(s.Stdin) == 0 && t.Cwd == s.Cwd && slices.Contains(t.Users, o.Target.User) &&
				execspec.MatchWords(api.ExecTemplate{Argv: t.Argv, Params: t.Params}, s.Argv) {
				match = t.Name + " (" + t.Approval + ")"
				break
			}
		}
		if tier == execspec.TierHigh {
			fmt.Fprintln(w, "template  none applies: a high-tier command always needs the owner's tap")
		} else if match != "" {
			fmt.Fprintf(w, "template  %s\n", match)
		} else {
			fmt.Fprintln(w, "template  none matches: the owner will be asked (unless a \"don't ask again\" rule covers it)")
		}
	}
	return nil
}

// CommandRefusedError: the static analysis refuses the command (the broker's, or the same
// check run here first). Exit 2, like a usage error: write a plainer command.
type CommandRefusedError struct{ Msg string }

func (e *CommandRefusedError) Error() string { return e.Msg }

// printAnalysis prints the static analysis for `aqmas exec --check`: the verdict, then each
// finding with its severity, where it points and its words.
func printAnalysis(w io.Writer, r cmdcheck.Report, s execspec.Spec) {
	fmt.Fprintf(w, "analysis  %s, %d finding%s\n", r.Verdict, len(r.Findings), map[bool]string{true: "", false: "s"}[len(r.Findings) == 1])
	for _, f := range r.Findings {
		fmt.Fprintf(w, "  %-6s  %s: %s (%s)\n", f.Severity, sanitize(f.WhereStdin(s.Argv, s.Stdin)), f.Message, f.Code)
	}
	switch {
	case r.Refused():
		fmt.Fprintln(w, "refused   the broker refuses this command before the owner is asked. "+cmdcheck.Advice)
	case r.High():
		fmt.Fprintln(w, "          a high finding puts the request in the high tier: the owner taps for it every time")
	}
}

// PrepareExec asks for an exec certificate, waits for the decision, checks the certificate
// and its ticket against what was asked, and writes key and certificate to a private
// directory. The caller runs Argv and then calls Close.
func (e *Env) PrepareExec(ctx context.Context, o ExecOptions) (*ExecRun, error) {
	why, err := execWhy(o.Why)
	if err != nil {
		return nil, err
	}
	s := o.spec()
	if err := s.Validate(); err != nil {
		return nil, &UsageError{Msg: err.Error()}
	}
	// The broker refuses a command its static analysis cannot read (docs/EXEC.md §5.1); say
	// so before asking, with what to simplify. The broker's own check still decides.
	if r := cmdcheck.AnalyzeIn(s.Cwd, s.Argv, s.Env, s.Stdin); r.Refused() {
		return nil, &CommandRefusedError{Msg: r.RefusalMessage(s.Argv, s.Stdin)}
	}
	cfg, c, err := e.authedClient()
	if err != nil {
		return nil, err
	}
	resolved, err := c.Resolve(ctx, o.Target)
	if err != nil {
		return nil, err
	}
	if !hostNameRE.MatchString(resolved.Name) || validateEndpoint(resolved.Address, resolved.Port) != nil {
		return nil, fmt.Errorf("invalid SSH target resolution")
	}
	caKey, err := e.sshCA(ctx, c)
	if err != nil {
		return nil, err
	}
	if caKey == nil {
		return nil, errors.New("cannot check an exec certificate without the server's SSH CA; try again")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	req := &api.AccessRequest{Kind: api.KindExec, Reason: why, Requester: e.Requester(), Exec: &api.ExecRequest{
		TargetHost: o.Target.Host, LoginUser: o.Target.User, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		Argv: s.Argv, Cwd: s.Cwd, Env: s.Env, Stdin: s.Stdin}}
	created, err := c.CreateRequest(ctx, req)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Code == api.ErrCommandUnreadable {
			return nil, &CommandRefusedError{Msg: "the broker refused the command: " + ae.Message}
		}
		return nil, err
	}
	if !safeID(created.ID) {
		return nil, fmt.Errorf("server returned an invalid request id %q", sanitize(created.ID))
	}
	e.logf("request %s (Ref %s): exec on %s by %s on %s: %s", created.ID, RefCode(created.ID), o.Target, req.Requester.Tool, cfg.HostName, sanitize(execShortCLI(s.Argv)))
	if created.Status == api.StatusPending {
		e.logf("approve at: %s  (waiting; Ctrl-C cancels)", sanitize(created.ApproveURL))
	}
	st, err := e.waitRequest(ctx, c, created)
	if err != nil {
		if errors.Is(err, ErrCancelled) || errors.Is(err, context.Canceled) {
			e.cancelRequest(c, created)
		}
		return nil, err
	}
	g := st.Grant
	if g == nil || g.SSH == nil || g.Exec == nil || g.Kind != api.KindExec {
		return nil, errors.New("approved, but the server sent no exec grant")
	}
	if g.SSH.Certificate == "" {
		note := st.DecisionNote
		if note == "" {
			note = "the server sent no certificate"
		}
		return nil, fmt.Errorf("approved, but %s; run the command again", sanitize(note))
	}
	if g.SSH.TargetAddress != resolved.Address || g.SSH.TargetPort != resolved.Port || g.SSH.TargetHost != resolved.Name || g.SSH.LoginUser != o.Target.User {
		return nil, errors.New("the exec grant does not match the resolved SSH destination")
	}
	if err := VerifyExecCert(g, sshPub, caKey, Target{User: o.Target.User, Host: resolved.Name}, s, e.now()); err != nil {
		return nil, err
	}
	dir, err := e.execTempDir()
	if err != nil {
		return nil, err
	}
	run := &ExecRun{Ref: RefCode(created.ID), DecidedBy: st.DecidedBy, Stdin: s.Stdin, dir: dir}
	block, err := ssh.MarshalPrivateKey(priv, "aqmas exec "+created.ID)
	if err != nil {
		run.Close()
		return nil, err
	}
	p := &Prepared{KeyPath: filepath.Join(dir, keyFile), CertPath: filepath.Join(dir, certFile),
		Grant: StoredGrant{GrantID: g.ID, LoginUser: g.SSH.LoginUser, TargetHost: g.SSH.TargetHost, TargetAddress: g.SSH.TargetAddress, TargetPort: g.SSH.TargetPort}}
	files := map[string][]byte{p.KeyPath: pem.EncodeToMemory(block), p.CertPath: []byte(strings.TrimSpace(g.SSH.Certificate) + "\n")}
	if g.SSH.KnownHostsLine != "" {
		known, err := KnownHostsFor(g.SSH.KnownHostsLine, g.SSH.TargetAddress, g.SSH.TargetPort, resolved.Name)
		if err != nil {
			run.Close()
			return nil, err
		}
		p.KnownHostsPath = filepath.Join(dir, knownHostsFile)
		files[p.KnownHostsPath] = known
	}
	for name, data := range files {
		if err := writeFileAtomic(name, data, 0o600); err != nil {
			run.Close()
			return nil, err
		}
	}
	argv, err := BuildSSHArgv(p, []string{"exec-helper"})
	if err != nil {
		run.Close()
		return nil, err
	}
	// No terminal, no forwarding of any kind, never a prompt; stdin only when approved.
	extra := []string{"-T", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no"}
	if len(s.Stdin) == 0 {
		extra = append(extra, "-n")
	}
	run.Argv = append(append([]string{argv[0]}, extra...), argv[1:]...)
	how := "the owner"
	if st.DecidedBy != "" && st.DecidedBy != "owner" {
		how = sanitize(st.DecidedBy)
	}
	e.logf("approved by %s: running on %s as %s (the certificate is valid until %s and is not kept)", how, resolved.Name, o.Target.User, g.NotAfter.Local().Format("15:04:05"))
	return run, nil
}

func execShortCLI(argv []string) string {
	t := strings.Join(argv, " ")
	if len(t) > 160 {
		t = t[:157] + "..."
	}
	return t
}

// execTempDir makes a private directory for one exec run and sweeps old ones.
func (e *Env) execTempDir() (string, error) {
	if err := ensurePrivateDir(e.Paths.CacheDir); err != nil {
		return "", err
	}
	if ents, err := os.ReadDir(e.Paths.CacheDir); err == nil {
		for _, ent := range ents {
			if ent.IsDir() && strings.HasPrefix(ent.Name(), execTempPrefix) {
				if fi, err := ent.Info(); err == nil && e.now().Sub(fi.ModTime()) > 15*time.Minute {
					os.RemoveAll(filepath.Join(e.Paths.CacheDir, ent.Name()))
				}
			}
		}
	}
	dir, err := os.MkdirTemp(e.Paths.CacheDir, execTempPrefix)
	if err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o700)
}

// VerifyExecCert checks an exec grant's certificate: issued for our key by the server's SSH
// CA, for exactly the target's principal, short-lived, no extension, source-address bound, and
// a forced command whose CA-signed ticket is exactly the command we asked for.
func VerifyExecCert(g *api.Grant, pub, caKey ssh.PublicKey, t Target, s execspec.Spec, now time.Time) error {
	cert, err := CertValidity([]byte(g.SSH.Certificate), pub, now)
	if err != nil {
		return fmt.Errorf("server sent an unusable exec certificate: %w", err)
	}
	if err := VerifyCertSigner(cert, caKey); err != nil {
		return err
	}
	refuse := func(why string) error { return errors.New("refusing the exec certificate: " + why) }
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != t.User+"@"+t.Host {
		return refuse("wrong principal")
	}
	if cert.ValidBefore-cert.ValidAfter > 300 {
		return refuse("valid for longer than five minutes")
	}
	if len(cert.Extensions) != 0 {
		return refuse("it carries extensions (a pty, forwarding or user rc)")
	}
	fc, ok := cert.CriticalOptions["force-command"]
	if _, src := cert.CriticalOptions["source-address"]; !ok || !src || len(cert.CriticalOptions) != 2 {
		return refuse("its options are not exactly source-address and force-command")
	}
	if fc != g.Exec.ForceCommand {
		return refuse("the forced command differs from the grant's")
	}
	_, target, token, err := execspec.ParseForceCommand(fc)
	if err != nil {
		return refuse(err.Error())
	}
	tk, err := execspec.ParseTicket(token, caKey)
	if err != nil {
		return refuse(err.Error())
	}
	if !slices.Equal(tk.Argv, s.Argv) || tk.Cwd != s.Cwd || !slices.Equal(tk.Env, execspec.SortEnv(s.Env)) || tk.StdinBytes != len(s.Stdin) ||
		tk.StdinSHA256 != execspec.StdinSHA256(s.Stdin) || tk.User != t.User || tk.Target != t.Host || target != t.Host || tk.Grant != g.ID {
		return refuse("its ticket is not the command that was asked for")
	}
	return nil
}

// RunExec runs the approved ssh with the approved stdin and returns its exit status.
func (e *Env) RunExec(r *ExecRun) (int, error) {
	path, err := exec.LookPath(r.Argv[0])
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(path, r.Argv[1:]...)
	cmd.Stdout, cmd.Stderr = e.Stdout, e.Stderr
	if len(r.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(r.Stdin)
	}
	err = cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return code, nil
		}
		return 255, nil
	}
	return 0, err
}

// mcpExec is the MCP tool aqmas_exec.
func mcpExec(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Target, Why, Cwd, Stdin string
		Command                 []string
		Env                     []string
		Timeout                 int `json:"timeout_seconds"`
		Approval                int `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	if len(a.Command) == 0 || strings.TrimSpace(a.Why) == "" {
		return "", &UsageError{Msg: "target, why and command are required"}
	}
	t, err := ParseTarget(a.Target, e.User)
	if err != nil {
		return "", err
	}
	o := ExecOptions{Target: t, Why: a.Why, Argv: a.Command, Cwd: a.Cwd, Env: a.Env, Stdin: []byte(a.Stdin)}
	var run *ExecRun
	err = approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) (err error) {
		run, err = e.PrepareExec(actx, o)
		return err
	})
	if err != nil {
		if NotATarget(err) {
			return "", fmt.Errorf("%w (not an SSH target this host may use)", err)
		}
		return "", err
	}
	defer run.Close()
	exe, err := exec.LookPath(run.Argv[0])
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, seconds(a.Timeout, 300, 3600))
	defer cancel()
	cmd := exec.CommandContext(cctx, exe)
	cmd.Args = run.Argv
	var so, se capped
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &so, &se, 5*time.Second
	if len(run.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(run.Stdin)
	}
	err = cmd.Run()
	res := struct {
		runResult
		Ref       string `json:"ref"`
		DecidedBy string `json:"decided_by,omitempty"`
		Phase     string `json:"phase"`
	}{runResult{Stdout: strings.ToValidUTF8(so.buf.String(), "�"), Stderr: strings.ToValidUTF8(se.buf.String(), "�"), Truncated: so.dropped+se.dropped > 0}, run.Ref, run.DecidedBy, "command"}
	var ee *exec.ExitError
	switch {
	case errors.Is(cctx.Err(), context.DeadlineExceeded):
		res.ExitCode, res.TimedOut = -1, true
		res.Note = "Stopped waiting locally; without a terminal the remote command may still be running."
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case err != nil:
		return "", err
	}
	switch res.ExitCode {
	case 255:
		res.Note = "Exit code 255 is ssh's own: the connection or login failed (see stderr)."
	case 126:
		res.Note = "Exit code 126: the target's aqmas refused the ticket or the directory does not exist (see stderr)."
	case 127:
		res.Note = "Exit code 127: the program was not found on the target, or the target's aqmas is not installed where the owner configured it."
	}
	return resultJSON(res)
}

// ReadExecStdin reads --stdin: a file, or "-" for this process's stdin, at most 64 KiB.
func ReadExecStdin(name string, stdin io.Reader) ([]byte, error) {
	var r io.Reader = stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, execspec.MaxStdin+1))
	if err != nil {
		return nil, err
	}
	if len(b) > execspec.MaxStdin {
		return nil, &UsageError{Msg: fmt.Sprintf("--stdin: at most %d bytes", execspec.MaxStdin)}
	}
	if len(b) == 0 {
		return nil, &UsageError{Msg: "--stdin: nothing to send (leave --stdin out: the command then reads nothing)"}
	}
	return b, nil
}

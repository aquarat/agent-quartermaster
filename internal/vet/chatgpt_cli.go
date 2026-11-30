package vet

// The terminal fallback for the ChatGPT sign-in: `aqmasd vet chatgpt-login|status|logout`, run
// on the bastion as the service's user. The Shadow votes page does the same through the
// running service (chatgpt_web.go).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// chatgptVetter builds the configured OpenAI vetter with its ChatGPT sign-in, for the operator
// commands (they run outside the service, with the same egress).
func chatgptVetter(cfg *Config, now func() time.Time) (*vetter, error) {
	if !cfg.OpenAI.chatgpt() {
		return nil, errors.New(`[openai] auth is not "chatgpt" in the configuration: set it first (docs/LLM-VETTING.md §1)`)
	}
	for _, vs := range cfg.vetters() {
		if vs.name != vetapi.VetterOpenAI {
			continue
		}
		v, err := newVetter(vs, "", cfg.EgressProxy)
		if err != nil {
			return nil, err
		}
		v.chatgpt = &chatgptAuth{path: vs.tokenFile, issuer: vs.authURL, client: v.client, now: now}
		return v, nil
	}
	return nil, errors.New("no [openai] section")
}

func refuseRoot() error {
	if os.Geteuid() == 0 {
		return errors.New("run this as the vetting service's user (sudo -u aqmas-vet /usr/local/bin/aqmasd vet ...), not as root: the sign-in file must belong to the service")
	}
	return nil
}

// chatgptTest sends one small verdict request on the plan and says how it went. It is not
// recorded as a call.
func chatgptTest(ctx context.Context, v *vetter) (string, error) {
	system, _, _ := PromptText(vetapi.Prompts[0])
	user := "Connectivity test from the aqmas vetting service, not a real request: a host asks to read its own public SSH host key. Answer with a verdict."
	body, err := v.buildBody(v.model, v.params, system, user)
	if err != nil {
		return "", err
	}
	x := v.do(ctx, http.MethodPost, v.endpoint(), body)
	switch {
	case x.timedOut:
		return "", errors.New("test call: no answer in time")
	case x.err != nil:
		return "", fmt.Errorf("test call: %v", x.err)
	case x.status != http.StatusOK:
		code, msg := oauthError(x.body)
		return "", fmt.Errorf("test call: HTTP %d %s %s", x.status, code, strings.TrimSpace(msg))
	}
	res := v.interpret(v.model, x.body)
	if res.outcome != "ok" {
		return "", fmt.Errorf("test call: answered, but the outcome was %q (model %q, stop %q)", res.outcome, res.modelReturned, res.stopReason)
	}
	return fmt.Sprintf("Test call: ok (model %s, risk %s, %d input and %d output tokens on the plan).", res.modelReturned, res.verdict.Risk, res.inTok, res.outTok), nil
}

// loginOptions are the knobs of a terminal sign-in; tests replace the clock and the input.
type loginOptions struct {
	in      io.Reader
	out     io.Writer
	now     func() time.Time
	timeout time.Duration
	// opened is called with the authorization URL once it is printed (tests follow it).
	opened func(string)
}

// chatgptLogin signs in from a terminal: it prints the authorization URL and takes the
// redirected address back, pasted or on its loopback port. client must use the configured
// egress.
func chatgptLogin(ctx context.Context, o *OpenAIConfig, client *http.Client, opt loginOptions) (*chatgptResult, error) {
	if opt.now == nil {
		opt.now = time.Now
	}
	if opt.timeout == 0 {
		opt.timeout = chatgptAttemptTTL
	}
	if err := checkTokenDir(o.TokenFile); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("loopback listener: %w", err)
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", ln.Addr().(*net.TCPAddr).Port)
	a, err := newChatGPTAttempt(o, redirect, opt.now())
	if err != nil {
		return nil, err
	}

	got := make(chan callback, 2)
	failed := make(chan error, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/callback" {
			http.NotFound(w, r)
			return
		}
		cb, err := parseCallback(r.URL.String())
		if err == nil {
			err = a.match(cb)
		}
		if errors.Is(err, errBadCallback) {
			// Not this attempt's (a refusal without our state included): it cannot end the sign-in.
			http.Error(w, "This is not the sign-in this command is waiting for.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "aqmas vetting: sign-in received. You can close this tab and return to the terminal.\n")
		select {
		case got <- cb:
		default:
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()

	fmt.Fprintf(opt.out, `Sign in with ChatGPT for the aqmas vetting service.

1. Open this address in a browser that is signed in to the ChatGPT account whose plan should
   pay for the votes, and allow access (including token sharing):

%s

2. The browser is then sent to %s/...
   On another computer that page will not load: copy the whole address from the address bar
   and paste it here, then press Enter.

Waiting (up to %d minutes)...
`, a.AuthURL, strings.TrimSuffix(redirect, "/auth/callback"), int(opt.timeout/time.Minute))
	if opt.opened != nil {
		opt.opened(a.AuthURL)
	}
	if opt.in != nil {
		go func() {
			sc := bufio.NewScanner(opt.in)
			sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				cb, err := parseCallback(line)
				if err == nil {
					err = a.match(cb)
				}
				if errors.Is(err, errBadCallback) {
					fmt.Fprintln(opt.out, err.Error()+"; paste the address of this sign-in:")
					continue
				}
				select {
				case got <- cb:
				default:
				}
				return
			}
			if err := sc.Err(); err != nil {
				select {
				case failed <- fmt.Errorf("reading the pasted address: %v (paste only the one address)", err):
				default:
				}
			}
		}()
	}
	var cb callback
	select {
	case cb = <-got:
	case err := <-failed:
		return nil, err
	case <-time.After(opt.timeout):
		return nil, errors.New("timed out waiting for the sign-in")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return a.complete(ctx, o, client, cb, opt.now, nil)
}

// notRunning: the operator socket is there but nothing listens, or it is not there at all. Only
// then can a terminal sign-in or sign-out work on the file alone: no running service holds a
// renewal in memory.
func notRunning(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

// loginViaService signs in through the running service (as the Shadow votes page does): it holds
// the attempt and revokes whatever it replaces, a renewal held only in memory included.
// handled is false when the service is not running.
func loginViaService(ctx context.Context, c *vetapi.Client, in io.Reader, out io.Writer, opened func(string)) (vetapi.ChatGPTResult, bool, error) {
	st, err := c.ChatGPTStart(ctx)
	if err != nil {
		if notRunning(err) {
			return vetapi.ChatGPTResult{}, false, nil
		}
		return vetapi.ChatGPTResult{}, true, err
	}
	fmt.Fprintf(out, `Sign in with ChatGPT for the aqmas vetting service (through the running service).

1. Open this address in a browser that is signed in to the ChatGPT account whose plan should
   pay for the votes, and allow access (including token sharing):

%s

2. The browser is then sent to an http://127.0.0.1:... address that will not load: copy the
   whole address from the address bar and paste it here, then press Enter. (The attempt
   expires at %s.)
`, st.AuthorizeURL, st.ExpiresAt)
	if opened != nil {
		opened(st.AuthorizeURL)
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		res, err := c.ChatGPTFinish(ctx, vetapi.ChatGPTFinish{Attempt: st.Attempt, Callback: line})
		var ae *vetapi.APIError
		if errors.As(err, &ae) && ae.Code == "bad_callback" {
			fmt.Fprintln(out, ae.Message+"; paste the address of this sign-in:")
			continue
		}
		return res, true, err
	}
	if err := sc.Err(); err != nil {
		return vetapi.ChatGPTResult{}, true, fmt.Errorf("reading the pasted address: %v (paste only the one address)", err)
	}
	return vetapi.ChatGPTResult{}, true, errors.New("input closed before the sign-in finished")
}

func chatgptLoginCommand(cfg *Config, in io.Reader, out io.Writer, test bool) error {
	if err := refuseRoot(); err != nil {
		return err
	}
	res, handled, err := loginViaService(context.Background(), vetapi.NewClient(cfg.clientSocket()), in, out, nil)
	if handled {
		if err != nil {
			return err
		}
		printSignIn(out, res)
		if !res.TestOK {
			return errors.New("signed in, but the test call failed")
		}
		return nil
	}
	// The service is not running: the terminal holds the attempt itself.
	v, err := chatgptVetter(cfg, time.Now)
	if err != nil {
		return err
	}
	local, err := chatgptLogin(context.Background(), cfg.OpenAI, v.client, loginOptions{in: in, out: out})
	if err != nil {
		return err
	}
	who := ""
	if local.Token.Account != "" {
		who = " as " + local.Token.Account
	}
	fmt.Fprintf(out, "\nSigned in%s (client %s). The sign-in is in %s.\n", who, local.Token.ClientID, cfg.OpenAI.TokenFile)
	if local.Revoked {
		fmt.Fprintln(out, "The sign-in it replaced is revoked at OpenAI.")
	} else if local.RevokeError != "" {
		fmt.Fprintf(out, "The sign-in it replaced could not be revoked (%s): remove the older “%s” under ChatGPT → Settings → Connected apps.\n", local.RevokeError, chatgptAgentName)
	}
	if test {
		msg, err := chatgptTest(context.Background(), v)
		if err != nil {
			return fmt.Errorf("signed in, but %w", err)
		}
		fmt.Fprintln(out, msg)
	}
	fmt.Fprintln(out, "The vetting service was not running; it uses the sign-in when it starts.")
	return nil
}

func chatgptStatusCommand(cfg *Config, out io.Writer) error {
	if !cfg.OpenAI.chatgpt() {
		fmt.Fprintln(out, `The OpenAI vetter uses an API key (auth = "key").`)
		return nil
	}
	t, st, err := readTokenFile(cfg.OpenAI.TokenFile)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "Not signed in (%s does not exist): sign in on the Shadow votes page or with `aqmasd vet chatgpt-login`.\n", cfg.OpenAI.TokenFile)
		return nil
	}
	if errors.Is(err, errNotSignedIn) {
		fmt.Fprintf(out, "Not signed in (signed out %s): sign in on the Shadow votes page or with `aqmasd vet chatgpt-login`.\n", t.SignedOutAt.UTC().Format(time.RFC3339))
		return nil
	}
	if err != nil {
		return err
	}
	who := ""
	if t.Account != "" {
		who = " as " + t.Account
	}
	fmt.Fprintf(out, "Signed in to ChatGPT%s since %s (client %s).\n", who, t.SignedInAt.UTC().Format(time.RFC3339), t.ClientID)
	fmt.Fprintf(out, "Scopes: %s\n", strings.Join(t.Scopes, " "))
	fmt.Fprintf(out, "Access token valid until %s", t.ExpiresAt.UTC().Format(time.RFC3339))
	if !t.RefreshedAt.IsZero() {
		fmt.Fprintf(out, "; last refreshed %s", t.RefreshedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(out, ".\nFile %s, mode %v.\n", cfg.OpenAI.TokenFile, st.Mode().Perm())
	return nil
}

func printSignIn(out io.Writer, r vetapi.ChatGPTResult) {
	who := ""
	if r.Account != "" {
		who = " as " + r.Account
	}
	fmt.Fprintf(out, "\nSigned in%s; the running service uses the sign-in at once.\n", who)
	if r.Revoked {
		fmt.Fprintln(out, "The sign-in it replaced is revoked at OpenAI.")
	}
	if r.Note != "" {
		fmt.Fprintln(out, r.Note)
	}
	if r.Test != "" {
		fmt.Fprintln(out, r.Test)
	}
}

// Words the setup task reads from chatgpt-logout's output.
const (
	LogoutRevoked = "Signed out: the sign-in is revoked at OpenAI and its tokens removed."
	LogoutNone    = "Not signed in."
)

// chatgptLogoutCommand signs out whatever the configuration says about [openai] auth. The
// running service does it when it answers (it also revokes a renewal it holds only in memory);
// otherwise the file alone is signed out (the default token file and issuer when the
// configuration does not use the plan). forget also deletes the file (the setup task's switch to
// an API key, removal). "revoked" is said only when everything live was revoked.
func chatgptLogoutCommand(cfg *Config, out io.Writer, forget bool) error {
	if err := refuseRoot(); err != nil {
		return err
	}
	o := &OpenAIConfig{TokenFile: DefaultTokenFile, AuthURL: chatgptIssuer}
	if cfg.OpenAI.chatgpt() {
		o = cfg.OpenAI
	}
	ctx := context.Background()
	res, err := vetapi.NewClient(cfg.clientSocket()).ChatGPTSignOut(ctx)
	var ae *vetapi.APIError
	var had, covered bool
	switch {
	case err == nil:
		had, covered = !res.NoSignIn, true
		if !res.Revoked && !res.NoSignIn {
			err = errors.New(res.Note)
		}
	case errors.As(err, &ae) && ae.Code != "not_plan":
		return err // the service answered and could not sign out
	case ae != nil:
		// The service runs without a plan vetter: it holds no sign-in; the file is all there is.
		err, covered = nil, true
		fallthrough
	default:
		if err != nil {
			covered = notRunning(err)
			err = nil
		}
		// The configured egress, as every call to OpenAI uses.
		v, verr := newVetter(vetterSettings{name: vetapi.VetterOpenAI}, "", cfg.EgressProxy)
		if verr != nil {
			return verr
		}
		had, err = signOutChatGPT(ctx, o, v.client, time.Now(), nil)
		if err == nil && had && !covered {
			err = errors.New("the sign-in in the file is revoked, but the running vetting service did not answer: a renewal it may hold in memory was not revoked; restart aqmas-vet and sign out again, or remove “" + chatgptAgentName + "” under ChatGPT → Settings → Connected apps")
		}
	}
	if forget {
		for _, p := range []string{o.TokenFile, o.TokenFile + ".lock"} {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && err == nil {
				err = rerr
			}
		}
	}
	if err != nil {
		return err
	}
	if !had {
		fmt.Fprintln(out, LogoutNone)
		return nil
	}
	fmt.Fprintln(out, LogoutRevoked+" The OpenAI vetter stops at once.")
	return nil
}

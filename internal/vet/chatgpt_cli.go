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

func chatgptLoginCommand(cfg *Config, in io.Reader, out io.Writer, test bool) error {
	if err := refuseRoot(); err != nil {
		return err
	}
	v, err := chatgptVetter(cfg, time.Now)
	if err != nil {
		return err
	}
	res, err := chatgptLogin(context.Background(), cfg.OpenAI, v.client, loginOptions{in: in, out: out})
	if err != nil {
		return err
	}
	who := ""
	if res.Token.Account != "" {
		who = " as " + res.Token.Account
	}
	fmt.Fprintf(out, "\nSigned in%s (client %s). The sign-in is in %s.\n", who, res.Token.ClientID, cfg.OpenAI.TokenFile)
	if res.Revoked {
		fmt.Fprintln(out, "The sign-in it replaced is revoked at OpenAI.")
	} else if res.RevokeError != "" {
		fmt.Fprintf(out, "The sign-in it replaced could not be revoked (%s): remove the older “%s” under ChatGPT → Settings → Connected apps.\n", res.RevokeError, chatgptAgentName)
	}
	if test {
		msg, err := chatgptTest(context.Background(), v)
		if err != nil {
			return fmt.Errorf("signed in, but %w", err)
		}
		fmt.Fprintln(out, msg)
	}
	fmt.Fprintln(out, "A running aqmas-vet uses the new sign-in at once; no restart is needed.")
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

// chatgptLogoutCommand signs out whatever the configuration says about [openai] auth: a
// sign-in left behind by an earlier plan setup is revoked too (the default token file and
// issuer then). forget also deletes the file (the setup task's switch to an API key, removal).
func chatgptLogoutCommand(cfg *Config, out io.Writer, forget bool) error {
	if err := refuseRoot(); err != nil {
		return err
	}
	o := &OpenAIConfig{TokenFile: DefaultTokenFile, AuthURL: chatgptIssuer}
	if cfg.OpenAI.chatgpt() {
		o = cfg.OpenAI
	}
	// The configured egress, as every call to OpenAI uses.
	v, err := newVetter(vetterSettings{name: vetapi.VetterOpenAI}, "", cfg.EgressProxy)
	if err != nil {
		return err
	}
	had, err := signOutChatGPT(context.Background(), o, v.client, time.Now(), nil)
	if forget {
		for _, p := range []string{o.TokenFile, o.TokenFile + ".lock"} {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && err == nil {
				err = rerr
			}
		}
	}
	if !had && err == nil {
		fmt.Fprintln(out, "Not signed in.")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Signed out: the sign-in is revoked at OpenAI and its tokens removed. The OpenAI vetter stops at once.")
	return nil
}

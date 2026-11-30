package vet

import (
	"context"
	"errors"
	"fmt"
	"io"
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
		return errors.New("run this as the vetting service's user (sudo -u aqmas-vet aqmasd vet ...), not as root: the sign-in file must belong to the service")
	}
	return nil
}

// chatgptProbe sends one small verdict request on the plan and says how it went.
func chatgptProbe(ctx context.Context, v *vetter, out io.Writer) error {
	system, _, _ := PromptText(vetapi.Prompts[0])
	user := "Connectivity test from the aqmas vetting service, not a real request: a host asks to read its own public SSH host key. Answer with a verdict."
	body, err := v.buildBody(v.model, v.params, system, user)
	if err != nil {
		return err
	}
	x := v.do(ctx, http.MethodPost, v.endpoint(), body)
	switch {
	case x.err != nil:
		return fmt.Errorf("test call: %v", x.err)
	case x.status != http.StatusOK:
		code, msg := oauthError(x.body)
		return fmt.Errorf("test call: HTTP %d %s %s", x.status, code, strings.TrimSpace(msg))
	}
	res := v.interpret(v.model, x.body)
	if res.outcome != "ok" {
		return fmt.Errorf("test call: answered, but the outcome was %q (model %q, stop %q)", res.outcome, res.modelReturned, res.stopReason)
	}
	fmt.Fprintf(out, "Test call: ok (model %s, risk %s, %d input and %d output tokens on the plan).\n",
		res.modelReturned, res.verdict.Risk, res.inTok, res.outTok)
	return nil
}

func chatgptLoginCommand(cfg *Config, in io.Reader, out io.Writer, test bool) error {
	if err := refuseRoot(); err != nil {
		return err
	}
	v, err := chatgptVetter(cfg, time.Now)
	if err != nil {
		return err
	}
	t, err := chatgptLogin(context.Background(), cfg.OpenAI, v.client, loginOptions{in: in, out: out})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nSigned in (client %s). The sign-in is in %s.\n", t.ClientID, cfg.OpenAI.TokenFile)
	if test {
		if err := chatgptProbe(context.Background(), v, out); err != nil {
			return fmt.Errorf("signed in, but %w", err)
		}
	}
	fmt.Fprint(out, `A running aqmas-vet picks a renewed sign-in up by itself. If it started without one (the
OpenAI vetter shows as not configured), restart it: sudo systemctl restart aqmas-vet
`)
	return nil
}

func chatgptStatusCommand(cfg *Config, out io.Writer) error {
	if !cfg.OpenAI.chatgpt() {
		fmt.Fprintln(out, `The OpenAI vetter uses an API key (auth = "key").`)
		return nil
	}
	t, st, err := readTokenFile(cfg.OpenAI.TokenFile)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "Not signed in (%s does not exist): run `aqmasd vet chatgpt-login`.\n", cfg.OpenAI.TokenFile)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Signed in to ChatGPT since %s (client %s).\n", t.SignedInAt.UTC().Format(time.RFC3339), t.ClientID)
	fmt.Fprintf(out, "Scopes: %s\n", strings.Join(t.Scopes, " "))
	fmt.Fprintf(out, "Access token valid until %s", t.ExpiresAt.UTC().Format(time.RFC3339))
	if !t.RefreshedAt.IsZero() {
		fmt.Fprintf(out, "; last refreshed %s", t.RefreshedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(out, ".\nFile %s, mode %v.\n", cfg.OpenAI.TokenFile, st.Mode().Perm())
	return nil
}

func chatgptLogoutCommand(cfg *Config, out io.Writer) error {
	if err := refuseRoot(); err != nil {
		return err
	}
	v, err := chatgptVetter(cfg, time.Now)
	if err != nil {
		return err
	}
	unlock, err := lockFile(cfg.OpenAI.TokenFile + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	t, _, err := readTokenFile(cfg.OpenAI.TokenFile)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "Not signed in.")
		return nil
	}
	if err != nil {
		return err
	}
	if err := revokeChatGPT(context.Background(), v.client, cfg.OpenAI.AuthURL, t); err != nil {
		return fmt.Errorf("revoking the sign-in failed (%v): the file is kept so you can try again; you can also remove the connection in ChatGPT's settings", err)
	}
	if err := os.Remove(cfg.OpenAI.TokenFile); err != nil {
		return err
	}
	fmt.Fprintln(out, "Signed out: the sign-in is revoked at OpenAI and its file removed. The OpenAI vetter stops at its next call.")
	return nil
}

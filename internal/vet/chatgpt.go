package vet

// The OpenAI vetter on the owner's ChatGPT plan ("Sign in with ChatGPT", token sharing) instead of
// an API key. The sign-in registers a client of the owner's own on their ChatGPT account (OpenAI
// issues its client ID on the first callback); the access token it yields is used against the
// ordinary Responses API (resource https://api.openai.com/v1) and counts against the plan's
// usage limits, not API billing. The protocol is the one OpenCode's "Sign in with ChatGPT" uses.
//
// The sign-in runs once, interactively, as the service's user (`aqmasd vet chatgpt-login`): it
// prints the authorization URL, takes the redirected address back (pasted, or a loopback
// callback when the browser runs on the same machine), checks the ID token and writes the
// token file. The running service re-reads that file when it changes and refreshes the access
// token itself. Refresh tokens rotate, so exactly one program may hold a sign-in: every refresh
// and every write happens under an exclusive lock on <token_file>.lock, and the file is
// re-read under that lock before a refresh.

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// AuthKey and AuthChatGPT are the values of [openai] auth.
	AuthKey     = "key"
	AuthChatGPT = "chatgpt"
	// DefaultTokenFile is where the ChatGPT sign-in is kept (the service's state directory).
	DefaultTokenFile = "/var/lib/aqmas-vet/chatgpt.json"

	chatgptIssuer   = "https://auth.openai.com"
	chatgptResource = "https://api.openai.com/v1"
	// chatgptSharingScope is the scope that lets the token be used against the API on the plan.
	chatgptSharingScope = "chatgpt.tokens.use.direct"
	chatgptScopes       = "openid profile email offline_access resource.invoke " + chatgptSharingScope
	// chatgptRegistration is the client ID of a first sign-in; OpenAI answers with the issued one.
	chatgptRegistration = "dynamic_agent_client"
	chatgptAgentName    = "aqmas vetting"
	// chatgptRefreshMargin: the access token is refreshed when it has less than this left.
	chatgptRefreshMargin = 5 * time.Minute
	chatgptLoginTimeout  = 15 * time.Minute
)

// errNotSignedIn and friends are what a call records when the plan cannot be used.
var errNotSignedIn = errors.New("ChatGPT: not signed in: run `aqmasd vet chatgpt-login` as the service's user")

// chatgptToken is the token file. It holds a live credential: 0600, the service's user only, and
// never in a backup (the state directory is excluded; see LLM-VETTING.md §1).
type chatgptToken struct {
	ClientID     string    `json:"client_id"`
	HostID       string    `json:"host_id"`
	Subject      string    `json:"subject,omitempty"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scopes       []string  `json:"scopes"`
	SignedInAt   time.Time `json:"signed_in_at"`
	RefreshedAt  time.Time `json:"refreshed_at,omitzero"`
}

type chatgptTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

func readTokenFile(path string) (*chatgptToken, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, nil, err
	}
	var t chatgptToken
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, nil, fmt.Errorf("%s: not a ChatGPT sign-in file", path)
	}
	clear(b)
	if t.ClientID == "" || t.RefreshToken == "" {
		return nil, nil, fmt.Errorf("%s: incomplete sign-in: run `aqmasd vet chatgpt-login` again", path)
	}
	return &t, st, nil
}

// writeTokenFile replaces the file atomically (0600). The caller holds the lock.
func writeTokenFile(path string, t *chatgptToken) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".chatgpt-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	clear(b)
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// chatgptAuth hands out access tokens for the service, refreshing them as needed.
type chatgptAuth struct {
	path   string
	issuer string
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	tok   *chatgptToken
	mod   time.Time
	size  int64
	stale bool // the API refused the token: refresh before the next call
}

// reload re-reads the file if it changed since the last read. It reports whether it did.
func (a *chatgptAuth) reload() (bool, error) {
	st, err := os.Stat(a.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			a.tok = nil
			return false, errNotSignedIn
		}
		return false, fmt.Errorf("ChatGPT sign-in file: %w", errors.Unwrap(err))
	}
	if a.tok != nil && st.ModTime().Equal(a.mod) && st.Size() == a.size {
		return false, nil
	}
	t, st, err := readTokenFile(a.path)
	if err != nil {
		a.tok = nil
		return false, err
	}
	a.tok, a.mod, a.size, a.stale = t, st.ModTime(), st.Size(), false
	return true, nil
}

func (a *chatgptAuth) fresh() bool {
	return a.tok != nil && !a.stale && a.now().Add(chatgptRefreshMargin).Before(a.tok.ExpiresAt)
}

// access returns a usable access token, refreshing it when it is about to expire or the API
// refused it.
func (a *chatgptAuth) access(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.reload(); err != nil {
		return "", err
	}
	if a.fresh() {
		return a.tok.AccessToken, nil
	}
	unlock, err := lockFile(a.path + ".lock")
	if err != nil {
		return "", fmt.Errorf("ChatGPT sign-in lock: %w", err)
	}
	defer unlock()
	// Someone else (a new sign-in) may have written the file meanwhile.
	changed, err := a.reload()
	if err != nil {
		return "", err
	}
	if changed && a.fresh() {
		return a.tok.AccessToken, nil
	}
	next, err := refreshChatGPT(ctx, a.client, a.issuer, a.tok, a.now())
	if err != nil {
		return "", err
	}
	if err := writeTokenFile(a.path, next); err != nil {
		// The old refresh token may already be spent: the sign-in is probably lost.
		return "", fmt.Errorf("ChatGPT: refreshed, but could not save the sign-in (sign in again): %w", err)
	}
	if st, err := os.Stat(a.path); err == nil {
		a.mod, a.size = st.ModTime(), st.Size()
	}
	a.tok, a.stale = next, false
	return a.tok.AccessToken, nil
}

// invalidate makes the next call refresh first (the API answered 401).
func (a *chatgptAuth) invalidate() {
	a.mu.Lock()
	a.stale = true
	a.mu.Unlock()
}

func postForm(ctx context.Context, client *http.Client, u string, form url.Values) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}

// oauthError extracts error/error_description from an OAuth error answer.
func oauthError(b []byte) (code, desc string) {
	var e struct {
		Error            json.RawMessage `json:"error"`
		ErrorDescription string          `json:"error_description"`
	}
	if json.Unmarshal(b, &e) != nil {
		return "", ""
	}
	if json.Unmarshal(e.Error, &code) != nil {
		var nested struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(e.Error, &nested)
		code, desc = nested.Code, nested.Message
	}
	if e.ErrorDescription != "" {
		desc = e.ErrorDescription
	}
	return code, desc
}

func refreshChatGPT(ctx context.Context, client *http.Client, issuer string, old *chatgptToken, now time.Time) (*chatgptToken, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	status, body, err := postForm(ctx, client, issuer+"/api/accounts/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {old.ClientID},
		"refresh_token": {old.RefreshToken},
		"resource":      {chatgptResource},
	})
	if err != nil {
		return nil, fmt.Errorf("ChatGPT token refresh: %w", err)
	}
	if status != http.StatusOK {
		if code, _ := oauthError(body); code == "invalid_grant" {
			return nil, errors.New("ChatGPT sign-in expired or was revoked: run `aqmasd vet chatgpt-login` again")
		}
		return nil, fmt.Errorf("ChatGPT token refresh: HTTP %d", status)
	}
	var r chatgptTokenResponse
	if err := json.Unmarshal(body, &r); err != nil || r.AccessToken == "" {
		return nil, errors.New("ChatGPT token refresh: unexpected answer")
	}
	next := *old
	next.AccessToken = r.AccessToken
	if r.RefreshToken != "" {
		next.RefreshToken = r.RefreshToken
	}
	if r.Scope != "" {
		next.Scopes = strings.Fields(r.Scope)
	}
	next.ExpiresAt = now.Add(expiresIn(r.ExpiresIn))
	next.RefreshedAt = now
	return &next, nil
}

func expiresIn(s int) time.Duration {
	if s <= 0 {
		s = 3600
	}
	return time.Duration(s) * time.Second
}

// loginOptions are the knobs of a sign-in; tests replace the clock and the input.
type loginOptions struct {
	in      io.Reader
	out     io.Writer
	now     func() time.Time
	timeout time.Duration
	// opened is called with the authorization URL once it is printed (tests follow it).
	opened func(string)
}

func randomB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func newHostID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type callback struct {
	code, state, clientID, errText string
}

func parseCallback(raw string) (callback, error) {
	raw = strings.TrimSpace(raw)
	var q url.Values
	if u, err := url.Parse(raw); err == nil && u.RawQuery != "" {
		q = u.Query()
	} else if v, err := url.ParseQuery(strings.TrimPrefix(raw, "?")); err == nil {
		q = v
	}
	if q == nil || (q.Get("code") == "" && q.Get("error") == "") {
		return callback{}, errors.New("that is not the address the browser was sent to (it contains code=... and state=...)")
	}
	cb := callback{code: q.Get("code"), state: q.Get("state"), clientID: q.Get("client_id")}
	if e := q.Get("error"); e != "" {
		cb.errText = e
		if d := q.Get("error_description"); d != "" {
			cb.errText += ": " + d
		}
	}
	return cb, nil
}

// chatgptLogin signs in and writes the token file. client must use the configured egress.
func chatgptLogin(ctx context.Context, o *OpenAIConfig, client *http.Client, opt loginOptions) (*chatgptToken, error) {
	if opt.now == nil {
		opt.now = time.Now
	}
	if opt.timeout == 0 {
		opt.timeout = chatgptLoginTimeout
	}
	if err := checkTokenDir(o.TokenFile); err != nil {
		return nil, err
	}
	saved, _, _ := readTokenFile(o.TokenFile)
	hostID, savedClient := newHostID(), ""
	if saved != nil {
		hostID, savedClient = saved.HostID, saved.ClientID
		if hostID == "" {
			hostID = newHostID()
		}
	}
	verifier := randomB64(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state, nonce := randomB64(32), randomB64(32)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("loopback listener: %w", err)
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", ln.Addr().(*net.TCPAddr).Port)
	q := url.Values{
		"client_id":             {chatgptRegistration},
		"ext_agent_host_id":     {hostID},
		"response_type":         {"code"},
		"redirect_uri":          {redirect},
		"scope":                 {chatgptScopes},
		"resource":              {chatgptResource},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge_method": {"S256"},
		"code_challenge":        {challenge},
	}
	if savedClient != "" {
		q.Set("client_id", savedClient)
	} else {
		q.Set("agent_name_hint", chatgptAgentName)
	}
	authURL := o.AuthURL + "/api/accounts/authorize?" + q.Encode()

	got := make(chan callback, 2)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/callback" {
			http.NotFound(w, r)
			return
		}
		cb, err := parseCallback(r.URL.String())
		if err != nil || (cb.errText == "" && cb.state != state) {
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
`, authURL, strings.TrimSuffix(redirect, "/auth/callback"), int(opt.timeout/time.Minute))
	if opt.opened != nil {
		opt.opened(authURL)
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
				if err != nil {
					fmt.Fprintln(opt.out, err.Error()+"; try again:")
					continue
				}
				select {
				case got <- cb:
				default:
				}
				return
			}
		}()
	}
	var cb callback
	select {
	case cb = <-got:
	case <-time.After(opt.timeout):
		return nil, errors.New("timed out waiting for the sign-in")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if cb.errText != "" {
		return nil, fmt.Errorf("sign-in refused: %s", cb.errText)
	}
	if cb.state != state {
		return nil, errors.New("the pasted address belongs to another sign-in attempt (state does not match): run the command again")
	}
	if savedClient != "" && cb.clientID != "" && cb.clientID != savedClient {
		return nil, errors.New("ChatGPT returned a different client than this sign-in: remove the token file and sign in again")
	}
	clientID := savedClient
	if clientID == "" {
		clientID = cb.clientID
	}
	if clientID == "" {
		return nil, errors.New("ChatGPT did not return a client ID (the pasted address has no client_id): sign in again")
	}

	ectx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	status, body, err := postForm(ectx, client, o.AuthURL+"/api/accounts/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {cb.code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirect},
		"resource":      {chatgptResource},
	})
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	if status != http.StatusOK {
		code, desc := oauthError(body)
		return nil, fmt.Errorf("token exchange: HTTP %d %s %s", status, code, desc)
	}
	var r chatgptTokenResponse
	if err := json.Unmarshal(body, &r); err != nil || r.AccessToken == "" || r.RefreshToken == "" {
		return nil, errors.New("token exchange: unexpected answer")
	}
	scopes := strings.Fields(r.Scope)
	if !slices.Contains(scopes, chatgptSharingScope) {
		return nil, errors.New("the sign-in finished without token sharing: sign in again and allow it (or use an API key: auth = \"key\")")
	}
	if r.IDToken == "" {
		return nil, errors.New("the sign-in returned no ID token")
	}
	sub, err := verifyIDToken(ectx, client, o.AuthURL, r.IDToken, clientID, nonce, opt.now())
	if err != nil {
		return nil, err
	}
	now := opt.now()
	t := &chatgptToken{ClientID: clientID, HostID: hostID, Subject: sub, AccessToken: r.AccessToken, RefreshToken: r.RefreshToken,
		ExpiresAt: now.Add(expiresIn(r.ExpiresIn)), Scopes: scopes, SignedInAt: now}
	unlock, err := lockFile(o.TokenFile + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := writeTokenFile(o.TokenFile, t); err != nil {
		return nil, err
	}
	return t, nil
}

// checkTokenDir refuses a token file whose directory others can write or read.
func checkTokenDir(path string) error {
	st, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("token file directory: %w", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Dir(path))
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by others: the sign-in must live in the service's private state directory", filepath.Dir(path))
	}
	return nil
}

// verifyIDToken checks the ID token's RS256 signature against the issuer's JWKS and its iss,
// aud, exp, nonce and sub claims. It returns the subject.
func verifyIDToken(ctx context.Context, client *http.Client, issuer, token, clientID, nonce string, now time.Time) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("the sign-in returned an invalid ID token: %s", why)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return bad("not a JWT")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return bad("bad encoding")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(hb, &h) != nil || h.Alg != "RS256" {
		return bad("not RS256")
	}
	key, err := jwksKey(ctx, client, issuer, h.Kid)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return bad("signature does not verify")
	}
	var c struct {
		Iss   string          `json:"iss"`
		Aud   json.RawMessage `json:"aud"`
		Exp   json.Number     `json:"exp"`
		Nonce string          `json:"nonce"`
		Sub   string          `json:"sub"`
	}
	dec := json.NewDecoder(bytes.NewReader(pb))
	dec.UseNumber()
	if dec.Decode(&c) != nil {
		return bad("unreadable claims")
	}
	if c.Iss != issuer {
		return bad("wrong issuer")
	}
	var auds []string
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		auds = []string{one}
	} else if json.Unmarshal(c.Aud, &auds) != nil {
		return bad("no audience")
	}
	if !slices.Contains(auds, clientID) {
		return bad("issued for another client")
	}
	exp, err := c.Exp.Float64()
	if err != nil || !now.Before(time.Unix(int64(exp), 0)) {
		return bad("expired")
	}
	if c.Nonce != nonce {
		return bad("nonce does not match this sign-in")
	}
	if strings.TrimSpace(c.Sub) == "" {
		return bad("no subject")
	}
	return c.Sub, nil
}

func jwksKey(ctx context.Context, client *http.Client, issuer, kid string) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ID token keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ID token keys: HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, errors.New("ID token keys: unreadable")
	}
	var rsaKeys []*rsa.PublicKey
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (kid != "" && k.Kid != kid) {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		rsaKeys = append(rsaKeys, &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())})
	}
	if len(rsaKeys) != 1 {
		return nil, errors.New("the sign-in returned an invalid ID token: signing key not found")
	}
	return rsaKeys[0], nil
}

// revokeChatGPT revokes the refresh token, which ends the sign-in at OpenAI.
func revokeChatGPT(ctx context.Context, client *http.Client, issuer string, t *chatgptToken) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	status, _, err := postForm(ctx, client, issuer+"/api/accounts/oauth/revoke", url.Values{
		"token":           {t.RefreshToken},
		"token_type_hint": {"refresh_token"},
		"client_id":       {t.ClientID},
	})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("HTTP %d", status)
	}
	return nil
}

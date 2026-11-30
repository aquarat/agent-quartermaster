package vet

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

const testClientID = "oaiapp_test"

// fakeIssuer is OpenAI's sign-in server as far as aqmas uses it.
type fakeIssuer struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu         sync.Mutex
	authorize  url.Values // the last authorization URL's query (set by the test's browser)
	scope      string
	badNonce   bool
	badSig     bool
	refreshTok string // the refresh token currently valid
	refreshes  int
	revoked    []string
	forms      []url.Values
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{t: t, key: k, scope: chatgptScopes, refreshTok: "refresh-1"}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIssuer) idToken(aud, nonce string) string {
	b64 := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	head := b64(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	body := b64(map[string]any{"iss": f.srv.URL, "aud": []string{aud}, "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce, "sub": "user-1"})
	key := f.key
	if f.badSig {
		key, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	d := sha256.Sum256([]byte(head + "." + body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if err != nil {
		f.t.Fatal(err)
	}
	return head + "." + body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/jwks.json":
		e := big.NewInt(int64(f.key.E)).Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "EC", "kid": "k0", "crv": "P-256"},
			{"kty": "RSA", "kid": "k1", "n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(e)},
		}})
	case "/api/accounts/oauth/token":
		r.ParseForm()
		f.forms = append(f.forms, r.PostForm)
		if r.PostForm.Get("resource") != chatgptResource {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"invalid_target"}`)
			return
		}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if r.PostForm.Get("code") != "code-1" || r.PostForm.Get("client_id") != testClientID ||
				base64.RawURLEncoding.EncodeToString(sum[:]) != f.authorize.Get("code_challenge") ||
				r.PostForm.Get("redirect_uri") != f.authorize.Get("redirect_uri") {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"error":"invalid_grant"}`)
				return
			}
			nonce := f.authorize.Get("nonce")
			if f.badNonce {
				nonce = "another"
			}
			f.refreshTok = "refresh-1"
			json.NewEncoder(w).Encode(map[string]any{"access_token": "access-1", "refresh_token": "refresh-1",
				"id_token": f.idToken(testClientID, nonce), "expires_in": 3600, "scope": f.scope})
		case "refresh_token":
			if r.PostForm.Get("refresh_token") != f.refreshTok || r.PostForm.Get("client_id") != testClientID {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"error":"invalid_grant","error_description":"refresh token reused"}`)
				return
			}
			f.refreshes++
			n := f.refreshes + 1
			f.refreshTok = fmt.Sprintf("refresh-%d", n)
			json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("access-%d", n), "refresh_token": f.refreshTok,
				"expires_in": 3600, "scope": chatgptScopes})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	case "/api/accounts/oauth/revoke":
		r.ParseForm()
		f.revoked = append(f.revoked, r.PostForm.Get("token"))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeIssuer) cfg(dir string) *OpenAIConfig {
	return &OpenAIConfig{Auth: AuthChatGPT, TokenFile: filepath.Join(dir, "chatgpt.json"), AuthURL: f.srv.URL}
}

// login runs a sign-in. deliver gets the callback address and hands it over as the browser or
// the owner would; it runs while chatgptLogin waits.
func (f *fakeIssuer) login(t *testing.T, o *OpenAIConfig, in io.Reader, deliver func(cb string)) (*chatgptToken, string, error) {
	t.Helper()
	var out bytes.Buffer
	var authURL string
	tok, err := chatgptLogin(t.Context(), o, http.DefaultClient, loginOptions{in: in, out: &out, timeout: 5 * time.Second,
		opened: func(u string) {
			authURL = u
			p, _ := url.Parse(u)
			f.mu.Lock()
			f.authorize = p.Query()
			f.mu.Unlock()
			q := p.Query()
			cb := q.Get("redirect_uri") + "?" + url.Values{"code": {"code-1"}, "state": {q.Get("state")}, "client_id": {testClientID}}.Encode()
			go deliver(cb)
		}})
	return tok, authURL, err
}

func viaBrowser(t *testing.T) func(string) {
	return func(cb string) {
		resp, err := http.Get(cb)
		if err != nil {
			t.Error(err)
			return
		}
		resp.Body.Close()
	}
}

func TestChatGPTLogin(t *testing.T) {
	f := newFakeIssuer(t)
	dir := t.TempDir()
	o := f.cfg(dir)
	tok, authURL, err := f.login(t, o, nil, viaBrowser(t))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if u.Path != "/api/accounts/authorize" || q.Get("client_id") != chatgptRegistration || q.Get("agent_name_hint") == "" ||
		q.Get("resource") != chatgptResource || !strings.Contains(q.Get("scope"), chatgptSharingScope) ||
		q.Get("code_challenge_method") != "S256" || !strings.HasPrefix(q.Get("redirect_uri"), "http://127.0.0.1:") ||
		!strings.HasPrefix(q.Get("ext_agent_host_id"), "urn:uuid:") {
		t.Fatalf("authorization URL: %s", authURL)
	}
	if tok.ClientID != testClientID || tok.Subject != "user-1" || tok.AccessToken != "access-1" || tok.RefreshToken != "refresh-1" {
		t.Fatalf("token: %+v", tok)
	}
	st, err := os.Stat(o.TokenFile)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", st, err)
	}
	saved, _, err := readTokenFile(o.TokenFile)
	if err != nil || saved.RefreshToken != "refresh-1" || saved.HostID != q.Get("ext_agent_host_id") {
		t.Fatalf("saved: %+v %v", saved, err)
	}

	// A second sign-in (pasted this time) reuses the issued client and the host ID.
	pr, pw := io.Pipe()
	defer pw.Close()
	_, authURL2, err := f.login(t, o, pr, func(cb string) { io.WriteString(pw, "  not an address\n"+cb+"\n") })
	if err != nil {
		t.Fatal(err)
	}
	q2, _ := url.ParseQuery(strings.SplitN(authURL2, "?", 2)[1])
	if q2.Get("client_id") != testClientID || q2.Has("agent_name_hint") || q2.Get("ext_agent_host_id") != q.Get("ext_agent_host_id") {
		t.Fatalf("re-sign-in URL: %s", authURL2)
	}
}

func TestChatGPTLoginRefusals(t *testing.T) {
	paste := func(edit func(cb string) string) func(*io.PipeWriter) func(string) {
		return func(pw *io.PipeWriter) func(string) {
			return func(cb string) { io.WriteString(pw, edit(cb)+"\n") }
		}
	}
	same := func(cb string) string { return cb }
	for _, tc := range []struct {
		name    string
		prep    func(f *fakeIssuer)
		deliver func(*io.PipeWriter) func(string)
		want    string
	}{
		{"wrong state", nil, paste(func(cb string) string { return strings.Replace(cb, "state=", "state=x", 1) }), "another sign-in attempt"},
		{"refused", nil, paste(func(cb string) string {
			return strings.SplitN(cb, "?", 2)[0] + "?error=access_denied&error_description=no"
		}), "sign-in refused: access_denied: no"},
		{"no client", nil, paste(func(cb string) string { return strings.Replace(cb, "client_id="+testClientID, "client_id=", 1) }), "no client_id"},
		{"no sharing", func(f *fakeIssuer) { f.scope = "openid offline_access" }, paste(same), "without token sharing"},
		{"nonce", func(f *fakeIssuer) { f.badNonce = true }, paste(same), "nonce does not match"},
		{"signature", func(f *fakeIssuer) { f.badSig = true }, paste(same), "signature does not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeIssuer(t)
			if tc.prep != nil {
				tc.prep(f)
			}
			o := f.cfg(t.TempDir())
			pr, pw := io.Pipe()
			defer pw.Close()
			_, _, err := f.login(t, o, pr, tc.deliver(pw))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(o.TokenFile); !os.IsNotExist(err) {
				t.Fatalf("a refused sign-in left a token file: %v", err)
			}
		})
	}

	// A token directory others can write is refused before anything happens.
	f := newFakeIssuer(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.login(t, f.cfg(dir), nil, func(string) {}); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Fatalf("open directory: %v", err)
	}
}

func signedIn(access, refresh string, expires time.Time) *chatgptToken {
	return &chatgptToken{ClientID: testClientID, HostID: "urn:uuid:test", AccessToken: access, RefreshToken: refresh,
		ExpiresAt: expires, Scopes: strings.Fields(chatgptScopes), SignedInAt: time.Now()}
}

func TestChatGPTService(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))})
	h.push(true, nil, shadowScope("org-a"))
	oa := h.fakes[vetapi.VetterOpenAI]
	auths := func() []string {
		var out []string
		for _, c := range oa.requests() {
			out = append(out, c.header.Get("Authorization"))
		}
		return out
	}

	// Calls run on the plan: the access token, no price needed, no cost, the auth logged.
	h.postInput(mkInput(inputSpec{object: "o1", claims: true}))
	h.waitCalls(2)
	for _, r := range h.rows("") {
		if r.outcome != "ok" || r.cost != 0 || !strings.Contains(r.params, `"auth":"chatgpt"`) {
			t.Fatalf("row: %+v", r)
		}
	}
	if a := auths(); len(a) != 2 || a[0] != "Bearer access-1" || a[1] != "Bearer access-1" {
		t.Fatalf("authorization: %v", a)
	}
	hl, err := h.client.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if hl.Auth[vetapi.VetterOpenAI] != AuthChatGPT || hl.ChatGPT == nil || !hl.ChatGPT.SignedIn || hl.ChatGPT.ExpiresAt == "" {
		t.Fatalf("health: %+v %+v", hl.Auth, hl.ChatGPT)
	}
	if b, _ := json.Marshal(hl); strings.Contains(string(b), "access-1") || strings.Contains(string(b), "refresh-1") {
		t.Fatalf("health carries a token: %s", b)
	}

	// Close to expiry: refreshed once under the lock, rotated refresh token saved.
	if err := writeTokenFile(h.tokenFile(), signedIn("access-1", "refresh-1", time.Now().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	h.postInput(mkInput(inputSpec{object: "o2", claims: true}))
	h.waitCalls(4)
	saved, _, err2 := readTokenFile(h.tokenFile())
	if err2 != nil || saved.RefreshToken != "refresh-2" || saved.AccessToken != "access-2" || saved.RefreshedAt.IsZero() {
		t.Fatalf("after refresh: %+v %v", saved, err2)
	}
	if a := auths(); a[2] != "Bearer access-2" || a[3] != "Bearer access-2" || f.refreshes != 1 {
		t.Fatalf("after refresh: %v, %d refreshes", a, f.refreshes)
	}

	// The API refuses the token: refreshed and retried once.
	oa.set(func(o *fake) {
		o.reply = func(n int, c captured) (int, string) {
			if c.header.Get("Authorization") == "Bearer access-2" {
				return http.StatusUnauthorized, `{"error":{"message":"token expired","code":"invalid_token"}}`
			}
			return http.StatusOK, o.answer(o.verdictFor(c), modelOpenAI, "")
		}
	})
	h.postInput(mkInput(inputSpec{object: "o3", claims: true}))
	h.waitCalls(8)
	var refused, ok int
	for _, r := range h.rows("input_id = ?", "exec:created:o3") {
		switch {
		case r.status == http.StatusUnauthorized:
			refused++
		case r.outcome == "ok":
			ok++
		}
	}
	if refused != 2 || ok != 2 {
		t.Fatalf("401 retry: %d refused, %d ok", refused, ok)
	}

	// A revoked sign-in: nothing is sent, the row says why, the health shows it.
	sent := len(oa.requests())
	f.mu.Lock()
	f.refreshTok = "revoked"
	f.mu.Unlock()
	if err := writeTokenFile(h.tokenFile(), signedIn("access-x", "refresh-old", time.Now().Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	h.postInput(mkInput(inputSpec{object: "o4", claims: true}))
	h.waitCalls(10)
	for _, r := range h.rows("input_id = ?", "exec:created:o4") {
		if r.outcome != "http" || r.status != 0 {
			t.Fatalf("revoked row: %+v", r)
		}
	}
	if len(oa.requests()) != sent {
		t.Fatal("a call without a valid sign-in reached the provider")
	}
	hl, err = h.client.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := hl.LastError[vetapi.VetterOpenAI]; !strings.Contains(got, "expired or was revoked") {
		t.Fatalf("health error: %q", got)
	}
}

func TestChatGPTNotSignedIn(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI})
	if h.svc.vetters[vetapi.VetterOpenAI] != nil {
		t.Fatal("a vetter without a sign-in was registered")
	}
	hl, err := h.client.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hl.Unavailable[vetapi.VetterOpenAI], "not signed in") || hl.ChatGPT == nil || hl.ChatGPT.SignedIn ||
		hl.ChatGPT.Error != "not signed in" {
		t.Fatalf("health: %+v %+v", hl.Unavailable, hl.ChatGPT)
	}
}

func writeChatGPTConfig(t *testing.T, dir, openaiURL, issuer string) *Config {
	t.Helper()
	p := filepath.Join(dir, "config.toml")
	cfg := fmt.Sprintf("db = %q\n[openai]\nbase_url = %q\nmodel = %q\nauth = \"chatgpt\"\ntoken_file = %q\nauth_url = %q\nallow_insecure_base_url = true\n",
		filepath.Join(dir, "vet.db"), openaiURL, modelOpenAI, filepath.Join(dir, "chatgpt.json"), issuer)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestChatGPTCommands(t *testing.T) {
	f := newFakeIssuer(t)
	oa := newFake(t, vetapi.VetterOpenAI, modelOpenAI)
	dir := t.TempDir()
	cfg := writeChatGPTConfig(t, dir, oa.srv.URL, f.srv.URL)
	var out bytes.Buffer
	if err := chatgptStatusCommand(cfg, &out); err != nil || !strings.Contains(out.String(), "Not signed in") {
		t.Fatalf("status before: %q %v", out.String(), err)
	}
	if err := writeTokenFile(cfg.OpenAI.TokenFile, signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := chatgptStatusCommand(cfg, &out); err != nil || !strings.Contains(out.String(), "Signed in to ChatGPT") ||
		strings.Contains(out.String(), "refresh-1") || strings.Contains(out.String(), "access-1") {
		t.Fatalf("status: %q %v", out.String(), err)
	}

	// The test call goes through the configured vetter with the plan's token.
	v, err := chatgptVetter(cfg, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := chatgptProbe(t.Context(), v, &out); err != nil || !strings.Contains(out.String(), "Test call: ok") {
		t.Fatalf("probe: %q %v", out.String(), err)
	}
	if r := oa.requests(); len(r) != 1 || r[0].header.Get("Authorization") != "Bearer access-1" || r[0].path != "/v1/responses" {
		t.Fatalf("probe request: %+v", r)
	}
	oa.set(func(o *fake) {
		o.reply = func(int, captured) (int, string) {
			return http.StatusForbidden, `{"error":{"message":"not on this plan","code":"subscription_sharing_route_not_supported"}}`
		}
	})
	if err := chatgptProbe(t.Context(), v, &out); err == nil || !strings.Contains(err.Error(), "subscription_sharing_route_not_supported") {
		t.Fatalf("probe failure: %v", err)
	}

	// Logout revokes the refresh token and removes the file.
	out.Reset()
	if err := chatgptLogoutCommand(cfg, &out); err != nil {
		t.Fatal(err)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "refresh-1" {
		t.Fatalf("revoked: %v", f.revoked)
	}
	if _, err := os.Stat(cfg.OpenAI.TokenFile); !os.IsNotExist(err) {
		t.Fatalf("token file after logout: %v", err)
	}
}

func TestChatGPTConfig(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ openai, want string }{
		{`auth = "chatgpt"` + "\nkey = \"openai.key\"", "not used with auth"},
		{`auth = "sso"`, `must be "key" or "chatgpt"`},
		{`token_file = "/x/y.json"`, `go with auth = "chatgpt"`},
		{`auth = "chatgpt"` + "\ntoken_file = \"rel.json\"", "absolute path"},
		{`auth = "chatgpt"` + "\nauth_url = \"http://issuer.example\"", "https origin"},
		{`auth = "chatgpt"` + "\nauth_url = \"https://issuer.example/path\"", "https origin"},
	} {
		p := filepath.Join(dir, "c.toml")
		os.WriteFile(p, []byte("[openai]\nmodel = \"m\"\n"+tc.openai+"\n"), 0o600)
		if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.openai, err, tc.want)
		}
	}
	p := filepath.Join(dir, "ok.toml")
	os.WriteFile(p, []byte("[openai]\nmodel = \"m\"\nauth = \"chatgpt\"\n"), 0o600)
	c, err := LoadConfig(p)
	if err != nil || c.OpenAI.TokenFile != DefaultTokenFile || c.OpenAI.AuthURL != chatgptIssuer {
		t.Fatalf("defaults: %+v %v", c.OpenAI, err)
	}
}

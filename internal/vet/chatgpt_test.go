package vet

import (
	"bytes"
	"context"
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

	mu        sync.Mutex
	authorize url.Values // the last authorization URL's query (set by the test's browser)
	scope     string
	badNonce  bool
	badSig    bool
	valid     map[string]bool // the refresh tokens OpenAI accepts now
	refreshes int
	revoked   []string
	forms     []url.Values
	// What a code exchange hands out.
	codeAccess, codeRefresh string
	// entered (when set) hears of every refresh request; gate (when set) holds it until closed.
	entered chan struct{}
	gate    chan struct{}
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{t: t, key: k, scope: chatgptScopes, valid: map[string]bool{"refresh-1": true}, codeAccess: "access-1", codeRefresh: "refresh-1"}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIssuer) refreshCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refreshes
}

func (f *fakeIssuer) revokedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.revoked...)
}

func (f *fakeIssuer) set(fn func(f *fakeIssuer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeIssuer) idToken(aud, nonce string) string {
	b64 := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	head := b64(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	body := b64(map[string]any{"iss": f.srv.URL, "aud": []string{aud}, "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce, "sub": "user-1", "email": "owner@example.com"})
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
	r.ParseForm()
	if r.URL.Path == "/api/accounts/oauth/token" && r.PostForm.Get("grant_type") == "refresh_token" {
		// A refresh may be held open by the test (outside f.mu, so the rest keeps answering).
		f.mu.Lock()
		entered, gate := f.entered, f.gate
		f.mu.Unlock()
		if entered != nil {
			entered <- struct{}{}
		}
		if gate != nil {
			<-gate
		}
	}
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
			f.valid[f.codeRefresh] = true
			json.NewEncoder(w).Encode(map[string]any{"access_token": f.codeAccess, "refresh_token": f.codeRefresh,
				"id_token": f.idToken(testClientID, nonce), "expires_in": 3600, "scope": f.scope})
		case "refresh_token":
			rt := r.PostForm.Get("refresh_token")
			if !f.valid[rt] || r.PostForm.Get("client_id") != testClientID {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"error":"invalid_grant","error_description":"refresh token reused"}`)
				return
			}
			delete(f.valid, rt) // rotation: a refresh token works once
			f.refreshes++
			n := f.refreshes + 1
			next := fmt.Sprintf("refresh-%d", n)
			f.valid[next] = true
			json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("access-%d", n), "refresh_token": next,
				"expires_in": 3600, "scope": chatgptScopes})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	case "/api/accounts/oauth/revoke":
		f.revoked = append(f.revoked, r.PostForm.Get("token"))
		delete(f.valid, r.PostForm.Get("token"))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeIssuer) cfg(dir string) *OpenAIConfig {
	return &OpenAIConfig{Auth: AuthChatGPT, TokenFile: filepath.Join(dir, "chatgpt.json"), AuthURL: f.srv.URL}
}

// browse plays the owner's browser on an authorization URL: it records the query for the fake
// issuer and returns the address the browser is sent to (with edit applied to its query).
func (f *fakeIssuer) browse(authURL string, edit func(url.Values)) string {
	p, _ := url.Parse(authURL)
	q := p.Query()
	f.set(func(f *fakeIssuer) { f.authorize = q })
	cb := url.Values{"code": {"code-1"}, "state": {q.Get("state")}, "client_id": {testClientID}}
	if edit != nil {
		edit(cb)
	}
	return q.Get("redirect_uri") + "?" + cb.Encode()
}

// login runs a terminal sign-in. deliver gets the callback address and hands it over as the
// browser or the owner would; it runs while chatgptLogin waits.
func (f *fakeIssuer) login(t *testing.T, o *OpenAIConfig, in io.Reader, out io.Writer, deliver func(cb string)) (*chatgptResult, string, error) {
	t.Helper()
	if out == nil {
		out = io.Discard
	}
	var authURL string
	res, err := chatgptLogin(t.Context(), o, http.DefaultClient, loginOptions{in: in, out: out, timeout: 5 * time.Second,
		opened: func(u string) {
			authURL = u
			go deliver(f.browse(u, nil))
		}})
	return res, authURL, err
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
	res, authURL, err := f.login(t, o, nil, nil, viaBrowser(t))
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
	tok := res.Token
	if tok.ClientID != testClientID || tok.Subject != "user-1" || tok.Account != "owner@example.com" || tok.AccessToken != "access-1" || tok.RefreshToken != "refresh-1" {
		t.Fatalf("token: %+v", tok)
	}
	if res.Revoked || res.RevokeError != "" {
		t.Fatalf("a first sign-in revoked something: %+v", res)
	}
	st, err := os.Stat(o.TokenFile)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", st, err)
	}
	saved, _, err := readTokenFile(o.TokenFile)
	if err != nil || saved.RefreshToken != "refresh-1" || saved.HostID != q.Get("ext_agent_host_id") {
		t.Fatalf("saved: %+v %v", saved, err)
	}

	// A second sign-in (pasted this time) reuses the issued client and the host ID, and revokes
	// the sign-in it replaces. An address of another attempt is refused and asked for again.
	pr, pw := io.Pipe()
	defer pw.Close()
	var out bytes.Buffer
	var outMu sync.Mutex
	f.set(func(f *fakeIssuer) { f.codeAccess, f.codeRefresh = "access-b", "refresh-b" })
	res2, authURL2, err := f.login(t, o, pr, &lockedWriter{w: &out, mu: &outMu}, func(cb string) {
		wrong := strings.Replace(cb, "state=", "state=x", 1)
		io.WriteString(pw, "  not an address\n"+wrong+"\n"+cb+"\n")
	})
	if err != nil {
		t.Fatal(err)
	}
	q2, _ := url.ParseQuery(strings.SplitN(authURL2, "?", 2)[1])
	if q2.Get("client_id") != testClientID || q2.Has("agent_name_hint") || q2.Get("ext_agent_host_id") != q.Get("ext_agent_host_id") {
		t.Fatalf("re-sign-in URL: %s", authURL2)
	}
	outMu.Lock()
	text := out.String()
	outMu.Unlock()
	if !strings.Contains(text, "not the address the browser was sent to") || !strings.Contains(text, "another sign-in attempt") {
		t.Fatalf("output: %s", text)
	}
	if !res2.Revoked || !slicesEqual(f.revokedTokens(), []string{"refresh-1"}) || res2.Token.RefreshToken != "refresh-b" {
		t.Fatalf("re-sign-in: %+v revoked %v", res2, f.revokedTokens())
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func slicesEqual(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

// The loopback port answers only this attempt: another state, or a refusal without the state,
// is turned away and cannot end the sign-in.
func TestChatGPTLoginLoopbackState(t *testing.T) {
	f := newFakeIssuer(t)
	o := f.cfg(t.TempDir())
	var codes []int
	res, _, err := f.login(t, o, nil, nil, func(cb string) {
		u, _ := url.Parse(cb)
		base := u.Scheme + "://" + u.Host + u.Path
		for _, bad := range []string{
			strings.Replace(cb, "state=", "state=x", 1),
			base + "?error=access_denied",
			base + "?error=access_denied&state=nope",
		} {
			resp, err := http.Get(bad)
			if err != nil {
				t.Error(err)
				return
			}
			codes = append(codes, resp.StatusCode)
			resp.Body.Close()
		}
		viaBrowser(t)(cb)
	})
	if err != nil || res.Token.AccessToken != "access-1" {
		t.Fatalf("login: %v %+v", err, res)
	}
	if len(codes) != 3 || codes[0] != 400 || codes[1] != 400 || codes[2] != 400 {
		t.Fatalf("loopback answers: %v", codes)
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
		{"refused", nil, paste(func(cb string) string {
			u, _ := url.Parse(cb)
			return strings.SplitN(cb, "?", 2)[0] + "?error=access_denied&error_description=no&state=" + url.QueryEscape(u.Query().Get("state"))
		}), "sign-in refused: access_denied: no"},
		{"no client", nil, paste(func(cb string) string { return strings.Replace(cb, "client_id="+testClientID, "client_id=", 1) }), "no client_id"},
		{"no sharing", func(f *fakeIssuer) { f.scope = "openid offline_access" }, paste(same), "without token sharing"},
		{"nonce", func(f *fakeIssuer) { f.badNonce = true }, paste(same), "nonce does not match"},
		{"signature", func(f *fakeIssuer) { f.badSig = true }, paste(same), "signature does not verify"},
		{"line too long", nil, paste(func(string) string { return strings.Repeat("x", 70<<10) }), "paste only the one address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeIssuer(t)
			if tc.prep != nil {
				tc.prep(f)
			}
			o := f.cfg(t.TempDir())
			pr, pw := io.Pipe()
			defer pw.Close()
			_, _, err := f.login(t, o, pr, nil, tc.deliver(pw))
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
	if _, _, err := f.login(t, f.cfg(dir), nil, nil, func(string) {}); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Fatalf("open directory: %v", err)
	}
}

func signedIn(access, refresh string, expires time.Time) *chatgptToken {
	return &chatgptToken{ClientID: testClientID, HostID: "urn:uuid:test", AccessToken: access, RefreshToken: refresh,
		ExpiresAt: expires, Scopes: strings.Fields(chatgptScopes), SignedInAt: time.Now()}
}

func authsOf(oa *fake) []string {
	var out []string
	for _, c := range oa.requests() {
		out = append(out, c.header.Get("Authorization"))
	}
	return out
}

func TestChatGPTService(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))})
	h.push(true, nil, shadowScope("org-a"))
	oa := h.fakes[vetapi.VetterOpenAI]

	// Calls run on the plan: the access token, no price needed, no cost, the auth logged.
	h.postInput(mkInput(inputSpec{object: "o1", claims: true}))
	h.waitCalls(2)
	for _, r := range h.rows("") {
		if r.outcome != "ok" || r.cost != 0 || !strings.Contains(r.params, `"auth":"chatgpt"`) {
			t.Fatalf("row: %+v", r)
		}
	}
	if a := authsOf(oa); len(a) != 2 || a[0] != "Bearer access-1" || a[1] != "Bearer access-1" {
		t.Fatalf("authorization: %v", a)
	}
	hl, err := h.client.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if hl.Auth[vetapi.VetterOpenAI] != AuthChatGPT || hl.ChatGPT == nil || !hl.ChatGPT.SignedIn || hl.ChatGPT.ExpiresAt == "" || hl.Unavailable[vetapi.VetterOpenAI] != "" {
		t.Fatalf("health: %+v %+v %+v", hl.Auth, hl.ChatGPT, hl.Unavailable)
	}
	if b, _ := json.Marshal(hl); strings.Contains(string(b), "access-1") || strings.Contains(string(b), "refresh-1") {
		t.Fatalf("health carries a token: %s", b)
	}
	// Vetters switched off on purpose are not "missing a credential".
	if !slicesEqual(hl.Disabled, []string{vetapi.VetterAnthropic, vetapi.VetterLocal}) || len(hl.Unavailable) != 0 {
		t.Fatalf("disabled vs unavailable: %v %v", hl.Disabled, hl.Unavailable)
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
	if a := authsOf(oa); a[2] != "Bearer access-2" || a[3] != "Bearer access-2" || f.refreshCount() != 1 {
		t.Fatalf("after refresh: %v, %d refreshes", a, f.refreshCount())
	}

	// The API refuses the token: refreshed exactly once (any second 401 is for the same token, or
	// the second call already carries the new one) and each refused call retried once.
	oa.set(func(o *fake) {
		o.reply = func(n int, c captured) (int, string) {
			if c.header.Get("Authorization") == "Bearer access-2" {
				return http.StatusUnauthorized, `{"error":{"message":"token expired","code":"invalid_token"}}`
			}
			return http.StatusOK, o.answer(o.verdictFor(c), modelOpenAI, "")
		}
	})
	h.postInput(mkInput(inputSpec{object: "o3", claims: true}))
	var refused, ok int
	waitFor(t, func() bool {
		refused, ok = 0, 0
		for _, r := range h.rows("input_id = ?", "exec:created:o3") {
			switch {
			case r.status == http.StatusUnauthorized:
				refused++
			case r.outcome == "ok":
				ok++
			}
		}
		return ok == 2
	})
	time.Sleep(50 * time.Millisecond)
	if refused < 1 || refused > 2 || len(h.rows("")) != 4+refused+ok || f.refreshCount() != 2 {
		t.Fatalf("401 retry: %d refused, %d ok, %d rows, %d refreshes", refused, ok, len(h.rows("")), f.refreshCount())
	}

	// A 401 or a 429 that says the plan cannot take the request is final: no refresh, no retry.
	for _, tc := range []struct {
		object string
		status int
		code   string
	}{{"o4", http.StatusUnauthorized, "subscription_sharing_user_not_eligible"}, {"o5", http.StatusTooManyRequests, "subscription_sharing_usage_limit_exceeded"}} {
		oa.set(func(o *fake) {
			o.reply = func(int, captured) (int, string) {
				return tc.status, `{"error":{"message":"no","code":"` + tc.code + `"}}`
			}
		})
		before := len(h.rows(""))
		h.postInput(mkInput(inputSpec{object: tc.object, claims: true}))
		h.waitCalls(before + 2)
		time.Sleep(50 * time.Millisecond) // a retry would come after 10 ms
		if n := len(h.rows("")); n != before+2 || f.refreshCount() != 2 {
			t.Fatalf("%s: %d rows (want %d), %d refreshes", tc.code, n, before+2, f.refreshCount())
		}
	}
	oa.set(func(o *fake) { o.reply = nil })

	// A revoked sign-in: nothing is sent, the first calls say why, the health shows it, and the
	// vetter is not called again (no rows) until there is another sign-in.
	sent := len(oa.requests())
	f.set(func(f *fakeIssuer) { f.valid = map[string]bool{} })
	if err := writeTokenFile(h.tokenFile(), signedIn("access-x", "refresh-old", time.Now().Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	h.postInput(mkInput(inputSpec{object: "o6", claims: true}))
	waitFor(t, func() bool {
		hl, err := h.client.Health(t.Context())
		return err == nil && hl.ChatGPT != nil && !hl.ChatGPT.SignedIn
	})
	time.Sleep(50 * time.Millisecond)
	rows := h.rows("input_id = ?", "exec:created:o6")
	if len(rows) < 1 || len(rows) > 2 {
		t.Fatalf("revoked: %d rows", len(rows))
	}
	for _, r := range rows {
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
	if !strings.Contains(hl.ChatGPT.Error, "expired or was revoked") || !strings.Contains(hl.Unavailable[vetapi.VetterOpenAI], "expired or was revoked") ||
		!strings.Contains(hl.LastError[vetapi.VetterOpenAI], "expired or was revoked") {
		t.Fatalf("health: %+v %+v %q", hl.ChatGPT, hl.Unavailable, hl.LastError[vetapi.VetterOpenAI])
	}
	n := len(h.rows(""))
	h.postInput(mkInput(inputSpec{object: "o7", claims: true}))
	if got := len(h.rows("")); got != n || f.refreshCount() != 2 {
		t.Fatalf("a dead sign-in was called again: %d rows (had %d), %d refreshes", got, n, f.refreshCount())
	}

	// Another sign-in revives the vetter at once.
	if err := writeTokenFile(h.tokenFile(), signedIn("access-new", "refresh-new", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	h.postInput(mkInput(inputSpec{object: "o8", claims: true}))
	h.waitCalls(n + 2)
	if a := authsOf(oa); a[len(a)-1] != "Bearer access-new" {
		t.Fatalf("after a new sign-in: %v", a)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// browserSignIn runs the sign-in the Shadow votes page runs: start, the owner's browser, finish.
func browserSignIn(t *testing.T, h *harness, f *fakeIssuer) (vetapi.ChatGPTResult, error) {
	t.Helper()
	st, err := h.client.ChatGPTStart(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return h.client.ChatGPTFinish(t.Context(), vetapi.ChatGPTFinish{Attempt: st.Attempt, Callback: f.browse(st.AuthorizeURL, nil)})
}

// A plan vetter that is not signed in is registered but not called (no rows), and a sign-in from
// the Shadow votes page makes it work without a restart.
func TestChatGPTNotSignedInThenBrowserSignIn(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI})
	h.push(true, nil, shadowScope("org-a"))
	if h.svc.vetters[vetapi.VetterOpenAI] == nil {
		t.Fatal("the plan vetter was not registered")
	}
	hl, err := h.client.Health(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if hl.Unavailable[vetapi.VetterOpenAI] != "not signed in to ChatGPT" || hl.ChatGPT == nil || hl.ChatGPT.SignedIn || hl.ChatGPT.Error != "not signed in" {
		t.Fatalf("health: %+v %+v", hl.Unavailable, hl.ChatGPT)
	}
	if st := h.postInput(mkInput(inputSpec{object: "o1", claims: true})); st != http.StatusAccepted {
		t.Fatalf("input: %d", st)
	}
	if n := len(h.rows("")); n != 0 {
		t.Fatalf("%d rows while signed out", n)
	}
	if _, err := h.client.StartRun(t.Context(), vetapi.ReplayRequest{Vetter: vetapi.VetterOpenAI, Repeat: 1, StartedBy: "t"}); err == nil || !strings.Contains(err.Error(), "not signed in") {
		t.Fatalf("replay while signed out: %v", err)
	}

	// Start, then an address of another attempt: refused, and the attempt stays open.
	st, err := h.client.ChatGPTStart(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Attempt) != 24 || !strings.Contains(st.AuthorizeURL, "/api/accounts/authorize?") || st.ExpiresAt == "" {
		t.Fatalf("start: %+v", st)
	}
	good := f.browse(st.AuthorizeURL, nil)
	if !strings.HasPrefix(good, "http://127.0.0.1:") {
		t.Fatalf("redirect: %s", good)
	}
	wrong := f.browse(st.AuthorizeURL, func(q url.Values) { q.Set("state", "nope") })
	if _, err := h.client.ChatGPTFinish(t.Context(), vetapi.ChatGPTFinish{Attempt: st.Attempt, Callback: wrong}); err == nil || !strings.Contains(err.Error(), "another sign-in attempt") {
		t.Fatalf("wrong state: %v", err)
	}
	if _, err := h.client.ChatGPTFinish(t.Context(), vetapi.ChatGPTFinish{Attempt: "AAAAAAAAAAAAAAAAAAAAAAAA", Callback: good}); err == nil || !strings.Contains(err.Error(), "attempt is over") {
		t.Fatalf("unknown attempt: %v", err)
	}
	res, err := h.client.ChatGPTFinish(t.Context(), vetapi.ChatGPTFinish{Attempt: st.Attempt, Callback: good})
	if err != nil {
		t.Fatal(err)
	}
	if !res.SignedIn || res.Account != "owner@example.com" || !res.TestOK || !strings.Contains(res.Test, "Test call: ok") || res.Revoked {
		t.Fatalf("finish: %+v", res)
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "access-1") || strings.Contains(string(b), "refresh-1") {
		t.Fatalf("the result carries a token: %s", b)
	}
	// Single use.
	if _, err := h.client.ChatGPTFinish(t.Context(), vetapi.ChatGPTFinish{Attempt: st.Attempt, Callback: good}); err == nil || !strings.Contains(err.Error(), "attempt is over") {
		t.Fatalf("second finish: %v", err)
	}
	if n := len(h.rows("")); n != 0 {
		t.Fatalf("the test call left %d rows", n)
	}

	// The running service uses it from the next request on.
	h.postInput(mkInput(inputSpec{object: "o2", claims: true}))
	h.waitCalls(2)
	hl, err = h.client.Health(t.Context())
	if err != nil || !hl.ChatGPT.SignedIn || hl.ChatGPT.Account != "owner@example.com" || hl.Unavailable[vetapi.VetterOpenAI] != "" {
		t.Fatalf("health after sign-in: %v %+v %+v", err, hl.ChatGPT, hl.Unavailable)
	}

	// Sign out: tokens gone (the IDs kept), revoked, not called any more.
	out, err := h.client.ChatGPTSignOut(t.Context())
	if err != nil || !out.Revoked || out.SignedIn {
		t.Fatalf("sign-out: %+v %v", out, err)
	}
	if !slicesEqual(f.revokedTokens(), []string{"refresh-1"}) {
		t.Fatalf("revoked: %v", f.revokedTokens())
	}
	stub, _, err := readTokenFile(h.tokenFile())
	if err != errNotSignedIn || stub.ClientID != testClientID || stub.RefreshToken != "" || stub.AccessToken != "" {
		t.Fatalf("after sign-out: %+v %v", stub, err)
	}
	h.postInput(mkInput(inputSpec{object: "o3", claims: true}))
	if n := len(h.rows("")); n != 2 {
		t.Fatalf("called after sign-out: %d rows", n)
	}
	// Signing in again reuses the issued client (no second registration).
	st, err = h.client.ChatGPTStart(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := url.Parse(st.AuthorizeURL); q.Query().Get("client_id") != testClientID {
		t.Fatalf("after sign-out the next sign-in registers again: %s", st.AuthorizeURL)
	}
}

// A sign-in that finishes while the service refreshes the old one: whichever takes the lock
// first, the file ends with the new sign-in and the service uses it.
func TestChatGPTSignInDuringRefresh(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI, concurrency: 1,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Minute))})
	h.push(true, nil, shadowScope("org-a"))
	entered, gate := make(chan struct{}, 4), make(chan struct{})
	f.set(func(f *fakeIssuer) {
		f.entered, f.gate, f.codeAccess, f.codeRefresh = entered, gate, "access-signin", "refresh-signin"
	})

	// The service starts refreshing the old sign-in (and holds the lock while OpenAI answers).
	h.postInput(mkInput(inputSpec{object: "o1"}))
	<-entered
	// Meanwhile the owner finishes a new sign-in: it waits for the lock.
	done := make(chan error, 1)
	var res vetapi.ChatGPTResult
	go func() {
		var err error
		res, err = browserSignIn(t, h, f)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	f.set(func(f *fakeIssuer) { f.gate, f.entered = nil, nil })
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h.waitCalls(1)
	saved, _, err := readTokenFile(h.tokenFile())
	if err != nil || saved.RefreshToken != "refresh-signin" || saved.AccessToken != "access-signin" {
		t.Fatalf("the refresh overwrote the new sign-in: %+v %v", saved, err)
	}
	// The sign-in revoked the old sign-in's latest refresh token.
	if !res.Revoked || !slicesEqual(f.revokedTokens(), []string{"refresh-2"}) {
		t.Fatalf("revoked: %+v %v", res, f.revokedTokens())
	}
	h.postInput(mkInput(inputSpec{object: "o2"}))
	h.waitCalls(2)
	if a := authsOf(h.fakes[vetapi.VetterOpenAI]); a[len(a)-1] != "Bearer access-signin" || f.refreshCount() != 1 {
		t.Fatalf("after the sign-in: %v, %d refreshes", a, f.refreshCount())
	}
}

// The other order, on chatgptAuth itself: a sign-in written while a refresh waits for the lock is
// found by the re-read under the lock even when the file's time and size look unchanged, and
// the old sign-in is not refreshed over it.
func TestChatGPTRefreshRereadsUnderLock(t *testing.T) {
	f := newFakeIssuer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "chatgpt.json")
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	mk := func(access, refresh string, exp time.Time) *chatgptToken {
		return &chatgptToken{ClientID: testClientID, HostID: "urn:uuid:test", AccessToken: access, RefreshToken: refresh, ExpiresAt: exp,
			Scopes: []string{"x"}, SignedInAt: at}
	}
	now := time.Date(2026, 11, 30, 12, 59, 0, 0, time.UTC)
	if err := writeTokenFile(path, mk("access-1", "refresh-1", at.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	a := &chatgptAuth{path: path, issuer: f.srv.URL, client: http.DefaultClient, now: func() time.Time { return now }}
	if !a.ready() {
		t.Fatal("not ready")
	}
	st0, _ := os.Stat(path)
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		tok, err := a.access(context.Background())
		if err != nil {
			tok = err.Error()
		}
		got <- tok
	}()
	time.Sleep(100 * time.Millisecond) // access is now waiting for the lock
	if err := writeTokenFile(path, mk("access-9", "refresh-9", at.Add(3*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, st0.ModTime(), st0.ModTime()); err != nil {
		t.Fatal(err)
	}
	if st1, _ := os.Stat(path); st1.Size() != st0.Size() {
		t.Fatalf("test setup: sizes differ %d %d", st1.Size(), st0.Size())
	}
	unlock()
	if tok := <-got; tok != "access-9" || f.refreshCount() != 0 {
		t.Fatalf("access = %q after %d refreshes", tok, f.refreshCount())
	}
}

// A refresh whose new tokens cannot be written keeps them in memory (the old refresh token is
// spent), uses them, and saves them at the next access, without refreshing again.
func TestChatGPTWriteFailureAfterRefresh(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Minute))})
	h.push(true, nil, shadowScope("org-a"))
	state := filepath.Dir(h.tokenFile())
	if err := os.WriteFile(h.tokenFile()+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(state, 0o700) })
	h.postInput(mkInput(inputSpec{object: "o1", claims: true}))
	h.waitCalls(2)
	for _, r := range h.rows("") {
		if r.outcome != "ok" {
			t.Fatalf("row: %+v", r)
		}
	}
	oa := h.fakes[vetapi.VetterOpenAI]
	if a := authsOf(oa); a[0] != "Bearer access-2" || a[1] != "Bearer access-2" || f.refreshCount() != 1 {
		t.Fatalf("calls: %v, %d refreshes", a, f.refreshCount())
	}
	if disk, _, _ := readTokenFile(h.tokenFile()); disk.RefreshToken != "refresh-1" {
		t.Fatalf("file: %+v", disk)
	}
	hl, err := h.client.Health(t.Context())
	if err != nil || !hl.ChatGPT.SignedIn || !strings.Contains(hl.ChatGPT.Error, "could not be written") {
		t.Fatalf("health: %v %+v", err, hl.ChatGPT)
	}

	// Writable again: the next call saves the refreshed sign-in and refreshes nothing.
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	h.postInput(mkInput(inputSpec{object: "o2", claims: true}))
	h.waitCalls(4)
	disk, _, err := readTokenFile(h.tokenFile())
	if err != nil || disk.RefreshToken != "refresh-2" || disk.AccessToken != "access-2" || f.refreshCount() != 1 {
		t.Fatalf("after the retry: %+v %v, %d refreshes", disk, err, f.refreshCount())
	}
	if a := authsOf(oa); a[2] != "Bearer access-2" || a[3] != "Bearer access-2" {
		t.Fatalf("calls: %v", a)
	}
	hl, err = h.client.Health(t.Context())
	if err != nil || hl.ChatGPT.Error != "" {
		t.Fatalf("health after the save: %v %+v", err, hl.ChatGPT)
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
	if msg, err := chatgptTest(t.Context(), v); err != nil || !strings.Contains(msg, "Test call: ok") {
		t.Fatalf("probe: %q %v", msg, err)
	}
	if r := oa.requests(); len(r) != 1 || r[0].header.Get("Authorization") != "Bearer access-1" || r[0].path != "/v1/responses" {
		t.Fatalf("probe request: %+v", r)
	}
	oa.set(func(o *fake) {
		o.reply = func(int, captured) (int, string) {
			return http.StatusForbidden, `{"error":{"message":"not on this plan","code":"subscription_sharing_route_not_supported"}}`
		}
	})
	if _, err := chatgptTest(t.Context(), v); err == nil || !strings.Contains(err.Error(), "subscription_sharing_route_not_supported") {
		t.Fatalf("probe failure: %v", err)
	}

	// Logout revokes the refresh token and keeps only the IDs.
	out.Reset()
	if err := chatgptLogoutCommand(cfg, &out, false); err != nil {
		t.Fatal(err)
	}
	if r := f.revokedTokens(); len(r) != 1 || r[0] != "refresh-1" {
		t.Fatalf("revoked: %v", r)
	}
	stub, _, err := readTokenFile(cfg.OpenAI.TokenFile)
	if err != errNotSignedIn || stub.ClientID != testClientID || stub.HostID != "urn:uuid:test" {
		t.Fatalf("token file after logout: %+v %v", stub, err)
	}
	if b, _ := os.ReadFile(cfg.OpenAI.TokenFile); strings.Contains(string(b), "refresh-1") || strings.Contains(string(b), "access-1") {
		t.Fatalf("logout left a token: %s", b)
	}
	out.Reset()
	if err := chatgptStatusCommand(cfg, &out); err != nil || !strings.Contains(out.String(), "Not signed in (signed out") {
		t.Fatalf("status after logout: %q %v", out.String(), err)
	}
	out.Reset()
	if err := chatgptLogoutCommand(cfg, &out, false); err != nil || !strings.Contains(out.String(), "Not signed in.") {
		t.Fatalf("second logout: %q %v", out.String(), err)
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
		{`auth = "chatgpt"` + "\nbase_url = \"https://proxy.example\"", "the plan's token is sent nowhere else"},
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

// A replay on the plan cannot be stopped by a cost limit, so its size is bounded instead, and its
// snapshot names the plan, not a price.
func TestChatGPTReplayLimit(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))})
	h.push(true, nil, shadowScope("org-a"))
	var inputs []json.RawMessage
	for i := range maxPlanReplayCalls/10 + 1 {
		inputs = append(inputs, mkInput(inputSpec{object: fmt.Sprintf("s%d", i)}))
	}
	if _, err := startSyntheticRun(h.socket, vetapi.ReplayRequest{Vetter: vetapi.VetterOpenAI, Repeat: 5, StartedBy: "t"}, inputs); err == nil || !strings.Contains(err.Error(), "limited to") {
		t.Fatalf("large plan replay: %v", err)
	}
	var n int
	if err := h.svc.db.QueryRow(`SELECT COUNT(*) FROM inputs`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a refused replay stored %d inputs (%v)", n, err)
	}
	id, err := startSyntheticRun(h.socket, vetapi.ReplayRequest{Vetter: vetapi.VetterOpenAI, Repeat: 1, StartedBy: "t"}, inputs[:1])
	if err != nil {
		t.Fatal(err)
	}
	h.waitRun(id)
	var cfg string
	if err := h.svc.db.QueryRow(`SELECT config_json FROM runs WHERE id = ?`, id).Scan(&cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, `"auth":"chatgpt"`) || strings.Contains(cfg, `"price"`) {
		t.Fatalf("snapshot: %s", cfg)
	}
}

package vet

// The OpenAI vetter on the owner's ChatGPT plan ("Sign in with ChatGPT", token sharing) instead of
// an API key. The sign-in registers a client of the owner's own on their ChatGPT account (OpenAI
// issues its client ID on the first callback); the access token it yields is used against the
// ordinary Responses API (resource https://api.openai.com/v1) and counts against the plan's
// usage limits, not API billing. The protocol is the one OpenCode's "Sign in with ChatGPT" uses.
//
// A sign-in is an attempt (PKCE verifier, state and nonce, kept by whoever started it) that the
// owner completes in a browser and finishes by handing back the address the browser was sent
// to. Two places start one: the Shadow votes page, through the running service
// (chatgpt_web.go), and `aqmasd vet chatgpt-login` in a terminal (chatgpt_cli.go). Either way the
// ID token is checked and the token file written by the service's user. The running service
// re-reads that file when it changes and refreshes the access token itself. Refresh tokens
// rotate, so exactly one program may hold a sign-in: every refresh and every write happens under
// an exclusive lock on <token_file>.lock, and the file is re-read under that lock first.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

const (
	// AuthKey and AuthChatGPT are the values of [openai] auth.
	AuthKey     = "key"
	AuthChatGPT = "chatgpt"
	// DefaultTokenFile is where the ChatGPT sign-in is kept (the service's state directory).
	DefaultTokenFile = "/var/lib/aqmas-vet/chatgpt.json"
	// OpenAIBaseURL is the only API origin the plan's token is sent to.
	OpenAIBaseURL = "https://api.openai.com"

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
	// chatgptAttemptTTL is how long a started sign-in waits for its callback.
	chatgptAttemptTTL = 15 * time.Minute
	// chatgptHTTPBound bounds one token-endpoint exchange (refresh, code); chatgptRevokeBound a
	// revocation.
	chatgptHTTPBound   = 30 * time.Second
	chatgptRevokeBound = 10 * time.Second
)

// errNotSignedIn is what a plan vetter without a sign-in reports. It is not called then.
var errNotSignedIn = errors.New("not signed in to ChatGPT: sign in on the Shadow votes page (or with `aqmasd vet chatgpt-login`)")

// errSignInDead: the refresh token was refused (expired, revoked, reused).
var errSignInDead = errors.New("ChatGPT sign-in expired or was revoked (OpenAI refused to renew it): sign out, then sign in again on the Shadow votes page")

// nonRetryableSharing are the error codes of token sharing that no retry or refresh can fix
// (OpenCode's list): the plan's limit, the account's eligibility, an unsupported request.
var nonRetryableSharing = []string{
	"subscription_sharing_usage_limit_exceeded",
	"subscription_sharing_workplace_individual_usage_limit_exceeded",
	"subscription_sharing_user_not_eligible",
	"subscription_sharing_unsupported_capability",
	"subscription_sharing_route_not_supported",
	"subscription_sharing_invalid_user",
	"chatpass_v2_scope_not_authorized",
	"chatpass_v2_invalid_authorization_context",
}

// planRefusal reports whether an error answer carries one of those codes.
func planRefusal(body []byte) bool {
	for _, c := range nonRetryableSharing {
		if bytes.Contains(body, []byte(c)) {
			return true
		}
	}
	return false
}

// chatgptToken is the token file. It holds a live credential: 0600, the service's user only, and
// never in a backup (the state directory is excluded; see LLM-VETTING.md §1). After a sign-out it
// keeps only the client and host IDs (no token), so that the next sign-in reuses the client
// OpenAI issued instead of registering another one.
type chatgptToken struct {
	ClientID     string    `json:"client_id"`
	HostID       string    `json:"host_id"`
	Subject      string    `json:"subject,omitempty"`
	Account      string    `json:"account,omitempty"` // the ID token's email, for the owner to recognise
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	Scopes       []string  `json:"scopes,omitempty"`
	SignedInAt   time.Time `json:"signed_in_at,omitzero"`
	RefreshedAt  time.Time `json:"refreshed_at,omitzero"`
	SignedOutAt  time.Time `json:"signed_out_at,omitzero"`
}

type chatgptTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

// signedOut reports whether err from readTokenFile means "no sign-in" (no file, or a signed-out
// file) rather than a broken one.
func signedOut(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotSignedIn)
}

// readTokenFile reads the sign-in. A signed-out file comes back with errNotSignedIn (and its IDs).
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
	err = json.Unmarshal(b, &t)
	clear(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: not a ChatGPT sign-in file", path)
	}
	if t.RefreshToken == "" && t.AccessToken == "" && t.ClientID != "" {
		return &t, st, errNotSignedIn
	}
	if t.ClientID == "" || t.RefreshToken == "" {
		return nil, nil, fmt.Errorf("%s: incomplete sign-in: sign in again", path)
	}
	return &t, st, nil
}

// savedIDs returns the client and host IDs of an earlier sign-in (signed out or not), if any.
func savedIDs(path string) (clientID, hostID string) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 64<<10 {
		return "", ""
	}
	var t struct {
		ClientID string `json:"client_id"`
		HostID   string `json:"host_id"`
	}
	_ = json.Unmarshal(b, &t)
	clear(b)
	return t.ClientID, t.HostID
}

// writeTokenFile replaces the file atomically (0600). The caller holds the lock.
func writeTokenFile(path string, t *chatgptToken) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	defer clear(b)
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

// signedOutStub is what a sign-out leaves: the IDs, no token.
func signedOutStub(t *chatgptToken, now time.Time) *chatgptToken {
	return &chatgptToken{ClientID: t.ClientID, HostID: t.HostID, SignedOutAt: now}
}

// chatgptAuth hands out access tokens for the service, refreshing them as needed.
//
// mu guards the state and is never held during network I/O, so the health never waits for a
// refresh. rmu serialises refreshes (and the retry of an unsaved one) within the process; the
// file lock serialises them with every other program.
type chatgptAuth struct {
	path   string
	issuer string
	client *http.Client
	now    func() time.Time
	log    *slog.Logger
	// save replaces writeTokenFile (tests make it fail).
	save func(path string, t *chatgptToken) error

	rmu sync.Mutex

	mu    sync.Mutex
	tok   *chatgptToken // nil: not signed in
	seen  bool          // mod and size describe the file as last read
	mod   time.Time
	size  int64
	stale bool // the API refused the current access token: refresh before the next call
	// unsaved: tok is a refresh the file never got (the write failed). unsavedFrom is the
	// refresh token of the sign-in it was refreshed from: the save is retried while the file
	// still holds that sign-in.
	unsaved     bool
	unsavedFrom string
	// dead is set when the issuer refused tok's refresh token: no call is made until the file
	// holds another sign-in.
	dead    bool
	errText string // the last refresh problem, for the health ("" after a success)
	errAt   time.Time
	readErr error // the file exists but cannot be used
}

func (a *chatgptAuth) logger() *slog.Logger {
	if a.log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return a.log
}

// loadLocked re-reads the file when its time or size changed (the refresh path re-reads it
// unconditionally under the file lock). A refresh that could not be saved keeps its tokens in
// memory while the file still holds the sign-in it replaced. Caller holds mu.
func (a *chatgptAuth) loadLocked() {
	st, err := os.Stat(a.path)
	if err != nil {
		a.tok, a.seen, a.unsaved, a.unsavedFrom, a.readErr = nil, false, false, "", nil
		if !errors.Is(err, os.ErrNotExist) {
			a.readErr = fmt.Errorf("ChatGPT sign-in file: %v", err)
		}
		return
	}
	if a.seen && st.ModTime().Equal(a.mod) && st.Size() == a.size {
		return
	}
	t, _, err := readTokenFile(a.path)
	a.seen, a.mod, a.size = true, st.ModTime(), st.Size()
	if err == nil && a.unsaved && t.RefreshToken == a.unsavedFrom {
		return // still the sign-in our unsaved refresh replaced: ours is newer
	}
	a.unsaved, a.unsavedFrom = false, ""
	switch {
	case signedOut(err):
		a.tok, a.readErr = nil, nil
	case err != nil:
		a.tok, a.readErr = nil, err
	default:
		a.adoptLocked(t)
	}
}

// adoptLocked takes a token read from the file. A sign-in other than the one that died revives
// the vetter.
func (a *chatgptAuth) adoptLocked(t *chatgptToken) {
	if a.tok == nil || a.tok.RefreshToken != t.RefreshToken {
		a.dead, a.errText = false, ""
	}
	a.tok, a.stale, a.readErr = t, false, nil
}

func (a *chatgptAuth) freshLocked() bool {
	return a.tok != nil && !a.stale && a.now().Add(chatgptRefreshMargin).Before(a.tok.ExpiresAt)
}

// ready reports whether the vetter may be called: signed in, and the sign-in not refused.
func (a *chatgptAuth) ready() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadLocked()
	return a.tok != nil && !a.dead
}

// status describes the sign-in for the health, without any token.
func (a *chatgptAuth) status() *vetapi.ChatGPTSignIn {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadLocked()
	si := &vetapi.ChatGPTSignIn{}
	switch {
	case a.readErr != nil:
		si.Error = a.readErr.Error()
	case a.tok == nil:
		si.Error = "not signed in"
	default:
		t := a.tok
		si.SignedIn, si.SignedInAt, si.ExpiresAt, si.Account = !a.dead, ts(t.SignedInAt), ts(t.ExpiresAt), t.Account
		if !t.RefreshedAt.IsZero() {
			si.RefreshedAt = ts(t.RefreshedAt)
		}
		if a.errText != "" {
			si.Error = ts(a.errAt) + " " + a.errText
		}
	}
	return si
}

func (a *chatgptAuth) noteErr(err error) {
	a.mu.Lock()
	a.errText, a.errAt = err.Error(), a.now()
	a.mu.Unlock()
}

// access returns a usable access token, refreshing it when it is about to expire or the API
// refused it. It runs before a call's own deadline starts: a refresh has its own bound and is
// never cut by the call's context (a rotation cut half-way loses the sign-in).
func (a *chatgptAuth) access(ctx context.Context) (string, error) {
	tok, need, err := a.quick()
	if !need {
		return tok, err
	}
	a.rmu.Lock()
	defer a.rmu.Unlock()
	if tok, need, err = a.quick(); !need {
		return tok, err // another worker refreshed meanwhile
	}
	return a.refresh(context.WithoutCancel(ctx))
}

// quick answers from memory when it can: need is true when a refresh (or a save retry) is due.
func (a *chatgptAuth) quick() (tok string, need bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loadLocked()
	switch {
	case a.readErr != nil:
		return "", false, a.readErr
	case a.tok == nil:
		return "", false, errNotSignedIn
	case a.dead:
		return "", false, errSignInDead
	case a.unsaved:
		return "", true, nil
	case a.freshLocked():
		return a.tok.AccessToken, false, nil
	}
	return "", true, nil
}

// refresh runs under rmu and the file lock: re-read the file, save an unsaved refresh, or
// refresh the sign-in the file holds.
func (a *chatgptAuth) refresh(ctx context.Context) (string, error) {
	unlock, err := lockFile(a.path + ".lock")
	if err != nil {
		return "", fmt.Errorf("ChatGPT sign-in lock: %w", err)
	}
	defer unlock()
	// Always re-read under the lock: whatever the file holds now is the truth, whatever its time.
	disk, st, rerr := readTokenFile(a.path)
	a.mu.Lock()
	cur, unsaved, from, stale := a.tok, a.unsaved, a.unsavedFrom, a.stale
	switch {
	case signedOut(rerr):
		// Signed out meanwhile: an unsaved refresh of the old sign-in is dropped.
		a.tok, a.unsaved, a.unsavedFrom, a.readErr, a.seen = nil, false, "", nil, false
		a.mu.Unlock()
		return "", errNotSignedIn
	case rerr != nil:
		a.mu.Unlock()
		return "", rerr
	}
	a.seen, a.mod, a.size = true, st.ModTime(), st.Size()
	base := disk
	// onDisk is the refresh token the file holds at each moment below: what an unsaved
	// refresh replaces (never the token that was there when we started, if a save succeeded since).
	onDisk := disk.RefreshToken
	switch {
	case unsaved && cur != nil && disk.RefreshToken == from:
		// The file still holds the sign-in our unsaved refresh came from: ours is the live one.
		a.mu.Unlock()
		base = cur
		if err := a.write(cur); err != nil {
			a.noteErr(fmt.Errorf("refreshed, but the sign-in file could not be written: %v", err))
			a.logger().Error("ChatGPT: the refreshed sign-in still cannot be saved; keeping it in memory", "err", err)
		} else {
			onDisk = cur.RefreshToken
			a.saved(cur)
		}
		if a.usable(cur, stale) {
			return cur.AccessToken, nil
		}
	case cur != nil && disk.RefreshToken == cur.RefreshToken:
		// The file holds what we hold: refresh it.
		a.mu.Unlock()
		base = cur
	default:
		// Another sign-in (or another program's refresh) was written meanwhile: use it, never
		// refresh the old one over it.
		a.adoptLocked(disk)
		a.unsaved, a.unsavedFrom = false, ""
		a.mu.Unlock()
		if a.usable(disk, false) {
			return disk.AccessToken, nil
		}
	}
	next, err := refreshChatGPT(ctx, a.client, a.issuer, base, a.now())
	if err != nil {
		a.noteErr(err)
		if errors.Is(err, errSignInDead) {
			a.mu.Lock()
			a.dead = true
			a.mu.Unlock()
		}
		return "", err
	}
	a.mu.Lock()
	a.tok, a.stale, a.dead, a.errText = next, false, false, ""
	a.mu.Unlock()
	if err := a.write(next); err != nil {
		// The old refresh token is spent: the new one exists only here now. Keep it, use it, and
		// save it at the next access (while the file still holds what it holds now).
		a.mu.Lock()
		a.unsaved, a.unsavedFrom = true, onDisk
		a.errText, a.errAt = "refreshed, but the sign-in file could not be written: "+err.Error(), a.now()
		a.mu.Unlock()
		a.logger().Error("ChatGPT: refreshed, but the sign-in could not be saved; keeping it in memory and retrying at the next call", "err", err)
		return next.AccessToken, nil
	}
	a.saved(next)
	return next.AccessToken, nil
}

// write saves the sign-in (save replaces writeTokenFile in tests).
func (a *chatgptAuth) write(t *chatgptToken) error {
	if a.save != nil {
		return a.save(a.path, t)
	}
	return writeTokenFile(a.path, t)
}

// unsavedToken is the live sign-in when only this process holds it (a refresh it could not
// save): a sign-in or a sign-out must revoke it too. nil otherwise.
func (a *chatgptAuth) unsavedToken() *chatgptToken {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.unsaved || a.tok == nil {
		return nil
	}
	t := *a.tok
	return &t
}

// dropMemory forgets the sign-in held in memory (after a sign-out); the file is read again.
func (a *chatgptAuth) dropMemory() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.tok, a.unsaved, a.unsavedFrom, a.seen, a.readErr = nil, false, "", false, nil
	a.mu.Unlock()
}

// deadRefresh is the refresh token OpenAI refused to renew ("" when none): a new sign-in does
// not revoke it again (whatever revoking it would do at OpenAI, it is of no use any more).
func (a *chatgptAuth) deadRefresh() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.dead || a.tok == nil {
		return ""
	}
	return a.tok.RefreshToken
}

// flush is called when the service stops: a refresh held only in memory is saved, or, when it
// still cannot be, revoked (it would be lost with the process and the file's token is spent).
func (a *chatgptAuth) flush(ctx context.Context) {
	if a.unsavedToken() == nil {
		return
	}
	a.rmu.Lock()
	defer a.rmu.Unlock()
	unlock, err := lockFile(a.path + ".lock")
	if err == nil {
		defer unlock()
	}
	t := a.unsavedToken()
	if t == nil {
		return
	}
	if disk, _, rerr := readTokenFile(a.path); err == nil && rerr == nil && disk.RefreshToken == a.unsavedFromValue() {
		if a.write(t) == nil {
			a.logger().Info("ChatGPT: the renewed sign-in was saved on the way out")
			return
		}
	}
	if rerr := revokeChatGPT(ctx, a.client, a.issuer, t); rerr != nil {
		a.logger().Error("ChatGPT: a renewed sign-in could neither be saved nor revoked; remove it under ChatGPT → Settings → Connected apps", "err", rerr)
		return
	}
	a.logger().Warn("ChatGPT: a renewed sign-in that could not be saved was revoked on the way out: sign out, then sign in again")
}

func (a *chatgptAuth) unsavedFromValue() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unsavedFrom
}

// usable: valid for the margin and not just refused by the API.
func (a *chatgptAuth) usable(t *chatgptToken, stale bool) bool {
	return !stale && a.now().Add(chatgptRefreshMargin).Before(t.ExpiresAt)
}

// saved records a successful write of t. The sign-in is matched by its refresh token, not by
// pointer: a reader (another worker, the health) that saw the new file first has already
// adopted a copy of it read from the file.
func (a *chatgptAuth) saved(t *chatgptToken) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, err := os.Stat(a.path); err == nil {
		a.mod, a.size = st.ModTime(), st.Size()
	}
	if a.tok != nil && a.tok.RefreshToken == t.RefreshToken {
		a.unsaved, a.unsavedFrom = false, ""
		if strings.HasPrefix(a.errText, "refreshed") {
			a.errText = ""
		}
	}
}

// invalidate makes the next call refresh first, when the API refused the access token that
// is still the current one (a 401 for a token another worker already replaced changes nothing).
func (a *chatgptAuth) invalidate(refused string) {
	a.mu.Lock()
	if a.tok != nil && refused != "" && a.tok.AccessToken == refused {
		a.stale = true
	}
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

// refreshChatGPT exchanges the refresh token. It has its own bound and ignores the caller's
// cancellation: a rotation must be read to the end once it was asked for.
func refreshChatGPT(ctx context.Context, client *http.Client, issuer string, old *chatgptToken, now time.Time) (*chatgptToken, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), chatgptHTTPBound)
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
			return nil, errSignInDead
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

// unusedLoopback returns a loopback callback address for a sign-in finished by paste. Nothing
// listens there: the browser fails to load it and the owner copies the address instead. The
// code in it is useless without the attempt's PKCE verifier.
func unusedLoopback() string {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return fmt.Sprintf("http://127.0.0.1:%d/auth/callback", 20000+int(binary.BigEndian.Uint16(b[:]))%40000)
}

type callback struct {
	code, state, clientID, errText string
}

// errBadCallback: the text is not the callback of this attempt; the attempt stays open.
var errBadCallback = errors.New("that is not the address the browser was sent to")

func parseCallback(raw string) (callback, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 16<<10 {
		return callback{}, fmt.Errorf("%w (too long)", errBadCallback)
	}
	var q url.Values
	if u, err := url.Parse(raw); err == nil && u.RawQuery != "" {
		q = u.Query()
	} else if v, err := url.ParseQuery(strings.TrimPrefix(raw, "?")); err == nil {
		q = v
	}
	if q == nil || (q.Get("code") == "" && q.Get("error") == "") {
		return callback{}, fmt.Errorf("%w (it contains code=... and state=...)", errBadCallback)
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

// chatgptAttempt is one started sign-in. Its verifier, state and nonce never leave the program
// that started it.
type chatgptAttempt struct {
	ID       string
	AuthURL  string
	Redirect string
	Expires  time.Time

	verifier, state, nonce string
	hostID, savedClient    string
}

// newChatGPTAttempt prepares a sign-in whose browser is sent to redirect.
func newChatGPTAttempt(o *OpenAIConfig, redirect string, now time.Time) (*chatgptAttempt, error) {
	if err := checkTokenDir(o.TokenFile); err != nil {
		return nil, err
	}
	savedClient, hostID := savedIDs(o.TokenFile)
	if hostID == "" {
		hostID = newHostID()
	}
	a := &chatgptAttempt{ID: randomB64(18), Redirect: redirect, Expires: now.Add(chatgptAttemptTTL),
		verifier: randomB64(32), state: randomB64(32), nonce: randomB64(32), hostID: hostID, savedClient: savedClient}
	sum := sha256.Sum256([]byte(a.verifier))
	q := url.Values{
		"client_id":             {chatgptRegistration},
		"ext_agent_host_id":     {hostID},
		"response_type":         {"code"},
		"redirect_uri":          {redirect},
		"scope":                 {chatgptScopes},
		"resource":              {chatgptResource},
		"state":                 {a.state},
		"nonce":                 {a.nonce},
		"code_challenge_method": {"S256"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	if savedClient != "" {
		q.Set("client_id", savedClient)
	} else {
		q.Set("agent_name_hint", chatgptAgentName)
	}
	a.AuthURL = o.AuthURL + "/api/accounts/authorize?" + q.Encode()
	return a, nil
}

// match checks that a callback belongs to this attempt. An error wrapping errBadCallback leaves
// the attempt usable; any other error ends it.
func (a *chatgptAttempt) match(cb callback) error {
	if cb.state != a.state {
		return fmt.Errorf("%w: it belongs to another sign-in attempt (state does not match)", errBadCallback)
	}
	if cb.errText != "" {
		return fmt.Errorf("sign-in refused: %s", cb.errText)
	}
	return nil
}

// chatgptResult is what a finished sign-in reports.
type chatgptResult struct {
	Token *chatgptToken
	// Revoked: the sign-in this one replaced was revoked at OpenAI (after the new one was
	// saved). RevokeError says why not, when there was one to revoke.
	Revoked     bool
	RevokeError string
}

// revokeAll revokes each distinct refresh token, best effort; it reports the first failure.
func revokeAll(ctx context.Context, client *http.Client, issuer string, toks ...*chatgptToken) (int, error) {
	seen := map[string]bool{}
	n := 0
	var first error
	for _, t := range toks {
		if t == nil || t.RefreshToken == "" || seen[t.RefreshToken] {
			continue
		}
		seen[t.RefreshToken] = true
		n++
		if err := revokeChatGPT(ctx, client, issuer, t); err != nil && first == nil {
			first = err
		}
	}
	return n, first
}

// complete exchanges the code, checks the token-sharing scope and the ID token, writes the token
// file under the lock (so no refresh of the old sign-in can overwrite the new one), and only
// then revokes the sign-in it replaced, best effort and outside the lock: a failed sign-in never
// costs the working one. Whatever fails after the exchange, the new refresh token is revoked.
// live is the running service's sign-in state (nil in the terminal command): a refresh it holds
// only in memory is revoked too.
func (a *chatgptAttempt) complete(ctx context.Context, o *OpenAIConfig, client *http.Client, cb callback, now func() time.Time, live *chatgptAuth) (*chatgptResult, error) {
	if err := a.match(cb); err != nil {
		return nil, err
	}
	if a.savedClient != "" && cb.clientID != "" && cb.clientID != a.savedClient {
		return nil, errors.New("ChatGPT returned a different client than this sign-in: sign out, then sign in again")
	}
	clientID := a.savedClient
	if clientID == "" {
		clientID = cb.clientID
	}
	if clientID == "" {
		return nil, errors.New("ChatGPT did not return a client ID (the pasted address has no client_id): sign in again")
	}
	ectx, cancel := context.WithTimeout(ctx, chatgptHTTPBound)
	defer cancel()
	status, body, err := postForm(ectx, client, o.AuthURL+"/api/accounts/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {cb.code},
		"code_verifier": {a.verifier},
		"redirect_uri":  {a.Redirect},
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
	// From here OpenAI has issued a live sign-in: any failure revokes it again.
	issued := &chatgptToken{ClientID: clientID, RefreshToken: r.RefreshToken}
	fail := func(err error) (*chatgptResult, error) {
		if rerr := revokeChatGPT(context.WithoutCancel(ctx), client, o.AuthURL, issued); rerr != nil {
			err = fmt.Errorf("%w (and revoking the half-made sign-in failed: remove “%s” under ChatGPT → Settings → Connected apps)", err, chatgptAgentName)
		}
		return nil, err
	}
	scopes := strings.Fields(r.Scope)
	if !slices.Contains(scopes, chatgptSharingScope) {
		return fail(errors.New("the sign-in finished without token sharing: sign in again and allow it (or use an API key)"))
	}
	if r.IDToken == "" {
		return fail(errors.New("the sign-in returned no ID token"))
	}
	claims, err := verifyIDToken(ectx, client, o.AuthURL, r.IDToken, clientID, a.nonce, now())
	if err != nil {
		return fail(err)
	}
	t := &chatgptToken{ClientID: clientID, HostID: a.hostID, Subject: claims.Sub, Account: claims.Email, AccessToken: r.AccessToken,
		RefreshToken: r.RefreshToken, ExpiresAt: now().Add(expiresIn(r.ExpiresIn)), Scopes: scopes, SignedInAt: now()}
	unlock, err := lockFile(o.TokenFile + ".lock")
	if err != nil {
		return fail(err)
	}
	old, _, oerr := readTokenFile(o.TokenFile)
	if oerr != nil || (old != nil && old.RefreshToken == live.deadRefresh()) {
		old = nil // nothing live to revoke
	}
	held := live.unsavedToken() // read under the lock: the service cannot refresh meanwhile
	if err := writeTokenFile(o.TokenFile, t); err != nil {
		unlock()
		return fail(err)
	}
	unlock()
	res := &chatgptResult{Token: t}
	if n, err := revokeAll(ctx, client, o.AuthURL, old, held); err != nil {
		res.RevokeError = err.Error()
	} else {
		res.Revoked = n > 0
	}
	return res, nil
}

// signOutChatGPT removes the sign-in (keeping the client and host IDs) under the lock, then
// revokes its refresh token outside it, so that the service's workers never wait for OpenAI.
// live (nil outside the service) adds a refresh the service holds only in memory. It returns
// false when there was no sign-in.
func signOutChatGPT(ctx context.Context, o *OpenAIConfig, client *http.Client, now time.Time, live *chatgptAuth) (bool, error) {
	unlock, err := lockFile(o.TokenFile + ".lock")
	if err != nil {
		return false, err
	}
	t, _, err := readTokenFile(o.TokenFile)
	held := live.unsavedToken()
	if signedOut(err) && held == nil {
		unlock()
		return false, nil
	}
	if err != nil && !signedOut(err) {
		unlock()
		return false, err
	}
	stubFrom := t
	if stubFrom == nil {
		stubFrom = held
	}
	err = writeTokenFile(o.TokenFile, signedOutStub(stubFrom, now))
	if err == nil {
		live.dropMemory() // the renewal held in memory is ended with the rest
	}
	unlock()
	if err != nil {
		return false, err
	}
	if _, err := revokeAll(ctx, client, o.AuthURL, t, held); err != nil {
		return true, fmt.Errorf("signed out here, but revoking the sign-in at OpenAI failed (%v): remove “%s” under ChatGPT → Settings → Connected apps", err, chatgptAgentName)
	}
	return true, nil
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

type idClaims struct {
	Sub, Email string
}

// verifyIDToken checks the ID token's RS256 signature against the issuer's JWKS and its iss,
// aud, exp, nonce and sub claims. It returns the subject and the email.
func verifyIDToken(ctx context.Context, client *http.Client, issuer, token, clientID, nonce string, now time.Time) (idClaims, error) {
	bad := func(why string) (idClaims, error) {
		return idClaims{}, fmt.Errorf("the sign-in returned an invalid ID token: %s", why)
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
		return idClaims{}, err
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
		Email string          `json:"email"`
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
	email := c.Email
	if len(email) > 254 || strings.ContainsAny(email, "\r\n\t") {
		email = ""
	}
	return idClaims{Sub: c.Sub, Email: email}, nil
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
	ctx, cancel := context.WithTimeout(ctx, chatgptRevokeBound)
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

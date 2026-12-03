package vet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// A sign-in that fails after OpenAI issued its tokens (here: the ID token's nonce) revokes the
// new refresh token and leaves the working sign-in alone: on disk, at OpenAI and in use.
func TestChatGPTFinishFailureKeepsOldSignIn(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI,
		token: signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))})
	h.push(true, nil, shadowScope("org-a"))
	f.set(func(f *fakeIssuer) { f.badNonce, f.codeAccess, f.codeRefresh = true, "access-new", "refresh-new" })
	if _, err := browserSignIn(t, h, f); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("finish: %v", err)
	}
	if r := f.revokedTokens(); !slices.Equal(r, []string{"refresh-new"}) {
		t.Fatalf("revoked: %v", r)
	}
	if disk, _, err := readTokenFile(h.tokenFile()); err != nil || disk.RefreshToken != "refresh-1" {
		t.Fatalf("file: %+v %v", disk, err)
	}
	f.set(func(f *fakeIssuer) {
		if !f.valid["refresh-1"] || f.valid["refresh-new"] {
			t.Errorf("at OpenAI: %v", f.valid)
		}
	})
	h.postInput(mkInput(inputSpec{object: "o1"}))
	h.waitCalls(1)
	if a := authsOf(h.fakes[vetapi.VetterOpenAI]); a[len(a)-1] != "Bearer access-1" {
		t.Fatalf("calls: %v", a)
	}
}

// failingSave fails the writes whose number (from 1) is listed.
type failingSave struct {
	mu   sync.Mutex
	n    int
	fail map[int]bool
}

func (s *failingSave) save(path string, t *chatgptToken) error {
	s.mu.Lock()
	s.n++
	bad := s.fail[s.n]
	s.mu.Unlock()
	if bad {
		return errors.New("disk full")
	}
	return writeTokenFile(path, t)
}

func planAuth(t *testing.T, f *fakeIssuer, now *time.Time, fail map[int]bool) (*chatgptAuth, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "chatgpt.json")
	if err := writeTokenFile(path, signedIn("access-1", "refresh-1", now.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	s := &failingSave{fail: fail}
	return &chatgptAuth{path: path, issuer: f.srv.URL, client: http.DefaultClient, now: func() time.Time { return *now }, save: s.save}, path
}

// Two failed saves around a successful one: the service must remember what the file holds after
// the successful save, or it would later take the spent token from the file.
func TestChatGPTTwoSaveFailures(t *testing.T) {
	f := newFakeIssuer(t)
	now := time.Now()
	// Write 1 (after the first refresh) fails, write 2 (the retry) works, write 3 (after the
	// second refresh) fails, write 4 works.
	a, path := planAuth(t, f, &now, map[int]bool{1: true, 3: true})
	if tok, err := a.access(t.Context()); err != nil || tok != "access-2" {
		t.Fatalf("first: %q %v", tok, err)
	}
	now = now.Add(2 * time.Hour) // access-2 has expired
	if tok, err := a.access(t.Context()); err != nil || tok != "access-3" {
		t.Fatalf("second: %q %v", tok, err)
	}
	if disk, _, _ := readTokenFile(path); disk.RefreshToken != "refresh-2" {
		t.Fatalf("after the second refresh the file holds %s", disk.RefreshToken)
	}
	// The next access saves refresh-3 instead of adopting the spent refresh-2 from the file.
	if tok, err := a.access(t.Context()); err != nil || tok != "access-3" {
		t.Fatalf("third: %q %v", tok, err)
	}
	if disk, _, _ := readTokenFile(path); disk.RefreshToken != "refresh-3" || f.refreshCount() != 2 {
		t.Fatalf("file %s after %d refreshes", disk.RefreshToken, f.refreshCount())
	}
	if !a.ready() {
		t.Fatal("the sign-in died")
	}
}

// A read of the file between a successful save and its bookkeeping (another worker's access,
// or the health) adopts the saved sign-in from the file: the save's old error must still clear.
func TestChatGPTSaveSeenByReaderClearsError(t *testing.T) {
	f := newFakeIssuer(t)
	now := time.Now()
	a, path := planAuth(t, f, &now, map[int]bool{1: true})
	if tok, err := a.access(t.Context()); err != nil || tok != "access-2" {
		t.Fatalf("first: %q %v", tok, err)
	}
	if s := a.status(); !strings.Contains(s.Error, "could not be written") {
		t.Fatalf("status after the failed save: %+v", s)
	}
	save := a.save
	a.save = func(p string, tk *chatgptToken) error {
		err := save(p, tk)
		// A time of its own, so the reader sees a changed file whatever the clock's granularity.
		later := time.Now().Add(time.Hour)
		if cerr := os.Chtimes(p, later, later); cerr != nil {
			t.Error(cerr)
		}
		a.status() // the reader, before the writer records the save
		return err
	}
	if tok, err := a.access(t.Context()); err != nil || tok != "access-2" {
		t.Fatalf("retry: %q %v", tok, err)
	}
	if disk, _, _ := readTokenFile(path); disk.RefreshToken != "refresh-2" || f.refreshCount() != 1 {
		t.Fatalf("file %s after %d refreshes", disk.RefreshToken, f.refreshCount())
	}
	if s := a.status(); s.Error != "" || !s.SignedIn {
		t.Fatalf("status after the save: %+v", s)
	}
}

// A refresh held only in memory is the live sign-in: signing out and signing in again revoke it.
func TestChatGPTRevokesUnsavedRefresh(t *testing.T) {
	f := newFakeIssuer(t)
	now := time.Now()
	a, path := planAuth(t, f, &now, map[int]bool{1: true})
	if _, err := a.access(t.Context()); err != nil {
		t.Fatal(err)
	}
	o := &OpenAIConfig{TokenFile: path, AuthURL: f.srv.URL}
	if had, err := signOutChatGPT(t.Context(), o, http.DefaultClient, now, a); !had || err != nil {
		t.Fatalf("sign-out: %v %v", had, err)
	}
	if r := f.revokedTokens(); !slices.Contains(r, "refresh-2") {
		t.Fatalf("the unsaved refresh was not revoked: %v", r)
	}
	if a.ready() {
		t.Fatal("still signed in")
	}

	// Again with a new sign-in instead of a sign-out.
	f2 := newFakeIssuer(t)
	a2, path2 := planAuth(t, f2, &now, map[int]bool{1: true})
	if _, err := a2.access(t.Context()); err != nil {
		t.Fatal(err)
	}
	o2 := &OpenAIConfig{TokenFile: path2, AuthURL: f2.srv.URL}
	att, err := newChatGPTAttempt(o2, "http://127.0.0.1:1/auth/callback", now)
	if err != nil {
		t.Fatal(err)
	}
	f2.set(func(f *fakeIssuer) { f.codeAccess, f.codeRefresh = "access-new", "refresh-new" })
	cb, err := parseCallback(f2.browse(att.AuthURL, nil))
	if err != nil {
		t.Fatal(err)
	}
	res, err := att.complete(t.Context(), o2, http.DefaultClient, cb, time.Now, a2)
	if err != nil || !res.Revoked {
		t.Fatalf("sign-in: %+v %v", res, err)
	}
	if r := f2.revokedTokens(); !slices.Contains(r, "refresh-2") || slices.Contains(r, "refresh-new") {
		t.Fatalf("revoked: %v", r)
	}
	if tok, err := a2.access(t.Context()); err != nil || tok != "access-new" {
		t.Fatalf("after the sign-in: %q %v", tok, err)
	}
}

// unsavedHarness is a running service whose renewed sign-in (refresh-2) exists only in memory:
// its state directory was read-only when it refreshed.
func unsavedHarness(t *testing.T, f *fakeIssuer) *harness {
	t.Helper()
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI, concurrency: 1,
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
	h.postInput(mkInput(inputSpec{object: "o1"}))
	h.waitCalls(1)
	if h.svc.vetters[vetapi.VetterOpenAI].chatgpt.unsavedToken() == nil {
		t.Fatal("no unsaved renewal")
	}
	return h
}

// The terminal's sign-out goes through the running service, which also revokes a renewal it
// holds only in memory; "revoked" is said only then.
func TestChatGPTLogoutThroughService(t *testing.T) {
	f := newFakeIssuer(t)
	h := unsavedHarness(t, f)
	if err := os.Chmod(filepath.Dir(h.tokenFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := chatgptLogoutCommand(cfg, &out, false); err != nil || !strings.Contains(out.String(), LogoutRevoked) {
		t.Fatalf("logout: %v %q", err, out.String())
	}
	if r := f.revokedTokens(); !slices.Contains(r, "refresh-2") {
		t.Fatalf("revoked: %v", r)
	}
	out.Reset()
	if err := chatgptLogoutCommand(cfg, &out, false); err != nil || strings.TrimSpace(out.String()) != LogoutNone {
		t.Fatalf("second logout: %v %q", err, out.String())
	}
}

// The terminal's sign-in goes through the running service too (paste only), re-prompting for an
// address of another attempt.
func TestChatGPTLoginThroughService(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI})
	pr, pw := io.Pipe()
	defer pw.Close()
	var out bytes.Buffer
	var mu sync.Mutex
	res, handled, err := loginViaService(t.Context(), vetapi.NewClient(h.socket), pr, &lockedWriter{w: &out, mu: &mu}, func(u string) {
		good := f.browse(u, nil)
		go io.WriteString(pw, strings.Replace(good, "state=", "state=x", 1)+"\n"+good+"\n")
	})
	if err != nil || !handled || !res.SignedIn || !res.TestOK {
		t.Fatalf("login: %v %v %+v", err, handled, res)
	}
	mu.Lock()
	text := out.String()
	mu.Unlock()
	if !strings.Contains(text, "another sign-in attempt") {
		t.Fatalf("output: %s", text)
	}
	// Nothing listening: the terminal falls back to holding the attempt itself.
	if _, handled, err := loginViaService(t.Context(), vetapi.NewClient(filepath.Join(t.TempDir(), "none.sock")), strings.NewReader(""), io.Discard, nil); handled || err != nil {
		t.Fatalf("not running: %v %v", handled, err)
	}
}

// A renewal held only in memory is saved when the service stops, or revoked when it still
// cannot be.
func TestChatGPTFlushOnStop(t *testing.T) {
	f := newFakeIssuer(t)
	h := unsavedHarness(t, f)
	h.stop()
	if r := f.revokedTokens(); !slices.Equal(r, []string{"refresh-2"}) {
		t.Fatalf("revoked on the way out: %v", r)
	}

	f2 := newFakeIssuer(t)
	h2 := unsavedHarness(t, f2)
	if err := os.Chmod(filepath.Dir(h2.tokenFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	h2.stop()
	if disk, _, err := readTokenFile(h2.tokenFile()); err != nil || disk.RefreshToken != "refresh-2" || len(f2.revokedTokens()) != 0 {
		t.Fatalf("saved on the way out: %+v %v %v", disk, err, f2.revokedTokens())
	}
}

// A sign-in OpenAI already refused is not revoked again by the next sign-in.
func TestChatGPTDeadSignInNotRevoked(t *testing.T) {
	f := newFakeIssuer(t)
	h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: f.srv.URL, noPrice: vetapi.VetterOpenAI, concurrency: 1,
		token: signedIn("access-x", "refresh-old", time.Now().Add(-time.Minute))})
	h.push(true, nil, shadowScope("org-a"))
	h.postInput(mkInput(inputSpec{object: "o1"}))
	waitFor(t, func() bool { return !h.svc.vetters[vetapi.VetterOpenAI].chatgpt.ready() })
	hl, err := h.client.Health(t.Context())
	if err != nil || !strings.Contains(hl.ChatGPT.Error, "sign out, then sign in again") {
		t.Fatalf("health: %v %+v", err, hl.ChatGPT)
	}
	if res, err := browserSignIn(t, h, f); err != nil || !res.SignedIn {
		t.Fatalf("sign-in: %+v %v", res, err)
	}
	if r := f.revokedTokens(); slices.Contains(r, "refresh-old") {
		t.Fatalf("the refused sign-in was revoked again: %v", r)
	}
}

// chatgpt-logout --forget signs out and deletes the file, also when [openai] uses an API key now
// (a sign-in left from an earlier plan setup).
func TestChatGPTLogoutForget(t *testing.T) {
	f := newFakeIssuer(t)
	oa := newFake(t, vetapi.VetterOpenAI, modelOpenAI)
	dir := t.TempDir()
	cfg := writeChatGPTConfig(t, dir, oa.srv.URL, f.srv.URL)
	if err := writeTokenFile(cfg.OpenAI.TokenFile, signedIn("access-1", "refresh-1", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := chatgptLogoutCommand(cfg, &out, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.OpenAI.TokenFile); !os.IsNotExist(err) {
		t.Fatalf("file kept: %v", err)
	}
	if r := f.revokedTokens(); !slices.Equal(r, []string{"refresh-1"}) {
		t.Fatalf("revoked: %v", r)
	}
}

// The service takes over the sockets systemd made (LISTEN_PID, LISTEN_FDS, LISTEN_FDNAMES).
func TestSocketActivation(t *testing.T) {
	if os.Getenv("AQMAS_ACTIVATION_CHILD") == "1" {
		lns, err := activationListeners()
		if err != nil || len(lns) != 1 || os.Getenv("LISTEN_FDS") != "" {
			fmt.Println("child:", len(lns), err)
			os.Exit(3)
		}
		c, err := lns[0].Accept()
		if err != nil {
			os.Exit(4)
		}
		io.WriteString(c, "taken over\n")
		c.Close()
		os.Exit(0)
	}
	dir, err := os.MkdirTemp("", "act")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "vet.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	file, err := ln.(*net.UnixListener).File()
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	// The shell's PID is the child's: exec keeps it, as systemd's LISTEN_PID names the service.
	cmd := exec.Command("sh", "-c", `LISTEN_PID=$$ exec "$0" -test.run='^TestSocketActivation$'`, os.Args[0])
	cmd.Env = append(os.Environ(), "AQMAS_ACTIVATION_CHILD=1", "LISTEN_FDS=1", "LISTEN_FDNAMES=broker")
	cmd.ExtraFiles = []*os.File{file}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	file.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	c.Close()
	if err := cmd.Wait(); err != nil || string(b) != "taken over\n" {
		t.Fatalf("child: %v %q %s", err, b, stdout.String())
	}
}

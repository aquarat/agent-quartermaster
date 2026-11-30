package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// fakeVetSocket answers the ChatGPT sign-in calls of the vetting service on a Unix socket.
type fakeVetSocket struct {
	mu     sync.Mutex
	calls  []string
	bodies []string
	// authorize is the sign-in address the fake hands out ("" = OpenAI's).
	authorize string
}

func (f *fakeVetSocket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	f.bodies = append(f.bodies, string(b))
	authorize := f.authorize
	f.mu.Unlock()
	if authorize == "" {
		authorize = "https://auth.openai.com/api/accounts/authorize?x=1"
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/health":
		io.WriteString(w, `{"enabled":true,"config_enabled":true,"auth":{"openai":"chatgpt"},"chatgpt":{"signed_in":false,"error":"not signed in"}}`)
	case "/v1/chatgpt/start":
		json.NewEncoder(w).Encode(map[string]string{"attempt": "AAAAAAAAAAAAAAAAAAAAAAAA", "authorize_url": authorize, "expires_at": "2026-11-30T12:15:00Z"})
	case "/v1/chatgpt/finish":
		io.WriteString(w, `{"signed_in":true,"account":"owner@example.com","test":"Test call: ok","test_ok":true,"revoked":false}`)
	case "/v1/chatgpt/signout":
		io.WriteString(w, `{"signed_in":false,"test_ok":false,"revoked":true}`)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeVetSocket) seen() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), append([]string(nil), f.bodies...)
}

func TestVettingChatGPTSignIn(t *testing.T) {
	e, _ := newVetEnv(t)
	e.setupOwner()
	dir, err := os.MkdirTemp("", "vs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "vet.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeVetSocket{}
	srv := &http.Server{Handler: fake}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	e.s.vet.api = vetapi.NewClient(sock)

	// Starting needs only the session; the attempt's secrets stay in the service.
	var start vetapi.ChatGPTStart
	mustStatus(t, "start", e.webDo("POST", "/api/ui/vetting/chatgpt/start", map[string]any{}, &start), 200)
	if start.Attempt != "AAAAAAAAAAAAAAAAAAAAAAAA" || !strings.HasPrefix(start.AuthorizeURL, "https://auth.openai.com/api/accounts/authorize?") {
		t.Fatalf("start: %+v", start)
	}
	// The owner's browser goes to OpenAI's sign-in page and nowhere else.
	for _, bad := range []string{"https://auth.example/api/accounts/authorize?x=1", "http://auth.openai.com/api/accounts/authorize?x=1",
		"https://auth.openai.com/other?x=1", "https://user@auth.openai.com/api/accounts/authorize?x=1"} {
		fake.mu.Lock()
		fake.authorize = bad
		fake.mu.Unlock()
		mustStatus(t, "start "+bad, e.webDo("POST", "/api/ui/vetting/chatgpt/start", map[string]any{}, nil), 409)
	}
	fake.mu.Lock()
	fake.authorize = ""
	fake.mu.Unlock()

	cb := "http://127.0.0.1:41234/auth/callback?code=c&state=s&client_id=x"
	signIn := func(callback string) challengeResp {
		var cr challengeResp
		mustStatus(t, "sign-in challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "sign-in", "id": "chatgpt",
			"params": map[string]any{"attempt": start.Attempt, "callback_sha256": vetCallbackHash(callback)}}, &cr), 200)
		uiCheck(t, cr)
		return cr
	}
	decideWith := func(cr challengeResp, callback string, out any) int {
		as, err := e.auth.AssertOptions(cr.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return e.webDo("POST", "/api/ui/vetting/decide", map[string]any{"challenge_id": cr.ChallengeID, "assertion": json.RawMessage(as), "callback": callback}, out)
	}
	cr := signIn(cb)
	if !strings.Contains(cr.Canonical, `"action":"sign-in"`) || !strings.Contains(cr.Canonical, `"params":"{\"attempt\":\"AAAAAAAAAAAAAAAAAAAAAAAA\",\"callback_sha256\":\"`+vetCallbackHash(cb)+`\"}"`) {
		t.Fatalf("canonical: %s", cr.Canonical)
	}
	// Another address than the one signed is not handed to the service.
	mustStatus(t, "other address", decideWith(cr, cb+"&x=1", nil), 400)
	if calls, _ := fake.seen(); strings.Contains(strings.Join(calls, " "), "finish") {
		t.Fatal("an unsigned address reached the service")
	}
	var v vetView
	mustStatus(t, "sign in", decideWith(signIn(cb), cb, &v), 200)
	if v.SignIn == nil || !v.SignIn.SignedIn || v.SignIn.Account != "owner@example.com" || !v.SignIn.TestOK {
		t.Fatalf("view: %+v", v.SignIn)
	}
	calls, bodies := fake.seen()
	var fin vetapi.ChatGPTFinish
	for i, c := range calls {
		if c == "POST /v1/chatgpt/finish" {
			_ = json.Unmarshal([]byte(bodies[i]), &fin)
		}
	}
	if fin.Attempt != start.Attempt || fin.Callback != cb {
		t.Fatalf("finish: %+v", fin)
	}

	// Malformed sign-ins are refused at the challenge.
	for _, p := range []map[string]any{
		{"attempt": "short", "callback_sha256": vetCallbackHash(cb)},
		{"attempt": start.Attempt, "callback_sha256": "nothex"},
		{"attempt": start.Attempt, "callback_sha256": vetCallbackHash(cb), "extra": 1},
	} {
		mustStatus(t, "bad sign-in", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "sign-in", "id": "chatgpt", "params": p}, nil), 400)
	}
	mustStatus(t, "sign-in of another id", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "sign-in", "id": "anthropic",
		"params": map[string]any{"attempt": start.Attempt, "callback_sha256": vetCallbackHash(cb)}}, nil), 400)

	// Signing out is signed too; an address belongs only to a sign-in.
	var out challengeResp
	mustStatus(t, "sign-out challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "sign-out", "id": "chatgpt", "params": map[string]any{}}, &out), 200)
	if !strings.Contains(out.Canonical, `"params":"{}"`) {
		t.Fatalf("sign-out canonical: %s", out.Canonical)
	}
	mustStatus(t, "sign-out with an address", decideWith(out, cb, nil), 400)
	mustStatus(t, "sign-out challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "sign-out", "id": "chatgpt", "params": map[string]any{}}, &out), 200)
	mustStatus(t, "sign out", e.decide("/api/ui/vetting", "decide", out, &v), 200)
	if v.SignIn == nil || !v.SignIn.Revoked {
		t.Fatalf("sign-out view: %+v", v.SignIn)
	}
	var audits int
	if err := e.s.store.DB().QueryRow(`SELECT COUNT(*) FROM audit WHERE action IN ('vetting_chatgpt_start','vetting_chatgpt_sign_in','vetting_chatgpt_sign_out')`).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("audit rows: %d %v", audits, err)
	}

	// Without a connection to the service nothing answers 200.
	e.s.vet.api = nil
	mustStatus(t, "start without the service", e.webDo("POST", "/api/ui/vetting/chatgpt/start", map[string]any{}, nil), 409)
	mustStatus(t, "sign-in without the service", decideWith(signIn(cb), cb, nil), 409)
	mustStatus(t, "sign-out challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "sign-out", "id": "chatgpt", "params": map[string]any{}}, &out), 200)
	mustStatus(t, "sign-out without the service", e.decide("/api/ui/vetting", "decide", out, nil), 409)
	_ = api.OK{}
}

// refusingVet is a vetting service the broker cannot open.
type refusingVet struct {
	fakeVet
	err error
}

func (r *refusingVet) PutSettings(context.Context, vetapi.Settings) error { return r.err }

// The broker records whether it reaches the socket, for the runner's check through setup-facts.
func TestVettingReachFact(t *testing.T) {
	e, _ := newVetEnv(t)
	ctx := t.Context()
	e.s.vet.push(ctx)
	f, err := SetupFacts(e.cfg.DataDir)
	if err != nil || f.Vetting == nil || f.Vetting.State != "ok" || f.Vetting.At == "" {
		t.Fatalf("facts: %+v %v", f.Vetting, err)
	}
	denied := &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.EACCES)}
	e.s.vet.client = &refusingVet{err: denied}
	e.s.vet.push(ctx)
	if f, _ = SetupFacts(e.cfg.DataDir); f.Vetting == nil || f.Vetting.State != "permission" || !strings.Contains(f.Vetting.Detail, "permission denied") {
		t.Fatalf("facts after a refusal: %+v", f.Vetting)
	}
	e.s.vet.client = &refusingVet{err: &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.ENOENT)}}
	e.s.vet.push(ctx)
	if f, _ = SetupFacts(e.cfg.DataDir); f.Vetting.State != "unavailable" {
		t.Fatalf("facts without a socket: %+v", f.Vetting)
	}

	// The two vetting tasks are listed for the Shadow votes page, not the Setup queue.
	e.setupOwner()
	var sv setupView
	mustStatus(t, "setup", e.webDo("GET", "/api/ui/setup", nil, &sv), 200)
	groups := map[string]string{}
	for _, tk := range sv.Tasks {
		groups[tk.ID] = tk.Group
	}
	if groups["vetting-setup"] != "vetting" || groups["vetting-remove"] != "vetting" {
		t.Fatalf("tasks: %v", groups)
	}
}

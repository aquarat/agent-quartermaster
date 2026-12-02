package server

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// fakePushService is a push service on 127.0.0.1 that decrypts what it receives with the
// browser's key, like a user agent would. Every subscription on it shares that key.
type fakePushService struct {
	t      *testing.T
	srv    *httptest.Server
	ua     *ecdh.PrivateKey
	auth   []byte
	mu     sync.Mutex
	status map[string]int // by path; default 201
	got    chan pushMsg
	header http.Header
}

type pushMsg struct {
	V      int        `json:"v"`
	Title  string     `json:"title"`
	Body   string     `json:"body"`
	URL    string     `json:"url"`
	Total  int        `json:"total"`
	Items  []pushItem `json:"items"`
	Test   bool       `json:"test"`
	Notice bool       `json:"notice"`
	raw    string
	path   string
}

func newFakePush(t *testing.T) *fakePushService {
	f := &fakePushService{t: t, status: map[string]int{}, got: make(chan pushMsg, 64)}
	f.ua, _ = ecdh.P256().GenerateKey(rand.Reader)
	f.auth = make([]byte, 16)
	rand.Read(f.auth)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		st, ok := f.status[r.URL.Path]
		if !ok {
			st = http.StatusCreated
		}
		f.header = r.Header.Clone()
		f.mu.Unlock()
		if st/100 == 2 {
			pt := f.open(body)
			var m pushMsg
			if err := json.Unmarshal(pt, &m); err != nil {
				t.Errorf("payload %q: %v", pt, err)
			}
			m.raw, m.path = string(pt), r.URL.Path
			f.got <- m
		}
		w.WriteHeader(st)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePushService) setStatus(path string, st int) {
	f.mu.Lock()
	f.status[path] = st
	f.mu.Unlock()
}

func (f *fakePushService) open(msg []byte) []byte {
	t := f.t
	salt, idlen := msg[:16], int(msg[20])
	if binary.BigEndian.Uint32(msg[16:20]) != 4096 || idlen != 65 {
		t.Fatal("bad aes128gcm header")
	}
	as, err := ecdh.P256().NewPublicKey(msg[21 : 21+idlen])
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := f.ua.ECDH(as)
	info := append(append([]byte("WebPush: info\x00"), f.ua.PublicKey().Bytes()...), msg[21:21+idlen]...)
	prkKey, _ := hkdf.Extract(sha256.New, secret, f.auth)
	ikm, _ := hkdf.Expand(sha256.New, prkKey, string(info), 32)
	prk, _ := hkdf.Extract(sha256.New, ikm, salt)
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	block, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(block)
	pt, err := gcm.Open(nil, nonce, msg[21+idlen:], nil)
	if err != nil || len(pt) == 0 || pt[len(pt)-1] != 2 {
		t.Fatalf("cannot decrypt push: %v", err)
	}
	return pt[:len(pt)-1]
}

func (f *fakePushService) next(t *testing.T) pushMsg {
	t.Helper()
	select {
	case m := <-f.got:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no push arrived")
	}
	return pushMsg{}
}

// none checks that nothing arrives for a while.
func (f *fakePushService) none(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case m := <-f.got:
		t.Fatalf("unexpected push to %s: %s", m.path, m.raw)
	case <-time.After(d):
	}
}

func (f *fakePushService) subscription(path string) map[string]any {
	return map[string]any{
		"endpoint":       f.srv.URL + path,
		"expirationTime": nil,
		"keys":           map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(f.ua.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(f.auth)},
		"label":          "Firefox on Linux",
	}
}

// usePush points the broker's sender at the fake service and makes coalescing quick.
func (e *env) usePush(f *fakePushService) {
	p := e.s.push
	p.sender.Client, p.sender.AllowPrivate = f.srv.Client(), true
	p.mu.Lock()
	p.window, p.gap = 20*time.Millisecond, 0
	p.mu.Unlock()
}

func (e *env) allowPushTests() {
	e.s.push.mu.Lock()
	clear(e.s.push.tested)
	e.s.push.changes = nil
	e.s.push.mu.Unlock()
}

// fakeNtfy records ntfy notices.
type fakeNtfy struct {
	mu     sync.Mutex
	titles []string
	bodies []string
}

func (n *fakeNtfy) start(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		n.mu.Lock()
		n.titles = append(n.titles, r.Header.Get("Title"))
		n.bodies = append(n.bodies, string(b))
		n.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/topic"
}

// waitFor returns the first ntfy body containing s.
func (n *fakeNtfy) waitFor(t *testing.T, s string) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		n.mu.Lock()
		for _, b := range n.bodies {
			if strings.Contains(b, s) {
				n.mu.Unlock()
				return b
			}
		}
		n.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no ntfy notice with %q; got %q", s, n.bodies)
	return ""
}

func (n *fakeNtfy) count(s string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, b := range n.bodies {
		if strings.Contains(b, s) {
			c++
		}
	}
	return c
}

func validKeys(t *testing.T) map[string]string {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	return map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(ua.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(make([]byte, 16))}
}

func TestPushSubscriptions(t *testing.T) {
	e := newEnv(t)
	if st := e.webDo("GET", "/api/ui/notifications", nil, nil); st != 401 {
		t.Fatalf("without a session: %d", st)
	}
	e.setupOwner()
	var v api.Notifications
	mustStatus(t, "view", e.webDo("GET", "/api/ui/notifications", nil, &v), 200)
	if !v.Push.Available || len(v.Push.Subscriptions) != 0 || v.Push.MaxSubscriptions != MaxPushSubscriptions || v.Ntfy.Configured {
		t.Fatalf("%+v", v)
	}
	if k, err := base64.RawURLEncoding.DecodeString(v.Push.VAPIDPublicKey); err != nil || len(k) != 65 || k[0] != 4 {
		t.Fatalf("vapid key %q", v.Push.VAPIDPublicKey)
	}
	keys := validKeys(t)
	for _, bad := range []map[string]any{
		{"endpoint": "https://127.0.0.1/x", "keys": keys, "label": "x"},
		{"endpoint": "http://push.example.net/x", "keys": keys, "label": "x"},
		{"endpoint": "https://push.example.net/x", "keys": map[string]string{"p256dh": "AAAA", "auth": keys["auth"]}, "label": "x"},
		{"endpoint": "https://push.example.net/x", "keys": keys, "label": ""},
		{"endpoint": "https://push.example.net/x", "keys": keys, "label": "a‮b"},
	} {
		if st := e.webDo("POST", "/api/ui/notifications/push/subscribe", bad, nil); st != 400 {
			t.Fatalf("%v accepted: %d", bad, st)
		}
	}
	sub := map[string]any{"endpoint": "https://push.example.net/sub/1", "keys": keys, "label": "Safari on iPhone"}
	var r1, r2 api.PushSubscribed
	mustStatus(t, "subscribe", e.webDo("POST", "/api/ui/notifications/push/subscribe", sub, &r1), 200)
	mustStatus(t, "again", e.webDo("POST", "/api/ui/notifications/push/subscribe", sub, &r2), 200)
	if !r1.Created || r2.Created || r1.ID != r2.ID {
		t.Fatalf("upsert: %+v %+v", r1, r2)
	}
	req, _ := http.NewRequest("GET", e.web.URL+"/api/ui/notifications", nil)
	req.Header.Set("Cookie", sessionCookie+"="+e.sess)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if bytes.Contains(raw, []byte("/sub/1")) {
		t.Fatal("the endpoint (a capability) is in the view")
	}
	json.Unmarshal(raw, &v)
	h := sha256.Sum256([]byte("https://push.example.net/sub/1"))
	if len(v.Push.Subscriptions) != 1 || v.Push.Subscriptions[0].Service != "push.example.net" || v.Push.Subscriptions[0].Label != "Safari on iPhone" || v.Push.Subscriptions[0].EndpointSHA256 != hex.EncodeToString(h[:]) {
		t.Fatalf("%s", raw)
	}
	for i := 2; i <= MaxPushSubscriptions; i++ {
		if i%4 == 0 {
			e.allowPushTests() // the change limit is tested on its own below
		}
		s := map[string]any{"endpoint": "https://push.example.net/sub/" + string(rune('a'+i)), "keys": keys, "label": "b"}
		mustStatus(t, "fill", e.webDo("POST", "/api/ui/notifications/push/subscribe", s, nil), 200)
	}
	e.allowPushTests()
	over := map[string]any{"endpoint": "https://push.example.net/sub/over", "keys": keys, "label": "b"}
	mustStatus(t, "over the cap", e.webDo("POST", "/api/ui/notifications/push/subscribe", over, nil), 409)
	mustStatus(t, "remove", e.webDo("POST", "/api/ui/notifications/push/"+r1.ID+"/remove", map[string]any{}, nil), 200)
	mustStatus(t, "remove again", e.webDo("POST", "/api/ui/notifications/push/"+r1.ID+"/remove", map[string]any{}, nil), 404)
	mustStatus(t, "room again", e.webDo("POST", "/api/ui/notifications/push/subscribe", over, nil), 200)
	// CSRF rules apply as everywhere.
	b, _ := json.Marshal(sub)
	req, _ = http.NewRequest("POST", e.web.URL+"/api/ui/notifications/push/subscribe", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", sessionCookie+"="+e.sess)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
		t.Fatalf("no X-Aqmas header: %v %v", resp.StatusCode, err)
	}
	var audit struct {
		Recent []api.AuditEntry `json:"recent"`
	}
	e.webDo("GET", "/api/ui/state", nil, &audit)
	var acts []string
	for _, a := range audit.Recent {
		acts = append(acts, a.Action)
	}
	if j := strings.Join(acts, " "); !strings.Contains(j, "push_subscribe") || !strings.Contains(j, "push_remove") || strings.Contains(j, "/sub/") {
		t.Fatalf("audit %v", acts)
	}
}

// Additions and removals are limited, so a stolen session cannot flood ntfy with tripwires.
func TestPushChangeLimit(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	keys := validKeys(t)
	var ids []string
	for i := 0; i < subChangesMax; i++ {
		var r api.PushSubscribed
		mustStatus(t, "add", e.webDo("POST", "/api/ui/notifications/push/subscribe", map[string]any{"endpoint": "https://push.example.net/c/" + string(rune('a'+i)), "keys": keys, "label": "b"}, &r), 200)
		ids = append(ids, r.ID)
	}
	mustStatus(t, "one more", e.webDo("POST", "/api/ui/notifications/push/subscribe", map[string]any{"endpoint": "https://push.example.net/c/z", "keys": keys, "label": "b"}, nil), 429)
	mustStatus(t, "remove", e.webDo("POST", "/api/ui/notifications/push/"+ids[0]+"/remove", map[string]any{}, nil), 429)
	// Re-registering a known browser is not a change.
	mustStatus(t, "refresh", e.webDo("POST", "/api/ui/notifications/push/subscribe", map[string]any{"endpoint": "https://push.example.net/c/a", "keys": keys, "label": "b"}, nil), 200)
}

func TestPushSnapshotForNewRequests(t *testing.T) {
	f := newFakePush(t)
	e := newEnv(t)
	e.setupOwner()
	e.usePush(f)
	var sub api.PushSubscribed
	mustStatus(t, "subscribe", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/1"), &sub), 200)

	_, csr := newCSR(t, "hosta")
	var er api.EnrollResponse
	if st, err := agentDo(t, e.agentClient(nil), "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: "hosta", CSRPEM: csr, Note: "n"}, &er); err != nil || st != 201 {
		t.Fatalf("enroll %d %v", st, err)
	}
	m := f.next(t)
	if m.V != 1 || m.Total != 1 || m.Title != "aqmas: 1 request waiting" || m.URL != "/#r="+er.ID || len(m.Items) != 1 || m.Items[0].Kind != "enrollment" || m.Items[0].Host != "hosta" || m.Items[0].Ref != ref(er.ID) || m.Body != "hosta: to enrol · Ref "+ref(er.ID) {
		t.Fatalf("%+v", m)
	}
	f.mu.Lock()
	hdr := f.header
	f.mu.Unlock()
	if hdr.Get("Topic") != "aqmas-pending" || hdr.Get("Urgency") != "high" || hdr.Get("TTL") != "600" || !strings.HasPrefix(hdr.Get("Authorization"), "vapid t=") {
		t.Fatalf("headers %v", hdr)
	}

	c := e.agentClient(ptr(e.enrollHost("hostb")))
	f.next(t) // hostb's enrolment, approved since
	_, line := newSSHKey(t)
	const why = "rotate-the-secret-in-PLAIN-words"
	var rc api.RequestCreated
	if st, err := agentDo(t, c, "POST", e.agent.URL+"/v1/requests", api.AccessRequest{Kind: "ssh", SSH: &api.SSHRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line},
		Reason: why, TTLSeconds: 600, Requester: api.Requester{Tool: "other", User: "alice"}}, &rc); err != nil || st != 201 {
		t.Fatalf("request %d %v", st, err)
	}
	// The snapshot counts everything still waiting: hosta's enrolment and the request.
	m = f.next(t)
	if m.Total != 2 || m.Title != "aqmas: 2 requests waiting" || m.URL != "/" || len(m.Items) != 2 || m.Items[0].ID != rc.ID || m.Items[0].Kind != "ssh" || m.Items[1].ID != er.ID {
		t.Fatalf("%+v", m)
	}
	if m.Body != "hostb: SSH access; hosta: to enrol" {
		t.Fatalf("body %q", m.Body)
	}
	if strings.Contains(m.raw, why) || strings.Contains(m.raw, "db-1") || strings.Contains(m.raw, "alice") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
	var v api.Notifications
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	if v.Push.Subscriptions[0].LastSuccessAt == nil || v.Push.Subscriptions[0].LastError != "" {
		t.Fatalf("delivery not recorded: %+v", v.Push.Subscriptions[0])
	}

	// A failing service is recorded.
	f.setStatus("/push/1", http.StatusForbidden)
	mustStatus(t, "test 403", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, nil), 502)
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	if s := v.Push.Subscriptions[0]; s.LastFailureAt == nil || s.LastError != "HTTP 403" {
		t.Fatalf("failure not recorded: %+v", s)
	}
	mustStatus(t, "test too soon", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, nil), 429)
	e.allowPushTests()
	f.setStatus("/push/1", http.StatusCreated)
	var tested api.PushTested
	mustStatus(t, "test ok", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, &tested), 200)
	if m := f.next(t); !m.Test || m.URL != "/#/settings" || tested.Status != 201 {
		t.Fatalf("test push %+v %+v", m, tested)
	}
}

// A new browser is announced on ntfy and to the browsers already enabled, with where it was
// added from; a re-registration of a known browser (same endpoint, or a rotated one naming its
// predecessor) is not; a browser its push service forgot is announced as gone.
func TestPushTripwires(t *testing.T) {
	f := newFakePush(t)
	var nt fakeNtfy
	e := newEnv(t)
	e.s.notify.TopicURL = nt.start(t)
	e.setupOwner()
	e.usePush(f)
	var first api.PushSubscribed
	mustStatus(t, "first", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/first"), &first), 200)
	nt.waitFor(t, "a new browser")
	f.none(t, 100*time.Millisecond) // nobody else to tell

	// A second browser: the first one hears of it, with the address Cloudflare reported.
	sec := f.subscription("/push/second")
	sec["label"] = "Chrome on Windows"
	b, _ := json.Marshal(sec)
	req, _ := http.NewRequest("POST", e.web.URL+"/api/ui/notifications/push/subscribe", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aqmas", "1")
	req.Header.Set("Cookie", sessionCookie+"="+e.sess)
	req.Header.Set("Cf-Connecting-Ip", "203.0.113.77")
	req.Header.Set("Cf-Ipcountry", "NL")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("second: %v %v", resp.StatusCode, err)
	}
	var second api.PushSubscribed
	json.NewDecoder(resp.Body).Decode(&second)
	resp.Body.Close()
	m := f.next(t)
	if m.path != "/push/first" || !m.Notice || m.URL != "/#/settings" || !strings.Contains(m.Body, `"Chrome on Windows"`) || !strings.Contains(m.Body, "from 203.0.113.77 (NL) at ") {
		t.Fatalf("tripwire push %+v", m)
	}
	if body := nt.waitFor(t, "Chrome on Windows"); !strings.Contains(body, "203.0.113.77 (NL)") {
		t.Fatalf("ntfy %q", body)
	}
	f.none(t, 100*time.Millisecond)

	// Re-registrations are quiet: the same endpoint again, and a rotated endpoint.
	before := nt.count("a new browser")
	mustStatus(t, "same again", e.webDo("POST", "/api/ui/notifications/push/subscribe", sec, nil), 200)
	rot := f.subscription("/push/second-rotated")
	rot["label"] = "whatever the worker says"
	rot["replaces"] = f.srv.URL + "/push/second"
	var rotated api.PushSubscribed
	mustStatus(t, "rotated", e.webDo("POST", "/api/ui/notifications/push/subscribe", rot, &rotated), 200)
	if rotated.Created || rotated.ID != second.ID {
		t.Fatalf("rotation made a new browser: %+v", rotated)
	}
	f.none(t, 200*time.Millisecond)
	if nt.count("a new browser") != before {
		t.Fatal("a re-registration was announced")
	}
	var v api.Notifications
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	h := sha256.Sum256([]byte(f.srv.URL + "/push/second-rotated"))
	if len(v.Push.Subscriptions) != 2 || v.Push.Subscriptions[1].Label != "Chrome on Windows" || v.Push.Subscriptions[1].EndpointSHA256 != hex.EncodeToString(h[:]) {
		t.Fatalf("%+v", v.Push.Subscriptions)
	}
	// "replaces" naming an endpoint nobody knows is a new browser, announced.
	other := f.subscription("/push/third")
	other["replaces"] = "https://push.example.net/not-ours"
	var third api.PushSubscribed
	mustStatus(t, "third", e.webDo("POST", "/api/ui/notifications/push/subscribe", other, &third), 200)
	if !third.Created {
		t.Fatal("an unknown predecessor passed for a re-registration")
	}
	for range 2 {
		if m := f.next(t); !m.Notice {
			t.Fatalf("%+v", m)
		}
	}

	// Removal is announced to the rest.
	mustStatus(t, "remove", e.webDo("POST", "/api/ui/notifications/push/"+third.ID+"/remove", map[string]any{}, nil), 200)
	for range 2 {
		if m := f.next(t); !m.Notice || !strings.Contains(m.Body, "turned off") {
			t.Fatalf("%+v", m)
		}
	}
	nt.waitFor(t, "turned off")

	// The push service forgets the second browser: it is dropped and the first one is told.
	f.setStatus("/push/second-rotated", http.StatusGone)
	e.allowPushTests()
	mustStatus(t, "test gone", e.webDo("POST", "/api/ui/notifications/push/"+second.ID+"/test", map[string]any{}, nil), 410)
	m = f.next(t)
	if m.path != "/push/first" || !m.Notice || !strings.Contains(m.Body, "stopped receiving notifications") {
		t.Fatalf("%+v", m)
	}
	nt.waitFor(t, "stopped receiving notifications")
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	if len(v.Push.Subscriptions) != 1 {
		t.Fatal("a gone subscription was kept")
	}
}

// Env releases had no notice before; now they go through the same path as every request.
func TestPushForEnvRelease(t *testing.T) {
	f := newFakePush(t)
	v := newVault(t)
	v.usePush(f)
	mustStatus(t, "subscribe", v.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/env"), nil), 200)
	v.createSecret(secretID, "tailnet", "Tailnet API key", "TAILNET_API_KEY", "tskey-sentinel-push", "", "")
	rel, st := v.ask(v.agent, "client-a/paas/tailnet", "process")
	mustStatus(t, "env request", st, 200)
	m := f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != rel.ID || m.Items[0].Kind != "env-release" || m.Items[0].Host != "workload" || m.URL != "/#r="+rel.ID {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, "tailnet") || strings.Contains(m.raw, "API key") || strings.Contains(m.raw, "sentinel") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
}

// A GitHub grant request (ws/github) waits in gh_requests: it is announced and counted in the
// snapshot with kind "github", and the push names no repository.
func TestPushForGitHub(t *testing.T) {
	f := newFakePush(t)
	v := newVault(t)
	v.usePush(f)
	mustStatus(t, "subscribe", v.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/gh"), nil), 200)
	up := httptest.NewServer(&ghUpstream{})
	defer up.Close()
	v.s.gh.base = up.URL
	v.ghCreate("dddddddddddddddddddddddddddddddd", "gh", ghMainToken, "")
	req, st := v.ghAsk(v.agent, "client-a/paas/gh", []string{"acme/web"}, "read", nil, 0)
	mustStatus(t, "github request", st, 200)
	m := f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != req.ID || m.Items[0].Kind != "github" || m.Items[0].Host != "workload" || m.Body != "workload: GitHub access · Ref "+ref(req.ID) {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, "acme") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
}

// A pending exec request (ws/exec-kind) is announced with kind "exec"; the push names neither
// the target nor the command.
func TestPushForExec(t *testing.T) {
	f := newFakePush(t)
	x := newExecEnv(t)
	x.usePush(f)
	mustStatus(t, "subscribe", x.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/exec"), nil), 200)
	rc, _, st := x.ask("db-1", "alice", []string{"systemctl", "status", "nginx.service"}, nil)
	mustStatus(t, "exec request", st, 201)
	m := f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != rc.ID || m.Items[0].Kind != "exec" || m.Items[0].Host != "workload" {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, "nginx") || strings.Contains(m.raw, "db-1") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
}

// The push counts what the Approvals page lists: an SSH request for a target whose
// certificates are not address-bound is named as such (in ntfy too); a maintenance task queued
// while the bastion feature is off is not counted (the page does not show it).
func TestPushListsWhatThePageShows(t *testing.T) {
	f := newFakePush(t)
	var nt fakeNtfy
	e := newEnvWith(t, unboundConfig(t), nil)
	e.s.notify.TopicURL = nt.start(t)
	e.setupOwner()
	c := e.agentClient(ptr(e.enrollHost("hosta")))
	organise(t, e)
	e.usePush(f)
	mustStatus(t, "subscribe", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/u"), nil), 200)
	nt.waitFor(t, "a new browser")
	// A pending task while the bastion feature does not serve (the page lists none then).
	e.s.bastionOn = false
	_, err := e.s.store.DB().Exec(`INSERT INTO setup_requests(id,host_id,host_name,peer_address,task,params,reason,requester_json,status,created_at,expires_at) SELECT '01SETUPOFF',id,name,'127.0.0.1','disk-usage','{}','x','{}','pending',?,? FROM hosts WHERE name='hosta'`,
		e.clock.Now().UnixMilli(), e.clock.Now().Add(time.Hour).UnixMilli())
	requireNoError(t, err)
	rc, _, st := e.request(c, "forgejo", "git", 600)
	mustStatus(t, "request", st, 201)
	m := f.next(t)
	if m.Total != 1 || len(m.Items) != 1 || m.Items[0].ID != rc.ID || m.Items[0].Kind != "ssh-unbound" || m.Body != "hosta: SSH access NOT bound to its address · Ref "+ref(rc.ID) {
		t.Fatalf("%+v", m)
	}
	nt.waitFor(t, "certificate NOT bound to its address")
}

func TestPushCoalesces(t *testing.T) {
	f := newFakePush(t)
	e := newEnv(t)
	e.setupOwner()
	e.usePush(f)
	e.s.push.mu.Lock()
	e.s.push.window = 300 * time.Millisecond
	e.s.push.mu.Unlock()
	mustStatus(t, "subscribe", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/2"), nil), 200)
	for _, name := range []string{"h-a", "h-b", "h-c"} {
		_, csr := newCSR(t, name)
		if st, err := agentDo(t, e.agentClient(nil), "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: name, CSRPEM: csr, Note: "n"}, nil); err != nil || st != 201 {
			t.Fatalf("enroll %d %v", st, err)
		}
	}
	m := f.next(t)
	if m.Title != "aqmas: 3 requests waiting" || m.Total != 3 || len(m.Items) != 3 || m.URL != "/" {
		t.Fatalf("%+v", m)
	}
	f.none(t, 400*time.Millisecond)
}

func TestSnapshotPayload(t *testing.T) {
	var snap []store.PendingNote
	for i := 0; i < 50; i++ {
		snap = append(snap, store.PendingNote{ID: strings.Repeat("x", 26), Host: strings.Repeat("h", 200), Kind: pkSSHHandout})
	}
	b := snapshotPayload(snap)
	var m pushMsg
	if err := json.Unmarshal(b, &m); err != nil || len(b) > 3000 || m.Total != 50 || len(m.Items) != pushListed || !strings.HasSuffix(m.Body, "; …") {
		t.Fatalf("%d bytes: %s", len(b), b)
	}
	b = snapshotPayload([]store.PendingNote{{ID: "bad id\"", Host: "", Kind: pkSSH}})
	json.Unmarshal(b, &m)
	if m.URL != "/" || m.Items[0].Host != "a host" {
		t.Fatalf("%s", b)
	}
	if h := cleanHost("ho‮st\x07\n"); h != "host" {
		t.Fatalf("cleanHost %q", h)
	}
}

// aqmasd notice-topic: a sealed broker's topic lives in notice_channel and is followed live;
// the old topic hears of a change first.
func TestNoticeTopicCommand(t *testing.T) {
	plain := testConfig(t.TempDir())
	if _, err := SetNoticeTopic(plain, "https://ntfy.example.com/x", time.Now()); err == nil {
		t.Fatal("an unsealed broker took a database topic")
	}
	v := newVault(t)
	for _, bad := range []string{"http://ntfy.example.com/x", "ftp://ntfy.example.com/x", "https://user:pw@ntfy.example.com/x", "ntfy.example.com/x", "https://ntfy.example.com/a\nb", "https://ntfy.example.com/aqmas-\xff\xfe"} {
		if _, err := SetNoticeTopic(v.cfg, bad, time.Now()); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	var old fakeNtfy
	oldURL := old.start(t)
	oldURL = strings.Replace(oldURL, "http://", "https://", 1) // the stored value must be https
	if _, err := v.s.store.DB().Exec(`INSERT INTO notice_channel VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET topic_url=excluded.topic_url`, oldURL); err != nil {
		t.Fatal(err)
	}
	// The old topic is not reachable over https here: the change goes ahead with a warning.
	warn, err := SetNoticeTopic(v.cfg, "https://ntfy.example.com/long-random-topic", time.Now())
	if err != nil || !strings.Contains(warn, "could not") {
		t.Fatalf("%q %v", warn, err)
	}
	v.s.refreshNoticeTopic(t.Context())
	var n api.Notifications
	mustStatus(t, "view", v.webDo("GET", "/api/ui/notifications", nil, &n), 200)
	if !n.Ntfy.Configured || n.Ntfy.Host != "ntfy.example.com" || n.Ntfy.Source != "database" {
		t.Fatalf("%+v", n.Ntfy)
	}
	var detail string
	if err := v.s.store.DB().QueryRow(`SELECT group_concat(detail) FROM audit WHERE action LIKE 'notice_topic_%'`).Scan(&detail); err != nil || strings.Contains(detail, "long-random-topic") || !strings.Contains(detail, "host=ntfy.example.com") {
		t.Fatalf("audit %q %v", detail, err)
	}
	if _, err := SetNoticeTopic(v.cfg, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	v.s.refreshNoticeTopic(t.Context())
	v.webDo("GET", "/api/ui/notifications", nil, &n)
	if n.Ntfy.Configured {
		t.Fatal("clearing the topic did not turn ntfy off")
	}
}

// The announcement to the old topic itself, with a reachable server.
func TestNoticeTopicAnnouncesToOld(t *testing.T) {
	var old fakeNtfy
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		old.mu.Lock()
		old.bodies = append(old.bodies, string(b))
		old.mu.Unlock()
	}))
	defer srv.Close()
	if err := announceTopicChange(t.Context(), srv.Client(), srv.URL+"/old", "https://aqmas.example.com", "ntfy.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if old.count("ntfy.example.com") != 1 {
		t.Fatalf("%q", old.bodies)
	}
}

func TestNtfyVisibleAndTest(t *testing.T) {
	var nt fakeNtfy
	e := newEnv(t)
	e.setupOwner()
	mustStatus(t, "test without a topic", e.webDo("POST", "/api/ui/notifications/ntfy/test", map[string]any{}, nil), 409)
	e.s.notify.SetTopic(strings.Replace(nt.start(t), "/topic", "/secret-topic-name", 1))
	var v api.Notifications
	req, _ := http.NewRequest("GET", e.web.URL+"/api/ui/notifications", nil)
	req.Header.Set("Cookie", sessionCookie+"="+e.sess)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	json.Unmarshal(raw, &v)
	if !v.Ntfy.Configured || v.Ntfy.Host != "127.0.0.1" || v.Ntfy.Source != "config" || bytes.Contains(raw, []byte("secret-topic-name")) {
		t.Fatalf("%s", raw)
	}
	mustStatus(t, "ntfy test", e.webDo("POST", "/api/ui/notifications/ntfy/test", map[string]any{}, nil), 200)
	mustStatus(t, "ntfy test too soon", e.webDo("POST", "/api/ui/notifications/ntfy/test", map[string]any{}, nil), 429)
	nt.mu.Lock()
	defer nt.mu.Unlock()
	if len(nt.titles) != 1 || nt.titles[0] != "aqmas: test notification" {
		t.Fatalf("%v", nt.titles)
	}
}

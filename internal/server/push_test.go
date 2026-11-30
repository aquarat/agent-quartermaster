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
)

// fakePushService is a push service on 127.0.0.1 that decrypts what it receives with the
// browser's key, like a user agent would.
type fakePushService struct {
	t      *testing.T
	srv    *httptest.Server
	ua     *ecdh.PrivateKey
	auth   []byte
	mu     sync.Mutex
	status int
	got    chan pushMsg
	header http.Header
}

type pushMsg struct {
	V     int        `json:"v"`
	Title string     `json:"title"`
	Body  string     `json:"body"`
	URL   string     `json:"url"`
	Items []pushItem `json:"items"`
	Test  bool       `json:"test"`
	raw   string
}

func newFakePush(t *testing.T) *fakePushService {
	f := &fakePushService{t: t, status: http.StatusCreated, got: make(chan pushMsg, 32)}
	f.ua, _ = ecdh.P256().GenerateKey(rand.Reader)
	f.auth = make([]byte, 16)
	rand.Read(f.auth)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		st := f.status
		f.header = r.Header.Clone()
		f.mu.Unlock()
		if st/100 == 2 {
			pt := f.open(body)
			var m pushMsg
			if err := json.Unmarshal(pt, &m); err != nil {
				t.Errorf("payload %q: %v", pt, err)
			}
			m.raw = string(pt)
			f.got <- m
		}
		w.WriteHeader(st)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePushService) setStatus(st int) { f.mu.Lock(); f.status = st; f.mu.Unlock() }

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
		s := map[string]any{"endpoint": "https://push.example.net/sub/" + string(rune('a'+i)), "keys": keys, "label": "b"}
		mustStatus(t, "fill", e.webDo("POST", "/api/ui/notifications/push/subscribe", s, nil), 200)
	}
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

func TestPushForNewRequests(t *testing.T) {
	f := newFakePush(t)
	e := newEnv(t)
	e.setupOwner()
	e.usePush(f)
	var sub api.PushSubscribed
	mustStatus(t, "subscribe", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/1"), &sub), 200)

	key, csr := newCSR(t, "hosta")
	_ = key
	var er api.EnrollResponse
	if st, err := agentDo(t, e.agentClient(nil), "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: "hosta", CSRPEM: csr, Note: "n"}, &er); err != nil || st != 201 {
		t.Fatalf("enroll %d %v", st, err)
	}
	m := f.next(t)
	if m.V != 1 || m.Title != "aqmas: 1 request waiting" || m.URL != "/#r="+er.ID || len(m.Items) != 1 || m.Items[0].Kind != "enrollment" || m.Items[0].Host != "hosta" || m.Items[0].Ref != ref(er.ID) {
		t.Fatalf("%+v", m)
	}
	f.mu.Lock()
	hdr := f.header
	f.mu.Unlock()
	if hdr.Get("Topic") != "aqmas-pending" || hdr.Get("Urgency") != "high" || hdr.Get("TTL") != "600" || !strings.HasPrefix(hdr.Get("Authorization"), "vapid t=") {
		t.Fatalf("headers %v", hdr)
	}

	c := e.agentClient(ptr(e.enrollHost("hostb")))
	f.next(t) // hostb's enrolment
	pub, line := newSSHKey(t)
	_ = pub
	const why = "rotate-the-secret-in-PLAIN-words"
	var rc api.RequestCreated
	if st, err := agentDo(t, c, "POST", e.agent.URL+"/v1/requests", api.AccessRequest{Kind: "ssh", SSH: &api.SSHRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line},
		Reason: why, TTLSeconds: 600, Requester: api.Requester{Tool: "other", User: "alice"}}, &rc); err != nil || st != 201 {
		t.Fatalf("request %d %v", st, err)
	}
	m = f.next(t)
	if len(m.Items) != 1 || m.Items[0].ID != rc.ID || m.Items[0].Kind != "ssh" || m.Body != "hostb wants SSH access · Ref "+ref(rc.ID) {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, why) || strings.Contains(m.raw, "db-1") || strings.Contains(m.raw, "alice") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
	var v api.Notifications
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	if v.Push.Subscriptions[0].LastSuccessAt == nil || v.Push.Subscriptions[0].LastError != "" {
		t.Fatalf("delivery not recorded: %+v", v.Push.Subscriptions[0])
	}

	// A failing service is recorded; a gone subscription is dropped.
	f.setStatus(http.StatusForbidden)
	mustStatus(t, "test 403", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, nil), 502)
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	if s := v.Push.Subscriptions[0]; s.LastFailureAt == nil || s.LastError != "HTTP 403" {
		t.Fatalf("failure not recorded: %+v", s)
	}
	mustStatus(t, "test too soon", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, nil), 429)
	e.s.push.mu.Lock()
	clear(e.s.push.tested)
	e.s.push.mu.Unlock()
	f.setStatus(http.StatusCreated)
	var tested api.PushTested
	mustStatus(t, "test ok", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, &tested), 200)
	if m := f.next(t); !m.Test || m.URL != "/#/settings" || tested.Status != 201 {
		t.Fatalf("test push %+v %+v", m, tested)
	}
	e.s.push.mu.Lock()
	clear(e.s.push.tested)
	e.s.push.mu.Unlock()
	f.setStatus(http.StatusGone)
	mustStatus(t, "test gone", e.webDo("POST", "/api/ui/notifications/push/"+sub.ID+"/test", map[string]any{}, nil), 410)
	e.webDo("GET", "/api/ui/notifications", nil, &v)
	if len(v.Push.Subscriptions) != 0 {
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
	if len(m.Items) != 1 || m.Items[0].ID != rel.ID || m.Items[0].Kind != "env-release" || m.Items[0].Host != "workload" || m.URL != "/#r="+rel.ID {
		t.Fatalf("%+v", m)
	}
	if strings.Contains(m.raw, "tailnet") || strings.Contains(m.raw, "API key") || strings.Contains(m.raw, "sentinel") {
		t.Fatalf("payload says too much: %s", m.raw)
	}
}

func TestPushCoalesces(t *testing.T) {
	f := newFakePush(t)
	e := newEnv(t)
	e.setupOwner()
	e.usePush(f)
	e.s.push.mu.Lock()
	e.s.push.window = 200 * time.Millisecond
	e.s.push.mu.Unlock()
	mustStatus(t, "subscribe", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/2"), nil), 200)
	for _, id := range []string{"AAAAAAAAAAAA", "BBBBBBBBBBBB", "CCCCCCCCCCCC"} {
		e.s.announce(notice{ID: id, Host: "h-" + id[:1], Kind: pkSign})
	}
	m := f.next(t)
	if m.Title != "aqmas: 3 requests waiting" || len(m.Items) != 3 || m.URL != "/" || m.Body != "h-A: signatures; h-B: signatures; h-C: signatures" {
		t.Fatalf("%+v", m)
	}
	select {
	case extra := <-f.got:
		t.Fatalf("burst sent more than one push: %+v", extra)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestPushPayloadBounded(t *testing.T) {
	var items []pushItem
	for i := 0; i < pushQueueMax; i++ {
		items = append(items, pushItem{ID: strings.Repeat("x", 26), Host: strings.Repeat("h", 200), Kind: pkSSHHandout})
	}
	if b := pushPayload(items); len(b) > 3000 || !json.Valid(b) {
		t.Fatalf("%d bytes", len(b))
	}
	b := pushPayload([]pushItem{{ID: "bad id\"", Host: "", Kind: pkSSH}})
	var m pushMsg
	json.Unmarshal(b, &m)
	if m.URL != "/" || m.Items[0].Host != "a host" {
		t.Fatalf("%s", b)
	}
	if h := cleanHost("ho‮st\x07\n"); h != "host" {
		t.Fatalf("cleanHost %q", h)
	}
}

// aqmasd notice-topic: a sealed broker's topic lives in notice_channel and is followed live.
func TestNoticeTopicCommand(t *testing.T) {
	plain := testConfig(t.TempDir())
	if err := SetNoticeTopic(plain, "https://ntfy.example.com/x", time.Now()); err == nil {
		t.Fatal("an unsealed broker took a database topic")
	}
	v := newVault(t)
	for _, bad := range []string{"ftp://ntfy.example.com/x", "https://user:pw@ntfy.example.com/x", "ntfy.example.com/x", "https://ntfy.example.com/a\nb"} {
		if err := SetNoticeTopic(v.cfg, bad, time.Now()); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := SetNoticeTopic(v.cfg, "https://ntfy.example.com/long-random-topic", time.Now()); err != nil {
		t.Fatal(err)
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
	if err := SetNoticeTopic(v.cfg, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	v.s.refreshNoticeTopic(t.Context())
	v.webDo("GET", "/api/ui/notifications", nil, &n)
	if n.Ntfy.Configured {
		t.Fatal("clearing the topic did not turn ntfy off")
	}
}

func TestNtfyVisibleAndTest(t *testing.T) {
	var mu sync.Mutex
	var titles []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		titles = append(titles, r.Header.Get("Title"))
		mu.Unlock()
	}))
	defer ntfy.Close()
	e := newEnv(t)
	e.setupOwner()
	mustStatus(t, "test without a topic", e.webDo("POST", "/api/ui/notifications/ntfy/test", map[string]any{}, nil), 409)
	e.s.notify.TopicURL = ntfy.URL + "/secret-topic-name"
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
	mu.Lock()
	defer mu.Unlock()
	if len(titles) != 1 || titles[0] != "aqmas: test notification" {
		t.Fatalf("%v", titles)
	}
}

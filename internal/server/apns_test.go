package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

func TestAppleInterruptionLevel(t *testing.T) {
	for _, tc := range []struct {
		id, kind, level string
	}{
		{"request1", pkSign, "time-sensitive"},
		{"request2", "enrollment", ""},
		{"", "", ""},
	} {
		body := applePayload(store.PendingNote{Kind: tc.kind, ID: tc.id, Host: "private-host"})
		var data struct {
			APS map[string]string `json:"aps"`
		}
		if json.Unmarshal(body, &data) != nil || data.APS["interruption-level"] != tc.level ||
			strings.Contains(string(body), "private-host") {
			t.Errorf("incorrect notification for kind %q", tc.kind)
		}
	}
}

type appleTransport func(*http.Request) (*http.Response, error)

func (f appleTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestApplePendingSigning(t *testing.T) {
	v := newVault(t)
	key := v.createSigner("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "release-key", "ed25519", "")
	sign, st := v.askSign(v.agent, key, 0, 0, signItemFor(key.scheme, "notes.txt", []byte("fixture")))
	mustStatus(t, "request", st, 200)
	var got struct {
		Pending []struct {
			ID, Kind string
			Expires  int64
		}
		Channel string
	}
	mustStatus(t, "pending", v.web("GET", "/api/ui/mobile/inbox", nil, &got), 200)
	if len(got.Pending) != 1 || got.Pending[0].ID != sign.ID || got.Pending[0].Kind != "sign" || got.Pending[0].Expires != sign.Deadline || got.Channel != "" {
		t.Fatal("missing sealed signing request or wrong deadline")
	}
	mustStatus(t, "disabled", v.web("POST", "/api/ui/mobile/register", map[string]string{}, nil), 409)
	v.approveSign(key, sign, 0, 1)
	mustStatus(t, "refresh", v.web("GET", "/api/ui/mobile/inbox", nil, &got), 200)
	if len(got.Pending) != 0 {
		t.Fatal("approved request remained in inbox")
	}
}

// appleConfig is a test configuration with an APNs provider and its key file (mode 0600).
func appleConfig(t *testing.T) (*config.Config, *ecdsa.PrivateKey) {
	t.Helper()
	cfg := testConfig(t.TempDir())
	cfg.APNS = config.APNS{Team: "ABCD123456", Key: "EFGH123456", File: filepath.Join(cfg.DataDir, "key.p8"), Topic: "com.example.app", Environment: "sandbox"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.APNS.File, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return cfg, key
}

// The provider key is read like the other credential files: a key other users can read, or
// one reached through a symbolic link, stops the start.
func TestAppleKeyFile(t *testing.T) {
	cfg, _ := appleConfig(t)
	if err := os.Chmod(cfg.APNS.File, 0644); err != nil {
		t.Fatal(err)
	}
	if s, err := New(Options{Config: cfg}); err == nil {
		s.Close()
		t.Fatal("a group- and world-readable key was accepted")
	} else if !strings.Contains(err.Error(), "apns key_file") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("error should name the key file only: %v", err)
	}
	if err := os.Chmod(cfg.APNS.File, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(cfg.DataDir, "link.p8")
	if err := os.Symlink(cfg.APNS.File, link); err != nil {
		t.Fatal(err)
	}
	cfg.APNS.File = link
	if s, err := New(Options{Config: cfg}); err == nil {
		s.Close()
		t.Fatal("a key behind a symbolic link was accepted")
	}
}

func TestAppleDelivery(t *testing.T) {
	cfg, key := appleConfig(t)
	const path = "/api/ui/mobile/"
	token := strings.Repeat("ab", 32)
	next := strings.Repeat("cd", 32)
	calls := make(chan *http.Request, 10)
	status := make(chan int, 10)
	transport := appleTransport(func(r *http.Request) (*http.Response, error) {
		calls <- r
		select {
		case st := <-status:
			return &http.Response{StatusCode: st, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	e := newEnvWith(t, cfg, func(o *Options) { o.HTTPClient = &http.Client{Transport: transport} })
	body := map[string]string{"channel": "sandbox:com.example.app", "installation": strings.Repeat("12", 16), "token": token}
	mustStatus(t, "no session", e.webDo("POST", path+"register", body, nil), 401)
	e.setupOwner()
	mustStatus(t, "register", e.webDo("POST", path+"register", body, nil), 200)
	mustStatus(t, "idempotent", e.webDo("POST", path+"register", body, nil), 200)
	body["channel"] = "production:com.example.app"
	mustStatus(t, "wrong channel", e.webDo("POST", path+"register", body, nil), 400)
	body["channel"] = "sandbox:com.example.app"
	// Nothing is sent until Run holds the data directory and starts the loop.
	e.s.apple.mu.Lock()
	started := e.s.apple.cancel != nil
	e.s.apple.mu.Unlock()
	if started || len(calls) != 0 {
		t.Fatal("APNs loop ran before Run")
	}
	e.s.runApple(t.Context())
	_, csr := newCSR(t, "hosta")
	var er api.EnrollResponse
	if st, err := agentDo(t, e.agentClient(nil), "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: "hosta", CSRPEM: csr, Note: "private"}, &er); err != nil || st != 201 {
		t.Fatalf("enroll %d %v", st, err)
	}
	read := func(want string) {
		t.Helper()
		select {
		case r := <-calls:
			if r.URL.String() != "https://api.sandbox.push.apple.com/3/device/"+want || r.Header.Get("apns-topic") != cfg.APNS.Topic || r.Header.Get("apns-push-type") != "alert" || r.Header.Get("apns-collapse-id") != er.ID {
				t.Fatal("wrong destination or alert headers")
			}
			exp, _ := strconv.ParseInt(r.Header.Get("apns-expiration"), 10, 64)
			if exp <= e.s.now().Unix() {
				t.Fatal("missing expiration")
			}
			j, err := jwt.Parse(strings.TrimPrefix(r.Header.Get("Authorization"), "bearer "), func(*jwt.Token) (any, error) { return &key.PublicKey, nil }, jwt.WithIssuer(cfg.APNS.Team), jwt.WithValidMethods([]string{"ES256"}))
			if err != nil || !j.Valid || j.Header["kid"] != cfg.APNS.Key {
				t.Fatal("invalid provider signature")
			}
			data, _ := io.ReadAll(r.Body)
			var payload map[string]any
			if json.Unmarshal(data, &payload) != nil || len(payload) != 2 || payload["request"] != er.ID || strings.Contains(string(data), "hosta") || strings.Contains(string(data), "private") {
				t.Fatal("incorrect or identifying payload")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no APNs call")
		}
	}
	read(token)
	status <- 503
	e.s.wakeApple()
	read(token)
	status <- 200
	wait := func(query string, n int) {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for {
			var count int
			if err := e.s.store.DB().QueryRow(query).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count == n {
				return
			}
			if time.Now().After(until) {
				t.Fatal("unexpected persisted state")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait("SELECT count(*) FROM apple_sent", 1)
	if err := e.s.flushApple(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatal("duplicate alert")
	}
	body["token"] = next
	mustStatus(t, "rotate", e.webDo("POST", path+"register", body, nil), 200)
	read(next)
	status <- 410
	wait("SELECT count(*) FROM apple_devices", 0)
	// A new device and a token Apple refused are audited (and announced); a new token for
	// the same installation is audited only.
	for action, n := range map[string]int{"apple_register": 1, "apple_reregister": 1, "apple_expired": 1} {
		wait("SELECT count(*) FROM audit WHERE action='"+action+"' AND object='apple:121212'", n)
	}
	mustStatus(t, "remove", e.webDo("POST", path+"remove", body, nil), 200)
}

// Apple's answers: which retire the token, which stop the whole flush, and what the log may say.
func TestAppleSendOutcomes(t *testing.T) {
	cfg, key := appleConfig(t)
	token := strings.Repeat("ef", 32)
	for _, c := range []struct {
		status       int
		reason       string
		want         appleResult
		providerWide bool
	}{
		{200, "", accepted, false},
		{410, "Unregistered", retired, false},
		{400, "BadDeviceToken", retired, false},
		{400, "DeviceTokenNotForTopic", retired, false},
		{400, "BadCollapseId", retryApple, false},
		{403, "InvalidProviderToken", retryApple, true},
		{429, "TooManyProviderTokenUpdates", retryApple, true},
		{503, "ServiceUnavailable", retryApple, true},
		{0, "", retryApple, true}, // Apple not reached
	} {
		a := &applePush{cfg: cfg.APNS, key: key, client: &http.Client{Transport: appleTransport(func(r *http.Request) (*http.Response, error) {
			if c.status == 0 {
				return nil, errors.New("dial tcp: lookup for " + r.URL.String())
			}
			return &http.Response{StatusCode: c.status, Body: io.NopCloser(strings.NewReader(`{"reason":"` + c.reason + `"}`))}, nil
		})}}
		res, why := a.send(t.Context(), token, store.PendingNote{ID: "abc", Until: time.Now().Add(time.Minute).UnixMilli()})
		if res != c.want || res != accepted && why.providerWide() != c.providerWide {
			t.Fatalf("HTTP %d %s: result %d, provider-wide %v", c.status, c.reason, res, why.providerWide())
		}
		if strings.Contains(why.Error(), token) || res != accepted && c.status != 0 && !strings.Contains(why.Error(), c.reason) {
			t.Fatalf("HTTP %d: log text %q", c.status, why.Error())
		}
	}
}

// Settings → Notifications lists every Apple device registration (never its token or
// installation id) and removes one by its list id, so a device registered with a stolen
// session can be removed without that device: guarded, audited and announced like a browser's
// removal; its delivery records go and it gets no more alerts; other devices and browsers stay;
// registering it again is a new device, announced and counted again.
func TestAppleDeviceList(t *testing.T) {
	cfg, _ := appleConfig(t)
	var mu sync.Mutex
	sent := map[string]int{} // device token -> alerts Apple accepted
	transport := appleTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.sandbox.push.apple.com" {
			return http.DefaultTransport.RoundTrip(r) // ntfy
		}
		mu.Lock()
		sent[path.Base(r.URL.Path)]++
		mu.Unlock()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	alerts := func(token string) int {
		mu.Lock()
		defer mu.Unlock()
		return sent[token]
	}
	var nt fakeNtfy
	f := newFakePush(t)
	e := newEnvWith(t, cfg, func(o *Options) { o.HTTPClient = &http.Client{Transport: transport} })
	e.s.notify.TopicURL = nt.start(t)
	const remove = "/api/ui/notifications/apple/"
	mustStatus(t, "no session", e.webDo("POST", remove+"x/remove", map[string]any{}, nil), 401)
	e.setupOwner()
	e.usePush(f)

	const channel = "sandbox:com.example.app"
	instA, instB, instOld := strings.Repeat("a1", 16), strings.Repeat("b2", 16), strings.Repeat("c3", 16)
	tokA, tokA2, tokB, tokOld := strings.Repeat("ab", 32), strings.Repeat("ac", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	register := func(inst, token string, hdr map[string]string) int {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"channel": channel, "installation": inst, "token": token})
		req, _ := http.NewRequest("POST", e.web.URL+"/api/ui/mobile/register", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aqmas", "1")
		req.Header.Set("Cookie", sessionCookie+"="+e.sess)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	mustStatus(t, "register A", register(instA, tokA, nil), 200)
	e.clock.Advance(time.Minute)
	mustStatus(t, "register B", register(instB, tokB, map[string]string{"Cf-Connecting-Ip": "203.0.113.9", "Cf-Ipcountry": "NL"}), 200)
	// A row an earlier build stored, on another channel: listed, gets no alerts.
	if _, err := e.s.store.DB().Exec("INSERT INTO apple_devices(channel,installation,token,id) VALUES('production:com.example.app',?,?,'0123456789abcdef0123456789abcdef')", instOld, tokOld); err != nil {
		t.Fatal(err)
	}
	// A browser, after the devices (so it hears only of what follows).
	var browser api.PushSubscribed
	mustStatus(t, "browser", e.webDo("POST", "/api/ui/notifications/push/subscribe", f.subscription("/push/b"), &browser), 200)
	e.allowPushTests()

	view := func() api.AppleView {
		t.Helper()
		req, _ := http.NewRequest("GET", e.web.URL+"/api/ui/notifications", nil)
		req.Header.Set("Cookie", sessionCookie+"="+e.sess)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("view: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		for _, secret := range []string{instA, instB, instOld, tokA, tokA2, tokB, tokOld} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("the view shows an installation id or a token: %s", raw)
			}
		}
		var v api.Notifications
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v.Apple
	}
	v := view()
	if !v.Available || v.Channel != channel || v.MaxDevices != store.MaxAppleDevices || len(v.Devices) != 3 {
		t.Fatalf("view %+v", v)
	}
	old, a, b := v.Devices[0], v.Devices[1], v.Devices[2] // oldest first; no time sorts first
	hA := sha256.Sum256([]byte(instA))
	switch {
	case a.Ref != "A1A1A1" || a.Environment != "sandbox" || a.Topic != "com.example.app" || !a.Active || a.From != "127.0.0.1" ||
		a.CreatedAt == nil || a.UpdatedAt == nil || !a.CreatedAt.Equal(*a.UpdatedAt) || a.InstallationSHA256 != hex.EncodeToString(hA[:]):
		t.Fatalf("device A %+v", a)
	case b.Ref != "B2B2B2" || b.From != "203.0.113.9 (NL)" || !b.Active || b.CreatedAt == nil || !b.CreatedAt.After(*a.CreatedAt):
		t.Fatalf("device B %+v", b)
	case old.Ref != "C3C3C3" || old.Environment != "production" || old.Active || old.CreatedAt != nil || old.From != "":
		t.Fatalf("older row %+v", old)
	case a.ID == "" || a.ID == b.ID:
		t.Fatal("ids")
	}
	// A new token for A keeps its entry; only the update time moves.
	e.clock.Advance(time.Minute)
	mustStatus(t, "rotate A", register(instA, tokA2, map[string]string{"Cf-Connecting-Ip": "198.51.100.4"}), 200)
	if a2 := view().Devices[1]; a2.ID != a.ID || !a2.CreatedAt.Equal(*a.CreatedAt) || !a2.UpdatedAt.After(*a.UpdatedAt) || a2.From != "127.0.0.1" {
		t.Fatalf("rotated %+v", a2)
	}

	// A waiting request reaches both devices on the channel.
	enroll := func(host string) {
		t.Helper()
		_, csr := newCSR(t, host)
		var er api.EnrollResponse
		if st, err := agentDo(t, e.agentClient(nil), "POST", e.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: host, CSRPEM: csr}, &er); err != nil || st != 201 {
			t.Fatalf("enroll %d %v", st, err)
		}
		if err := e.s.flushApple(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	enroll("hosta")
	if alerts(tokA2) != 1 || alerts(tokB) != 1 || alerts(tokOld) != 0 {
		t.Fatalf("alerts %v", sent)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := e.s.store.DB().QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("SELECT count(*) FROM apple_sent WHERE installation=?", instB) != 1 {
		t.Fatal("no delivery record for B")
	}

	// The POST guards apply: no CSRF header, another origin.
	for _, h := range []map[string]string{{"Content-Type": "application/json"}, {"Content-Type": "application/json", "X-Aqmas": "1", "Origin": "https://elsewhere.example"}} {
		req, _ := http.NewRequest("POST", e.web.URL+remove+b.ID+"/remove", strings.NewReader("{}"))
		req.Header.Set("Cookie", sessionCookie+"="+e.sess)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 403 {
			t.Fatalf("guard %v: %v %v", h, resp.StatusCode, err)
		}
		resp.Body.Close()
	}
	// The change limit is the browsers' and devices' shared one.
	fillChanges := func() {
		e.s.push.mu.Lock()
		for range subChangesMax {
			e.s.push.changes = append(e.s.push.changes, time.Now())
		}
		e.s.push.mu.Unlock()
	}
	fillChanges()
	mustStatus(t, "over the limit", e.webDo("POST", remove+b.ID+"/remove", map[string]any{}, nil), 429)
	e.allowPushTests()

	mustStatus(t, "remove B", e.webDo("POST", remove+b.ID+"/remove", map[string]any{}, nil), 200)
	mustStatus(t, "remove B again", e.webDo("POST", remove+b.ID+"/remove", map[string]any{}, nil), 404)
	mustStatus(t, "remove an unknown id", e.webDo("POST", remove+"01JUNKNOWNDEVICE0000000000/remove", map[string]any{}, nil), 404)
	if count("SELECT count(*) FROM apple_devices WHERE installation=?", instB) != 0 || count("SELECT count(*) FROM apple_sent WHERE installation=?", instB) != 0 {
		t.Fatal("B or its delivery records remain")
	}
	if count("SELECT count(*) FROM audit WHERE actor='owner' AND action='apple_remove' AND object='apple:B2B2B2' AND detail=?", "channel="+channel+" via=settings") != 1 {
		t.Fatal("removal not audited")
	}
	if body := nt.waitFor(t, "turned off for an iPhone or iPad in Settings → Notifications"); !strings.Contains(body, "[apple:B2B2B2]") || !strings.Contains(body, "Settings → Notifications, from 127.0.0.1 at ") {
		t.Fatalf("ntfy %q", body)
	}
	m := f.next(t)
	for !m.Notice { // the waiting request's snapshot comes first
		m = f.next(t)
	}
	if !strings.Contains(m.Body, "[apple:B2B2B2]") || !strings.Contains(m.Body, "turned off") {
		t.Fatalf("browser notice %+v", m)
	}
	// The other devices and the browser stay.
	v = view()
	if len(v.Devices) != 2 || v.Devices[0].ID != old.ID || v.Devices[1].ID != a.ID {
		t.Fatalf("left %+v", v.Devices)
	}
	var all api.Notifications
	mustStatus(t, "view", e.webDo("GET", "/api/ui/notifications", nil, &all), 200)
	if len(all.Push.Subscriptions) != 1 || all.Push.Subscriptions[0].ID != browser.ID {
		t.Fatal("the browser went too")
	}
	// B gets nothing more: neither the request still waiting nor a new one; A gets both.
	enroll("hostb")
	if alerts(tokB) != 1 || alerts(tokA2) != 2 {
		t.Fatalf("alerts after removal %v", sent)
	}
	// The app on B can test no more; registering again is a new device: counted, announced,
	// a new list id.
	mustStatus(t, "test removed", e.webDo("POST", "/api/ui/mobile/test", map[string]string{"channel": channel, "installation": instB}, nil), 409)
	fillChanges()
	mustStatus(t, "register again over the limit", register(instB, tokB, nil), 429)
	e.allowPushTests()
	const announced = "enabled on a new iPhone or iPad, from 192.0.2.44"
	mustStatus(t, "register again", register(instB, tokB, map[string]string{"Cf-Connecting-Ip": "192.0.2.44"}), 200)
	if body := nt.waitFor(t, announced); !strings.Contains(body, "[apple:B2B2B2]") {
		t.Fatalf("ntfy %q", body)
	}
	if count("SELECT count(*) FROM audit WHERE action='apple_register' AND object='apple:B2B2B2'") != 2 {
		t.Fatal("registering again was not a new device")
	}
	if v = view(); len(v.Devices) != 3 || v.Devices[2].Ref != "B2B2B2" || v.Devices[2].ID == b.ID {
		t.Fatalf("registered again %+v", v.Devices)
	}
	// The older row on another channel can be removed too.
	mustStatus(t, "remove the older row", e.webDo("POST", remove+old.ID+"/remove", map[string]any{}, nil), 200)
	if count("SELECT count(*) FROM audit WHERE action='apple_remove' AND object='apple:C3C3C3' AND detail='channel=production:com.example.app via=settings'") != 1 {
		t.Fatal("older row removal not audited")
	}
}

// Without an APNs provider the list is empty and unavailable, and removal is not found.
func TestAppleDeviceListUnavailable(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	var v api.Notifications
	mustStatus(t, "view", e.webDo("GET", "/api/ui/notifications", nil, &v), 200)
	if v.Apple.Available || v.Apple.Devices == nil || len(v.Apple.Devices) != 0 || v.Apple.Channel != "" {
		t.Fatalf("%+v", v.Apple)
	}
	mustStatus(t, "remove", e.webDo("POST", "/api/ui/notifications/apple/x/remove", map[string]any{}, nil), 404)
}

// A table an earlier build created (no list columns) gains them, and its rows get ids.
func TestAppleTableUpgrade(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "aqmas.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`CREATE TABLE apple_devices (channel TEXT NOT NULL, installation TEXT NOT NULL, token TEXT NOT NULL,
		PRIMARY KEY(channel,installation), UNIQUE(channel,token)) STRICT;
		INSERT INTO apple_devices VALUES('sandbox:t','i1','t1'),('sandbox:t','i2','t2');`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.InitApple(); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.Q().AppleDevices(t.Context())
	if err != nil || len(list) != 2 || list[0].ID == "" || list[0].ID == list[1].ID || list[0].Created != nil || list[0].Origin != "" {
		t.Fatalf("%v %+v", err, list)
	}
}

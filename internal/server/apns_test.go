package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

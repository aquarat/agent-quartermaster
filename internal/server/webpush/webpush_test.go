package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8291 Appendix A.
func TestRFC8291Example(t *testing.T) {
	plaintext := mustB64(t, "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24")
	if string(plaintext) != "When I grow up, I want to be a watermelon" {
		t.Fatalf("plaintext %q", plaintext)
	}
	asPriv, err := ecdh.P256().NewPrivateKey(mustB64(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	asPublic := mustB64(t, "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
	if !bytes.Equal(asPriv.PublicKey().Bytes(), asPublic) {
		t.Fatal("as_public does not match as_private")
	}
	uaPublic := mustB64(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
	salt := mustB64(t, "DGv6ra1nlYgDCS1FRnbzlw")
	auth := mustB64(t, "BTBZMqHH6r4Tts7J_aSIgg")
	got, err := encrypt(plaintext, uaPublic, auth, asPriv, salt)
	if err != nil {
		t.Fatal(err)
	}
	header := mustB64(t, "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
	ciphertext := mustB64(t, "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ")
	if want := append(header, ciphertext...); !bytes.Equal(got, want) {
		t.Fatalf("encrypted message differs from RFC 8291 Appendix A:\n got %x\nwant %x", got, want)
	}
	// And the user agent's side decrypts it.
	uaPriv, err := ecdh.P256().NewPrivateKey(mustB64(t, "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
	if err != nil {
		t.Fatal(err)
	}
	if pt := decrypt(t, got, uaPriv, auth); !bytes.Equal(pt, plaintext) {
		t.Fatalf("decrypt: %q", pt)
	}
}

// decrypt is the user agent's half of RFC 8291 (single record).
func decrypt(t *testing.T, msg []byte, ua *ecdh.PrivateKey, auth []byte) []byte {
	t.Helper()
	if len(msg) < 21 {
		t.Fatal("short message")
	}
	salt, rs, idlen := msg[:16], binary.BigEndian.Uint32(msg[16:20]), int(msg[20])
	if rs != RecordSize || idlen != 65 {
		t.Fatalf("rs %d idlen %d", rs, idlen)
	}
	asPublic := msg[21 : 21+idlen]
	as, err := ecdh.P256().NewPublicKey(asPublic)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := ua.ECDH(as)
	if err != nil {
		t.Fatal(err)
	}
	keyInfo := append(append([]byte("WebPush: info\x00"), ua.PublicKey().Bytes()...), asPublic...)
	prkKey, _ := hkdf.Extract(sha256.New, secret, auth)
	ikm, _ := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	prk, _ := hkdf.Extract(sha256.New, ikm, salt)
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	block, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCM(block)
	pt, err := gcm.Open(nil, nonce, msg[21+idlen:], nil)
	if err != nil {
		t.Fatal(err)
	}
	pt = bytes.TrimRight(pt, "\x00")
	if len(pt) == 0 || pt[len(pt)-1] != 2 {
		t.Fatal("no last-record delimiter")
	}
	return pt[:len(pt)-1]
}

func TestEncryptFreshKeysAndLimit(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	a, err := Encrypt([]byte("hello"), ua.PublicKey().Bytes(), auth)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Encrypt([]byte("hello"), ua.PublicKey().Bytes(), auth)
	if bytes.Equal(a[:16], b[:16]) || bytes.Equal(a[21:86], b[21:86]) {
		t.Fatal("salt or ephemeral key reused")
	}
	if string(decrypt(t, a, ua, auth)) != "hello" {
		t.Fatal("round trip")
	}
	if _, err := Encrypt(make([]byte, MaxPayload+1), ua.PublicKey().Bytes(), auth); err == nil {
		t.Fatal("oversized payload accepted")
	}
	if full, err := Encrypt(make([]byte, MaxPayload), ua.PublicKey().Bytes(), auth); err != nil || len(full) > RecordSize {
		t.Fatalf("largest payload: %d bytes, %v", len(full), err)
	}
}

func TestVAPIDAuthorization(t *testing.T) {
	raw, err := NewVAPIDKey()
	if err != nil || len(raw) != 32 {
		t.Fatal(len(raw), err)
	}
	v, err := ParseVAPID(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	h, err := v.Authorization("https://push.example.net/send/abc?x=1", "https://aqmas.example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	t1, k, ok := strings.Cut(strings.TrimPrefix(h, "vapid t="), ", k=")
	if !ok || !strings.HasPrefix(h, "vapid t=") || k != v.PublicKey() {
		t.Fatalf("header %q", h)
	}
	parts := strings.Split(t1, ".")
	if len(parts) != 3 {
		t.Fatal("not a JWT")
	}
	var hdr map[string]string
	json.Unmarshal(mustB64(t, parts[0]), &hdr)
	if hdr["alg"] != "ES256" || hdr["typ"] != "JWT" {
		t.Fatalf("jwt header %v", hdr)
	}
	var claims struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}
	json.Unmarshal(mustB64(t, parts[1]), &claims)
	if claims.Aud != "https://push.example.net" || claims.Exp != now.Add(12*time.Hour).Unix() || claims.Sub != "https://aqmas.example.com" {
		t.Fatalf("claims %+v", claims)
	}
	pubBytes := mustB64(t, k)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	sig := mustB64(t, parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature does not verify")
	}
	if _, err := ParseVAPID(make([]byte, 31)); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestCheckEndpoint(t *testing.T) {
	good := []string{
		"https://fcm.googleapis.com/fcm/send/abc:def",
		"https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
		"https://web.push.apple.com/QGuQ",
		"https://push.example.net:443/x",
		"https://8.8.8.8/x",
	}
	for _, e := range good {
		if err := CheckEndpoint(e); err != nil {
			t.Errorf("%s refused: %v", e, err)
		}
	}
	bad := []string{
		"http://fcm.googleapis.com/fcm/send/abc",
		"https://localhost/x", "https://127.0.0.1/x", "https://[::1]/x", "https://10.1.2.3/x",
		"https://172.20.1.1/x", "https://169.254.169.254/latest", "https://100.100.1.1/x",
		"https://[fd00::1]/x", "https://[fe80::1]/x", "https://[::ffff:127.0.0.1]/x",
		"https://printer.local/x", "https://intranet/x", "https://push.example.net:8443/x",
		"https://user@push.example.net/x", "https://push.example.net/x#f", "ftp://push.example.net/x",
		"https://" + strings.Repeat("a", MaxEndpointLen) + ".com/",
		"https://0.0.0.0/x", "https://[64:ff9b::a00:1]/x",
	}
	for _, e := range bad {
		if CheckEndpoint(e) == nil {
			t.Errorf("%s accepted", e)
		}
	}
}

func TestParseSubscription(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	p := b64.EncodeToString(ua.PublicKey().Bytes())
	a := b64.EncodeToString(make([]byte, 16))
	if _, err := ParseSubscription("https://push.example.net/x", p, a); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSubscription("https://push.example.net/x", p+"=", a+"=="); err != nil {
		t.Fatal("padded keys refused:", err)
	}
	bad := make([]byte, 65)
	bad[0] = 4
	for _, c := range [][3]string{
		{"https://push.example.net/x", b64.EncodeToString(bad), a},
		{"https://push.example.net/x", p, b64.EncodeToString(make([]byte, 15))},
		{"https://push.example.net/x", "", a},
		{"https://127.0.0.1/x", p, a},
	} {
		if _, err := ParseSubscription(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for s, want := range map[string]bool{"1.1.1.1": true, "2606:4700::1111": true, "10.0.0.1": false, "172.16.0.1": false,
		"192.0.2.1": false, "::ffff:10.0.0.1": false, "fc00::1": false, "2001:db8::1": false, "224.0.0.1": false,
		"::10.0.0.1": false, "fec0::1": false, "100::1": false, "2001:0:4136:e378::1": false} {
		if got := PublicAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// A fake push service: checks the request the way a real one does, then decrypts the body.
func TestSendToFakeService(t *testing.T) {
	raw, _ := NewVAPIDKey()
	v, _ := ParseVAPID(raw)
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	var got []byte
	var hdr http.Header
	status := http.StatusCreated
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s := &Sender{VAPID: v, Subject: "https://aqmas.example.com", Client: srv.Client(), AllowPrivate: true}
	sub := Subscription{Endpoint: srv.URL + "/push/1", P256DH: ua.PublicKey().Bytes(), Auth: auth}
	res := s.Send(context.Background(), sub, Message{Payload: []byte(`{"v":1}`), TTL: 10 * time.Minute, Topic: "aqmas-pending", Urgency: "high"})
	if !res.OK() || res.Status != 201 {
		t.Fatalf("%+v", res)
	}
	if hdr.Get("Content-Encoding") != "aes128gcm" || hdr.Get("TTL") != "600" || hdr.Get("Urgency") != "high" || hdr.Get("Topic") != "aqmas-pending" || !strings.HasPrefix(hdr.Get("Authorization"), "vapid t=") {
		t.Fatalf("headers %v", hdr)
	}
	if string(decrypt(t, got, ua, auth)) != `{"v":1}` {
		t.Fatal("payload")
	}
	for _, st := range []int{404, 410} {
		status = st
		if r := s.Send(context.Background(), sub, Message{Payload: []byte("x")}); !r.Gone || r.OK() {
			t.Fatalf("%d: %+v", st, r)
		}
	}
	status = 403
	if r := s.Send(context.Background(), sub, Message{Payload: []byte("x")}); r.Gone || r.OK() || r.Err.Error() != "HTTP 403" {
		t.Fatalf("403: %+v", r)
	}
	// Without AllowPrivate the local service is refused before any connection.
	s.AllowPrivate = false
	if r := s.Send(context.Background(), sub, Message{Payload: []byte("x")}); r.OK() || r.Status != 0 {
		t.Fatalf("private endpoint: %+v", r)
	}
}

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Push.Example.NET:443/x": "https://push.example.net",
		"https://push.example.net/x":     "https://push.example.net",
		"https://push.example.net:8443/": "https://push.example.net:8443",
		"https://[2001:db8::1]:443/x":    "https://[2001:db8::1]",
		"http://push.example.net:80/x":   "http://push.example.net",
	} {
		u, _ := url.Parse(in)
		if got := Origin(u); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// A public-looking name that resolves to a private address is never dialled.
func TestClientRefusesNameResolvingPrivate(t *testing.T) {
	var asked []string
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		return []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	c := ClientWith(2*time.Second, lookup)
	resp, err := c.Get("https://push.example.net/x")
	if err == nil {
		resp.Body.Close()
		t.Fatal("dialled a private address")
	}
	if !strings.Contains(err.Error(), "non-public") || len(asked) != 1 || asked[0] != "push.example.net" {
		t.Fatalf("%v %v", err, asked)
	}
	raw, _ := NewVAPIDKey()
	v, _ := ParseVAPID(raw)
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	s := &Sender{VAPID: v, Subject: "https://aqmas.example.com", Client: c}
	r := s.Send(context.Background(), Subscription{Endpoint: "https://push.example.net/x", P256DH: ua.PublicKey().Bytes(), Auth: make([]byte, 16)}, Message{Payload: []byte("x")})
	if r.OK() || r.Status != 0 || strings.Contains(r.Err.Error(), "push.example.net") {
		t.Fatalf("%+v", r)
	}
}

// A redirect is the push service's answer: never followed, even with a client that would.
func TestSendDoesNotFollowRedirects(t *testing.T) {
	hit := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true; w.WriteHeader(201) }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	raw, _ := NewVAPIDKey()
	v, _ := ParseVAPID(raw)
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	s := &Sender{VAPID: v, Subject: "https://aqmas.example.com", Client: srv.Client(), AllowPrivate: true}
	r := s.Send(context.Background(), Subscription{Endpoint: srv.URL + "/p", P256DH: ua.PublicKey().Bytes(), Auth: make([]byte, 16)}, Message{Payload: []byte("x")})
	if hit || r.OK() || r.Status != http.StatusTemporaryRedirect {
		t.Fatalf("redirect followed or accepted: hit=%v %+v", hit, r)
	}
}

// The dial-time check stops a public-looking name that resolves to a private address.
func TestClientRefusesPrivateAtDial(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }))
	defer srv.Close()
	c := Client(2 * time.Second)
	resp, err := c.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("dialled a loopback address")
	}
	if strings.Contains(err.Error(), "non-public") == false {
		t.Fatalf("unexpected error %v", err)
	}
}

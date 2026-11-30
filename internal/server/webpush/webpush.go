// Package webpush sends Web Push messages: RFC 8030 delivery, RFC 8291 message encryption
// (aes128gcm, RFC 8188) and RFC 8292 VAPID. Standard library only.
//
// Endpoints come from browsers, so they are untrusted: a subscription must be an https URL on
// the default port whose host is a name or a public address, and every connection is checked
// again at dial time (after DNS) so that no push reaches a private, loopback or link-local
// address. Nothing follows redirects.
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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Limits.
const (
	RecordSize     = 4096
	MaxEndpointLen = 2048
	// MaxPayload is the largest plaintext Encrypt accepts: one record, minus the 0x02
	// delimiter and the 16-byte tag, minus the 86-byte header that shares the push service's
	// 4096-byte limit.
	MaxPayload = RecordSize - 86 - 16 - 1
)

var b64 = base64.RawURLEncoding

// ---- VAPID (RFC 8292) ----

// VAPID is the application server's signing key.
type VAPID struct {
	priv *ecdsa.PrivateKey
	pub  []byte // uncompressed point, 65 bytes
}

// NewVAPIDKey returns a fresh private key as its 32-byte scalar.
func NewVAPIDKey() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return k.Bytes()
}

// ParseVAPID loads a key from its 32-byte scalar.
func ParseVAPID(scalar []byte) (*VAPID, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, errors.New("webpush: invalid VAPID key")
	}
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return &VAPID{priv: k, pub: pub}, nil
}

// PublicKey is the applicationServerKey a browser subscribes with (base64url, 65 bytes).
func (v *VAPID) PublicKey() string { return b64.EncodeToString(v.pub) }

// Authorization returns the "vapid t=..., k=..." header value for endpoint: an ES256 JWT with
// the endpoint's origin as audience, valid for 12 hours, and subject (a mailto: or https: URL).
func (v *VAPID) Authorization(endpoint, subject string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("webpush: invalid endpoint")
	}
	header := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{Origin(u), now.Add(12 * time.Hour).Unix(), subject})
	if err != nil {
		return "", err
	}
	signing := header + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, v.priv, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return "vapid t=" + signing + "." + b64.EncodeToString(sig) + ", k=" + v.PublicKey(), nil
}

// Origin is the RFC 6454 serialisation of u's origin: lower-case scheme and host, the port
// only when it is not the scheme's default (the VAPID "aud" claim must match it exactly).
func Origin(u *url.URL) string {
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && !(scheme == "https" && p == "443") && !(scheme == "http" && p == "80") {
		host += ":" + p
	}
	return scheme + "://" + host
}

// ---- message encryption (RFC 8291) ----

// Encrypt encrypts plaintext for a subscription's keys (uaPublic: 65-byte P-256 point,
// authSecret: 16 bytes) with a fresh ephemeral key and salt.
func Encrypt(plaintext, uaPublic, authSecret []byte) ([]byte, error) {
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(plaintext, uaPublic, authSecret, as, salt)
}

func encrypt(plaintext, uaPublic, authSecret []byte, as *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext) > MaxPayload {
		return nil, errors.New("webpush: payload too large")
	}
	if len(authSecret) != 16 || len(salt) != 16 {
		return nil, errors.New("webpush: invalid auth secret")
	}
	ua, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, errors.New("webpush: invalid subscription key")
	}
	secret, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPublic := as.PublicKey().Bytes()
	// key_info = "WebPush: info" || 0x00 || ua_public || as_public
	keyInfo := append(append([]byte("WebPush: info\x00"), uaPublic...), asPublic...)
	prkKey, err := hkdf.Extract(sha256.New, secret, authSecret)
	if err != nil {
		return nil, err
	}
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// One record: the plaintext, then the last-record delimiter 0x02, no padding.
	padded := append(append(make([]byte, 0, len(plaintext)+1), plaintext...), 2)
	// Header (RFC 8188): salt || rs || idlen || keyid (the application server's public key).
	out := make([]byte, 0, 16+4+1+len(asPublic)+len(padded)+gcm.Overhead())
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, RecordSize)
	out = append(out, byte(len(asPublic)))
	out = append(out, asPublic...)
	return gcm.Seal(out, nonce, padded, nil), nil
}

// ---- subscriptions ----

// Subscription is what a browser's PushSubscription gives the server.
type Subscription struct {
	Endpoint string
	P256DH   []byte // 65 bytes
	Auth     []byte // 16 bytes
}

// ParseSubscription checks an endpoint and its keys (base64url, with or without padding).
func ParseSubscription(endpoint, p256dh, auth string) (Subscription, error) {
	if err := CheckEndpoint(endpoint); err != nil {
		return Subscription{}, err
	}
	key, sec, err := ParseKeys(p256dh, auth)
	if err != nil {
		return Subscription{}, err
	}
	return Subscription{Endpoint: endpoint, P256DH: key, Auth: sec}, nil
}

// ParseKeys checks a subscription's p256dh and auth values.
func ParseKeys(p256dh, auth string) (key, secret []byte, err error) {
	key, err = decodeKey(p256dh, 65)
	if err != nil {
		return nil, nil, errors.New("keys.p256dh must be a P-256 public key (65 bytes, base64url)")
	}
	if _, err := ecdh.P256().NewPublicKey(key); err != nil {
		return nil, nil, errors.New("keys.p256dh is not a point on P-256")
	}
	secret, err = decodeKey(auth, 16)
	if err != nil {
		return nil, nil, errors.New("keys.auth must be 16 bytes, base64url")
	}
	return key, secret, nil
}

func decodeKey(s string, n int) ([]byte, error) {
	if len(s) > 2*n+4 {
		return nil, errors.New("too long")
	}
	b, err := b64.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(b) != n {
		return nil, errors.New("bad key")
	}
	return b, nil
}

// CheckEndpoint refuses anything but an https URL on the default port, without user
// information or fragment, whose host is a DNS name or a public IP address.
func CheckEndpoint(endpoint string) error {
	if len(endpoint) > MaxEndpointLen {
		return errors.New("endpoint too long")
	}
	u, err := url.Parse(endpoint)
	switch {
	case err != nil:
		return errors.New("endpoint is not a URL")
	case u.Scheme != "https":
		return errors.New("endpoint must be an https URL")
	case u.User != nil || u.Fragment != "" || u.Opaque != "":
		return errors.New("endpoint must be a plain https URL")
	case u.Port() != "" && u.Port() != "443":
		return errors.New("endpoint must use the default https port")
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, " \t%") {
		return errors.New("endpoint has no host")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !PublicAddr(a) {
			return errors.New("endpoint must not point at a private, loopback or local address")
		}
		return nil
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(h, ".") || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".home.arpa") {
		return errors.New("endpoint must be a public host name")
	}
	return nil
}

// Service is the push service's host name, for display.
func Service(endpoint string) string {
	if u, err := url.Parse(endpoint); err == nil {
		return u.Hostname()
	}
	return ""
}

// PublicAddr reports whether a is a global unicast address outside the private, shared,
// documentation and benchmarking ranges.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space (CGNAT, tailnets)
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),        // IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can reach IPv4 private space
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),  // discard-only
	netip.MustParsePrefix("2001::/32"), // Teredo embeds IPv4
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4 embeds IPv4
	netip.MustParsePrefix("fec0::/10"), // site-local (deprecated)
}

// Lookup resolves a host name to addresses (net.DefaultResolver in production).
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var errNonPublic = errors.New("webpush: refusing a non-public address")

// Client returns an HTTP client for push services: total timeout, no proxy, no redirects, and
// a dialer that resolves the name itself and refuses non-public addresses.
func Client(timeout time.Duration) *http.Client { return ClientWith(timeout, defaultLookup) }

// ClientWith is Client with its own resolver (tests).
func ClientWith(timeout time.Duration, lookup Lookup) *http.Client {
	d := &net.Dialer{Timeout: timeout, Control: func(network, address string, _ syscall.RawConn) error {
		// A second check on the address actually dialled.
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !PublicAddr(ap.Addr()) {
			return errNonPublic
		}
		return nil
	}}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{a}
		} else if addrs, err = lookup(ctx, host); err != nil {
			return nil, err
		}
		var last error = errNonPublic
		for _, a := range addrs {
			if !PublicAddr(a) {
				continue
			}
			c, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ---- delivery (RFC 8030) ----

// Message is one push.
type Message struct {
	Payload []byte
	TTL     time.Duration // how long the push service may hold it
	Topic   string        // replaces an undelivered message with the same topic (<= 32 base64url chars)
	Urgency string        // "very-low", "low", "normal", "high"
}

// Result is a push service's answer.
type Result struct {
	Status int  // HTTP status, 0 when there was none
	Gone   bool // 404 or 410: the subscription no longer exists; drop it
	Err    error
}

// OK reports a 2xx answer.
func (r Result) OK() bool { return r.Err == nil && r.Status/100 == 2 }

// Sender delivers messages with one VAPID key.
type Sender struct {
	VAPID   *VAPID
	Subject string // RFC 8292 "sub": mailto: or https: URL
	Client  *http.Client
	Now     func() time.Time
	// AllowPrivate skips the endpoint check (tests with a local fake push service only).
	AllowPrivate bool
}

// Send encrypts and posts one message.
func (s *Sender) Send(ctx context.Context, sub Subscription, m Message) Result {
	if !s.AllowPrivate {
		if err := CheckEndpoint(sub.Endpoint); err != nil {
			return Result{Err: err}
		}
	}
	body, err := Encrypt(m.Payload, sub.P256DH, sub.Auth)
	if err != nil {
		return Result{Err: err}
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	auth, err := s.VAPID.Authorization(sub.Endpoint, s.Subject, now())
	if err != nil {
		return Result{Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
	if err != nil {
		return Result{Err: errors.New("webpush: invalid endpoint")}
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", strconv.Itoa(max(0, int(m.TTL/time.Second))))
	req.Header.Set("Authorization", auth)
	if m.Urgency != "" {
		req.Header.Set("Urgency", m.Urgency)
	}
	if m.Topic != "" {
		req.Header.Set("Topic", m.Topic)
	}
	c := s.Client
	if c == nil {
		c = Client(5 * time.Second)
	}
	client := *c // whatever client is given, a redirect is an answer, never followed
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		// The endpoint is a capability: never put it (url.Error carries it) in an error.
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return Result{Err: errors.New("timeout")}
		}
		return Result{Err: errors.New("connection failed")}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	r := Result{Status: resp.StatusCode, Gone: resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone}
	if resp.StatusCode/100 != 2 {
		r.Err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return r
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

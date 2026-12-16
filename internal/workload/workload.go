// Package workload is the wire format of workload grants (docs/WORKLOADS.md) and a small Go
// implementation of its three callers: a launcher, the launcher's per-workload helper that
// attaches proofs, and a resource service that checks them. aqmasd uses the same functions to
// verify what they send.
//
// All keys are Ed25519. A public key travels as its 32 raw bytes in unpadded base64url; a
// signature as its 64 raw bytes in unpadded base64url.
package workload

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxSkew is how far a call's or a proof's time may be from the broker's clock, either way.
const MaxSkew = 60 * time.Second

// NonceRetention is how long a nonce or jti is remembered after its time: long enough that
// anything still inside MaxSkew is refused as a replay.
const NonceRetention = 2 * MaxSkew

// NewID is the principal ID a proposal is signed under (the principal has no ID yet).
const NewID = "new"

const (
	callContext  = "aqmas-workload-call/1"
	bindContext  = "aqmas-workload-bind/1"
	proofContext = "aqmas-workload-proof/1"
)

var b64 = base64.RawURLEncoding.Strict()

// Encode is unpadded base64url.
func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// decodeExact decodes canonical unpadded base64url of exactly n bytes (min..max when n < 0).
func decodeLen(s string, min, max int) ([]byte, error) {
	if len(s) > 2*max+4 {
		return nil, errors.New("too long")
	}
	b, err := b64.DecodeString(s)
	if err != nil || Encode(b) != s || len(b) < min || len(b) > max {
		return nil, errors.New("not canonical base64url of the right length")
	}
	return b, nil
}

// PublicKey decodes a public key.
func PublicKey(s string) (ed25519.PublicKey, error) {
	b, err := decodeLen(s, ed25519.PublicKeySize, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return ed25519.PublicKey(b), nil
}

// Fingerprint is "SHA256:" and the unpadded standard base64 of SHA-256 over the raw key, as
// OpenSSH writes key fingerprints.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// BodySHA256 is the lowercase hex SHA-256 of a request body.
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

var hexSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidBodySHA256 reports whether s is a lowercase hex SHA-256.
func ValidBodySHA256(s string) bool { return hexSHA.MatchString(s) }

// NewNonce is 16 random bytes, unpadded base64url.
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return Encode(b)
}

// ValidNonce: canonical unpadded base64url of 16 to 64 bytes.
func ValidNonce(s string) bool {
	_, err := decodeLen(s, 16, 64)
	return err == nil
}

var principalID = regexp.MustCompile(`^(new|[0-9A-HJKMNP-TV-Z]{26})$`)

// ---- a principal's call ----

// CallMessage is what a principal signs for one call: the method, the request URI exactly as
// sent (path and query), the time, a single-use nonce and the body's SHA-256.
func CallMessage(id, method, uri string, ts int64, nonce, bodySHA string) []byte {
	return []byte(strings.Join([]string{callContext, id, method, uri, strconv.FormatInt(ts, 10), nonce, bodySHA}, "\n"))
}

// CallAuth is a parsed Aqmas-Workload-Auth header.
type CallAuth struct {
	ID    string
	TS    int64
	Nonce string
	Sig   []byte
}

// SignCall returns the Aqmas-Workload-Auth header for one call.
func SignCall(key ed25519.PrivateKey, id, method, uri string, body []byte, now time.Time, nonce string) string {
	ts := now.Unix()
	sig := ed25519.Sign(key, CallMessage(id, method, uri, ts, nonce, BodySHA256(body)))
	return id + "." + strconv.FormatInt(ts, 10) + "." + nonce + "." + Encode(sig)
}

// ParseCallAuth parses the header without checking the signature.
func ParseCallAuth(h string) (CallAuth, error) {
	var a CallAuth
	if len(h) > 512 {
		return a, errors.New("workload auth: too long")
	}
	p := strings.Split(h, ".")
	if len(p) != 4 || !principalID.MatchString(p[0]) || !ValidNonce(p[2]) {
		return a, errors.New("workload auth: malformed")
	}
	ts, err := strconv.ParseInt(p[1], 10, 64)
	if err != nil || ts <= 0 || strconv.FormatInt(ts, 10) != p[1] {
		return a, errors.New("workload auth: malformed time")
	}
	sig, err := decodeLen(p[3], ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil {
		return a, errors.New("workload auth: malformed signature")
	}
	return CallAuth{ID: p[0], TS: ts, Nonce: p[2], Sig: sig}, nil
}

// ParseSignature decodes a signature.
func ParseSignature(s string) ([]byte, error) {
	return decodeLen(s, ed25519.SignatureSize, ed25519.SignatureSize)
}

// Fresh reports whether a Unix time is within MaxSkew of now.
func Fresh(ts int64, now time.Time) bool {
	d := now.Sub(time.Unix(ts, 0))
	return d <= MaxSkew && d >= -MaxSkew
}

// ---- binding a workload's proof key ----

// BindMessage is what a workload's proof key signs when the launcher binds it: the launcher,
// the key itself and the nonce of the call that binds it, so the signature is good for that
// one call only.
func BindMessage(launcherID, proofKey, callNonce string) []byte {
	return []byte(strings.Join([]string{bindContext, launcherID, proofKey, callNonce}, "\n"))
}

// ---- proofs ----

// Claims is a proof's payload. Its JSON keys are fixed; a proof with any other key, a
// missing one or a duplicate is refused.
type Claims struct {
	V        int    `json:"v"`
	Grant    string `json:"grant"`
	Audience string `json:"aud"`
	Resource string `json:"res"`
	Op       string `json:"op"`
	IssuedAt int64  `json:"iat"`
	JTI      string `json:"jti"`
	BodySHA  string `json:"bsh"`
}

// MaxProof bounds a proof's text.
const MaxProof = 2048

// ProofMessage is what the proof key signs: the context and the payload as sent.
func ProofMessage(payload string) []byte { return []byte(proofContext + "\n" + payload) }

// Prove makes a proof for one request with the workload's proof key.
func Prove(key ed25519.PrivateKey, grant, audience, resource, op string, body []byte, now time.Time) string {
	p, _ := ProveSHA256(key, grant, audience, resource, op, BodySHA256(body), now)
	return p
}

// ProveSHA256 is Prove for a body known by its lowercase hex SHA-256.
func ProveSHA256(key ed25519.PrivateKey, grant, audience, resource, op, bodySHA string, now time.Time) (string, error) {
	if !ValidBodySHA256(bodySHA) {
		return "", errors.New("proof: the body's SHA-256 is 64 lowercase hex digits")
	}
	c := Claims{V: 1, Grant: grant, Audience: audience, Resource: resource, Op: op, IssuedAt: now.Unix(), JTI: NewNonce(), BodySHA: bodySHA}
	raw, _ := json.Marshal(c)
	payload := Encode(raw)
	return payload + "." + Encode(ed25519.Sign(key, ProofMessage(payload))), nil
}

// ParseProof splits and decodes a proof without checking its signature: the claims, the
// payload as sent (the signed text) and the signature.
func ParseProof(p string) (Claims, string, []byte, error) {
	var c Claims
	bad := errors.New("proof: malformed")
	if len(p) > MaxProof {
		return c, "", nil, bad
	}
	payload, sigText, ok := strings.Cut(p, ".")
	if !ok || strings.Contains(sigText, ".") {
		return c, "", nil, bad
	}
	raw, err := decodeLen(payload, 2, MaxProof)
	if err != nil {
		return c, "", nil, bad
	}
	sig, err := decodeLen(sigText, ed25519.SignatureSize, ed25519.SignatureSize)
	if err != nil {
		return c, "", nil, bad
	}
	if err := strictClaims(raw, &c); err != nil {
		return c, "", nil, bad
	}
	if c.V != 1 || c.Grant == "" || c.Audience == "" || c.Resource == "" || c.Op == "" || c.IssuedAt <= 0 || !ValidNonce(c.JTI) || !ValidBodySHA256(c.BodySHA) {
		return c, "", nil, bad
	}
	return c, payload, sig, nil
}

// strictClaims decodes exactly the eight keys of Claims, once each.
func strictClaims(raw []byte, c *Claims) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || len(m) != 8 {
		return errors.New("keys")
	}
	for _, k := range []string{"v", "grant", "aud", "res", "op", "iat", "jti", "bsh"} {
		if _, ok := m[k]; !ok {
			return errors.New("keys")
		}
	}
	// Duplicate keys collapse in the map: count the object's members in the token stream.
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("object")
	}
	n := 0
	for dec.More() {
		if _, err := dec.Token(); err != nil { // key
			return err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		n++
	}
	if n != 8 {
		return errors.New("duplicate keys")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(c)
}

// Verify checks a signature by pub over msg.
func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig)
}

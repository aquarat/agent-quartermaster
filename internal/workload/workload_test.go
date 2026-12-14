package workload

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCallSignature(t *testing.T) {
	k := key(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"a":1}`)
	h := SignCall(k, "01JAAAAAAAAAAAAAAAAAAAAAAA", "POST", "/v2/workloads?x=1", body, now, NewNonce())
	a, err := ParseCallAuth(h)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public().(ed25519.PublicKey)
	ok := func(method, uri string, b []byte) bool {
		return Verify(pub, CallMessage(a.ID, method, uri, a.TS, a.Nonce, BodySHA256(b)), a.Sig)
	}
	if !ok("POST", "/v2/workloads?x=1", body) {
		t.Fatal("own signature refused")
	}
	// Every signed part matters.
	for _, c := range []struct {
		m, u string
		b    []byte
	}{{"GET", "/v2/workloads?x=1", body}, {"POST", "/v2/workloads?x=2", body}, {"POST", "/v2/workloads?x=1", []byte(`{"a":2}`)}} {
		if ok(c.m, c.u, c.b) {
			t.Fatalf("signature good for %s %s %s", c.m, c.u, c.b)
		}
	}
	if !Fresh(a.TS, now.Add(MaxSkew)) || Fresh(a.TS, now.Add(MaxSkew+time.Second)) || Fresh(a.TS, now.Add(-MaxSkew-time.Second)) {
		t.Fatal("freshness window")
	}
	for _, bad := range []string{"", "x.1.n.s", "new.1.short." + Encode(make([]byte, 64)), "new.01." + NewNonce() + "." + Encode(make([]byte, 64)),
		"new.1." + NewNonce() + "." + Encode(make([]byte, 63)), "lower.1." + NewNonce() + "." + Encode(make([]byte, 64)), h + ".extra", strings.Repeat("a", 600)} {
		if _, err := ParseCallAuth(bad); err == nil {
			t.Fatalf("parsed %q", bad)
		}
	}
}

func TestProof(t *testing.T) {
	k := key(t)
	now := time.Unix(1_800_000_000, 0)
	p := Prove(k, "G", "gw", "model:small", "chat", []byte("body"), now)
	c, payload, sig, err := ParseProof(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Grant != "G" || c.Audience != "gw" || c.Resource != "model:small" || c.Op != "chat" || c.IssuedAt != now.Unix() || c.BodySHA != BodySHA256([]byte("body")) || !ValidNonce(c.JTI) {
		t.Fatalf("claims %+v", c)
	}
	if !Verify(k.Public().(ed25519.PublicKey), ProofMessage(payload), sig) {
		t.Fatal("own proof refused")
	}
	if Verify(key(t).Public().(ed25519.PublicKey), ProofMessage(payload), sig) {
		t.Fatal("another key's proof accepted")
	}
	// Two proofs never share a jti.
	if c2, _, _, _ := ParseProof(Prove(k, "G", "gw", "model:small", "chat", nil, now)); c2.JTI == c.JTI {
		t.Fatal("jti repeated")
	}
	sign := func(raw string) string {
		pl := Encode([]byte(raw))
		return pl + "." + Encode(ed25519.Sign(k, ProofMessage(pl)))
	}
	good := map[string]any{"v": 1, "grant": "G", "aud": "gw", "res": "r", "op": "o", "iat": 1, "jti": NewNonce(), "bsh": BodySHA256(nil)}
	enc := func(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }
	if _, _, _, err := ParseProof(sign(enc(good))); err != nil {
		t.Fatalf("good proof: %v", err)
	}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, raw := range map[string]string{
		"extra key":     enc(with("x", 1)),
		"missing key":   enc(with("jti", nil)),
		"version 2":     enc(with("v", 2)),
		"grant number":  enc(with("grant", 7)),
		"short jti":     enc(with("jti", "AAAA")),
		"upper hash":    enc(with("bsh", strings.ToUpper(BodySHA256(nil)))),
		"empty op":      enc(with("op", "")),
		"duplicate key": strings.Replace(enc(good), `"aud":"gw"`, `"aud":"gw","aud":"other"`, 1),
		"not an object": `[1,2]`,
	} {
		if _, _, _, err := ParseProof(sign(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	for _, bad := range []string{"", "a", "a.b.c", strings.Repeat("A", MaxProof+1), Encode([]byte(enc(good))) + "." + Encode(make([]byte, 10))} {
		if _, _, _, err := ParseProof(bad); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestFingerprint(t *testing.T) {
	k := key(t)
	pub := k.Public().(ed25519.PublicKey)
	f := Fingerprint(pub)
	if !strings.HasPrefix(f, "SHA256:") || len(f) != 7+43 || f == Fingerprint(key(t).Public().(ed25519.PublicKey)) {
		t.Fatalf("fingerprint %q", f)
	}
	if p, err := PublicKey(Encode(pub)); err != nil || !p.Equal(pub) {
		t.Fatal("public key round trip")
	}
	for _, bad := range []string{"", Encode(pub) + "=", Encode(pub[:31]), "!" + Encode(pub)[1:]} {
		if _, err := PublicKey(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

//go:build linux

package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"math/big"
	"testing"
	"unsafe"

	"golang.org/x/crypto/chacha20poly1305"
)

// watchedCurve records where each scalar it is handed lives.
type watchedCurve struct {
	elliptic.Curve
	scalars    []*byte
	mult, base int
}

func (c *watchedCurve) ScalarMult(x, y *big.Int, k []byte) (*big.Int, *big.Int) {
	c.mult++
	c.scalars = append(c.scalars, unsafe.SliceData(k))
	return c.Curve.ScalarMult(x, y, k)
}

func (c *watchedCurve) ScalarBaseMult(k []byte) (*big.Int, *big.Int) {
	c.base++
	c.scalars = append(c.scalars, unsafe.SliceData(k))
	return c.Curve.ScalarBaseMult(k)
}

// Every multiplication by a scope, bucket or browser scalar reads the scalar from its
// locked page: the curve is handed the page itself, never a copy that Destroy would
// not reach (the page is then the only lasting copy, docs/SEALED.md "Memory on the
// bastion").
func TestKeyAgreementReadsTheLockedPage(t *testing.T) {
	w := &watchedCurve{Curve: p256}
	p256 = w
	defer func() { p256 = w.Curve }()

	pages := map[*byte]bool{}
	own := func(k *Key, err error) *Key {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		pages[&k.page[0]] = true
		return k
	}
	scope, scopePub, err := NewKeyPair()
	own(scope, err)
	defer scope.Destroy()
	o, kek := testPasskeyScope(t, ScopeInstallation)
	defer kek.Destroy()
	wrap, err := o.Wrap(kek, scope, scopePub)
	if err != nil {
		t.Fatal(err)
	}
	opened := own(o.Unwrap(kek, wrap, scopePub))
	defer opened.Destroy()

	sk, pub, err := NewKeyPair()
	own(sk, err)
	b := Bucket{Installation: o.Installation, ID: RandomID(), Scope: o.Scope, Kind: "env-set", Public: pub}
	bw, err := b.WrapTo(scopePub, sk)
	sk.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	mult := w.mult
	bk := own(b.UnwrapWith(opened, scopePub, bw))
	defer bk.Destroy()
	rec, err := b.Seal(RoleSSHCA, nil, []byte("sentinel value"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if p, err := b.Open(bk, RoleSSHCA, nil, rec); err != nil || string(p) != "sentinel value" {
			t.Fatal("record open", err)
		}
	}
	// One unwrap and two record opens: exactly three decapsulations went through here.
	if w.mult-mult != 3 {
		t.Fatalf("%d multiplications by a key for three opens", w.mult-mult)
	}
	if w.base == 0 {
		t.Fatal("no public point was computed from a key")
	}
	for i, s := range w.scalars {
		if !pages[s] {
			t.Fatalf("multiplication %d of %d was handed a scalar outside a locked key page", i+1, len(w.scalars))
		}
	}
}

// The scalar handling in this package agrees with crypto/ecdh: the same keys are
// valid, a generated key is one crypto/ecdh accepts with the same public point, and
// the shared secret of a decapsulation is the one crypto/ecdh computes.
func TestKeyPairAgreesWithECDH(t *testing.T) {
	n := elliptic.P256().Params().N
	for name, tc := range map[string]struct {
		v     *big.Int
		valid bool
	}{
		"zero":     {new(big.Int), false},
		"one":      {big.NewInt(1), true},
		"n-1":      {new(big.Int).Sub(n, big.NewInt(1)), true},
		"n":        {n, false},
		"n+1":      {new(big.Int).Add(n, big.NewInt(1)), false},
		"all ones": {new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)), false},
	} {
		b := tc.v.FillBytes(make([]byte, 32))
		_, err := ecdh.P256().NewPrivateKey(b)
		if (err == nil) != tc.valid || validScalar(b) != tc.valid {
			t.Fatalf("%s: valid %v, crypto/ecdh %v, validScalar %v", name, tc.valid, err == nil, validScalar(b))
		}
		k, err := importKey(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Public(); (err == nil) != tc.valid {
			t.Fatalf("%s: Public: %v", name, err)
		}
		k.Destroy()
	}
	if validScalar(make([]byte, 31)) || validScalar(make([]byte, 33)) {
		t.Fatal("a scalar of another length is valid")
	}
	for i := 0; i < 16; i++ {
		k, pub, err := NewKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		ref, err := ecdh.P256().NewPrivateKey(k.Bytes())
		if err != nil || !bytes.Equal(ref.PublicKey().Bytes(), pub) || !k.Matches(pub) {
			t.Fatal("generated key pair", err)
		}
		peer, _ := ecdh.P256().GenerateKey(rand.Reader)
		x, err := k.exchange()
		if err != nil {
			t.Fatal(err)
		}
		got, err := x.ECDH(peer.PublicKey())
		want, _ := ref.ECDH(peer.PublicKey())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("shared secret differs from crypto/ecdh", err)
		}
		// A message opens the same with the library's own private key.
		rec, _ := sealTo(pub, []byte("info"), []byte("sentinel value"))
		sk, _ := hpke.NewDHKEMPrivateKey(ref)
		p1, err1 := hpke.Open(sk, suiteKDF, suiteAEAD, []byte("info"), rec)
		p2, err2 := k.openFrom([]byte("info"), rec)
		if err1 != nil || err2 != nil || string(p1) != "sentinel value" || !bytes.Equal(p1, p2) {
			t.Fatal("open", err1, err2)
		}
		if _, err := k.openFrom([]byte("other"), rec); err == nil {
			t.Fatal("opened under another context")
		}
		k.Destroy()
	}
}

// The cipher object of a wrap keeps a copy of its key on the ordinary heap; it is
// cleared after the one use, and only after it.
func TestCipherKeyIsWiped(t *testing.T) {
	key, zero, nonce := bytes.Repeat([]byte{7}, 32), make([]byte, 32), make([]byte, 24)
	a, _ := chacha20poly1305.NewX(key)
	sealed := a.Seal(nil, nonce, []byte("sentinel value"), nil)
	wipeCipher(a)
	if _, err := a.Open(nil, nonce, sealed, nil); err == nil {
		t.Fatal("the cipher object still holds its key")
	}
	z, _ := chacha20poly1305.NewX(zero)
	if !bytes.Equal(a.Seal(nil, nonce, []byte("x"), nil), z.Seal(nil, nonce, []byte("x"), nil)) {
		t.Fatal("the cipher object's key is not all zero after the wipe")
	}
	wipeCipher(nil) // no object: nothing to do

	// The wipe comes after the use: a record still opens with the key itself, both ways.
	k, err := importKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	rec, err := k.encrypt([]byte("sentinel value"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := chacha20poly1305.NewX(key)
	if p, err := ref.Open(nil, rec[1:25], rec[25:], []byte("aad")); err != nil || string(p) != "sentinel value" {
		t.Fatal("encrypt did not use its key", err)
	}
	theirs := append(append([]byte{1}, nonce...), ref.Seal(nil, nonce, []byte("sentinel value"), []byte("aad"))...)
	if p, err := k.open(nil, theirs, []byte("aad")); err != nil || string(p) != "sentinel value" {
		t.Fatal("open did not use its key", err)
	}
}

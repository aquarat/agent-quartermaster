package execspec

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// TicketDomain prefixes the signed bytes, so that a ticket signature is never valid as an SSH
// certificate, SSH authentication or SSHSIG signature (their signed data starts with a
// length-prefixed string, a session identifier or "SSHSIG").
const TicketDomain = "aqmas-exec-ticket-v1\x00"

// MaxTicketBytes bounds the encoded ticket (and so the forced command).
const MaxTicketBytes = 24 << 10

// Ticket is what the broker signs for the target's exec helper. Field order is the wire
// order; every field is always present.
type Ticket struct {
	V           int      `json:"v"`
	Grant       string   `json:"grant"`
	Target      string   `json:"target"`
	User        string   `json:"user"`
	Tier        string   `json:"tier"` // ordinary | high: the helper refuses a resolved program of a higher tier
	Argv        []string `json:"argv"`
	Cwd         string   `json:"cwd"`
	Env         []string `json:"env"`
	StdinBytes  int      `json:"stdin_bytes"`
	StdinSHA256 string   `json:"stdin_sha256"`
	NotAfter    int64    `json:"not_after"` // unix seconds
	Nonce       string   `json:"nonce"`
}

// NewNonce returns 16 random bytes, base64url without padding.
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (t Ticket) payload() []byte {
	if t.Argv == nil {
		t.Argv = []string{}
	}
	if t.Env == nil {
		t.Env = []string{}
	}
	return []byte(compactJSON(t))
}

// Spec returns the command the ticket allows (stdin by size and digest only).
func (t Ticket) Spec() Spec { return Spec{Argv: t.Argv, Cwd: t.Cwd, Env: t.Env} }

// TicketSizeFor is the largest encoded size the ticket of a request can have once the broker
// fills in the grant id, expiry and nonce: checked when the request is made, so that an
// approval never fails on size.
func TicketSizeFor(target, user string, s Spec) int {
	t := Ticket{V: 1, Grant: strings.Repeat("0", 40), Target: target, User: user, Tier: TierOrdinary, Argv: s.Argv, Cwd: s.Cwd, Env: SortEnv(s.Env),
		StdinBytes: MaxStdin, StdinSHA256: strings.Repeat("0", 64), NotAfter: 9_999_999_999, Nonce: strings.Repeat("0", 22)}
	return base64.RawURLEncoding.EncodedLen(len(t.payload())) + 1 + base64.RawURLEncoding.EncodedLen(ed25519SigLen)
}

const ed25519SigLen = 64

// SignTicket signs t with an Ed25519 signer (the SSH user CA).
func SignTicket(t Ticket, signer ssh.Signer) (string, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return "", errors.New("exec ticket: the signer must be ssh-ed25519")
	}
	p := t.payload()
	sig, err := signer.Sign(rand.Reader, append([]byte(TicketDomain), p...))
	if err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(p) + "." + base64.RawURLEncoding.EncodeToString(sig.Blob)
	if len(tok) > MaxTicketBytes {
		return "", errors.New("exec ticket too large")
	}
	return tok, nil
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// ParseTicket verifies a ticket's signature with the CA key and decodes it strictly. It does
// not check time, user or replay: the helper does.
func ParseTicket(token string, ca ssh.PublicKey) (Ticket, error) {
	var t Ticket
	if len(token) > MaxTicketBytes || !tokenRE.MatchString(token) {
		return t, errors.New("not an exec ticket")
	}
	if ca == nil || ca.Type() != ssh.KeyAlgoED25519 {
		return t, errors.New("the trusted CA key must be ssh-ed25519")
	}
	ps, ss, _ := strings.Cut(token, ".")
	p, err1 := base64.RawURLEncoding.Strict().DecodeString(ps)
	s, err2 := base64.RawURLEncoding.Strict().DecodeString(ss)
	if err1 != nil || err2 != nil {
		return t, errors.New("not an exec ticket")
	}
	if err := ca.Verify(append([]byte(TicketDomain), p...), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: s}); err != nil {
		return t, errors.New("the exec ticket's signature is not the CA's")
	}
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return t, fmt.Errorf("exec ticket: %w", err)
	}
	if !bytes.Equal(t.payload(), p) || t.V != 1 || t.Argv == nil || t.Env == nil {
		return t, errors.New("exec ticket is not canonical")
	}
	if err := (Spec{Argv: t.Argv, Cwd: t.Cwd, Env: t.Env}).Validate(); err != nil {
		return t, fmt.Errorf("exec ticket: %w", err)
	}
	if t.StdinBytes < 0 || t.StdinBytes > MaxStdin || (t.StdinBytes == 0) != (t.StdinSHA256 == "") || t.Nonce == "" || t.User == "" || !targetRE.MatchString(t.Target) {
		return t, errors.New("exec ticket is incomplete")
	}
	// The tier can only be raised by what the target sees, never lowered by the broker.
	if t.Tier != TierOrdinary && t.Tier != TierHigh || t.Tier == TierOrdinary && High(Flags(t.User, false, t.Argv, t.Env, t.StdinBytes > 0)) {
		return t, errors.New("exec ticket: its tier does not match its command")
	}
	return t, nil
}

var targetRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Helper describes how a target starts its exec helper (from the broker's configuration).
type Helper struct {
	Path     string // the aqmas binary; absolute, or relative to the login user's home
	CAFile   string // "" = the helper's default
	StateDir string // "" = the helper's default
	// UserOwned: the owner accepted a helper the login account can replace (in its home, or
	// owned by it): the helper then skips its "root-owned, not writable" check.
	UserOwned bool
}

// ForceCommand builds the certificate's forced command. Every word is restricted to
// characters that no shell treats specially, so nothing is quoted.
func ForceCommand(h Helper, target, token string) (string, error) {
	if !ValidConfigPath(h.Path) || h.CAFile != "" && !ValidConfigPath(h.CAFile) || h.StateDir != "" && !ValidConfigPath(h.StateDir) {
		return "", errors.New("exec helper paths must be [A-Za-z0-9._/+-]")
	}
	if !targetRE.MatchString(target) || !tokenRE.MatchString(token) {
		return "", errors.New("invalid exec target or ticket")
	}
	words := []string{"exec", h.Path, "exec-helper", "--target", target}
	if h.CAFile != "" {
		words = append(words, "--ca", h.CAFile)
	}
	if h.StateDir != "" {
		words = append(words, "--state", h.StateDir)
	}
	if h.UserOwned {
		words = append(words, "--user-owned")
	}
	return strings.Join(append(words, token), " "), nil
}

// ParseForceCommand splits a forced command made by ForceCommand.
func ParseForceCommand(fc string) (h Helper, target, token string, err error) {
	bad := errors.New("not an exec helper command")
	w := strings.Split(fc, " ")
	if len(w) < 6 || w[0] != "exec" || w[2] != "exec-helper" || w[3] != "--target" {
		return h, "", "", bad
	}
	h.Path, target = w[1], w[4]
	rest := w[5:]
	for len(rest) > 1 {
		switch {
		case rest[0] == "--ca":
			h.CAFile, rest = rest[1], rest[2:]
		case rest[0] == "--state":
			h.StateDir, rest = rest[1], rest[2:]
		case rest[0] == "--user-owned":
			h.UserOwned, rest = true, rest[1:]
		default:
			return h, "", "", bad
		}
	}
	if len(rest) != 1 {
		return h, "", "", bad
	}
	if again, err := ForceCommand(h, target, rest[0]); err != nil || again != fc {
		return h, "", "", errors.New("not a canonical exec helper command")
	}
	return h, target, rest[0], nil
}

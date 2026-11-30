package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
)

// execGrant builds what aqmasd sends for an approved exec request; mod may spoil any part.
func execGrant(t *testing.T, ca ssh.Signer, pub ssh.PublicKey, s execspec.Spec, mod func(*execspec.Ticket, *ssh.Certificate)) *api.Grant {
	now := time.Now()
	tk := execspec.Ticket{V: 1, Grant: "G1", Target: "web-1", User: "alice", Tier: execspec.Tier(execspec.SpecFlags("alice", false, s)), Argv: s.Argv, Cwd: s.Cwd, Env: execspec.SortEnv(s.Env),
		StdinBytes: len(s.Stdin), StdinSHA256: execspec.StdinSHA256(s.Stdin), NotAfter: now.Add(time.Minute).Unix(), Nonce: execspec.NewNonce()}
	cert := &ssh.Certificate{Key: pub, Serial: 1, CertType: ssh.UserCert, KeyId: "k", ValidPrincipals: []string{"alice@web-1"},
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Minute).Unix()),
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": "192.0.2.5/32"}, Extensions: map[string]string{}}}
	if mod != nil {
		mod(&tk, cert)
	}
	tok, err := execspec.SignTicket(tk, ca)
	if err != nil {
		t.Fatal(err)
	}
	fc, _ := execspec.ForceCommand(execspec.Helper{Path: "/usr/local/bin/aqmas"}, "web-1", tok)
	if _, set := cert.CriticalOptions["force-command"]; !set {
		cert.CriticalOptions["force-command"] = fc
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return &api.Grant{ID: "G1", Kind: api.KindExec, SSH: &api.SSHGrant{Certificate: string(ssh.MarshalAuthorizedKey(cert))}, Exec: &api.ExecGrant{ForceCommand: fc}}
}

func TestVerifyExecCert(t *testing.T) {
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(pk)
	s := execspec.Spec{Argv: []string{"crontab", "-"}, Env: []string{"APP_B=1", "APP_A=2"}, Stdin: []byte("0 * * * * true\n")}
	target := Target{User: "alice", Host: "web-1"}
	if err := VerifyExecCert(execGrant(t, ca, pub, s, nil), pub, ca.PublicKey(), target, s, time.Now()); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*execspec.Ticket, *ssh.Certificate){
		"argv":        func(tk *execspec.Ticket, _ *ssh.Certificate) { tk.Argv = []string{"crontab", "-r"} },
		"stdin":       func(tk *execspec.Ticket, _ *ssh.Certificate) { tk.StdinSHA256 = execspec.StdinSHA256([]byte("x")) },
		"user":        func(tk *execspec.Ticket, _ *ssh.Certificate) { tk.User = "bob" },
		"grant":       func(tk *execspec.Ticket, _ *ssh.Certificate) { tk.Grant = "G2" },
		"pty":         func(_ *execspec.Ticket, c *ssh.Certificate) { c.Extensions["permit-pty"] = "" },
		"no address":  func(_ *execspec.Ticket, c *ssh.Certificate) { delete(c.CriticalOptions, "source-address") },
		"principal":   func(_ *execspec.Ticket, c *ssh.Certificate) { c.ValidPrincipals = []string{"alice@web-2"} },
		"long":        func(_ *execspec.Ticket, c *ssh.Certificate) { c.ValidBefore += 3600 },
		"other force": func(_ *execspec.Ticket, c *ssh.Certificate) { c.CriticalOptions["force-command"] = "exec /bin/sh" },
	}
	for name, mod := range bad {
		if err := VerifyExecCert(execGrant(t, ca, pub, s, mod), pub, ca.PublicKey(), target, s, time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherPriv)
	if err := VerifyExecCert(execGrant(t, other, pub, s, nil), pub, ca.PublicKey(), target, s, time.Now()); err == nil || !strings.Contains(err.Error(), "signed by") {
		t.Errorf("another CA: %v", err)
	}
}

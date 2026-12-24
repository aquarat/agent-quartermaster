package client

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// pinAnotherCA makes e's enrolment pin a CA that did not issue the fake server's
// certificate: from then on what answers at the server's address is not vouched for.
func pinAnotherCA(t *testing.T, e *testEnv) {
	t.Helper()
	cfg, err := LoadConfig(e.Paths)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestCA(t, "another CA")
	if err := os.WriteFile(cfg.ServerCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.ServerCASHA256 = FormatPin(CertPin(other.cert))
	if err := SaveConfig(e.Paths, cfg); err != nil {
		t.Fatal(err)
	}
}

// A server the pinned CA does not vouch for is not an outage: no cached certificate is used
// in its place, and the error says what it is.
func TestUntrustedServerIsNotAnOutage(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	ctx := context.Background()
	if _, err := e.EnsureSSHCert(ctx, sshOpts("first")); err != nil {
		t.Fatal(err)
	}
	inspect := BastionOptions{Host: "bastion", Why: "look at the logs"}
	if _, err := e.EnsureBastionInspect(ctx, inspect); err != nil {
		t.Fatal(err)
	}
	pinAnotherCA(t, e)
	e.stderr.Reset()

	p, err := e.EnsureSSHCert(ctx, sshOpts("again"))
	if p != nil || !untrusted(err) || ExitCode(err) != ExitUnreachable || !strings.Contains(err.Error(), "the server's certificate was refused") {
		t.Fatalf("ssh: %v (reused: %v)", err, p != nil)
	}
	if p, err := e.EnsureBastionInspect(ctx, inspect); p != nil || !untrusted(err) {
		t.Fatalf("inspect: %v (reused: %v)", err, p != nil)
	}
	if strings.Contains(e.stderr.String(), "cached") {
		t.Fatalf("a cached certificate was offered: %s", e.stderr)
	}
	if offline(err) || transient(err) {
		t.Fatal("handled as an outage")
	}
	if msg := mcpFailure(err, ""); !strings.Contains(msg, "not an outage") || strings.Contains(msg, "network is down") {
		t.Fatalf("what to do: %s", msg)
	}
	// An outage stays one.
	down := &UnreachableError{Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	if !offline(down) || !transient(down) || untrusted(down) || !strings.HasPrefix(down.Error(), "server unreachable") {
		t.Fatalf("an outage: %v", down)
	}
}

// Waiting for the owner retries an outage until the item would have expired. A server whose
// certificate was refused ends the wait at once.
func TestOwnerWaitEndsOnUntrustedServer(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	pinAnotherCA(t, e)
	_, c, err := e.authedClient()
	if err != nil {
		t.Fatal(err)
	}
	type item struct{ Status string }
	w := &ownerWait[item]{e: e.Env, c: c, what: "proposal", ref: "ABC123", path: "/v2/env/proposals/P1", until: time.Now().Add(10 * time.Minute),
		nothing: "nothing was stored", maybe: "it may still be decided",
		status: func(i item) string { return i.Status }, same: func(item) bool { return true }, after: func(item) string { return "" }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err = w.wait(ctx, item{Status: "pending"}); !untrusted(err) || ctx.Err() != nil {
		t.Fatalf("the wait went on: %v", err)
	}
	if !strings.Contains(e.stderr.String(), "it may still be decided") || strings.Contains(e.stderr.String(), "still waiting") {
		t.Fatalf("stderr: %s", e.stderr)
	}
}

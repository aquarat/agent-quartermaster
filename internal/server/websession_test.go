//go:build linux

package server

import (
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
)

// "Sign out everywhere" (decision 261224-202043-01): one request with a session ends every
// session, is audited and announced, and the owner signs in again with a passkey.
func TestSignOutEverywhere(t *testing.T) {
	var nt fakeNtfy
	e := newEnv(t)
	e.setupOwner()
	e.s.notify.SetTopic(nt.start(t))
	host := e.enrollHost("hosta")
	r, _, st := e.request(e.agentClient(&host), "db-1", "alice", 300)
	mustStatus(t, "request", st, 201)

	// Three sessions: this browser, a second one, and one in someone else's hands.
	first := e.sess
	e.login()
	second := e.sess
	e.login()
	stolen := e.sess
	if first == second || second == stolen {
		t.Fatal("login did not make a new session")
	}
	state := func(cookie string) int {
		e.sess = cookie
		return e.webDo("GET", "/api/ui/state", nil, nil)
	}
	for _, c := range []string{first, second, stolen} {
		mustStatus(t, "state before", state(c), 200)
	}
	// A challenge the other session asked for before it was ended.
	e.sess = stolen
	held, st := e.challenge("/api/ui/requests/"+r.ID, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "challenge", st, 200)

	// Not without a session.
	e.sess = ""
	mustStatus(t, "no session", e.webDo("POST", "/api/ui/logout/all", map[string]any{}, nil), 401)

	e.sess = first
	var out struct {
		OK       bool  `json:"ok"`
		Sessions int64 `json:"sessions"`
	}
	mustStatus(t, "sign out everywhere", e.webDo("POST", "/api/ui/logout/all", map[string]any{}, &out), 200)
	if !out.OK || out.Sessions != 3 {
		t.Fatalf("answer %+v", out)
	}
	for _, c := range []string{first, second, stolen} {
		mustStatus(t, "state after", state(c), 401)
	}
	var n int
	requireNoError(t, e.s.store.DB().QueryRow(`SELECT count(*) FROM web_sessions`).Scan(&n))
	if n != 0 {
		t.Fatalf("%d sessions left", n)
	}
	var object, detail string
	requireNoError(t, e.s.store.DB().QueryRow(`SELECT object, detail FROM audit WHERE action='logout_all' AND actor='owner'`).Scan(&object, &detail))
	if !strings.HasPrefix(object, "passkey:") || detail != "sessions=3" {
		t.Fatalf("audit %q %q", object, detail)
	}
	if b := nt.waitFor(t, "signed out everywhere on the approval page"); !strings.Contains(b, "from 127.0.0.1 at ") || !strings.Contains(b, "sessions ended: 3") || !strings.Contains(b, "If this was not you") || !strings.HasSuffix(strings.TrimSpace(b), "/#/settings") {
		t.Fatalf("notice %q", b)
	}

	// The ended session's cookie and its challenge are worth nothing, also after the owner
	// signs in again; the owner's new session works.
	e.sess = stolen
	mustStatus(t, "decide with an ended session", e.decide("/api/ui/requests/"+r.ID, "decide", held, nil), 401)
	e.login()
	mustStatus(t, "another session's challenge", e.decide("/api/ui/requests/"+r.ID, "decide", held, nil), 403)
	mustStatus(t, "approve", e.approve("/api/ui/requests/"+r.ID, "decide", api.ChallengeRequest{Action: "approve", TTLSeconds: 120}), 200)
	mustStatus(t, "sign out everywhere again", e.webDo("POST", "/api/ui/logout/all", map[string]any{}, &out), 200)
	if out.Sessions != 1 {
		t.Fatalf("second answer %+v", out)
	}
}

// On a sealed broker every approval window and everything a session staged for the Vault
// ends with the sessions, whichever session it belonged to.
func TestSignOutEverywhereEndsWindows(t *testing.T) {
	v := newVault(t)
	var a struct {
		ID string `json:"attempt_id"`
	}
	mustStatus(t, "attempt", v.web("POST", "/api/ui/seal/vault/attempt", map[string]any{}, &a), 200)
	z := v.s.seal
	now := v.clock.Now()
	z.windows.Lock()
	z.windows.active = map[string]*window{
		"w-mine":  {session: ids.Hash(v.sess), absolute: now.Add(time.Hour), idle: now.Add(time.Hour), presence: now.Add(time.Hour)},
		"w-other": {session: "another-session", absolute: now.Add(time.Hour), idle: now.Add(time.Hour), presence: now.Add(time.Hour)},
	}
	z.windows.Unlock()
	z.vault.mu.Lock()
	z.vault.m["other"] = &vaultPending{session: "another-session", expires: now.Add(time.Minute), priv: []byte{1, 2, 3}}
	staged := len(z.vault.m)
	z.vault.mu.Unlock()
	if staged < 2 {
		t.Fatalf("staged before: %d", staged)
	}

	mustStatus(t, "sign out everywhere", v.web("POST", "/api/ui/logout/all", map[string]any{}, nil), 200)
	z.windows.Lock()
	windows := len(z.windows.active)
	z.windows.Unlock()
	z.vault.mu.Lock()
	staged = len(z.vault.m)
	z.vault.mu.Unlock()
	if windows != 0 || staged != 0 {
		t.Fatalf("left after signing out everywhere: %d windows, %d staged", windows, staged)
	}
	mustStatus(t, "state after", v.web("GET", "/api/ui/state", nil, nil), 401)
}

package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// scriptedVet is a vetting service on a real socket whose answers a test sets per path ("" body:
// 404, as an older service answers a path it does not know).
type scriptedVet struct {
	mu      sync.Mutex
	answers map[string]string // path → JSON body (200)
	status  map[string]int    // path → status, when not 200
	calls   []string
}

func (f *scriptedVet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	body, ok := f.answers[r.URL.Path]
	st := f.status[r.URL.Path]
	f.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if st != 0 {
		w.WriteHeader(st)
	}
	_, _ = io.WriteString(w, body)
}

func (f *scriptedVet) set(path, body string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[path] = body
	f.status[path] = status
}

func (f *scriptedVet) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// withScriptedVet connects the broker's Shadow-page client to a scripted vetting service.
func withScriptedVet(t *testing.T, e *env) *scriptedVet {
	t.Helper()
	dir, err := os.MkdirTemp("", "vs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "vet.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &scriptedVet{answers: map[string]string{}, status: map[string]int{}}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	e.s.vet.api = vetapi.NewClient(sock)
	return f
}

// A cap cannot apply to calls of unknown cost: the broker refuses it, with or without a tap,
// while the vetting service says the provider's model has no price (decision
// 261201-100000-03). Removing a cap stays possible; an older service (no prices) is trusted.
func TestVettingCapNeedsPrice(t *testing.T) {
	e, _ := newVetEnv(t)
	e.setupOwner()
	f := withScriptedVet(t, e)
	f.set("/v1/health", `{"enabled":true,"config_enabled":true,"models":{"anthropic":"claude-test-1","openai":"gpt-x"},
		"prices":{"anthropic":{"source":"unknown","version":"unknown"},"openai":{"source":"built-in","version":"b","input":1,"output":2}}}`, 0)

	var v vetView
	mustStatus(t, "view", e.webDo("GET", "/api/ui/vetting", nil, &v), 200)
	if len(v.BuiltinPrices) == 0 || v.BuiltinPrices[0].Vetter != vetapi.VetterAnthropic || v.Health == nil || v.Health.Prices["anthropic"].Source != vetapi.PriceUnknown {
		t.Fatalf("view: %+v", v)
	}
	mustStatus(t, "cap without a price", e.webDo("POST", "/api/ui/vetting/cap", map[string]any{"provider": "anthropic", "month_usd": 10}, nil), 409)
	if err := e.s.vetCapNeedsPrice(context.Background(), "anthropic", 10); err == nil || !strings.Contains(err.Error(), "claude-test-1") || !strings.Contains(err.Error(), "Override prices") {
		t.Fatalf("message %v", err)
	}
	mustStatus(t, "cap challenge without a price", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "cap", "id": "anthropic", "params": map[string]any{"month_usd": 10}}, nil), 409)
	// The provider with a price takes a cap; removing a cap needs no price.
	mustStatus(t, "cap with a price", e.webDo("POST", "/api/ui/vetting/cap", map[string]any{"provider": "openai", "month_usd": 10}, &v), 200)
	var crr challengeResp
	mustStatus(t, "remove challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "cap", "id": "anthropic", "params": map[string]any{"month_usd": 0}}, &crr), 200)
	mustStatus(t, "remove decide", e.decide("/api/ui/vetting", "decide", crr, &v), 200)

	// A price that disappears between the challenge and the passkey: the decide refuses too.
	f.set("/v1/health", `{"enabled":true,"config_enabled":true,"models":{"anthropic":"m"},"prices":{"anthropic":{"source":"configured","version":"p"}}}`, 0)
	mustStatus(t, "raise challenge", e.webDo("POST", "/api/ui/vetting/challenge", map[string]any{"action": "cap", "id": "anthropic", "params": map[string]any{"month_usd": 20}}, &crr), 200)
	f.set("/v1/health", `{"enabled":true,"config_enabled":true,"models":{"anthropic":"m"},"prices":{"anthropic":{"source":"unknown"}}}`, 0)
	mustStatus(t, "raise decide", e.decide("/api/ui/vetting", "decide", crr, &v), 409)
	mustStatus(t, "view", e.webDo("GET", "/api/ui/vetting", nil, &v), 200)
	if v.Caps["anthropic"] != 0 || v.Caps["openai"] != 10 {
		t.Fatalf("caps %v", v.Caps)
	}

	// An older service reports no prices: the cap is set (it never calls without a price).
	f.set("/v1/health", `{"enabled":true,"config_enabled":true,"models":{"anthropic":"m"}}`, 0)
	mustStatus(t, "older service", e.webDo("POST", "/api/ui/vetting/cap", map[string]any{"provider": "anthropic", "month_usd": 5}, &v), 200)
	if v.Caps["anthropic"] != 5 {
		t.Fatalf("caps %v", v.Caps)
	}
}

// The runner reads the caps from the broker's facts.
func TestSetupFactsCaps(t *testing.T) {
	e, _ := newVetEnv(t)
	e.setupOwner()
	if f, err := SetupFacts(e.cfg.DataDir); err != nil || len(f.VetCaps) != 0 {
		t.Fatalf("no cap: %+v %v", f.VetCaps, err)
	}
	mustStatus(t, "cap", e.webDo("POST", "/api/ui/vetting/cap", map[string]any{"provider": "openai", "month_usd": 7}, nil), 200)
	f, err := SetupFacts(e.cfg.DataDir)
	if err != nil || f.VetCaps["openai"] != 7 || len(f.VetCaps) != 1 {
		t.Fatalf("caps: %+v %v", f.VetCaps, err)
	}
}

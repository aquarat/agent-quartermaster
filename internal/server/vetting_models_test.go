package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// GET /api/ui/vetting/models (decision 261201-100000-04): the session's read-only view of the
// vetting service's model list, which degrades to "no list" (200, available false) whenever
// there is none, an older service included, so that the setup form keeps its text field.
func TestVettingModelsRoute(t *testing.T) {
	e, _ := newVetEnv(t)
	e.setupOwner()

	// Without the socket client (some tests, a broker that lost it): no list, not an error.
	var mv vetModelsView
	mustStatus(t, "no client", e.webDo("GET", "/api/ui/vetting/models?provider=anthropic", nil, &mv), 200)
	if mv.Available || mv.Reason == "" || mv.Models == nil {
		t.Fatalf("%+v", mv)
	}

	f := withScriptedVet(t, e)
	f.set("/v1/models", `{"vetter":"anthropic","fetched_at":"2026-12-01T10:00:00Z","models":[
		{"id":"claude-new-2","display_name":"Claude New","created_at":"2026-11-01T00:00:00Z","effort_known":true,"efforts":["low","high","ultra","low"]},
		{"id":"claude-none","effort_known":true},
		{"id":"bad id"},
		{"id":"claude-old-1","display_name":"`+strings.Repeat("n", 200)+`"}],"filtered":2}`, 0)
	mustStatus(t, "list", e.webDo("GET", "/api/ui/vetting/models?provider=anthropic", nil, &mv), 200)
	if !mv.Available || mv.Provider != "anthropic" || mv.FetchedAt == "" || mv.Filtered != 2 || len(mv.Models) != 3 {
		t.Fatalf("%+v", mv)
	}
	if m := mv.Models[0]; m.ID != "claude-new-2" || !slices.Equal(m.Efforts, []string{"low", "high"}) || !m.EffortKnown {
		t.Errorf("effort levels are only known ones: %+v", m)
	}
	if m := mv.Models[1]; !m.EffortKnown || len(m.Efforts) != 0 {
		t.Errorf("no effort support stays said (effort_known, no efforts): %+v", m)
	}
	if n := len([]rune(mv.Models[2].DisplayName)); n != 120 {
		t.Errorf("display name %d runes", n)
	}
	if calls := f.seen(); calls[len(calls)-1] != "GET /v1/models?vetter=anthropic" {
		t.Errorf("calls %v", calls)
	}

	// The service says why there is none (no key, the plan, the provider refused).
	f.set("/v1/models", `{"error":"unavailable","message":"the anthropic vetter has no API key: the key file is missing or empty"}`, http.StatusConflict)
	mustStatus(t, "unavailable", e.webDo("GET", "/api/ui/vetting/models?provider=anthropic", nil, &mv), 200)
	if mv.Available || !strings.Contains(mv.Reason, "no API key") || len(mv.Models) != 0 {
		t.Fatalf("%+v", mv)
	}
	// An older vetting service does not know the path: no list, said as such.
	f.mu.Lock()
	delete(f.answers, "/v1/models")
	f.mu.Unlock()
	mustStatus(t, "older service", e.webDo("GET", "/api/ui/vetting/models?provider=openai", nil, &mv), 200)
	if mv.Available || !strings.Contains(mv.Reason, "older") {
		t.Fatalf("%+v", mv)
	}
	// Session only, and only the three vetters.
	mustStatus(t, "unknown provider", e.webDo("GET", "/api/ui/vetting/models?provider=gemini", nil, nil), 400)
	e.sess = ""
	if st := e.webDo("GET", "/api/ui/vetting/models?provider=anthropic", nil, nil); st != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", st)
	}
}

// Before vetting is installed the form asks anyway: the answer says the list comes later.
func TestVettingModelsNotInstalled(t *testing.T) {
	e := newEnv(t)
	e.setupOwner()
	var mv vetModelsView
	mustStatus(t, "not installed", e.webDo("GET", "/api/ui/vetting/models?provider=anthropic", nil, &mv), 200)
	if mv.Available || !strings.Contains(mv.Reason, "not installed") {
		t.Fatalf("%+v", mv)
	}
	var v vetView
	mustStatus(t, "view", e.webDo("GET", "/api/ui/vetting", nil, &v), 200)
	if v.Configured || len(v.BuiltinPrices) != len(vetapi.BuiltinPrices) {
		t.Fatalf("view %+v", v)
	}
}

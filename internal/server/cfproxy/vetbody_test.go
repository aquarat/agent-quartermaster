package cfproxy

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The write hook sees forwarded and refused writes, never reads, and does not change answers.
func TestOnWriteHook(t *testing.T) {
	h := newHarness(t)
	var got []WriteEvent
	h.p.o.OnWrite = func(e WriteEvent) { got = append(got, e) }
	h.grant("D", api.CFScopeDNSEdit, map[string]string{"zone": "example.com"})
	recs := "/zones/" + zoneA + "/dns_records"
	h.cf.result("POST "+recs, map[string]any{"id": "new1"})
	h.cf.result("GET "+recs+"/new1", map[string]any{"id": "new1", "name": "app.example.com"})
	g := map[string]string{api.CFGrantHeader: "D"}
	expect(t, h.call("POST", recs, map[string]any{"name": "app", "type": "A", "content": "203.0.113.9"}, g), 200, "")
	expect(t, h.call("POST", recs, map[string]any{"name": "@", "type": "A", "content": "203.0.113.9"}, g), 403, api.CFErrGuardRail)
	h.call("GET", recs, nil, g)
	if len(got) != 2 {
		t.Fatalf("events %+v", got)
	}
	if got[0].Refused || got[0].GrantID != "D" || got[0].Scope != api.CFScopeDNSEdit || got[0].Method != "POST" || !strings.Contains(string(got[0].Body), "203.0.113.9") || got[0].Status != 200 {
		t.Fatalf("forwarded %+v", got[0])
	}
	if !got[1].Refused || !strings.Contains(got[1].Refusal, GDNSProtected) {
		t.Fatalf("refused %+v", got[1])
	}
}

// The body a vetting input carries never holds a secret the proxy knows how to recognise.
func TestVetBodyRedaction(t *testing.T) {
	raw := []byte(`{"bindings":[{"type":"secret_text","name":"API_KEY","text":"s3cret-binding"},{"type":"plain_text","name":"MODE","text":"prod"}],` +
		`"config":{"client_secret":"s3cret-client","password":"pw"},"deployment_configs":{"production":{"env_vars":{"TOKEN":{"type":"secret_text","value":"s3cret-env"}}}}}`)
	got := string(vetBody(raw))
	for _, s := range []string{"s3cret-binding", "s3cret-client", "s3cret-env", `"pw"`} {
		if strings.Contains(got, s) {
			t.Fatalf("%s leaked: %s", s, got)
		}
	}
	if !strings.Contains(got, `"prod"`) || !strings.Contains(got, `"API_KEY"`) {
		t.Fatalf("plain fields lost: %s", got)
	}
	if vetBody([]byte("--boundary\r\nnot json")) != nil || vetBody(nil) != nil {
		t.Fatal("a non-JSON body must not be passed on")
	}
}

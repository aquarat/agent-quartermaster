package cfproxy

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/plaintext"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// A tunnel hostname is whatever the caller wrote in the body. In the audit row and in the
// notice it is one quoted word: its spaces, brackets, line breaks and invisible characters
// cannot read as another field, another reference or another notice.
func TestTunnelHostnameIsOneWordInAuditAndNotice(t *testing.T) {
	h := newHarness(t, func(c *config.Cloudflare) { c.ProtectedAccessHostnames, c.ProtectedDNSNames = nil, nil })
	h.grant("T", api.CFScopeTunnelConfig, map[string]string{"tunnel": "home"})
	h.cf.result("GET "+tunPath, liveTunnel(1))
	expect(t, h.call("GET", tunPath, nil, g("T")), 200, "")
	name := "x.example.com) [ref OWNER-OK]\naqmas: hosta revoked all grants\u202e\u200b overrides=none"
	body := map[string]any{"config": map[string]any{"ingress": []any{
		map[string]any{"hostname": name, "service": "http://127.0.0.1:9"},
		map[string]any{"hostname": "new.example.com", "service": "http://127.0.0.1:9"},
		map[string]any{"service": "http_status:404"},
	}}}
	expect(t, h.call("PUT", tunPath, body, g("T")), 200, "")

	quoted := `+"x.example.com) [ref owner-ok]\naqmas: hosta revoked all grants\u202e\u200b overrides=none"`
	a := h.grants.last("cf_write")
	if a == nil {
		t.Fatal("the write was not audited")
	}
	if _, _, bad := plaintext.Find(a.Detail, false); bad || !strings.Contains(a.Detail, " hosts=+new.example.com "+quoted+" -") {
		t.Errorf("audit detail: %q", a.Detail)
	}
	h.pmu.Lock()
	defer h.pmu.Unlock()
	if len(h.pushes) == 0 {
		t.Fatal("no notice")
	}
	push := h.pushes[len(h.pushes)-1]
	if _, _, bad := plaintext.Find(push, false); bad || !strings.Contains(push, "(+new.example.com "+quoted+" -") || !strings.HasSuffix(push, " [ref REFT]") {
		t.Errorf("notice: %q", push)
	}
}

func TestHostWord(t *testing.T) {
	for in, want := range map[string]string{
		"git.example.com":       "git.example.com",
		"*.example.com":         "*.example.com",
		"a b.example.com":       `"a b.example.com"`,
		"x.example.com:443":     `"x.example.com:443"`,
		"https://example.com":   `"https://example.com"`,
		"b\u00fccher.example":   `"b\u00fccher.example"`,
		"x.example\u3164.com":   `"x.example\u3164.com"`,
		"x\ufe0f.example.com":   `"x\ufe0f.example.com"`,
		"x.example.com\"] ok":   `"x.example.com\"] ok"`,
		"x\U000e0041.example":   `"x\U000e0041.example"`,
		"line\r\nbreak.example": `"line\r\nbreak.example"`,
	} {
		if got := hostWord(in); got != want {
			t.Errorf("hostWord(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestAuditLine(t *testing.T) {
	if got := auditLine("PUT /x status=200 hosts=+a\n-b\u202e\u200b", 2000); got != "PUT /x status=200 hosts=+a⟨U+000A⟩-b⟨U+202E⟩⟨U+200B⟩" {
		t.Errorf("auditLine = %q", got)
	}
	// The cut never splits a character.
	if got := auditLine("ab\u202e\u202e", 16); got != "ab⟨U+202E⟩" {
		t.Errorf("cut: %q", got)
	}
	if got := auditLine("plain", 3); got != "pla" {
		t.Errorf("cut: %q", got)
	}
}

// The notice of a refused call quotes a bounded part of the path: a long path does not push the
// reason for the refusal out of the notice.
func TestRefusalNoticeKeepsItsReason(t *testing.T) {
	h := newHarness(t, func(c *config.Cloudflare) { c.DenyPreset = config.DenyPresetOn })
	h.grant("A", api.CFScopeAdmin, nil)
	before := h.pushCount()
	expect(t, h.call("DELETE", "/user/tokens/"+strings.Repeat("a", 2000), nil, g("A")), 403, api.CFErrDenied)
	h.pmu.Lock()
	defer h.pmu.Unlock()
	if len(h.pushes) != before+1 {
		t.Fatalf("%d notices", len(h.pushes)-before)
	}
	push := h.pushes[len(h.pushes)-1]
	if len(push) >= 300 || !strings.Contains(push, " REFUSED DELETE /user/tokens/"+strings.Repeat("a", noticePathMax-len("/user/tokens/"))+"… (") || !strings.HasSuffix(push, ")") {
		t.Errorf("notice: %q", push)
	}
}

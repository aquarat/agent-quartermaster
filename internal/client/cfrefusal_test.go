package client

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Forgejo #25: a refusal says which kind it is. no_grant: ask with the command printed (the
// call itself as cf.call when only cf.admin would cover it); denied: stop.
func TestCFRefusalNote(t *testing.T) {
	const item = "acme/cloudflare/main"
	p := "/accounts/0123456789abcdef0123456789abcdef/r2/temp-access-credentials"
	n := CFRefusalNote(item, "POST", p, CFInfo{Error: api.CFErrNoGrant, NeedsScope: "cf.call method=POST;path=" + p})
	if !strings.Contains(n, "aqmas cf request "+item+" cf.call method=POST path="+p+` --why "..."`) {
		t.Fatalf("cf.call hint: %q", n)
	}
	n = CFRefusalNote(item, "GET", "/user/tokens", CFInfo{Error: api.CFErrNoGrant, NeedsScope: api.CFScopeAdmin})
	if !strings.Contains(n, "aqmas cf request "+item+" cf.admin") || !strings.Contains(n, "cf.call method=GET path=/user/tokens") {
		t.Fatalf("cf.admin hint: %q", n)
	}
	// A path cf.call cannot name gets no cf.call line.
	if n := CFRefusalNote(item, "GET", "/zones/x%2Fy", CFInfo{Error: api.CFErrNoGrant, NeedsScope: api.CFScopeAdmin}); strings.Contains(n, "cf.call") {
		t.Fatalf("cf.call for an encoded path: %q", n)
	}
	if n := CFRefusalNote(item, "GET", "/x", CFInfo{Error: api.CFErrNoGrant}); !strings.Contains(n, "nothing on this item can grant it") {
		t.Fatalf("no hint: %q", n)
	}
	if n := CFRefusalNote(item, "GET", "/user/tokens", CFInfo{Error: api.CFErrDenied}); !strings.Contains(n, "Stop and tell the owner") {
		t.Fatalf("denied: %q", n)
	}
	if n := CFRefusalNote(item, "GET", "/x", CFInfo{Error: api.CFErrGuardRail}); n != "" {
		t.Fatalf("guard rail: %q", n)
	}
	// A guard rail the owner may pass for this call (round 2 of #25): the card to ask for.
	apps := "/accounts/0123456789abcdef0123456789abcdef/access/apps"
	n = CFRefusalNote(item, "POST", apps, CFInfo{Error: api.CFErrGuardRail, NeedsScope: "cf.call method=POST;override=access-protected-hostname;path=" + apps})
	if !strings.Contains(n, "Change the call if you can") || !strings.Contains(n, "aqmas cf request "+item+" cf.call method=POST override=access-protected-hostname path="+apps) {
		t.Fatalf("guard rail hint: %q", n)
	}
	if CFCallCommand("", "GET", "/a?b") != "" || CFCallCommand("", "GET", "/"+strings.Repeat("a", 253)) != "" {
		t.Fatal("cf.call command for a path it cannot name")
	}
}

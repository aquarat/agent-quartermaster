package cfscope

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Guard rails as the catalogue knows them (Forgejo #25, the owner's answers in comment 441;
// decision 261217-213025-01): their names, and what each protects in the words a card shows.
// cfproxy runs them (its G* names must be exactly these: TestGuardNamesMatch). Every guard can
// be passed for one exact call on a card of its own (cf.call with override=GUARD), unless the
// configuration's guards_not_requestable names it (or "*"). A cf.admin grant runs without them
// unless the configuration sets admin_guard_rails.

// GuardInfo is one guard rail.
type GuardInfo struct {
	Name     string `json:"name"`
	Protects string `json:"protects"` // plain words, no full stop
	// Never: cf.admin's X-Aqmas-Override cannot pass it (a card for the exact call can).
	Never bool `json:"never,omitempty"`
}

// Guards lists every guard rail.
var Guards = []GuardInfo{
	{"tunnel-whole-config", "a tunnel's configuration is replaced as a whole ingress list, so nothing in it is lost by a partial body", false},
	{"tunnel-catch-all", "a tunnel's last ingress rule answers 404 to every other host, so no hostname reaches an origin by accident", false},
	{"tunnel-traefik-sni", "tunnel rules to the reverse proxy name the hostname (originServerName), so the proxy serves the right site", false},
	{"tunnel-plain-origin", "tunnel rules never point at the reverse proxy's plain-HTTP origins (a redirect loop)", false},
	{"tunnel-no-tls-verify", "tunnel rules keep checking the origin's TLS certificate", false},
	{"tunnel-access-aud", "a hostname whose origin checks the Access token keeps that check", false},
	{"tunnel-version", "a tunnel's configuration is changed only from the version last read, so no one else's change is lost", false},
	{"access-protected-hostname", "the protected hostnames (the identity provider's, at least) never get an Access app, which would break every login, and an Access app that is on one is not changed, deleted or given other policies", true},
	{"protected-hostname", "the protected hostnames are never routed, re-routed or re-pointed (Workers routes and domains, Pages and R2 domains, DNS records, tunnel rules)", true},
	{"access-patch", "Access apps are written whole (a PATCH fails at Cloudflare and can leave an app half-changed)", true},
	{"access-policy-shared", "an Access policy or group several apps use is not changed for all of them through one", false},
	{"idp-delete", "identity providers are not deleted (every login through one stops)", false},
	{"dns-protected", "the zone apex, mail (MX, SPF, DKIM, DMARC), NS, CAA, ACME and protected DNS names are not changed", false},
	{"ruleset-keep-rules", "a whole-ruleset write keeps every rule it had (rules are added, not dropped)", false},
	{"ruleset-protected-hostname", "zone rules never newly match, redirect or route requests for a protected hostname, and a rule that matches one is not changed or reordered", true},
	{"ruleset-protected-removal", "rules that protect a protected hostname (late transforms, custom WAF rules) are not removed, disabled or narrowed", false},
	{"ruleset-create-kind", "only a zone's entrypoint ruleset (kind zone) is created, so every rule stays where the ruleset guard rails and snapshots see it", true},
	{"ruleset-create-first", "a ruleset is created only as a phase's first, so no second ruleset in a phase escapes the entrypoint's guard rails and snapshots", true},
	{"zone-settings-policy", "TLS and HTTPS stay as the owner decided: always HTTPS, TLS 1.2 or later, strict SSL, no HSTS preload or subdomains", false},
	{"workers-domain-remove", "Worker custom domains are not removed (that deletes their DNS record)", false},
	{"redacted-write", "an object read back with a secret redacted by aqmas is never written back, which would replace the secret with the marker", true},
	{"email-forward", "email is forwarded only to the addresses the owner allowed", false},
}

// Guard returns a guard rail by name.
func Guard(name string) (GuardInfo, bool) {
	for _, g := range Guards {
		if g.Name == name {
			return g, true
		}
	}
	return GuardInfo{}, false
}

// AllGuards is the guards_not_requestable entry for every guard.
const AllGuards = "*"

// validateGuards checks guards_not_requestable: known guard names, or "*".
func (c *Catalogue) validateGuards() error {
	for _, n := range c.cfg.GuardsNotRequestable {
		if _, ok := Guard(n); !ok && n != AllGuards {
			return fmt.Errorf("config: cloudflare.guards_not_requestable: unknown guard %q", n)
		}
	}
	return nil
}

// GuardRequestable reports whether a card may pass the guard for one exact call.
func (c *Catalogue) GuardRequestable(name string) bool {
	if _, ok := Guard(name); !ok {
		return false
	}
	return !slices.Contains(c.cfg.GuardsNotRequestable, AllGuards) && !slices.Contains(c.cfg.GuardsNotRequestable, name)
}

// AdminGuardRails reports whether a cf.admin grant runs the guard rails (configuration
// admin_guard_rails; by default it does not: the owner's answer on #25).
func (c *Catalogue) AdminGuardRails() bool { return c.cfg.AdminGuardRails }

// CallOverrides returns the guards a cf.call grant passes (its override parameter).
func CallOverrides(r *Resolved) map[string]bool {
	out := map[string]bool{}
	if r == nil || r.Scope == nil || r.Scope.Name != api.CFScopeCall {
		return out
	}
	for _, g := range strings.Split(r.Params[api.CFParamOverride], "+") {
		if g != "" {
			out[g] = true
		}
	}
	return out
}

// checkOverride normalises a cf.call override parameter: guard names joined by "+", each
// known and requestable, sorted, without repeats.
func (c *Catalogue) checkOverride(v string) (string, error) {
	var out []string
	for _, g := range strings.Split(v, "+") {
		g = strings.ToLower(strings.TrimSpace(g))
		if _, ok := Guard(g); !ok {
			return "", fmt.Errorf("unknown guard rail %q", g)
		}
		if !c.GuardRequestable(g) {
			return "", fmt.Errorf("the operator made guard rail %s non-requestable (guards_not_requestable)", g)
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return strings.Join(out, "+"), nil
}

// OverrideHint is the request that would let the call pass guard (with the guards the grant
// already passes, held): "cf.call method=…;override=…;path=…", or "" when the guard cannot be
// requested, cf.call is off or cannot name the call.
func (c *Catalogue) OverrideHint(call Call, guard string, held map[string]bool) string {
	if !c.GuardRequestable(guard) {
		return ""
	}
	gs := []string{guard}
	for g := range held {
		if c.GuardRequestable(g) {
			gs = append(gs, g)
		}
	}
	if _, ok := c.scopes[api.CFScopeCall]; !ok || checkCallPath(call.Path) != nil {
		return ""
	}
	r, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{api.CFParamMethod: call.Method, api.CFParamPath: call.Path, api.CFParamOverride: strings.Join(gs, "+")}})
	if err != nil {
		return ""
	}
	return api.CFScopeCall + " " + r.ScopeParams
}

// overrideNotes are what a cf.call card with overrides says about each guard.
func overrideNotes(v string) []string {
	var out []string
	for _, g := range strings.Split(v, "+") {
		if gi, ok := Guard(g); ok {
			out = append(out, "GUARD RAIL PASSED for this call: "+gi.Name+". It protects: "+gi.Protects+".")
		}
	}
	return out
}

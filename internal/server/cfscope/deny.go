package cfscope

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// The owner's deny-list (docs/CLOUDFLARE.md section 3, Forgejo #25, decision
// 261217-213025-01). aqmas has no deny-list of its own: what the item's configuration lists
// (deny, and extra_deny per scope) is refused under every grant, cf.admin included. The former
// built-in list is a preset the configuration turns on (deny_preset = "on"); it is on by
// default only on a broker upgraded from an earlier release. Everything else can be requested:
// a call no named scope covers is asked for as cf.admin or as itself (cf.call, exact.go).

// Where a refusal comes from (Deny.Source).
const (
	DenyAccount = "account" // the item's account boundary (not a list entry)
	DenyOwner   = "owner"   // an entry of the configuration's deny
	DenyPreset  = "preset"  // an entry of the preset (deny_preset = "on", or kept at an upgrade)
)

// Deny is the deny-list verdict for a call.
type Deny struct {
	Denied bool
	Reason string // safe to show
	// Push: the call is in one of the preset's first four groups (tokens, members/user, tunnel
	// secrets, tunnel lifecycle): the refusal is pushed, not only audited.
	Push bool
	// Entry is the list entry that refused the call, as configured (an owner's entry) or in
	// the preset's own form; "" for the account boundary.
	Entry  string
	Source string // DenyAccount, DenyOwner, DenyPreset
}

// Message is the refusal's text (errors[0].message after "aqmas denied: "). It says that the
// owner's list refuses the call, and which entry, so that an agent stops rather than asks.
func (d Deny) Message() string {
	switch d.Source {
	case DenyAccount:
		return "not this item's Cloudflare account (" + d.Reason + "); no grant reaches another account"
	case DenyPreset:
		return fmt.Sprintf("the owner's deny-list has this: preset entry %q (%s); no grant can make this call", d.Entry, d.Reason)
	}
	return fmt.Sprintf("the owner's deny-list has this: entry %q; no grant can make this call", d.Entry)
}

type denyEntry struct {
	methods []string // nil: any method; "!GET": any but GET
	pat     []string // lower-case literals or "*"
	below   bool     // also every path below pat
	push    bool
	reason  string
}

func de(methods, path string, below, push bool, reason string) denyEntry {
	var ms []string
	if methods != "*" {
		ms = strings.Split(methods, "|")
	}
	return denyEntry{methods: ms, pat: strings.Split(strings.TrimPrefix(path, "/"), "/"), below: below, push: push, reason: reason}
}

// text is the entry as the docs and the page show it: "METHOD /path", "*" for any method or
// segment, "!GET" for any method but GET, "(and below)" when it covers the paths below too.
func (e denyEntry) text() string {
	m := "*"
	if e.methods != nil {
		m = strings.Join(e.methods, "|")
	}
	t := m + " /" + strings.Join(e.pat, "/")
	if e.below {
		t += " (and below)"
	}
	return t
}

func (e denyEntry) matches(method string, segs []string) bool {
	return methodIn(e.methods, method) && patMatch(e.pat, segs, e.below)
}

const (
	below = true
	exact = false
	push  = true
	quiet = false
)

// presetList is aqmas's former built-in deny-list (releases before 0.25.0), kept as a preset
// that the configuration turns on (deny_preset = "on"). Never change an entry's meaning: an
// owner who kept the preset kept exactly these.
var presetList = []denyEntry{
	// Tokens and account takeover.
	de("*", "/user/tokens", below, push, "API tokens"),
	de("*", "/accounts/*/tokens", below, push, "API tokens"),
	de("*", "/memberships", below, push, "account memberships"),
	de("*", "/accounts/*/members", below, push, "account members"),
	de("!GET", "/user", exact, push, "user settings"),
	de("*", "/user", below, push, "user settings"), // "below" here: anything under /user/ (exact /user handled by the entry above)
	// Tunnel secrets.
	de("*", "/accounts/*/cfd_tunnel/*/token", below, push, "tunnel run token"),
	de("*", "/accounts/*/cfd_tunnel/*/management", below, push, "tunnel management token"),
	de("*", "/accounts/*/warp_connector/*/token", below, push, "WARP connector token"),
	de("*", "/accounts/*/tunnels/*/token", below, push, "tunnel token"),
	// Tunnel lifecycle.
	de("POST", "/accounts/*/cfd_tunnel", exact, push, "tunnel creation"),
	de("PUT|PATCH|DELETE", "/accounts/*/cfd_tunnel/*", exact, push, "tunnel lifecycle"),
	de("DELETE", "/accounts/*/cfd_tunnel/*/connections", exact, push, "kicking tunnel connectors"),
	// Service tokens (the response carries client_secret).
	de("POST", "/accounts/*/access/service_tokens", exact, quiet, "Access service token creation"),
	de("*", "/accounts/*/access/service_tokens/*/rotate", below, quiet, "Access service token rotation"),
	de("*", "/accounts/*/access/service_tokens/*/refresh", below, quiet, "Access service token refresh"),
	// Turnstile secrets.
	de("GET", "/accounts/*/challenges/widgets/*", exact, quiet, "Turnstile widget secret"),
	de("*", "/accounts/*/challenges/widgets/*/rotate_secret", below, quiet, "Turnstile secret rotation"),
	// Worker source and live logs.
	de("*", "/accounts/*/workers/scripts/*/tails", below, quiet, "Worker live logs"),
	de("*", "/accounts/*/workers/tails", below, quiet, "Worker live logs"),
	de("GET", "/accounts/*/workers/scripts/*", exact, quiet, "Worker script source"),
	de("*", "/accounts/*/workers/scripts/*/content", below, quiet, "Worker script source"),
	de("*", "/accounts/*/workers/services/*/environments/*/content", below, quiet, "Worker script source"),
	de("GET", "/accounts/*/workers/dispatch/namespaces/*/scripts/*", exact, quiet, "Worker script source"),
	de("*", "/accounts/*/workers/dispatch/namespaces/*/scripts/*/content", below, quiet, "Worker script source"),
	// Storage credentials and dumps.
	de("POST", "/accounts/*/r2/temp-access-credentials", below, quiet, "temporary R2 credentials"),
	de("*", "/accounts/*/d1/database/*/export", below, quiet, "D1 export"),
	// Log shipping.
	de("*", "/accounts/*/logpush", below, quiet, "Logpush"),
	de("*", "/zones/*/logpush", below, quiet, "Logpush"),
	// Certificates and keys.
	de("*", "/certificates", below, quiet, "origin certificates"),
	de("*", "/zones/*/origin_tls_client_auth", below, quiet, "client certificates"),
	de("*", "/zones/*/custom_certificates", below, quiet, "custom certificates"),
	de("!GET", "/zones/*/ssl/certificate_packs", below, quiet, "certificate packs"),
	// Secrets, networks, devices, billing.
	de("!GET", "/accounts/*/secrets_store", below, quiet, "Secrets Store"),
	de("!GET", "/accounts/*/hyperdrive", below, quiet, "Hyperdrive"),
	de("!GET", "/accounts/*/teamnet", below, quiet, "private networks"),
	de("!GET", "/accounts/*/devices", below, quiet, "devices"),
	de("!GET", "/accounts/*/gateway", below, quiet, "Gateway"),
	de("*", "/accounts/*/registrar", below, quiet, "registrar"),
	de("*", "/accounts/*/subscriptions", below, quiet, "billing"),
	de("*", "/zones/*/subscription", below, quiet, "billing"),
	// Zones and analytics.
	de("POST", "/zones", exact, quiet, "zone creation"),
	de("DELETE", "/zones/*", exact, quiet, "zone deletion"),
	de("*", "/graphql", below, quiet, "GraphQL analytics"),
	de("!GET", "/accounts", exact, quiet, "account creation"),
	// Other shapes that write objects a guarded route owns (they would skip its guard rails
	// and snapshots), and hostname-bearing objects nobody manages through aqmas.
	de("!GET", "/zones/*/access", below, quiet, "zone-level Access (use the account-level apps)"),
	de("*", "/zones/*/dns_records/batch", below, quiet, "DNS batch writes (write records one by one)"),
	de("*", "/zones/*/dns_records/import", below, quiet, "DNS import (write records one by one)"),
	de("PUT|PATCH|DELETE", "/zones/*/dns_records", exact, quiet, "bulk DNS writes"),
	de("!GET", "/accounts/*/access/apps/*/settings", below, quiet, "partial Access app writes (PUT the whole app)"),
	de("!GET", "/accounts/*/tunnels", below, push, "legacy tunnels"),
	de("!GET", "/accounts/*/warp_connector", below, push, "WARP connectors"),
	de("PUT|PATCH", "/zones/*", exact, quiet, "zone pause/plan/type changes"),
	de("!GET", "/zones/*/hostnames/settings", below, quiet, "per-hostname TLS settings"),
	de("!GET", "/zones/*/pagerules", below, quiet, "page rules (use rulesets)"),
	de("!GET", "/zones/*/snippets", below, quiet, "Snippets"),
	de("!GET", "/zones/*/workers/filters", below, quiet, "legacy Worker filters"),
	de("!GET", "/zones/*/load_balancers", below, quiet, "load balancer hostnames"),
	de("!GET", "/zones/*/spectrum", below, quiet, "Spectrum"),
	de("!GET", "/zones/*/custom_hostnames", below, quiet, "custom hostnames"),
	de("DELETE", "/zones/*/rulesets/*", exact, quiet, "ruleset deletion (rules are added, never dropped wholesale)"),
	de("!GET", "/accounts/*/workers/services", below, quiet, "legacy Workers services API writes"),
	de("!GET", "/accounts/*/workers/workers", below, quiet, "Workers API writes (wrangler uses the scripts API)"),
	de("PUT|PATCH|POST", "/accounts/*/workers/domains/*", below, quiet, "Worker custom domain writes by id"),
}

// Synthetic endpoints answered by aqmasd itself (docs/CLOUDFLARE.md 3.2); never denied.
func isSynthetic(method, path string) bool {
	if method != http.MethodGet {
		return false
	}
	switch path {
	case "/user/tokens/verify", "/user", "/memberships", "/accounts":
		return true
	}
	return false
}

// IsSynthetic reports whether aqmasd answers the call itself.
func IsSynthetic(call Call) bool { return isSynthetic(call.Method, call.Path) }

// decodedLower returns the segments percent-decoded and lower-cased (for deny matching: the
// deny-list must not be dodged by "%74okens" or "/User/Tokens").
func decodedLower(segs []string) []string {
	out := make([]string, len(segs))
	for i, s := range segs {
		if d, err := url.PathUnescape(s); err == nil {
			s = d
		}
		out[i] = strings.ToLower(s)
	}
	return out
}

func methodIn(ms []string, m string) bool {
	if ms == nil {
		return true
	}
	for _, x := range ms {
		if x == m || (strings.HasPrefix(x, "!") && x[1:] != m) {
			return true
		}
	}
	return false
}

func patMatch(pat, segs []string, below bool) bool {
	if len(segs) < len(pat) || (!below && len(segs) != len(pat)) {
		return false
	}
	for i, p := range pat {
		if p != "*" && p != segs[i] {
			return false
		}
	}
	return true
}

package cfscope

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// One exact call (cf.call) and the calls only it may make (Forgejo #25, decision
// 261217-213025-01, docs/CLOUDFLARE.md 2.2).
//
// A call no named scope covers can be asked for as itself: cf.call with its method and path.
// Some calls may be made only that way, on a card of their own that names the exact call, and
// never under cf.admin, a named scope, an automatic or a standing approval: the item's
// exact-call-only list. Its built-in part (unless no_builtin_exact_call_only) is the calls that
// create or return a credential usable outside aqmas, which ending a grant does not revoke,
// and GraphQL (past the item's account boundary). The shapes that write objects a guarded
// route owns without its guard rails are on it only with exact_call_only_shapes: the owner's
// answer on #25 (comment 441) lets cf.admin make them. The configuration's exact_call_only
// adds entries.

// Kinds of exact-call-only entries (ExactOnly.Kind).
const (
	ExactCredential = "credential" // creates or returns a credential usable outside aqmas
	ExactUnguarded  = "unguarded"  // writes what a guarded route owns, without its guard rails
	ExactBoundary   = "boundary"   // reaches past the item's account boundary
	ExactOwner      = "owner"      // listed in the configuration's exact_call_only
)

// ExactOnly says why a call may be made only under a grant for that exact call.
type ExactOnly struct {
	Kind  string
	What  string // plain words for the card, ends without a full stop
	Entry string // the entry, as the docs show it or as configured
}

// Note is what the approval card says about it.
func (x ExactOnly) Note() string {
	switch x.Kind {
	case ExactCredential:
		return "This call creates or returns a credential that works outside aqmas: " + x.What + ". Ending the grant does not revoke it; only Cloudflare can (delete or roll it there)."
	case ExactUnguarded:
		return "aqmas's guard rails and snapshots do not check this call: " + x.What + "."
	case ExactBoundary:
		return "aqmas cannot hold this call to the item's account: " + x.What + "."
	}
	return "The owner's configuration lists this call as exact-call only (entry " + fmt.Sprintf("%q", x.Entry) + ")."
}

// Why is the end of a no_grant refusal's text: why cf.admin and the named scopes cannot make it.
func (x ExactOnly) Why() string {
	switch x.Kind {
	case ExactCredential:
		return "it creates or returns a credential usable outside aqmas, so only a grant for this exact call can make it"
	case ExactUnguarded:
		return "aqmas's guard rails do not check it, so only a grant for this exact call can make it"
	case ExactBoundary:
		return "aqmas cannot hold it to the item's account, so only a grant for this exact call can make it"
	}
	return "the owner lists it as exact-call only (entry " + fmt.Sprintf("%q", x.Entry) + ")"
}

type exactEntry struct {
	denyEntry
	kind string
}

func ex(kind, methods, path string, below bool, what string) exactEntry {
	return exactEntry{de(methods, path, below, false, what), kind}
}

const (
	cred = ExactCredential
	ung  = ExactUnguarded
	bnd  = ExactBoundary
)

// builtinExactOnly is the built-in part of the exact-call-only list. Every entry was on the
// former built-in deny-list (presetList): taking the preset off makes these requestable only as
// themselves.
var builtinExactOnly = []exactEntry{
	// API tokens and access to the account.
	ex(cred, "POST", "/user/tokens", exact, "a new API token, with whatever permissions it is given, usable from anywhere until it is deleted or expires"),
	ex(cred, "POST", "/accounts/*/tokens", exact, "a new account API token, with whatever permissions it is given, usable from anywhere until it is deleted or expires"),
	ex(cred, "PUT|PATCH|POST|DELETE", "/user/tokens/*", below, "an existing API token: its value rolled, its permissions, conditions or expiry changed, or the token deleted (aqmas's own included)"),
	ex(cred, "PUT|PATCH|POST|DELETE", "/accounts/*/tokens/*", below, "an existing account API token: its value rolled, its permissions, conditions or expiry changed, or the token deleted (aqmas's own included)"),
	ex(cred, "!GET", "/accounts/*/members", below, "access to the account for a person (an invitation or new roles), which keeps working after the grant ends"),
	ex(cred, "!GET", "/memberships", below, "a change to the user's own account memberships"),
	ex(cred, "!GET", "/user", below, "a change to the user's own settings (email, password, two-factor, invitations)"),
	// Tunnel secrets.
	ex(cred, "*", "/accounts/*/cfd_tunnel/*/token", below, "the tunnel's run token: whoever holds it can run a connector for the tunnel (and serve its hostnames) from anywhere until the tunnel's secret changes"),
	ex(cred, "*", "/accounts/*/cfd_tunnel/*/management", below, "a tunnel management token"),
	ex(cred, "*", "/accounts/*/warp_connector/*/token", below, "a WARP connector's token: whoever holds it can run the connector from anywhere"),
	ex(cred, "*", "/accounts/*/tunnels/*/token", below, "a legacy tunnel's token: whoever holds it can run the tunnel from anywhere"),
	ex(cred, "POST", "/accounts/*/cfd_tunnel", exact, "a new tunnel, whose secret lets whoever holds it run the tunnel from anywhere"),
	ex(cred, "PUT|PATCH", "/accounts/*/cfd_tunnel/*", exact, "a tunnel's secret can be set here: whoever knows it can run the tunnel from anywhere"),
	// Access service tokens, Turnstile secrets, R2 keys, D1 dumps, origin certificates.
	ex(cred, "POST", "/accounts/*/access/service_tokens", exact, "an Access service token (client id and secret) that passes Access from anywhere until it is revoked or expires"),
	ex(cred, "*", "/accounts/*/access/service_tokens/*/rotate", below, "a new secret for an Access service token"),
	ex(cred, "*", "/accounts/*/access/service_tokens/*/refresh", below, "a longer life for an Access service token"),
	// The same at zone level (before the zone-level Access entry below, so that the card names
	// the credential).
	ex(cred, "POST", "/zones/*/access/service_tokens", exact, "a zone-level Access service token (client id and secret) that passes Access from anywhere until it is revoked or expires"),
	ex(cred, "!GET", "/zones/*/access/service_tokens/*/rotate", below, "a new secret for a zone-level Access service token"),
	ex(cred, "!GET", "/zones/*/access/service_tokens/*/refresh", below, "a longer life for a zone-level Access service token"),
	ex(cred, "GET", "/accounts/*/challenges/widgets/*", exact, "a Turnstile widget's secret key"),
	ex(cred, "*", "/accounts/*/challenges/widgets/*/rotate_secret", below, "a new Turnstile secret key"),
	ex(cred, "POST", "/accounts/*/r2/temp-access-credentials", below, "temporary R2 access keys, usable with any S3 client until they expire"),
	ex(cred, "*", "/accounts/*/d1/database/*/export", below, "a download link for the whole database that works without aqmas until it expires"),
	ex(cred, "POST", "/certificates", below, "an origin certificate, valid for years, for the key whoever asked holds"),
	// A tail's URL streams the Worker's live requests (headers included) to whoever holds it,
	// with no other credential.
	ex(cred, "*", "/accounts/*/workers/scripts/*/tails", below, "a live-log (tail) URL: whoever holds it can watch the Worker's requests, headers included, without aqmas until the tail expires"),
	ex(cred, "*", "/accounts/*/workers/tails", below, "a live-log (tail) URL: whoever holds it can watch the Workers' requests, headers included, without aqmas until the tail expires"),
	// Shapes that write what a guarded route owns, or hostname-bearing objects the guard rails
	// do not read.
	ex(ung, "!GET", "/zones/*/access", below, "zone-level Access apps (the guard rails check the account-level ones)"),
	ex(ung, "*", "/zones/*/dns_records/batch", below, "DNS records written in a batch (the DNS guard rails and snapshots check records one by one)"),
	ex(ung, "*", "/zones/*/dns_records/import", below, "DNS records imported from a file (the DNS guard rails and snapshots check records one by one)"),
	ex(ung, "PUT|PATCH|DELETE", "/zones/*/dns_records", exact, "DNS records written in bulk (the DNS guard rails and snapshots check records one by one)"),
	ex(ung, "!GET", "/accounts/*/access/apps/*/settings", below, "part of an Access app (the guard rails check whole apps)"),
	ex(ung, "!GET", "/accounts/*/tunnels", below, "legacy tunnels (the tunnel guard rails check cfd_tunnel configurations)"),
	ex(ung, "!GET", "/accounts/*/warp_connector", below, "WARP connectors (the tunnel guard rails do not read them)"),
	ex(ung, "PUT|PATCH", "/zones/*", exact, "the zone itself: pausing it sends its traffic straight to the origin, past Access and the WAF"),
	ex(ung, "!GET", "/zones/*/hostnames/settings", below, "per-hostname TLS settings (the zone-settings guard rail does not read them)"),
	ex(ung, "!GET", "/zones/*/pagerules", below, "page rules, which can forward or redirect any hostname (the ruleset guard rails do not read them)"),
	ex(ung, "!GET", "/zones/*/snippets", below, "Snippets: code that runs on the zone's requests"),
	ex(ung, "!GET", "/zones/*/workers/filters", below, "legacy Worker routes (the protected-hostname guard rail does not read them)"),
	ex(ung, "!GET", "/zones/*/load_balancers", below, "load balancers, which take over hostnames (the protected-hostname guard rail does not read them)"),
	ex(ung, "!GET", "/zones/*/spectrum", below, "Spectrum applications, which take over hostnames (the protected-hostname guard rail does not read them)"),
	ex(ung, "!GET", "/zones/*/custom_hostnames", below, "custom hostnames (the protected-hostname guard rail does not read them)"),
	ex(ung, "DELETE", "/zones/*/rulesets/*", exact, "a whole ruleset deleted (the ruleset guard rails check rule by rule)"),
	ex(ung, "!GET", "/accounts/*/workers/services", below, "Workers written through the legacy services API (the bindings and hostname checks read the scripts API)"),
	ex(ung, "!GET", "/accounts/*/workers/workers", below, "Workers written through the Workers API (the bindings and hostname checks read the scripts API)"),
	ex(ung, "PUT|PATCH|POST", "/accounts/*/workers/domains/*", below, "a Worker custom domain written by id (the protected-hostname check reads the domain route)"),
	// A GraphQL query names the zones and accounts it reads in its body: the item's account
	// boundary (paths under /accounts and /zones) does not check it.
	ex(bnd, "*", "/graphql", below, "a GraphQL analytics query, which may read any zone or account the parent token reaches (the item's account boundary does not check the query)"),
}

// builtinCredentials are calls that create or return a credential usable outside aqmas and
// that were never on the former built-in deny-list (the owner's answer on #25, comment 441):
// before 0.25.0 cf.admin could make them; now only a card for the exact call can. None is a
// route of a named scope (TestNewCredentialsNotInNamedScopes).
var builtinCredentials = []exactEntry{
	// Stream.
	ex(cred, "*", "/accounts/*/stream/keys", below, "a Stream signing key (a private key): whoever holds it can sign URLs that play any of the account's videos, until the key is deleted"),
	ex(cred, "*", "/accounts/*/stream/live_inputs", below, "a live input and its stream keys (RTMPS/SRT): whoever holds one can broadcast into the account until the input is deleted"),
	ex(cred, "*", "/accounts/*/stream/webhook", below, "the Stream webhook's signing secret"),
	ex(cred, "POST", "/accounts/*/stream/direct_upload", exact, "a one-time upload URL: whoever holds it can upload a video into the account without aqmas until it expires"),
	ex(cred, "POST", "/accounts/*/stream", exact, "a resumable upload URL: whoever holds it can upload a video into the account without aqmas until it expires"),
	ex(cred, "POST", "/accounts/*/stream/*/token", exact, "a signed playback token: whoever holds it can watch the video until it expires"),
	// Images.
	ex(cred, "*", "/accounts/*/images/v1/keys", below, "the Images signing keys: whoever holds one can sign URLs for any of the account's images, until it is deleted"),
	ex(cred, "POST", "/accounts/*/images/v1/direct_upload", exact, "a one-time upload URL: whoever holds it can upload an image into the account without aqmas until it expires"),
	ex(cred, "POST", "/accounts/*/images/v2/direct_upload", exact, "a one-time upload URL: whoever holds it can upload an image into the account without aqmas until it expires"),
	// Realtime (Calls) and TURN.
	ex(cred, "POST", "/accounts/*/calls/apps", exact, "a Calls app and its secret: whoever holds it can start sessions on the account's bill until the app is deleted"),
	ex(cred, "!GET", "/accounts/*/calls/turn_keys", below, "a TURN key and its token: whoever holds it can relay media through Cloudflare on the account's bill until the key is deleted"),
	// Zero Trust: device override codes, Magic IPsec pre-shared keys.
	ex(cred, "GET", "/accounts/*/devices/*/override_codes", exact, "admin override codes: whoever holds one can turn the WARP client off on that device, past the organisation's policy"),
	ex(cred, "GET", "/accounts/*/devices/registrations/*/override_codes", exact, "admin override codes: whoever holds one can turn the WARP client off on that device, past the organisation's policy"),
	ex(cred, "POST", "/accounts/*/magic/ipsec_tunnels/*/psk_generate", exact, "an IPsec tunnel's pre-shared key: whoever holds it can bring up the tunnel into the account's network"),
	// Secondary DNS: TSIG secrets (answered in the GET, too).
	ex(cred, "*", "/accounts/*/secondary_dns/tsigs", below, "a TSIG key's secret: whoever holds it can sign zone transfers and updates for the zones that use it"),
	// API Shield client certificates issued by Cloudflare's CA.
	ex(cred, "POST", "/zones/*/client_certificates", exact, "a client certificate from the zone's managed CA (mTLS), valid for years, for the key whoever asked holds"),
	// Containers registry: a password for the account's image registry.
	ex(cred, "POST", "/accounts/*/containers/registries/*/credentials", below, "a password for the account's container image registry, usable from anywhere until it expires"),
	// Pub/Sub (legacy) broker credentials.
	ex(cred, "*", "/accounts/*/pubsub/namespaces/*/brokers/*/credentials", below, "MQTT client credentials for a Pub/Sub broker, usable from anywhere until revoked"),
}

// builtinEntries is the whole built-in list: the former deny-list's entries, then the
// credentials added since (for the shapes, see shapesOn).
func builtinEntries() []exactEntry {
	return append(append([]exactEntry{}, builtinExactOnly...), builtinCredentials...)
}

// BuiltinExactOnly lists the built-in exact-call-only entries, as the docs and the page show
// them (the shapes included: exact-call only with exact_call_only_shapes).
func BuiltinExactOnly() []ExactOnly {
	var out []ExactOnly
	for _, e := range builtinEntries() {
		out = append(out, ExactOnly{Kind: e.kind, What: e.reason, Entry: e.text()})
	}
	return out
}

// ExactCallOnly reports whether the call may be made only under a grant for that exact call
// (cf.call), and why.
func (c *Catalogue) ExactCallOnly(call Call) (ExactOnly, bool) {
	if x, ok := c.ownerExactOnly(call); ok {
		return x, true
	}
	if !c.cfg.NoBuiltinExactCallOnly {
		if x, ok := builtinExact(call); ok && (x.Kind != ExactUnguarded || c.cfg.ExactCallOnlyShapes) {
			return x, true
		}
	}
	return ExactOnly{}, false
}

// ownerExactOnly is the configuration's exact_call_only entry that covers the call, if any.
func (c *Catalogue) ownerExactOnly(call Call) (ExactOnly, bool) {
	segs := decodedLower(call.Segments)
	for i, e := range c.exactOnly {
		if e.matches(call.Method, segs) {
			return ExactOnly{Kind: ExactOwner, What: "listed in the configuration", Entry: c.cfg.ExactCallOnly[i]}, true
		}
	}
	return ExactOnly{}, false
}

// builtinExact is the built-in entry that covers the call, whether or not the configuration
// leaves the built-in list out: what a call creates or returns is a fact about the call, and
// the card says it either way.
func builtinExact(call Call) (ExactOnly, bool) {
	segs := decodedLower(call.Segments)
	for _, e := range builtinEntries() {
		if e.matches(call.Method, segs) {
			return ExactOnly{Kind: e.kind, What: e.reason, Entry: e.text()}, true
		}
	}
	return ExactOnly{}, false
}

// cf.call itself: a scope beside the catalogue, so that the scopes the configuration pin
// fingerprints are unchanged (TestCatalogueFingerprintStable).
var callBuiltin = builtin{
	scope: Scope{Name: api.CFScopeCall, Title: "One Cloudflare API call",
		Description: "Exactly one method and path (any query string), for at most 1 hour: a call no other scope covers, and the only grant for a call the item lists as exact-call only (such as one that creates or returns a credential). The owner's deny-list and the guard rails apply, except the guard rails the card names (override=..., at most 15 minutes).",
		Risk:        api.CFRiskAdmin, DefaultTTL: 15 * 60, MaxTTL: hour},
	params: []paramSpec{{api.CFParamMethod, pMethod, true}, {api.CFParamOverride, pOverride, false}, {api.CFParamPath, pPath, true}},
}

// OverrideMaxTTL is the longest a cf.call grant that passes a guard rail lasts.
const OverrideMaxTTL = 15 * 60

// CallMethods are the methods cf.call takes.
var CallMethods = []string{"DELETE", "GET", "PATCH", "POST", "PUT"}

// callPathRE is the path cf.call names: what the CLI passes as a parameter value, without
// percent-encoding (a percent-encoded segment matches only {key...} routes), "=" or ";"
// (scope_params' separators) and at most 253 characters.
var callPathRE = regexp.MustCompile(`^(/[A-Za-z0-9._:@+-]+)+$`)

// checkCallPath checks a cf.call path's form.
func checkCallPath(p string) error {
	if len(p) > 253 || !callPathRE.MatchString(p) {
		return fmt.Errorf("path must be the Cloudflare path below /client/v4, such as /zones/<zone id>/rulesets (letters, digits and . _ : @ + - between slashes; no query, at most 253 characters)")
	}
	for _, s := range strings.Split(p[1:], "/") {
		if s == "." || s == ".." {
			return fmt.Errorf("path must not have . or .. segments")
		}
	}
	return nil
}

// resolveCall checks what only cf.call needs: the call is a real one (not answered by aqmasd),
// within the item's account, and neither the owner's deny-list nor cf.call's extra_deny refuses
// it. The notes say what the card must say about it.
func (c *Catalogue) resolveCall(r *Resolved) error {
	m, p := r.Params[api.CFParamMethod], r.Params[api.CFParamPath]
	cl := Call{Method: m, Path: p, Segments: SplitPath(p)}
	if isSynthetic(m, p) {
		return fmt.Errorf("aqmasd answers %s %s itself: any active proxy grant does", m, p)
	}
	if d := c.CheckDeny(cl); d.Denied {
		return fmt.Errorf("%s", d.Message())
	}
	if msg, ok := c.GrantExtraDenied(api.CFScopeCall, cl); ok {
		return fmt.Errorf("%s", msg)
	}
	ov := r.Params[api.CFParamOverride]
	if ov != "" && !IsWrite(m) {
		return fmt.Errorf("guard rails apply to writes only: a %s needs no override", m)
	}
	if ov == "" {
		r.Notes = append(r.Notes, "Only "+m+" "+p+" (with any query string), as often as the agent likes until the grant ends. Guard rails still apply.")
	} else {
		r.Notes = append(r.Notes, "Only "+m+" "+p+" (with any query string), for at most 15 minutes. The guard rails named below do not apply to it; the others still do.")
		r.Notes = append(r.Notes, overrideNotes(ov)...)
	}
	// The built-in note (a credential that outlives the grant, a shape the guard rails do not
	// check) also when the owner's entry lists the call or the built-in list is left out.
	if x, ok := builtinExact(cl); ok {
		r.Notes = append(r.Notes, x.Note())
	}
	if x, ok := c.ownerExactOnly(cl); ok {
		r.Notes = append(r.Notes, x.Note())
	}
	return nil
}

// matchCall: a cf.call grant allows exactly its method and path (byte for byte; any query),
// with the guard rails and snapshots of the route that call would have under a named scope.
func (c *Catalogue) matchCall(r *Resolved, call Call) (Route, bool) {
	if call.Method != r.Params[api.CFParamMethod] || call.Path != r.Params[api.CFParamPath] {
		return Route{}, false
	}
	if rd, vars, ok := c.annotate(call); ok {
		rt := rd.route(api.CFScopeCall, call, vars)
		rt.Redact = nil
		rt.DryRunOnly = false
		return rt, true
	}
	return Route{Scope: api.CFScopeCall, Template: call.Method + " " + call.Path, Vars: map[string]string{}, Write: IsWrite(call.Method)}, true
}

// callHint is the X-Aqmas-Needs-Scope hint for the call itself ("" when cf.call is off or the
// call cannot be named by it).
func (c *Catalogue) callHint(call Call) string {
	if _, ok := c.scopes[api.CFScopeCall]; !ok || checkCallPath(call.Path) != nil {
		return ""
	}
	r, err := c.Resolve(api.CloudflareRequest{Scope: api.CFScopeCall, Params: map[string]string{api.CFParamMethod: call.Method, api.CFParamPath: call.Path}})
	if err != nil {
		return ""
	}
	return api.CFScopeCall + " " + r.ScopeParams
}

// CallHint is the cf.call request for exactly this call, as a needs-scope hint ("" when cf.call
// is off or cannot name it).
func (c *Catalogue) CallHint(call Call) string { return c.callHint(call) }

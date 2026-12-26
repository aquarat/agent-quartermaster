package cfscope

import (
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Snapshot types (docs/CLOUDFLARE.md 4.2): Route.Snapshot.
const (
	SnapTunnelConfig          = "tunnel-config"
	SnapAccessApp             = "access-app"
	SnapAccessPolicy          = "access-policy"
	SnapAccessGroup           = "access-group"
	SnapAccessIdP             = "access-idp"
	SnapAccessOrg             = "access-org"
	SnapDNSRecord             = "dns-record"
	SnapDNSName               = "dns-name"
	SnapRulesetEntrypoint     = "ruleset-entrypoint"
	SnapRuleset               = "ruleset"
	SnapZoneSetting           = "zone-setting"
	SnapEmailRules            = "email-rules"
	SnapPagesProject          = "pages-project"
	SnapWorkersScriptSettings = "workers-script-settings"
	SnapWorkersRoutes         = "workers-routes"
	SnapWorkersDomains        = "workers-domains"
	SnapWorkersScriptRoutes   = "workers-script-routes"
)

// Guard sets (Route.Guard): which guard rails and scope checks cfproxy runs on a route.
const (
	GuardTunnel         = "tunnel"
	GuardAccessApp      = "access-app"
	GuardAccessPatch    = "access-patch"
	GuardAccessAppPol   = "access-app-policy" // legacy app-scoped policies: warnings only
	GuardAccessPolicy   = "access-policy"
	GuardIdP            = "idp"
	GuardDNS            = "dns"
	GuardRuleset        = "ruleset"
	GuardZoneSettings   = "zone-settings"
	GuardPurge          = "purge"
	GuardWorkersDomain  = "workers-domain"
	GuardWorkersDomRm   = "workers-domain-remove"
	GuardWorkersRoute   = "workers-route"
	GuardD1             = "d1"
	GuardEmailRules     = "email-rules"
	GuardAccessAppDelWn = "access-app-delete" // warning only (domain still in a tunnel config)
	// Bodies checked for data bindings (scope enforcement, worker_bindings config).
	GuardWorkersBindings = "workers-bindings"
	GuardPagesBindings   = "pages-bindings"
	GuardPagesDeploy     = "pages-deploy" // deployment upload: parts and _worker.bundle bindings
	// Hostname-bearing writes: protected hostnames (and, for R2, configured zones).
	GuardPagesDomain = "pages-domain"
	GuardR2Domain    = "r2-domain"
	// Email destination addresses (email_forward_allow).
	GuardEmailAddress = "email-address"
)

// Response redactions (Route.Redact), on top of the global safety net (docs/CLOUDFLARE.md 3.3).
const (
	// RedactDCV: domain-validation (DCV) values of certificate packs and custom hostnames:
	// txt_value, http_body and http_url at any depth (validation_records,
	// dcv_delegation_records, ownership_verification_http, older answers' flat ssl fields),
	// value in ownership_verification. A non-JSON answer on such a route is refused.
	RedactDCV = "dcv"
	// RedactTurnstile: a Turnstile widget's secret key: every "secret" key at any depth, any
	// value but null or "" (the global set already replaces a non-empty string; this also
	// replaces any other shape). A non-JSON answer on such a route is refused.
	RedactTurnstile = "turnstile"
	// RedactPagesProjects: the Pages project list, reduced to what names each project (id,
	// name, subdomain, domains, production branch, creation date). Cloudflare's list answers
	// whole project objects: every plain-text environment variable, the data bindings, the
	// build configuration, the source repository and the latest deployments, which are
	// cf.read.private's. Every other field is dropped. A non-JSON answer on such a route is
	// refused.
	RedactPagesProjects = "pages-projects"
)

// Redactions lists every Route.Redact name cfproxy must know.
var Redactions = []string{RedactDCV, RedactTurnstile, RedactPagesProjects}

// tseg is one template segment.
type tseg struct {
	lits  []string // literal alternatives ("query|raw"); nil for a placeholder
	ph    string   // placeholder name without braces / '*' / "..."
	never bool     // "{x*}": never bound to a parameter
	rest  bool     // "{key...}": the rest of the path, >= 1 segment
}

// rdef is one route of a scope.
type rdef struct {
	methods  []string
	tmpl     string
	segs     []tseg
	snapshot string
	guard    string
	upload   bool
	jwt      bool
	whenKey  string // route exists only when the grant's param whenKey == whenVal
	whenVal  string
	redact   []string // Route.Redact
	dry      bool     // route exists only for a dry run: the raw query is exactly api.CFDryRunQuery
	// overPreset: the preset and built-in exact-call-only entries (in their text form) the
	// route covers on purpose, GETs only (Forgejo #27, decision 261218-160157-01). Match lets
	// the scope make a call these entries list, and only these: a call another entry lists
	// too (one added later, say) stays refused. The preset, when it is on, and the owner's
	// own deny, extra_deny and exact_call_only entries still refuse it; cf.admin still cannot
	// make a built-in exact-call-only call. TestOverPresetRoutes holds which routes may say so.
	overPreset []string
}

type opt func(*rdef)

var (
	optU = func(r *rdef) { r.upload = true }
	optJ = func(r *rdef) { r.jwt = true }
	// optDry: the route matches only a dry run (Route.DryRunOnly).
	optDry = func(r *rdef) { r.dry = true }
)

// optOverPreset names the preset and built-in exact-call-only entries the route covers
// (rdef.overPreset), as their text() reads.
func optOverPreset(entries ...string) opt { return func(r *rdef) { r.overPreset = entries } }

func optS(t string) opt       { return func(r *rdef) { r.snapshot = t } }
func optG(g string) opt       { return func(r *rdef) { r.guard = g } }
func optWhen(k, v string) opt { return func(r *rdef) { r.whenKey, r.whenVal = k, v } }
func optSG(s, g string) opt   { return func(r *rdef) { r.snapshot, r.guard = s, g } }

// optR names response redactions (Route.Redact).
func optR(names ...string) opt { return func(r *rdef) { r.redact = names } }

func rt(methods, tmpl string, opts ...opt) rdef {
	r := rdef{methods: strings.Split(methods, "|"), tmpl: tmpl, segs: parseTemplate(tmpl)}
	for _, o := range opts {
		o(&r)
	}
	return r
}

// gets expands several GET paths.
func gets(paths ...string) []rdef {
	out := make([]rdef, 0, len(paths))
	for _, p := range paths {
		out = append(out, rt("GET", p))
	}
	return out
}

func parseTemplate(t string) []tseg {
	if !strings.HasPrefix(t, "/") {
		panic("cfscope: template without leading slash: " + t)
	}
	parts := strings.Split(t[1:], "/")
	segs := make([]tseg, 0, len(parts))
	for i, p := range parts {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			n := p[1 : len(p)-1]
			s := tseg{}
			switch {
			case strings.HasSuffix(n, "..."):
				s.rest, n = true, strings.TrimSuffix(n, "...")
				if i != len(parts)-1 {
					panic("cfscope: {x...} must be last: " + t)
				}
			case strings.HasSuffix(n, "*"):
				s.never, n = true, strings.TrimSuffix(n, "*")
			}
			if _, ok := phKinds[n]; !ok {
				panic("cfscope: unknown placeholder " + n + " in " + t)
			}
			s.ph = n
			segs = append(segs, s)
			continue
		}
		if p == "" {
			panic("cfscope: empty segment in " + t)
		}
		segs = append(segs, tseg{lits: strings.Split(p, "|")})
	}
	return segs
}

// The entries the overPreset routes cover (Forgejo #27): the single Turnstile widget (the
// preset's and the built-in exact-call-only list's entry read alike) and account members (the
// preset's; only writes are exact-call only).
const (
	overWidget  = "GET /accounts/*/challenges/widgets/*"
	overMembers = "* /accounts/*/members (and below)"
)

// scopeRoutes: the route tables (docs/CLOUDFLARE.md 2.1). Order matters only for which
// route's annotations a call reports when two routes of one scope match.
var scopeRoutes = map[string][]rdef{
	api.CFScopeRead: append(gets(
		"/accounts/{acct}",
		"/accounts/{acct}/cfd_tunnel",
		"/accounts/{acct}/cfd_tunnel/{tunnel}",
		"/accounts/{acct}/cfd_tunnel/{tunnel}/configurations",
		"/accounts/{acct}/cfd_tunnel/{tunnel}/connections",
		"/accounts/{acct}/access/apps",
		"/accounts/{acct}/access/apps/{id}",
		"/accounts/{acct}/access/apps/{id}/policies",
		"/accounts/{acct}/access/policies",
		"/accounts/{acct}/access/policies/{id}",
		"/accounts/{acct}/access/groups",
		"/accounts/{acct}/access/groups/{id}",
		"/accounts/{acct}/access/organizations",
		"/accounts/{acct}/access/service_tokens",
		"/zones",
		"/zones/{zone}",
		"/zones/{zone}/dns_records",
		"/zones/{zone}/dns_records/export",
		"/zones/{zone}/dns_records/{id}",
		"/zones/{zone}/rulesets",
		"/zones/{zone}/rulesets/{id}",
		"/zones/{zone}/rulesets/phases/{phase*}/entrypoint",
		"/zones/{zone}/settings",
		"/zones/{zone}/settings/{name}",
		"/zones/{zone}/workers/routes",
		"/zones/{zone}/workers/routes/{id}",
		"/zones/{zone}/pagerules",
		"/zones/{zone}/pagerules/{id}",
		"/zones/{zone}/bot_management",
		"/zones/{zone}/managed_headers",
		"/zones/{zone}/dnssec",
		"/zones/{zone}/url_normalization",
		"/zones/{zone}/argo/tiered_caching",
		"/zones/{zone}/cache/tiered_cache_smart_topology_enable",
		"/zones/{zone}/custom_hostnames/fallback_origin", // before custom_hostnames/{id}
		"/zones/{zone}/email/routing",
		"/zones/{zone}/email/routing/rules",
		"/zones/{zone}/email/routing/rules/catch_all",
		"/accounts/{acct}/workers/scripts",
		"/accounts/{acct}/workers/domains",
		"/accounts/{acct}/workers/subdomain",
		"/accounts/{acct}/workers/account-settings",
		"/accounts/{acct}/workers/scripts/{script*}/versions",
		"/accounts/{acct}/workers/scripts/{script*}/deployments",
		"/accounts/{acct}/pages/projects/{project*}/domains",
		"/accounts/{acct}/r2/buckets",
		"/accounts/{acct}/r2/buckets/{bucket*}",
		"/accounts/{acct}/d1/database",
		"/accounts/{acct}/d1/database/{db}",
		// The account's own configuration (Forgejo #27): what an OpenTofu snapshot of the
		// account root reads, as for a zone. Account rulesets (and their phase entrypoints),
		// IP/hostname/ASN/redirect lists and their items (?cursor=&per_page=&search=), a
		// Worker's cron triggers and service metadata (never its source), a Worker custom
		// domain and a Pages custom domain by id or name.
		"/accounts/{acct}/rulesets",
		"/accounts/{acct}/rulesets/{id}",
		"/accounts/{acct}/rulesets/phases/{phase*}/entrypoint",
		"/accounts/{acct}/rules/lists",
		"/accounts/{acct}/rules/lists/{id}",
		"/accounts/{acct}/rules/lists/{id}/items",
		"/accounts/{acct}/rules/lists/{id}/items/{id}",
		"/accounts/{acct}/workers/scripts/{script*}/schedules",
		"/accounts/{acct}/workers/services/{script*}",
		"/accounts/{acct}/workers/domains/{id}",
		"/accounts/{acct}/pages/projects/{project*}/domains/{name}",
	),
		// Turnstile widgets: the secret key redacted for cf.read (Forgejo #27). The single
		// widget is on the preset and the built-in exact-call-only list (it answers the secret):
		// redacted, cf.read may read it unless the preset is on (optOverPreset).
		rt("GET", "/accounts/{acct}/challenges/widgets", optR(RedactTurnstile)),
		rt("GET", "/accounts/{acct}/challenges/widgets/{id}", optR(RedactTurnstile), optOverPreset(overWidget)),
		// The Pages project list answers whole projects, as the single project does
		// (cf.read.private): reduced for cf.read to what names each project. A project's
		// deployments and build logs repeat its configuration and are cf.read.private's too.
		rt("GET", "/accounts/{acct}/pages/projects", optR(RedactPagesProjects)),
		// Certificate packs and custom hostnames carry domain-validation tokens: redacted
		// for cf.read (cf.admin, an owner tap, sees them).
		rt("GET", "/zones/{zone}/ssl/certificate_packs", optR(RedactDCV)),
		rt("GET", "/zones/{zone}/ssl/certificate_packs/{id}", optR(RedactDCV)),
		rt("GET", "/zones/{zone}/custom_hostnames", optR(RedactDCV)),
		rt("GET", "/zones/{zone}/custom_hostnames/{id}", optR(RedactDCV)),
		// Ruleset writes as dry runs (`?dry_run=true` exactly; OpenTofu's plan): Cloudflare's
		// API reference documents dry_run on each of these four ("Validates the request without
		// persisting changes"), so nothing is written. They are still writes to aqmasd: the
		// cf.rulesets checks, guard rails, snapshots and audit apply (docs/CLOUDFLARE.md 2.1;
		// decision 261217-112314-01). extra_deny on cf.read turns them off.
		rt("PUT", "/zones/{zone}/rulesets/phases/{phase}/entrypoint", optSG(SnapRulesetEntrypoint, GuardRuleset), optDry),
		rt("POST", "/zones/{zone}/rulesets", optSG(SnapRulesetEntrypoint, GuardRuleset), optDry),
		rt("POST", "/zones/{zone}/rulesets/{id}/rules", optSG(SnapRuleset, GuardRuleset), optDry),
		rt("PUT", "/zones/{zone}/rulesets/{id}", optSG(SnapRuleset, GuardRuleset), optDry),
	),

	api.CFScopeReadPrivate: append(gets(
		"/accounts/{acct}/access/logs/access_requests",
		"/accounts/{acct}/access/users",
		"/accounts/{acct}/access/users/{id}",
		"/accounts/{acct}/access/users/{id}/active_sessions",
		"/accounts/{acct}/access/users/{id}/last_seen_identity",
		"/accounts/{acct}/access/identity_providers",
		"/accounts/{acct}/access/identity_providers/{id}",
		"/accounts/{acct}/email/routing/addresses",
		"/accounts/{acct}/email/routing/addresses/{id}",
		"/accounts/{acct}/pages/projects/{project*}",
		// A deployment repeats the project's environment variables, build configuration and
		// source, with the commit message; the build log prints whatever the build prints.
		"/accounts/{acct}/pages/projects/{project*}/deployments",
		"/accounts/{acct}/pages/projects/{project*}/deployments/{id}",
		"/accounts/{acct}/pages/projects/{project*}/deployments/{id}/history/logs",
		"/accounts/{acct}/workers/scripts/{script*}/settings",
		"/accounts/{acct}/audit_logs",
		// Notification policies (recipients' email addresses) and webhook destinations (a
		// webhook URL is often a credential in itself), Forgejo #27.
		"/accounts/{acct}/alerting/v3/policies",
		"/accounts/{acct}/alerting/v3/policies/{id}",
		"/accounts/{acct}/alerting/v3/destinations/webhooks",
		"/accounts/{acct}/alerting/v3/destinations/webhooks/{id}",
	),
		// Account members (names, email addresses, roles), Forgejo #27: on the preset, so
		// only when the preset is off (optOverPreset).
		rt("GET", "/accounts/{acct}/members", optOverPreset(overMembers)),
		rt("GET", "/accounts/{acct}/members/{id}", optOverPreset(overMembers)),
	),

	api.CFScopeDNSEdit: {
		rt("GET", "/zones/{zone}"),
		rt("GET", "/zones/{zone}/dns_records"),
		rt("GET", "/zones/{zone}/dns_records/{id}"),
		rt("POST", "/zones/{zone}/dns_records", optSG(SnapDNSName, GuardDNS)),
		rt("PUT|PATCH|DELETE", "/zones/{zone}/dns_records/{id}", optSG(SnapDNSRecord, GuardDNS)),
	},

	api.CFScopeTunnelConfig: {
		rt("GET", "/accounts/{acct}/cfd_tunnel/{tunnel}"),
		rt("GET", "/accounts/{acct}/cfd_tunnel/{tunnel}/configurations"),
		rt("PUT", "/accounts/{acct}/cfd_tunnel/{tunnel}/configurations", optSG(SnapTunnelConfig, GuardTunnel)),
	},

	api.CFScopeAccessApps: {
		rt("GET", "/accounts/{acct}/access/apps"),
		rt("GET", "/accounts/{acct}/access/apps/{id}"),
		rt("GET", "/accounts/{acct}/access/apps/{id}/policies"),
		rt("GET", "/accounts/{acct}/access/policies"),
		rt("GET", "/accounts/{acct}/access/policies/{id}"),
		rt("GET", "/accounts/{acct}/access/groups"),
		rt("GET", "/accounts/{acct}/access/groups/{id}"),
		rt("POST", "/accounts/{acct}/access/apps", optSG(SnapAccessApp, GuardAccessApp)),
		rt("PUT", "/accounts/{acct}/access/apps/{id}", optSG(SnapAccessApp, GuardAccessApp)),
		rt("DELETE", "/accounts/{acct}/access/apps/{id}", optSG(SnapAccessApp, GuardAccessAppDelWn)),
		rt("PATCH", "/accounts/{acct}/access/apps/{id}", optG(GuardAccessPatch)),
		rt("POST", "/accounts/{acct}/access/apps/{id}/policies", optSG(SnapAccessApp, GuardAccessAppPol)),
		rt("PUT|DELETE", "/accounts/{acct}/access/apps/{id}/policies/{id}", optSG(SnapAccessApp, GuardAccessAppPol)),
	},

	api.CFScopeAccessPolicies: {
		rt("GET", "/accounts/{acct}/access/policies"),
		rt("GET", "/accounts/{acct}/access/policies/{id}"),
		rt("GET", "/accounts/{acct}/access/groups"),
		rt("GET", "/accounts/{acct}/access/groups/{id}"),
		rt("GET", "/accounts/{acct}/access/apps"),
		rt("POST", "/accounts/{acct}/access/policies", optSG(SnapAccessPolicy, GuardAccessPolicy)),
		rt("PUT|DELETE", "/accounts/{acct}/access/policies/{id}", optSG(SnapAccessPolicy, GuardAccessPolicy)),
		rt("POST", "/accounts/{acct}/access/groups", optSG(SnapAccessGroup, GuardAccessPolicy)),
		rt("PUT|DELETE", "/accounts/{acct}/access/groups/{id}", optSG(SnapAccessGroup, GuardAccessPolicy)),
	},

	api.CFScopeAccessIdPOrg: {
		rt("GET", "/accounts/{acct}/access/identity_providers"),
		rt("POST", "/accounts/{acct}/access/identity_providers", optSG(SnapAccessIdP, GuardIdP)),
		rt("GET", "/accounts/{acct}/access/identity_providers/{id}"),
		rt("PUT|DELETE", "/accounts/{acct}/access/identity_providers/{id}", optSG(SnapAccessIdP, GuardIdP)),
		rt("GET", "/accounts/{acct}/access/organizations"),
		rt("PUT", "/accounts/{acct}/access/organizations", optS(SnapAccessOrg)),
	},

	api.CFScopeRulesets: {
		rt("GET", "/zones/{zone}/rulesets"),
		rt("GET", "/zones/{zone}/rulesets/{id}"),
		rt("GET", "/zones/{zone}/rulesets/phases/{phase}/entrypoint"),
		rt("PUT", "/zones/{zone}/rulesets/phases/{phase}/entrypoint", optSG(SnapRulesetEntrypoint, GuardRuleset)),
		// Creating a phase's first zone ruleset (OpenTofu/Terraform): the entrypoint PUT in
		// another shape. cfproxy reads the phase from the body and refuses any other kind or a
		// phase that already has a ruleset (docs/CLOUDFLARE.md 2.1).
		rt("POST", "/zones/{zone}/rulesets", optSG(SnapRulesetEntrypoint, GuardRuleset)),
		rt("POST", "/zones/{zone}/rulesets/{id}/rules", optSG(SnapRuleset, GuardRuleset)),
		rt("PATCH|DELETE", "/zones/{zone}/rulesets/{id}/rules/{id}", optSG(SnapRuleset, GuardRuleset)),
		// Replacing a whole ruleset by id: the same object as the entrypoint (keep-rules applies).
		rt("PUT", "/zones/{zone}/rulesets/{id}", optSG(SnapRuleset, GuardRuleset)),
	},

	api.CFScopeZoneSettings: {
		rt("GET", "/zones/{zone}/settings"),
		rt("GET", "/zones/{zone}/settings/{name}"),
		rt("PATCH", "/zones/{zone}/settings", optSG(SnapZoneSetting, GuardZoneSettings)),
		rt("PATCH", "/zones/{zone}/settings/{name}", optSG(SnapZoneSetting, GuardZoneSettings)),
	},

	api.CFScopeCachePurge: {
		rt("POST", "/zones/{zone}/purge_cache", optG(GuardPurge)),
	},

	// Verified against wrangler 4.165.0's bundle (deploy, versions upload/deploy, secret
	// put/list/delete/bulk, triggers deploy); see docs/CLOUDFLARE.md 2.1.
	api.CFScopeWorkersDeploy: workersRoutes(),

	api.CFScopePages: pagesRoutes(),

	api.CFScopeD1: {
		rt("GET", "/accounts/{acct}/d1/database"),
		rt("GET", "/accounts/{acct}/d1/database/{db}"),
		rt("GET", "/accounts/{acct}/d1/database/{dbname}"), // wrangler looks a database up by name
		rt("POST", "/accounts/{acct}/d1/database/{db}/query|raw", optG(GuardD1)),
		// `d1 execute --file`: init/ingest/poll; the SQL file itself goes to a presigned URL
		// (not through the proxy) and is never checked, so import needs access=migrate.
		rt("POST", "/accounts/{acct}/d1/database/{db}/import", optWhen("access", "migrate")),
	},

	api.CFScopeR2Admin: {
		rt("GET|POST", "/accounts/{acct}/r2/buckets"),
		rt("GET", "/accounts/{acct}/r2/buckets/{bucket*}"),
		rt("GET|PUT|DELETE", "/accounts/{acct}/r2/buckets/{bucket*}/cors|lifecycle"),
		rt("GET", "/accounts/{acct}/r2/buckets/{bucket*}/domains/custom"),
		rt("POST", "/accounts/{acct}/r2/buckets/{bucket*}/domains/custom", optG(GuardR2Domain)),
		rt("GET", "/accounts/{acct}/r2/buckets/{bucket*}/domains/custom/{name}"),
		rt("PUT|DELETE", "/accounts/{acct}/r2/buckets/{bucket*}/domains/custom/{name}", optG(GuardR2Domain)),
		// The bucket's public r2.dev address: read only here. Turning it on makes every object
		// readable by anyone who knows its key, and nothing the scope shows the owner names
		// it, so the PUT is cf.admin's or a cf.call grant's (docs/CLOUDFLARE.md 2.1).
		rt("GET", "/accounts/{acct}/r2/buckets/{bucket*}/domains/managed"),
	},

	api.CFScopeR2Objects: {
		rt("GET", "/accounts/{acct}/r2/buckets/{bucket}/objects"),
		rt("GET", "/accounts/{acct}/r2/buckets/{bucket}/objects/{key...}"),
		rt("PUT", "/accounts/{acct}/r2/buckets/{bucket}/objects/{key...}", optU, optWhen(api.CFParamAccess, "write")),
		rt("DELETE", "/accounts/{acct}/r2/buckets/{bucket}/objects/{key...}", optWhen(api.CFParamAccess, "write")),
	},

	api.CFScopeEmail: {
		rt("GET", "/zones/{zone}/email/routing/rules"),
		rt("POST", "/zones/{zone}/email/routing/rules", optSG(SnapEmailRules, GuardEmailRules)),
		rt("GET", "/zones/{zone}/email/routing/rules/catch_all"),
		rt("PUT", "/zones/{zone}/email/routing/rules/catch_all", optSG(SnapEmailRules, GuardEmailRules)),
		rt("GET", "/zones/{zone}/email/routing/rules/{id}"),
		rt("PUT|DELETE", "/zones/{zone}/email/routing/rules/{id}", optSG(SnapEmailRules, GuardEmailRules)),
		rt("GET|POST|PATCH|DELETE", "/zones/{zone}/email/routing/dns"),
		rt("POST", "/zones/{zone}/email/routing/enable|disable"),
		rt("GET", "/accounts/{acct}/email/routing/addresses"),
		rt("POST", "/accounts/{acct}/email/routing/addresses", optG(GuardEmailAddress)),
		rt("GET|DELETE", "/accounts/{acct}/email/routing/addresses/{id}"),
		rt("GET|POST|DELETE", "/zones/{zone}/email/sending/{key...}"),
	},
}

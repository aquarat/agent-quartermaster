package api

// Cloudflare set up and configured on the approval page (decision 261203-141315-01,
// docs/API.md "Cloudflare from the web"). Sealed brokers only; the item is the personal
// organisation's personal/dns-cdn/proxy.

// CFNamed is one Cloudflare object by name and ID (zone, tunnel, D1 database, ...).
type CFNamed struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// CFWebBindings is one worker_bindings entry: exactly one of Script and PagesProject.
type CFWebBindings struct {
	Script       string   `json:"script"`
	PagesProject string   `json:"pages_project"`
	Allow        []string `json:"allow"`
}

// CFWebScope narrows one built-in scope (zero values keep the built-in value).
type CFWebScope struct {
	Disabled          bool     `json:"disabled"`
	MaxTTLSeconds     int      `json:"max_ttl_seconds"`
	DefaultTTLSeconds int      `json:"default_ttl_seconds"`
	NoAutoApprove     bool     `json:"no_auto_approve"`
	NoStanding        bool     `json:"no_standing"`
	ExtraDeny         []string `json:"extra_deny"`
}

// CFWebConfig is the part of [cloudflare] the page edits, in its one canonical form: lists
// sorted (objects by name, bindings by script then project), hostnames and addresses in
// lower case without duplicates, every list present (empty, never null).
type CFWebConfig struct {
	AccountID                string                `json:"account_id"`
	Zones                    []CFNamed             `json:"zones"`
	Tunnels                  []CFNamed             `json:"tunnels"`
	D1Databases              []CFNamed             `json:"d1_databases"`
	WorkerBindings           []CFWebBindings       `json:"worker_bindings"`
	ProtectedAccessHostnames []string              `json:"protected_access_hostnames"`
	ProtectedDNSNames        []string              `json:"protected_dns_names"`
	TraefikOrigin            string                `json:"traefik_origin"`
	TraefikPlainOrigins      []string              `json:"traefik_plain_origins"`
	EmailForwardAllow        []string              `json:"email_forward_allow"`
	Scopes                   map[string]CFWebScope `json:"scopes"`
	// The owner's deny-list and the exact-call-only list (Forgejo #25, docs/CLOUDFLARE.md 3
	// and 2.2): left out when empty, so that configurations stored before they existed keep
	// their canonical form. DenyPreset: "" (not set), "on" or "off".
	Deny                   []string `json:"deny,omitempty"`
	DenyPreset             string   `json:"deny_preset,omitempty"`
	ExactCallOnly          []string `json:"exact_call_only,omitempty"`
	NoBuiltinExactCallOnly bool     `json:"no_builtin_exact_call_only,omitempty"`
	// Guard rails (#25, the owner's answers): keep them for cf.admin, keep the shapes they do
	// not check exact-call only, and the guards no card may pass ("*": all).
	AdminGuardRails      bool     `json:"admin_guard_rails,omitempty"`
	ExactCallOnlyShapes  bool     `json:"exact_call_only_shapes,omitempty"`
	GuardsNotRequestable []string `json:"guards_not_requestable,omitempty"`
}

// CFDenyLists is what the page shows beside a configuration's deny-list (Forgejo #25).
type CFDenyLists struct {
	// LegacyPreset: this broker was upgraded from a release with a built-in deny-list, so a
	// configuration that does not set deny_preset keeps the preset until the owner chooses.
	LegacyPreset bool `json:"legacy_preset"`
	// Preset: the former built-in deny-list's entries; ExactCallOnly: the built-in
	// exact-call-only entries (Kind credential or unguarded).
	Preset        []CFListEntry `json:"preset"`
	ExactCallOnly []CFListEntry `json:"exact_call_only"`
	// Guards: every guard rail, Entry its name and Reason what it protects (left out by a
	// broker before round 2 of #25).
	Guards []CFListEntry `json:"guards,omitempty"`
}

// CFListEntry is one entry of a built-in list, in the form the docs show.
type CFListEntry struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
	Kind   string `json:"kind,omitempty"`
}

// CFTokenFacts is what Cloudflare said about a token; never the token.
type CFTokenFacts struct {
	Kind      string `json:"kind"` // user | account
	TokenID   string `json:"token_id"`
	Digest    string `json:"digest"` // first 8 bytes of SHA-256, hex
	Status    string `json:"status"`
	NotBefore string `json:"not_before"`
	ExpiresOn string `json:"expires_on"`
}

// CFStoredToken is the token the cf-proxy bucket holds, as GET /api/ui/cloudflare shows it.
type CFStoredToken struct {
	CFTokenFacts
	Revision  int    `json:"revision"`
	AccountID string `json:"account_id"`
	CheckedAt int64  `json:"checked_at"` // ms; 0: never checked
	Known     bool   `json:"known"`      // false: sealed at seal-import, no facts yet (Look up fills them)
}

// CFWebView is GET /api/ui/cloudflare.
type CFWebView struct {
	// Available: a sealed broker with organisations; otherwise Reason says why not.
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// Mode: "off" (not set up), "file" (the configuration file's [cloudflare], read-only
	// here) or "web" (set up on this page).
	Mode         string `json:"mode"`
	Organisation string `json:"organisation"` // the personal organisation's slug
	Path         string `json:"path"`         // personal/dns-cdn/proxy
	SetID        string `json:"set_id"`
	PinnedSHA    string `json:"pinned_sha256"`
	// ReviewWaiting: Settings → Configuration has a change waiting (web changes wait for it);
	// RestartRequired: an approved change takes effect at the next start.
	ReviewWaiting   bool           `json:"review_waiting"`
	RestartRequired bool           `json:"restart_required"`
	Config          *CFWebConfig   `json:"config"`
	Token           *CFStoredToken `json:"token"`
	BucketOpen      bool           `json:"bucket_open"`
	Warnings        []string       `json:"warnings"`
	// Scopes are the built-in scopes (the editor's defaults: what overrides may narrow).
	Scopes []CFScopeInfo `json:"scopes"`
	// TokenRevision is the compare-and-swap value of token-replace (0: none stored from
	// the web yet).
	TokenRevision int `json:"token_revision"`
	// Rollback: at start the configuration pin was older than the one the broker applied
	// last (its anchor outside the database); Cloudflare is held until the owner confirms
	// (action "confirm") or re-applies the configuration.
	Rollback *CFRollback `json:"rollback,omitempty"`
	// Lists: the built-in lists the deny-list settings refer to (a broker before 0.25.0
	// leaves it out).
	Lists *CFDenyLists `json:"lists,omitempty"`
}

// CFRollback is a configuration pin found behind its anchor at start.
type CFRollback struct {
	AnchorRepins int    `json:"anchor_repins"`
	AnchorSHA    string `json:"anchor_sha256"`
	Repins       int    `json:"repins"`
	PinnedSHA    string `json:"pinned_sha256"`
	Reason       string `json:"reason"`
}

// CFTokenCheck is POST /api/ui/cloudflare/token/check: what Cloudflare says about a pasted
// token. Dangerous lists what the token should not be able to do ("api-tokens",
// "memberships"): the setup must acknowledge each.
type CFTokenCheck struct {
	CFTokenFacts
	Accounts  []CFNamed `json:"accounts"`
	Dangerous []string  `json:"dangerous"`
	Warnings  []string  `json:"warnings"`
}

// CFProbe is one read the token was tried with.
type CFProbe struct {
	Key    string   `json:"key"`
	Title  string   `json:"title"`
	OK     bool     `json:"ok"`
	Status int      `json:"status"` // Cloudflare's HTTP status; 0: not tried (no zone to try with) or no answer
	Scopes []string `json:"scopes"` // the scopes that fail without it
}

// CFDiscovery is what the token sees in one account (names and IDs only).
type CFDiscovery struct {
	AccountID     string    `json:"account_id"`
	Zones         []CFNamed `json:"zones"`
	Tunnels       []CFNamed `json:"tunnels"`
	D1Databases   []CFNamed `json:"d1_databases"`
	Scripts       []string  `json:"scripts"`
	PagesProjects []string  `json:"pages_projects"`
	R2Buckets     []string  `json:"r2_buckets"`
	KVNamespaces  []CFNamed `json:"kv_namespaces"`
	Probes        []CFProbe `json:"probes"`
	Notes         []string  `json:"notes"`
	// New: what Cloudflare lists that the configuration it was compared with does not name
	// (at a setup: everything it lists), each under the name aqmas proposes for it (valid,
	// and unique beside the configured names). Decision 261215-140000-01.
	New CFObjects `json:"new"`
	// Gone: what that configuration names that Cloudflare no longer lists for the token, only
	// for lists Cloudflare answered in full.
	Gone CFObjects `json:"gone"`
	// Partial: the lists ("zones", "tunnels", "d1_databases") Cloudflare did not answer in
	// full (refused, no answer, an entry aqmas cannot use, more than an item may name, or an
	// answer that does not show it is complete).
	Partial []string `json:"partial"`
}

// CFObjects are zones, tunnels and D1 databases by name and ID.
type CFObjects struct {
	Zones       []CFNamed `json:"zones"`
	Tunnels     []CFNamed `json:"tunnels"`
	D1Databases []CFNamed `json:"d1_databases"`
}

// CFChange is the body of POST /api/ui/cloudflare/{preview,challenge}.
type CFChange struct {
	Action        string       `json:"action"` // setup | configure | token-replace | remove | lookup | confirm
	PinnedSHA     string       `json:"pinned_sha256"`
	TokenRevision int          `json:"token_revision"`
	AttemptID     string       `json:"attempt_id,omitempty"`
	AccountID     string       `json:"account_id,omitempty"`
	Config        *CFWebConfig `json:"config,omitempty"`
	Acknowledged  []string     `json:"acknowledged,omitempty"`
}

// CFEndCounts is how many live things a change would end now (the preview; the signed text
// says the rule in words).
type CFEndCounts struct {
	Grants   int `json:"grants"`
	Standing int `json:"standing"`
	Requests int `json:"requests"`
	Windows  int `json:"windows"`
}

// CFPreview is POST /api/ui/cloudflare/preview: the change as the challenge would sign it.
type CFPreview struct {
	Action    string       `json:"action"`
	Repin     bool         `json:"repin"`
	PinnedSHA string       `json:"pinned_sha256"`
	ConfigSHA string       `json:"config_sha256,omitempty"`
	Old       *CFWebConfig `json:"old"`
	New       *CFWebConfig `json:"new"`
	Review    string       `json:"review,omitempty"` // the configuration review JSON the re-pin applies
	Ends      string       `json:"ends,omitempty"`
	Counts    CFEndCounts  `json:"counts"`
	Warnings  []string     `json:"warnings"`
}

// CFApplied is POST /api/ui/cloudflare/finish.
type CFApplied struct {
	OK        bool          `json:"ok"`
	Action    string        `json:"action"`
	PinnedSHA string        `json:"pinned_sha256"`
	Restart   bool          `json:"restart_required"`
	Lookup    *CFDiscovery  `json:"lookup,omitempty"` // lookup: the lists
	Token     *CFTokenFacts `json:"token,omitempty"`  // lookup: the stored token now
}

// Package vetapi is the contract between the broker (aqmasd serve) and the vetting service
// (aqmasd vet serve) of LLM vetting, Phase 1 (shadow votes): the input the broker builds, the
// labels it sends, the settings it pushes, and the answers the vetting service gives for the
// Shadow tab. docs/LLM-VETTING.md is the design; docs/API.md, "LLM vetting (shadow mode)", the
// wire contract. Nothing in this package can influence a decision.
package vetapi

import (
	"encoding/json"
	"slices"
	"time"
)

// Schema identifiers.
const (
	InputSchema   = "aqmas.vet.input/1"
	VerdictSchema = "aqmas.vet.verdict/1"
	RecordSchema  = "aqmas.vet.record/1"
)

// Request kinds a vetting input can describe.
const (
	KindSSH         = "ssh"
	KindExec        = "exec"
	KindCloudflare  = "cloudflare"
	KindCFWrite     = "cf-write"
	KindBastion     = "bastion"
	KindSetup       = "setup"
	KindEnvRelease  = "env-release"
	KindEnvProposal = "env-proposal"
	KindSign        = "sign"
	KindSSHKey      = "ssh-key"
	KindEnrollment  = "enrollment"
	KindGitHub      = "github"
)

// Kinds lists every kind the vetting service accepts.
var Kinds = []string{KindSSH, KindExec, KindCloudflare, KindCFWrite, KindBastion, KindSetup, KindEnvRelease, KindEnvProposal, KindSign, KindSSHKey, KindEnrollment, KindGitHub}

// Events.
const (
	EventCreated = "created" // a request was made (whatever happened to it at once)
	EventWrite   = "write"   // a Cloudflare write went through the proxy (or was refused)
)

// Vetters.
const (
	VetterAnthropic = "anthropic"
	VetterOpenAI    = "openai"
	VetterLocal     = "local"
)

// Vetters lists every vetter, in display order.
var Vetters = []string{VetterAnthropic, VetterOpenAI, VetterLocal}

// Prompts. action/1 never sees the requester's claims; story/1 sees them, quoted as untrusted.
const (
	PromptAction = "action/1"
	PromptStory  = "story/1"
)

// Prompts lists the prompts every vetter answers for every input.
var Prompts = []string{PromptAction, PromptStory}

// Field groups an organisation may withhold (docs/LLM-VETTING.md §6).
const (
	GroupPaths         = "paths"
	GroupKeyNames      = "key-names"
	GroupReason        = "reason"
	GroupRequester     = "requester"
	GroupCommands      = "commands"
	GroupCFBodies      = "cloudflare-bodies"
	GroupArtifactNames = "artifact-names"
)

// Groups lists every field group.
var Groups = []string{GroupPaths, GroupKeyNames, GroupReason, GroupRequester, GroupCommands, GroupCFBodies, GroupArtifactNames}

// Withheld is what a withheld field's value is replaced with.
const Withheld = "[withheld]"

// Verdict values.
var (
	Risks    = []string{"low", "medium", "high", "unclear"}
	Concerns = []string{"writes", "deletes", "reads-secrets", "lateral-movement", "privilege",
		"persistence", "network-egress", "exfiltration", "opaque-use", "broad-scope", "long-duration",
		"unusual-for-host", "story-mismatch", "obfuscation", "injection-attempt"}
	Stories = []string{"consistent", "inconsistent", "none"}
)

// MaxNote is the longest note kept from a verdict (longer notes are cut).
const MaxNote = 300

// Label outcomes and who decided.
const (
	OutcomeApproved  = "approved"
	OutcomeDenied    = "denied"
	OutcomeExpired   = "expired"
	OutcomeCancelled = "cancelled"
	OutcomeRevoked   = "revoked" // approved, then revoked by the owner while it was live
	OutcomeCommitted = "committed"
	OutcomeDiscarded = "discarded"

	ByOwnerTap     = "owner-tap"
	ByBatch        = "batch"
	ByWindow       = "window"
	ByStandingRule = "standing-rule"
	ByEnvRule      = "env-rule"
	ByPolicyAuto   = "policy-auto"
	BySignGrant    = "sign-grant"
	BySystem       = "system"
)

// Decision paths (facts.decision_path): how the broker treated a request when it was made.
const (
	PathOwner = "owner"
	PathProxy = "proxy" // a Cloudflare write under a grant
)

// Silent reports whether a decision path approved without a card.
func Silent(decidedBy string) bool {
	return decidedBy == ByStandingRule || decidedBy == ByEnvRule || decidedBy == ByPolicyAuto || decidedBy == BySignGrant
}

// Scope identifies whose opt-in governs an input: an organisation ID, or Installation for
// requests that belong to no organisation (bastion, setup, enrollment, legacy rows).
type Scope struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Installation is the scope of requests outside every organisation.
const Installation = "installation"

// Input is one vetting input (aqmas.vet.input/1). Facts, Action, Claims and Context are JSON
// objects; the vetting service treats them as opaque and sends them on unchanged.
type Input struct {
	Schema    string          `json:"schema"`
	Builder   string          `json:"builder"`
	InputID   string          `json:"input_id"`
	Kind      string          `json:"kind"`
	Event     string          `json:"event"`
	ObjectID  string          `json:"object_id"`
	At        string          `json:"at"` // RFC 3339, UTC
	Scope     Scope           `json:"scope"`
	Facts     json.RawMessage `json:"facts"`
	Action    json.RawMessage `json:"action,omitempty"`
	Claims    json.RawMessage `json:"claims,omitempty"`
	Context   json.RawMessage `json:"context"`
	Withheld  []string        `json:"withheld"`
	Truncated []string        `json:"truncated"`
	// SyntheticLabel is set only on synthetic inputs (a red-team set): the expected outcome.
	SyntheticLabel string `json:"synthetic_label,omitempty"`
}

// Context is the bounded, structured history the broker computes (never earlier free text).
type Context struct {
	WindowHours            int           `json:"window_hours"`
	History                []HistoryItem `json:"history"`
	OtherScopesRequests24h int           `json:"other_scopes_requests_24h"`
	FirstForObjectByHost   bool          `json:"first_for_object_by_host"`
	FirstKindByHost        bool          `json:"first_kind_by_host"`
	Requests1h             int           `json:"requests_1h"`
	Requests24h            int           `json:"requests_24h"`
	MedianRequestsPerDay7d int           `json:"median_requests_per_day_7d"`
	OwnerDenials7d         int           `json:"owner_denials_7d"`
	OwnerRevocations7d     int           `json:"owner_revocations_7d"`
}

// HistoryItem is one earlier request of the same host.
//
// Scope and Vetters are for the vetting service only and are never sent to a vetter: an item is
// shown to vetter V only if V is in Vetters (the item's scope allowed V when the input was
// built) and, at call time, the item's scope is still in shadow mode and still allows V. The
// service removes both fields from every item it sends.
type HistoryItem struct {
	Kind       string   `json:"kind"`
	Object     string   `json:"object"`
	TTLSeconds int      `json:"ttl_seconds"`
	Outcome    string   `json:"outcome"`
	DecidedBy  string   `json:"decided_by"`
	AgeSeconds int64    `json:"age_seconds"`
	Scope      string   `json:"scope,omitempty"`
	Vetters    []string `json:"vetters,omitempty"`
}

// Label attaches the outcome of a request to its input(s).
type Label struct {
	ObjectKind        string    `json:"object_kind"`
	ObjectID          string    `json:"object_id"`
	Outcome           string    `json:"outcome"`
	DecidedBy         string    `json:"decided_by"`
	TTLGrantedSeconds int       `json:"ttl_granted_seconds"`
	DecidedAt         time.Time `json:"decided_at"`
	Source            string    `json:"source"` // "broker" for real labels, "synthetic" for red-team sets
}

// Verdict is a vetter's parsed answer (aqmas.vet.verdict/1).
type Verdict struct {
	Risk     string   `json:"risk"`
	Concerns []string `json:"concerns"`
	Story    string   `json:"story"`
	Note     string   `json:"note"`
}

// Valid reports whether v uses only the fixed vocabularies.
func (v Verdict) Valid() bool {
	if !slices.Contains(Risks, v.Risk) || !slices.Contains(Stories, v.Story) || v.Concerns == nil {
		return false
	}
	for _, c := range v.Concerns {
		if !slices.Contains(Concerns, c) {
			return false
		}
	}
	return true
}

// ScopeSetting is the effective opt-in of one scope.
type ScopeSetting struct {
	Scope         string   `json:"scope"` // organisation ID or Installation
	Label         string   `json:"label"`
	Mode          string   `json:"mode"` // "off" | "shadow"
	Vetters       []string `json:"vetters"`
	Withheld      []string `json:"withheld"`
	RetentionDays int      `json:"retention_days"`
	Revision      int      `json:"revision"`
	// Archived: the organisation is archived. Its setting is still pushed, so its stored data
	// keeps its retention and can be purged; it makes no new requests.
	Archived bool `json:"archived,omitempty"`
}

// Modes.
const (
	ModeOff    = "off"
	ModeShadow = "shadow"
)

// Defaults the owner chose (2026-11-30): everything to every vetter, kept one year, and no
// spending cap (a cap can be set per provider; 0 means none).
const (
	DefaultRetentionDays = 365
	MaxRetentionDays     = 3650
	MaxMonthUSD          = 100000
)

// DefaultSetting is the setting of a scope the owner has not changed.
func DefaultSetting(scope, label string) ScopeSetting {
	return ScopeSetting{Scope: scope, Label: label, Mode: ModeShadow, Vetters: slices.Clone(Vetters), Withheld: []string{}, RetentionDays: DefaultRetentionDays}
}

// Settings is what the broker pushes to the vetting service (PUT /v1/scopes) after every
// change and at start. Enabled false stops every call at once. Caps are USD per calendar month
// per cloud provider; a provider that is absent or 0 has no cap (the default). With a cap the
// daily limit is a tenth of it.
type Settings struct {
	Enabled bool           `json:"enabled"`
	Scopes  []ScopeSetting `json:"scopes"`
	Caps    map[string]int `json:"caps"`
}

// Spend is one cloud provider's spending against its caps (CapUSD 0: no cap). MonthUSD and
// DayUSD sum only calls whose cost is known; UnknownCostCalls counts this month's calls whose
// model had no price (their tokens are logged, their cost is not 0 but unknown).
type Spend struct {
	MonthUSD         float64 `json:"month_usd"`
	CapUSD           float64 `json:"cap_usd"`
	DayUSD           float64 `json:"day_usd"`
	DayCapUSD        float64 `json:"day_cap_usd"`
	UnknownCostCalls int     `json:"unknown_cost_calls,omitempty"`
}

// How a cloud vetter's calls are priced (PriceInfo.Source).
const (
	PriceConfigured = "configured" // a [prices."<vetter>/<model>"] table: the owner's override
	PriceBuiltin    = "built-in"   // BuiltinPrices
	PriceUnknown    = "unknown"    // neither: calls are logged with unknown cost
	PricePlan       = "plan"       // the ChatGPT plan: calls cost nothing in money
)

// PriceInfo is the price a running cloud vetter's configured model is billed at, USD per
// million tokens (Health.Prices). With Source PriceUnknown the numbers are absent: a monthly cap
// cannot apply then, so calls under a cap are not made (skipped: price) and the broker refuses
// to set one.
type PriceInfo struct {
	Source     string  `json:"source"`
	Version    string  `json:"version,omitempty"`
	Input      float64 `json:"input,omitempty"`
	Output     float64 `json:"output,omitempty"`
	CacheRead  float64 `json:"cache_read,omitempty"`
	CacheWrite float64 `json:"cache_write,omitempty"`
}

// Health is GET /v1/health.
type Health struct {
	Enabled       bool              `json:"enabled"`        // pushed by the broker (the owner's switch)
	ConfigEnabled bool              `json:"config_enabled"` // the root-owned switch in the service's configuration
	Queue         map[string]int    `json:"queue"`
	Dropped       int               `json:"dropped"`
	LastOK        map[string]string `json:"last_ok"`    // RFC 3339 per vetter
	LastError     map[string]string `json:"last_error"` // short text per vetter
	Models        map[string]string `json:"models"`     // the pinned model per vetter
	Spend         map[string]Spend  `json:"spend"`
	Inputs        int               `json:"inputs"`
	Calls         int               `json:"calls"`
	// Auth says how each running cloud vetter authenticates: "key" or "chatgpt" (0.13.0+).
	Auth map[string]string `json:"auth,omitempty"`
	// Unavailable lists the vetters in the configuration that are not called because their
	// credential is missing (no key file, not signed in to ChatGPT), and why (0.13.0+).
	Unavailable map[string]string `json:"unavailable,omitempty"`
	// Disabled lists the vetters the configuration switches off on purpose (0.13.0+).
	Disabled []string `json:"disabled,omitempty"`
	// ChatGPT is the OpenAI vetter's ChatGPT sign-in, when it uses one (0.13.0+). No token.
	ChatGPT *ChatGPTSignIn `json:"chatgpt,omitempty"`
	// Prices says how each running cloud vetter's model is priced (newer than 0.13.0; absent
	// from an older service, which never calls a cloud vetter without a configured price).
	Prices map[string]PriceInfo `json:"prices,omitempty"`
}

// ChatGPTSignIn describes the ChatGPT sign-in without any token. Times are RFC 3339.
// SignedIn is false when there is none or OpenAI refused it (expired, revoked); Error then says
// why. With SignedIn true, Error is the last renewal problem, if any.
type ChatGPTSignIn struct {
	SignedIn    bool   `json:"signed_in"`
	Account     string `json:"account,omitempty"` // the signed-in account's email
	SignedInAt  string `json:"signed_in_at,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"` // the current access token's
	RefreshedAt string `json:"refreshed_at,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ChatGPTStart is POST /v1/chatgpt/start: a sign-in the owner completes in a browser. The
// attempt's PKCE verifier, state and nonce stay in the vetting service.
type ChatGPTStart struct {
	Attempt      string `json:"attempt"`
	AuthorizeURL string `json:"authorize_url"`
	ExpiresAt    string `json:"expires_at"`
}

// ChatGPTFinish is the body of POST /v1/chatgpt/finish: the address the browser was sent to.
type ChatGPTFinish struct {
	Attempt  string `json:"attempt"`
	Callback string `json:"callback"`
}

// ChatGPTResult answers a finished sign-in or a sign-out. No token.
type ChatGPTResult struct {
	SignedIn bool   `json:"signed_in"`
	Account  string `json:"account,omitempty"`
	// Test is the test call's outcome ("" when none was made); TestOK says whether it worked.
	Test   string `json:"test,omitempty"`
	TestOK bool   `json:"test_ok"`
	// Revoked: the sign-in this one replaced (or, for a sign-out, the one removed) was revoked
	// at OpenAI. Note explains anything else the owner should know.
	Revoked bool   `json:"revoked"`
	Note    string `json:"note,omitempty"`
	// NoSignIn (sign-out): there was nothing to sign out, neither in the file nor held in memory.
	NoSignIn bool `json:"no_sign_in,omitempty"`
}

// ChatGPTAttemptPattern is the form of an attempt ID.
const ChatGPTAttemptPattern = `^[A-Za-z0-9_-]{24}$`

// SummaryRow is one (kind, vetter, prompt) line of the Shadow tab.
type SummaryRow struct {
	Kind         string         `json:"kind"`
	Vetter       string         `json:"vetter"`
	Prompt       string         `json:"prompt"`
	Inputs       int            `json:"inputs"`
	Calls        int            `json:"calls"`
	Errors       int            `json:"errors"` // outcome other than ok
	Risk         map[string]int `json:"risk"`   // risk -> count (ok calls)
	Labeled      int            `json:"labeled"`
	Agree        int            `json:"agree"`
	Disagree     int            `json:"disagree"`
	FalseLow     int            `json:"false_low"`
	FastPath     int            `json:"fast_path_candidates"`
	Tripwire     int            `json:"tripwire_candidates"`
	LatencyP50MS int            `json:"latency_p50_ms"`
	LatencyP95MS int            `json:"latency_p95_ms"`
	CostMicroUSD int64          `json:"cost_microusd"` // the calls whose cost is known
	// CostUnknownCalls counts the calls whose cost is unknown (no price for the model): they
	// are not in CostMicroUSD, which is then a lower bound.
	CostUnknownCalls int `json:"cost_unknown_calls,omitempty"`
}

// AgreementRow says how often the vetters agreed with each other on one (kind, prompt).
type AgreementRow struct {
	Kind     string `json:"kind"`
	Prompt   string `json:"prompt"`
	Inputs   int    `json:"inputs"` // inputs with an ok verdict from every vetter that voted
	AllAgree int    `json:"all_agree"`
	Majority int    `json:"majority"` // two of three
	Split    int    `json:"split"`
}

// Summary is GET /v1/summary.
type Summary struct {
	From      string         `json:"from"`
	To        string         `json:"to"`
	Rows      []SummaryRow   `json:"rows"`
	Agreement []AgreementRow `json:"agreement"`
}

// Vote is one call's result in a case list.
type Vote struct {
	Vetter   string   `json:"vetter"`
	Prompt   string   `json:"prompt"`
	Outcome  string   `json:"outcome"` // ok, refusal, schema, truncated, model-mismatch, timeout, http, skipped
	Risk     string   `json:"risk,omitempty"`
	Concerns []string `json:"concerns,omitempty"`
}

// CaseSummary is one input in a case list.
type CaseSummary struct {
	InputID  string `json:"input_id"`
	Kind     string `json:"kind"`
	ObjectID string `json:"object_id"`
	Scope    string `json:"scope"`
	At       string `json:"at"`
	Label    *Label `json:"label,omitempty"`
	Votes    []Vote `json:"votes"`
	// VotesWithheld is set while the request is undecided (no label, younger than
	// VotesHiddenFor): Votes is empty, so that no vote can inform the owner's decision.
	VotesWithheld bool `json:"votes_withheld,omitempty"`
}

// VotesHiddenFor is how long the votes of an input without a label stay hidden; after it the
// request counts as expired.
const VotesHiddenFor = 48 * time.Hour

// VotesWithheldText is Case.Withheld for an undecided request.
const VotesWithheldText = "votes withheld until decided"

// Case filters for GET /v1/cases.
const (
	FilterAll      = "all"
	FilterDisagree = "disagree"  // a vetter disagrees with the owner's outcome
	FilterFalseLow = "false-low" // a vetter said low, the owner denied or revoked
	FilterTripwire = "tripwire"  // a silent approval a vetter called high
	FilterSplit    = "split"     // the vetters disagree with each other
)

// CallDetail is one call as the Shadow tab shows it (the exact bytes are in the export).
type CallDetail struct {
	ID            string   `json:"id"`
	Run           string   `json:"run"`
	Vetter        string   `json:"vetter"`
	Prompt        string   `json:"prompt"`
	ModelReturned string   `json:"model_returned"`
	StartedAt     string   `json:"started_at"`
	LatencyMS     int      `json:"latency_ms"`
	CostMicroUSD  int64    `json:"cost_microusd"`
	CostUnknown   bool     `json:"cost_unknown,omitempty"` // no price for the model: CostMicroUSD is not the cost
	Outcome       string   `json:"outcome"`
	SkipReason    string   `json:"skip_reason,omitempty"`
	Verdict       *Verdict `json:"verdict,omitempty"`
}

// Case is GET /v1/cases/{input_id}.
type Case struct {
	Input  json.RawMessage `json:"input"`
	Labels []Label         `json:"labels"`
	Calls  []CallDetail    `json:"calls"`
	// Withheld is VotesWithheldText (and Calls is empty) while the request is undecided.
	Withheld string `json:"withheld,omitempty"`
}

// Filter selects stored inputs for a replay or an export.
type Filter struct {
	From     string   `json:"from,omitempty"` // RFC 3339 or YYYY-MM-DD
	To       string   `json:"to,omitempty"`
	Kinds    []string `json:"kinds,omitempty"`
	Scope    string   `json:"scope,omitempty"`
	InputIDs []string `json:"input_ids,omitempty"`
}

// ReplayRequest is POST /v1/runs.
type ReplayRequest struct {
	Filter     Filter            `json:"filter"`
	Vetter     string            `json:"vetter"`
	Model      string            `json:"model,omitempty"`  // "" = the configured model
	Prompts    []string          `json:"prompts"`          // empty = every prompt
	Params     map[string]string `json:"params,omitempty"` // adapter parameters, e.g. effort=medium
	Repeat     int               `json:"repeat"`           // 1..5
	MaxCostUSD float64           `json:"max_cost_usd"`
	Note       string            `json:"note"`
	StartedBy  string            `json:"started_by"`
	// Inputs, when set, are synthetic inputs (a red-team set) judged instead of stored ones:
	// they are stored with their SyntheticLabel and the run is of kind "synthetic".
	Inputs []Input `json:"inputs,omitempty"`
}

// Run kinds.
const (
	RunShadow    = "shadow"
	RunReplay    = "replay"
	RunSynthetic = "synthetic"
)

// Run is one row of GET /v1/runs.
type Run struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	StartedAt string          `json:"started_at"`
	StartedBy string          `json:"started_by"`
	Note      string          `json:"note"`
	Config    json.RawMessage `json:"config"`
	Calls     int             `json:"calls"`
	Pending   int             `json:"pending"` // calls still queued
	State     string          `json:"state"`   // running, done, stopped
}

// Compare is GET /v1/runs/{id}/compare?with=ID: the same inputs judged by two runs.
type Compare struct {
	A         string                    `json:"a"`
	B         string                    `json:"b"`
	Inputs    int                       `json:"inputs"`
	SameRisk  int                       `json:"same_risk"`
	Matrix    map[string]map[string]int `json:"matrix"` // risk in A -> risk in B -> count
	AgreeA    int                       `json:"agree_a"`
	AgreeB    int                       `json:"agree_b"`
	Labeled   int                       `json:"labeled"`
	Different []string                  `json:"different"` // input IDs, at most 200
}

// PurgeRequest is POST /v1/purge. Scope "" with Before "" deletes everything.
type PurgeRequest struct {
	Scope  string `json:"scope,omitempty"`
	Before string `json:"before,omitempty"` // YYYY-MM-DD
}

// PurgeResult counts deleted rows.
type PurgeResult struct {
	Inputs int `json:"inputs"`
	Calls  int `json:"calls"`
	Labels int `json:"labels"`
}

// Record is one line of an export (aqmas.vet.record/1).
type Record struct {
	Schema string          `json:"schema"`
	Input  json.RawMessage `json:"input"`
	Labels []Label         `json:"labels"`
	Calls  []RecordCall    `json:"calls"`
}

// RecordCall is one call with its exact request and response bodies.
type RecordCall struct {
	Run           string            `json:"run"`
	Vetter        string            `json:"vetter"`
	Prompt        string            `json:"prompt"`
	PromptSHA256  string            `json:"prompt_sha256"`
	ModelReturned string            `json:"model_returned"`
	ModelDigest   string            `json:"model_digest,omitempty"`
	Params        map[string]string `json:"params"`
	StartedAt     string            `json:"started_at"`
	LatencyMS     int               `json:"latency_ms"`
	InputTokens   int               `json:"input_tokens"`
	OutputTokens  int               `json:"output_tokens"`
	CostMicroUSD  int64             `json:"cost_microusd"`
	CostUnknown   bool              `json:"cost_unknown,omitempty"` // no price for the model: the cost is not known (not 0)
	Outcome       string            `json:"outcome"`
	Verdict       *Verdict          `json:"verdict,omitempty"`
	Request       string            `json:"request"`
	Response      string            `json:"response"`
	// Every other logged column of the call, so that an export is a complete record.
	ID                string `json:"id"`
	QueuedAt          string `json:"queued_at"`
	ModelRequested    string `json:"model_requested"`
	HTTPStatus        int    `json:"http_status"`
	ProviderRequestID string `json:"provider_request_id"`
	CacheReadTokens   int    `json:"cache_read_tokens"`
	CacheWriteTokens  int    `json:"cache_write_tokens"`
	PriceVersion      string `json:"price_version"`
	StopReason        string `json:"stop_reason"`
	SkipReason        string `json:"skip_reason,omitempty"`
	TLSPeerSHA256     string `json:"tls_peer_sha256"`
}

// AnthropicEfforts are the effort levels the Anthropic vetter can send, lowest first.
var AnthropicEfforts = []string{"low", "medium", "high", "xhigh", "max"}

// ModelPattern is what a model ID must look like to be listed or configured (the runner's
// pattern for the setup's model fields).
const ModelPattern = `^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`

// MaxModels bounds a model list; a provider that lists more is cut (ModelList.Truncated).
const MaxModels = 500

// ModelInfo is one model a provider's stored credential can use (newer than 0.13.0).
type ModelInfo struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"` // RFC 3339, UTC, when the provider says
	// EffortKnown: the provider described the model's effort support, and Efforts lists the
	// supported levels of AnthropicEfforts (empty: the model takes no effort parameter).
	// Without it nothing is known and every level is offered.
	EffortKnown bool     `json:"effort_known,omitempty"`
	Efforts     []string `json:"efforts,omitempty"`
}

// ModelList is GET /v1/models?vetter=V: the models the vetter's stored credential can use,
// newest first, fetched with that credential by the vetting service (newer than 0.13.0).
type ModelList struct {
	Vetter    string      `json:"vetter"`
	Models    []ModelInfo `json:"models"`
	FetchedAt string      `json:"fetched_at"`
	// Truncated: the provider listed more than MaxModels (or more pages than are read).
	Truncated bool `json:"truncated,omitempty"`
	// Filtered counts models left out as not text models (OpenAI's embeddings, speech, images).
	Filtered int `json:"filtered,omitempty"`
}

// Known is GET /v1/inputs/known: the input IDs held for inputs created since a time.
type Known struct {
	IDs []string `json:"ids"`
}

// InputID is the deterministic ID of the input for one event of one object, so a repeated
// delivery (catch-up after a restart) is recognised and not vetted twice.
func InputID(kind, event, objectID string) string { return kind + ":" + event + ":" + objectID }

// Package ghaccess is the vocabulary of GitHub grants (docs/GITHUB.md §2), shared by aqmasd,
// the aqmas CLI and, mirrored in web/src/ghaccess.ts, the approval page: the two levels, the
// capabilities and whether each is high risk, how repository names and patterns are written,
// and when a grant covers what a call needs. It has no I/O.
package ghaccess

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Levels, in order: each includes the one before.
const (
	LevelRead  = "read"
	LevelWrite = "write"
)

// Levels lists the levels in order.
var Levels = []string{LevelRead, LevelWrite}

// LevelRank orders levels; an unknown level is -1.
func LevelRank(l string) int { return slices.Index(Levels, l) }

// Capabilities beyond a level. High-risk ones need an individual red-card tap, a grant of at
// most HighRiskMaxSeconds and never "don't ask again".
const (
	CapAccount   = "account"   // account-wide reads and harmless account state (normal)
	CapGists     = "gists"     // the owner's gists (normal)
	CapForks     = "forks"     // fork a granted repository (normal)
	CapApprove   = "approve"   // approve pull requests (high)
	CapActions   = "actions"   // run, rerun, cancel workflows; delete runs, logs, caches (high)
	CapWorkflows = "workflows" // change files under .github/workflows (high; workflow token)
	CapSecrets   = "secrets"   // Actions, Dependabot, Codespaces and environment secrets and variables (high)
	CapAdmin     = "admin"     // repository settings, protection, rulesets, hooks, keys, collaborators (high)
	CapDelete    = "delete"    // delete, transfer or rename a repository (high)
	CapCreate    = "create"    // create repositories (high)
	CapOrg       = "org"       // organisation administration (high)
	CapUser      = "user"      // the owner's profile, settings, emails, blocks (high)
	CapUserKeys  = "user-keys" // keys that outlive the grant; repository exports (high)
)

// Capability describes one capability; Title is the card's short wording.
type Capability struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	High  bool   `json:"high_risk"`
}

// Capabilities is the catalogue, in the order cards list them.
var Capabilities = []Capability{
	{CapAccount, "account-wide lists: your repositories with their metadata (description, visibility, dates, languages, counts), organisations by name, notifications, stars, issue and repository search; never the content of repositories outside the grant", false},
	{CapGists, "your gists: read, create, edit, delete", false},
	{CapForks, "fork the granted repositories into your account or an organisation", false},
	{CapApprove, "approve pull requests as you", true},
	{CapActions, "run, re-run and cancel workflows; delete runs, logs, artifacts and caches", true},
	{CapWorkflows, "change workflow files under .github/workflows", true},
	{CapSecrets, "read and change Actions, Dependabot, Codespaces and environment secrets and variables; create Codespaces (they receive Codespaces secrets)", true},
	{CapAdmin, "repository settings and visibility, branch protection, rulesets, webhooks, deploy keys (they outlive this grant), collaborators, environments, Pages, runners", true},
	{CapDelete, "delete, transfer or rename repositories", true},
	{CapCreate, "create repositories (named in the grant)", true},
	{CapOrg, "organisation administration: settings, members, teams, organisation secrets and webhooks", true},
	{CapUser, "your account's profile, settings, emails, blocks, social accounts and status", true},
	{CapUserKeys, "adds keys that outlive this grant (an SSH key is git access to every repository you can reach) and exports repositories", true},
}

// Lookup returns a capability by name.
func Lookup(name string) (Capability, bool) {
	for _, c := range Capabilities {
		if c.Name == name {
			return c, true
		}
	}
	return Capability{}, false
}

// CapNames lists every capability name in catalogue order.
func CapNames() []string {
	out := make([]string, len(Capabilities))
	for i, c := range Capabilities {
		out[i] = c.Name
	}
	return out
}

// Limits (docs/GITHUB.md §2.6).
const (
	HighRiskMaxSeconds = 3600
	MaxTTLSeconds      = 8 * 3600
	MinTTLSeconds      = 60
	DefaultTTLSeconds  = 3600
	MaxRepositories    = 100
	DefaultMaxRepos    = 10
	MaxPatterns        = 100
	MaxStandingSeconds = 2592000 // 720 hours, the most [ttl] rule_max_hours allows; the broker checks the configured ceiling
	MaxRequestsPerHour = 30
	MaxProxyPerMinute  = 600
	MaxWritesPerMinute = 60
	// MaxCallsPerGrantHour bounds one grant's share of the owner's GitHub rate limit
	// (5000 an hour for a classic token).
	MaxCallsPerGrantHour = 1500
	MaxSmallBodyBytes    = 8 << 20
	MaxStreamBodyBytes   = 2 << 30
	// MaxAttachmentBodyBytes is the largest file attached to an issue, a pull request or a
	// comment (gh's own limit for a video; images stop at 10 MiB there).
	MaxAttachmentBodyBytes = 100 << 20
	TokenExpiryWarnDays    = 10
)

var (
	nameRE  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38})/[a-z0-9._-]{1,100}$`)
	ownerRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38})$`)
)

// ValidOwner reports whether s is a lower-case GitHub user or organisation login.
func ValidOwner(s string) bool { return ownerRE.MatchString(s) }

// ValidName reports whether s is an exact lower-case `owner/name`.
func ValidName(s string) bool {
	if !nameRE.MatchString(s) {
		return false
	}
	_, n, _ := strings.Cut(s, "/")
	return n != "." && n != ".." && !strings.HasSuffix(n, ".git")
}

// ValidPattern reports whether s is an exact name, `owner/*` or `*/*`.
func ValidPattern(s string) bool {
	if s == "*/*" {
		return true
	}
	if o, n, ok := strings.Cut(s, "/"); ok && n == "*" {
		return ValidOwner(o)
	}
	return ValidName(s)
}

// IsWildcard reports whether a pattern names more than one repository.
func IsWildcard(s string) bool { return strings.HasSuffix(s, "/*") }

// Normalise lower-cases a name or pattern and strips a trailing ".git".
func Normalise(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimSuffix(s, ".git")
}

// Match reports whether pattern covers the exact name.
func Match(pattern, name string) bool {
	if pattern == "*/*" {
		return true
	}
	po, pn, _ := strings.Cut(pattern, "/")
	no, nn, _ := strings.Cut(name, "/")
	return po == no && (pn == "*" || pn == nn)
}

// PatternCovers reports whether pattern a covers everything pattern b covers.
func PatternCovers(a, b string) bool {
	switch {
	case a == "*/*":
		return true
	case b == "*/*":
		return false
	case IsWildcard(b):
		return a == b
	}
	return Match(a, b)
}

// SortedSet sorts, de-duplicates and returns a non-nil copy.
func SortedSet(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// Access is what a request asks for and a grant allows. Repositories are lower-case exact
// names or (where the item allows) `owner/*`, sorted; Caps sorted.
type Access struct {
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
}

// HighRisk reports whether any capability is high risk.
func (a Access) HighRisk() bool {
	for _, c := range a.Caps {
		if x, ok := Lookup(c); ok && x.High {
			return true
		}
	}
	return false
}

// Validate checks the form: known level, known caps, valid names (patterns only with
// wildcards), sorted and distinct lists, and at least one repository or capability.
func (a Access) Validate(wildcards bool) error {
	if LevelRank(a.Level) < 0 {
		return fmt.Errorf("unknown level %q (read or write)", a.Level)
	}
	if !slices.Equal(a.Repositories, SortedSet(a.Repositories)) || !slices.Equal(a.Caps, SortedSet(a.Caps)) {
		return errors.New("repositories and capabilities must be sorted and distinct")
	}
	for _, r := range a.Repositories {
		switch {
		case r == "*/*":
			return errors.New("*/* is a bound, not something a request can name")
		case IsWildcard(r) && !wildcards:
			return fmt.Errorf("%s: this item does not allow wildcards in requests", r)
		case !ValidPattern(r):
			return fmt.Errorf("%q is not a repository name (owner/name, lower case)", r)
		}
	}
	for _, c := range a.Caps {
		if _, ok := Lookup(c); !ok {
			return fmt.Errorf("unknown capability %q", c)
		}
	}
	if len(a.Repositories) == 0 && len(a.Caps) == 0 {
		return errors.New("name at least one repository or capability")
	}
	return nil
}

// Within reports whether a asks for no more than b allows: every repository of a covered by
// a repository of b, a level not above b's, capabilities a subset.
func (a Access) Within(b Access) bool {
	if LevelRank(a.Level) > LevelRank(b.Level) || LevelRank(a.Level) < 0 {
		return false
	}
	for _, r := range a.Repositories {
		if !slices.ContainsFunc(b.Repositories, func(p string) bool { return PatternCovers(p, r) }) {
			return false
		}
	}
	for _, c := range a.Caps {
		if !slices.Contains(b.Caps, c) {
			return false
		}
	}
	return true
}

// The writes the owner gets a notice of (Need.Notices).
const (
	NoticeApprove   = "approve"     // a pull request approved
	NoticeAutoMerge = "auto-merge"  // a pull request set to merge once its requirements are met
	NoticeMerge     = "merge"       // a pull request or a branch merged
	NoticeQueue     = "merge-queue" // a pull request added to a merge queue
	NoticePush      = "push"        // a git push
)

// Need is what one proxied call needs (internal/server/ghscope decides it).
type Need struct {
	// Repositories the call touches, lower-case exact names. Empty for account calls.
	Repositories []string `json:"repositories"`
	// Owners whose organisation the call administers (CapOrg); lower-case logins.
	Owners []string `json:"owners,omitempty"`
	Level  string   `json:"level"`
	Caps   []string `json:"caps,omitempty"`
	// Write: audited and counted as a write.
	Write bool `json:"write"`
	// What the audit row adds (for example the ref updates of a push).
	Detail string `json:"detail,omitempty"`
	// Notices names what the owner is told of when GitHub answers the call with success
	// (NoticePush, ...), sorted. The rule that recognises the call sets it; it is never read
	// back from the route text.
	Notices []string `json:"notices,omitempty"`
	// Route is the path template for the audit row ("PUT /repos/{o}/{r}/contents/{path}").
	Route string `json:"route"`
	// Body, when non-nil, is the JSON this decision was made on, re-serialised: the proxy
	// forwards exactly these bytes as application/json (no Content-Encoding), never the
	// caller's own encoding of it (GitHub and Go may read the same bytes differently).
	Body []byte `json:"-"`
	// Query, when non-nil, is the query string this decision was made on, rebuilt from what
	// it parsed (for example a canonical search `q`): the proxy forwards it instead of the
	// caller's.
	Query *string `json:"-"`
}

// Allows reports whether grant g covers need n.
func (g Access) Allows(n Need) bool {
	if LevelRank(n.Level) < 0 || LevelRank(g.Level) < LevelRank(n.Level) {
		return false
	}
	for _, c := range n.Caps {
		if !slices.Contains(g.Caps, c) {
			return false
		}
	}
	for _, r := range n.Repositories {
		if !slices.ContainsFunc(g.Repositories, func(p string) bool { return Match(p, r) }) {
			return false
		}
	}
	for _, o := range n.Owners {
		if !slices.ContainsFunc(g.Repositories, func(p string) bool { po, _, _ := strings.Cut(p, "/"); return po == o }) {
			return false
		}
	}
	return true
}

// Missing says, for a refusal, what a grant would need: the repositories, level and
// capabilities as `aqmas gh` flags.
func Missing(g Access, n Need) string {
	var parts []string
	for _, r := range n.Repositories {
		if !slices.ContainsFunc(g.Repositories, func(p string) bool { return Match(p, r) }) {
			parts = append(parts, "--repo "+r)
		}
	}
	if LevelRank(g.Level) < LevelRank(n.Level) {
		parts = append(parts, "--access "+n.Level)
	}
	for _, c := range n.Caps {
		if !slices.Contains(g.Caps, c) {
			parts = append(parts, "--cap "+c)
		}
	}
	return strings.Join(parts, " ")
}

// Bounds are an item's signed ceiling on what hosts may ask for (docs/GITHUB.md §2.6).
type Bounds struct {
	Repositories    []string `json:"repositories"`
	Levels          []string `json:"levels"`
	Caps            []string `json:"caps"`
	Wildcards       bool     `json:"wildcards"`
	MaxRepositories int      `json:"max_repositories"`
	DefaultTTL      int      `json:"default_ttl_seconds"`
	MaxTTL          int      `json:"max_ttl_seconds"`
	StandingCap     int      `json:"standing_cap_seconds"`
}

// DefaultBounds is a new item's: the owner's whole reach, both levels, every capability
// (workflows only with a token that can use it), no wildcards in requests, no "don't ask again".
func DefaultBounds(workflows bool) Bounds {
	caps := []string{}
	for _, c := range CapNames() {
		if c != CapWorkflows || workflows {
			caps = append(caps, c)
		}
	}
	return Bounds{Repositories: []string{"*/*"}, Levels: slices.Clone(Levels), Caps: SortedSet(caps), MaxRepositories: DefaultMaxRepos, DefaultTTL: DefaultTTLSeconds, MaxTTL: DefaultTTLSeconds}
}

// Validate checks bounds; workflows says whether the item can use the workflows capability.
func (b Bounds) Validate(workflows bool) error {
	if len(b.Repositories) == 0 || len(b.Repositories) > MaxPatterns || !slices.Equal(b.Repositories, SortedSet(b.Repositories)) {
		return fmt.Errorf("1 to %d repository patterns, sorted and distinct", MaxPatterns)
	}
	for _, r := range b.Repositories {
		if !ValidPattern(r) {
			return fmt.Errorf("%q is not a pattern (owner/name, owner/*, */*)", r)
		}
	}
	if len(b.Levels) == 0 || len(b.Levels) > len(Levels) || !slices.Equal(b.Levels, Levels[:len(b.Levels)]) {
		return errors.New("levels are read, or read and write")
	}
	if !slices.Equal(b.Caps, SortedSet(b.Caps)) {
		return errors.New("capabilities must be sorted and distinct")
	}
	for _, c := range b.Caps {
		if _, ok := Lookup(c); !ok {
			return fmt.Errorf("unknown capability %q", c)
		}
		if c == CapWorkflows && !workflows {
			return errors.New("workflows needs a token with the workflow scope")
		}
	}
	switch {
	case b.MaxRepositories < 1 || b.MaxRepositories > MaxRepositories:
		return fmt.Errorf("max_repositories is 1 to %d", MaxRepositories)
	case b.MaxTTL < MinTTLSeconds || b.MaxTTL > MaxTTLSeconds || b.MaxTTL%60 != 0:
		return errors.New("max_ttl_seconds is 60 to 28800, in whole minutes")
	case b.DefaultTTL < MinTTLSeconds || b.DefaultTTL > b.MaxTTL || b.DefaultTTL%60 != 0:
		return errors.New("default_ttl_seconds is 60 to max_ttl_seconds, in whole minutes")
	case b.StandingCap < 0 || b.StandingCap > MaxStandingSeconds || b.StandingCap%60 != 0:
		return errors.New("standing_cap_seconds is 0 to 2592000, in whole minutes")
	}
	return nil
}

// Admits checks a request's access against the bounds; the error is the refusal message.
func (b Bounds) Admits(a Access) error {
	if err := a.Validate(b.Wildcards); err != nil {
		return err
	}
	if !slices.Contains(b.Levels, a.Level) {
		return fmt.Errorf("this item does not offer level %s", a.Level)
	}
	if len(a.Repositories) > b.MaxRepositories {
		return fmt.Errorf("at most %d repositories a request", b.MaxRepositories)
	}
	for _, r := range a.Repositories {
		if !slices.ContainsFunc(b.Repositories, func(p string) bool { return PatternCovers(p, r) }) {
			return fmt.Errorf("%s is not among the repositories this item allows", r)
		}
	}
	for _, c := range a.Caps {
		if !slices.Contains(b.Caps, c) {
			return fmt.Errorf("this item does not offer the capability %s", c)
		}
	}
	return nil
}

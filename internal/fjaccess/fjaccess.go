// Package fjaccess is the vocabulary of Forgejo grants (docs/FORGEJO.md §2), shared by aqmasd,
// the aqmas CLI and, mirrored in web/src/fjaccess.ts, the approval page: the two levels, the
// capabilities and whether each is high risk, how repository names and patterns are written,
// when a grant covers what a call needs, an item's bounds, and the limits of an issue filed
// with its exact text. It has no I/O.
//
// Calls act as the item's bot account (a Forgejo user made a collaborator on the repositories
// agents may use), never as the owner; what the bot cannot reach on Forgejo no grant reaches.
package fjaccess

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/plaintext"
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
	CapAccount   = "account"   // the bot's account-wide lists and searches, over every repository it can read (normal)
	CapForks     = "forks"     // fork a granted repository (normal)
	CapApprove   = "approve"   // approve pull requests (high)
	CapActions   = "actions"   // dispatch, re-run and cancel workflows; delete runs and artifacts (high)
	CapWorkflows = "workflows" // change workflow files through the contents API (high)
	CapSecrets   = "secrets"   // Actions secrets and variables (high)
	CapAdmin     = "admin"     // repository settings, collaborators, hooks, keys, protection, runners (high)
	CapDelete    = "delete"    // delete, transfer or rename a repository (high)
	CapCreate    = "create"    // create repositories (high)
	CapOrg       = "org"       // organisation administration (high)
	CapPackages  = "packages"  // delete or link packages (high)
	CapUser      = "user"      // the bot account's own profile, settings, keys, tokens (high)
	CapRegistry  = "registry"  // the container registry of the owners the grant names (normal)
)

// Capability describes one capability; Title is the card's short wording.
type Capability struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	High  bool   `json:"high_risk"`
}

// Capabilities is the catalogue, in the order cards list them.
var Capabilities = []Capability{
	{CapAccount, "the bot's account-wide lists and searches: its repositories with their metadata, organisations and teams, notifications, activity feeds, packages by name, issue, repository and user search. Not limited to the granted repositories: they return issues, pull requests, comments and commit messages of every repository the bot can read, but no files. At write: mark notifications read, star, follow", false},
	{CapForks, "fork the granted repositories into the bot's account or an organisation", false},
	{CapApprove, "approve pull requests as the bot", true},
	{CapActions, "dispatch, re-run and cancel workflows; delete runs and artifacts", true},
	{CapWorkflows, "change workflow files (.forgejo/workflows, .gitea/workflows, .github/workflows) through the API", true},
	{CapSecrets, "read and change Actions secrets and variables", true},
	{CapAdmin, "repository settings, collaborators, webhooks, deploy keys (they outlive this grant), branch and tag protection, mirrors, runners", true},
	{CapDelete, "delete, transfer or rename repositories", true},
	{CapCreate, "create repositories (named in the grant), also from templates and by migration", true},
	{CapOrg, "organisation administration: settings, members, teams, organisation secrets, variables, webhooks and runners", true},
	{CapPackages, "delete packages and link them to repositories", true},
	{CapUser, "the bot account's own profile, settings, emails, keys, tokens and applications", true},
	{CapRegistry, "the container registry of the owners named in the grant: pull images (read), push them (write)", false},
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

// Limits (docs/FORGEJO.md §2.5).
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
	MaxCallsPerGrantHr = 1500
	MaxBodyBytes       = 8 << 20  // a proxied call's request body
	MaxResponseBytes   = 64 << 20 // a proxied call's response body (logs, archives)
	// Issues filed with their exact text (§2.6).
	MaxIssueTitle  = 255   // characters
	MaxIssueBody   = 65536 // bytes, footer included
	MaxIssueLabels = 10
	MaxIssuesHour  = 10 // per host
)

var (
	ownerRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,38}[a-z0-9])?$`)
	repoRE  = regexp.MustCompile(`^[a-z0-9._-]{1,100}$`)
)

// ValidOwner reports whether s is a lower-case Forgejo user or organisation name.
func ValidOwner(s string) bool {
	return ownerRE.MatchString(s) && !strings.Contains(s, "..") && !strings.Contains(s, "--") && !strings.Contains(s, "__")
}

// ValidName reports whether s is an exact lower-case `owner/name`.
func ValidName(s string) bool {
	o, n, ok := strings.Cut(s, "/")
	if !ok || !ValidOwner(o) || !repoRE.MatchString(n) {
		return false
	}
	return n != "." && n != ".." && !strings.HasSuffix(n, ".git") && !strings.HasSuffix(n, ".wiki")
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
// names or (where the item allows) `owner/*`, sorted; Caps sorted. Registry names the owners
// whose container registry the grant reaches (with CapRegistry; docs/FORGEJO.md §6), sorted:
// pulls at read, pushes at write.
type Access struct {
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
	Registry     []string `json:"registry,omitempty"`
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
	return a.registryValid()
}

// registryValid checks the registry owners: valid, sorted, distinct, at most MaxRepositories,
// present exactly when the grant has CapRegistry.
func (a Access) registryValid() error {
	if !slices.Equal(a.Registry, SortedSet(a.Registry)) && len(a.Registry) > 0 {
		return errors.New("registry owners must be sorted and distinct")
	}
	if len(a.Registry) > MaxRepositories {
		return fmt.Errorf("at most %d registry owners", MaxRepositories)
	}
	for _, o := range a.Registry {
		if !ValidOwner(o) {
			return fmt.Errorf("%q is not an owner name (lower case)", o)
		}
	}
	switch has := slices.Contains(a.Caps, CapRegistry); {
	case has && len(a.Registry) == 0:
		return errors.New("the registry capability names the owners whose registry it reaches")
	case !has && len(a.Registry) > 0:
		return errors.New("registry owners come with the registry capability")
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
	for _, o := range a.Registry {
		if !slices.Contains(b.Registry, o) {
			return false
		}
	}
	return true
}

// Need is what one proxied call needs (internal/server/fjscope decides it).
type Need struct {
	// Repositories the call touches, lower-case exact names. Empty for account calls.
	Repositories []string `json:"repositories"`
	// Owners whose organisation (or packages) the call administers (CapOrg, CapPackages):
	// lower-case names; a grant covers an owner when one of its repositories belongs to it.
	Owners []string `json:"owners,omitempty"`
	// Registry: owners whose container registry the call reaches (CapRegistry is in Caps).
	Registry []string `json:"registry,omitempty"`
	Level    string   `json:"level"`
	Caps     []string `json:"caps,omitempty"`
	// Write: audited and counted as a write.
	Write bool `json:"write"`
	// Route is the path template for the audit row ("PUT /repos/{o}/{r}/contents/{path}").
	Route string `json:"route"`
	// Body, when non-nil, is the JSON this decision was made on, re-serialised: the proxy
	// forwards exactly these bytes as application/json.
	Body []byte `json:"-"`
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
		if !slices.ContainsFunc(g.Repositories, func(p string) bool { po, _, _ := strings.Cut(p, "/"); return po == o || p == "*/*" }) {
			return false
		}
	}
	for _, o := range n.Registry {
		if !slices.Contains(g.Registry, o) {
			return false
		}
	}
	return true
}

// Missing says, for a refusal, what a grant would need, as `aqmas fj` flags.
func Missing(g Access, n Need) string {
	var parts []string
	for _, r := range n.Repositories {
		if !slices.ContainsFunc(g.Repositories, func(p string) bool { return Match(p, r) }) {
			parts = append(parts, "--repo "+r)
		}
	}
	for _, o := range n.Owners {
		if !slices.ContainsFunc(g.Repositories, func(p string) bool { po, _, _ := strings.Cut(p, "/"); return po == o }) {
			parts = append(parts, "--repo "+o+"/*")
		}
	}
	for _, o := range n.Registry {
		if !slices.Contains(g.Registry, o) {
			parts = append(parts, "--owner "+o)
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

// Bounds are an item's signed ceiling on what hosts may ask for (docs/FORGEJO.md §2.5).
// Issues filed with their exact text go to the same repositories.
type Bounds struct {
	Repositories    []string `json:"repositories"`
	Levels          []string `json:"levels"`
	Caps            []string `json:"caps"`
	Wildcards       bool     `json:"wildcards"`
	MaxRepositories int      `json:"max_repositories"`
	DefaultTTL      int      `json:"default_ttl_seconds"`
	MaxTTL          int      `json:"max_ttl_seconds"`
	StandingCap     int      `json:"standing_cap_seconds"`
	// Issues: may hosts ask to file issues with their exact text.
	Issues bool `json:"issues"`
	// RegistryURL is where the bastion reaches Forgejo's container registry (`https://HOST[:PORT]`,
	// §6.1), for example a port that bypasses an ingress that cuts long uploads; "" is the
	// item's base URL's host. Signed with the bounds: the bot's token is sent there.
	RegistryURL string `json:"registry_url,omitempty"`
}

// DefaultBounds is a new item's: whatever the bot can reach, both levels, every capability,
// no wildcards in requests, no "don't ask again", issues on.
func DefaultBounds() Bounds {
	return Bounds{Repositories: []string{"*/*"}, Levels: slices.Clone(Levels), Caps: SortedSet(CapNames()), MaxRepositories: DefaultMaxRepos, DefaultTTL: DefaultTTLSeconds, MaxTTL: DefaultTTLSeconds, Issues: true}
}

// Validate checks bounds.
func (b Bounds) Validate() error {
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
	case b.RegistryURL != "" && !ValidRegistryURL(b.RegistryURL):
		return errors.New("registry_url is https://HOST or https://HOST:PORT, lower case, without a path")
	}
	return nil
}

var registryURLRE = regexp.MustCompile(`^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]+\])(?::([1-9][0-9]{0,4}))?$`)

// ValidRegistryURL reports whether s is `https://HOST[:PORT]` in lower case: a DNS name, an
// IPv4 address or a bracketed IPv6 address, a port 1 to 65535, no path, user, query or fragment.
func ValidRegistryURL(s string) bool {
	m := registryURLRE.FindStringSubmatch(s)
	if m == nil || len(s) > 300 {
		return false
	}
	if m[2] != "" {
		n := 0
		for _, c := range m[2] {
			n = n*10 + int(c-'0')
		}
		if n > 65535 {
			return false
		}
	}
	return true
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
		if !b.Covers(r) {
			return fmt.Errorf("%s is not among the repositories this item allows", r)
		}
	}
	for _, c := range a.Caps {
		if !slices.Contains(b.Caps, c) {
			return fmt.Errorf("this item does not offer the capability %s", c)
		}
	}
	for _, o := range a.Registry {
		if !b.Covers(o + "/*") {
			return fmt.Errorf("the registry of %s is not among what this item allows (its repositories would need %s/* or */*)", o, o)
		}
	}
	return nil
}

// Covers reports whether the bounds' patterns cover a repository name or pattern.
func (b Bounds) Covers(r string) bool {
	return slices.ContainsFunc(b.Repositories, func(p string) bool { return PatternCovers(p, r) })
}

// Issue is an issue filed with its exact text (§2.6): what the card shows and the passkey
// signs. Body includes the footer the broker adds; Labels are names, sorted and distinct.
type Issue struct {
	Repository string   `json:"repository"`
	Title      string   `json:"title"`
	Body       string   `json:"body"`
	Labels     []string `json:"labels"`
}

// textOK reports whether s is valid UTF-8 without a character plain text may not hold
// (internal/plaintext: control, format and invisible characters); newlines and tabs pass when
// multiline. The card shows the issue's exact text and the passkey signs it: nothing in it
// may be there without showing.
func textOK(s string, multiline bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	_, _, bad := plaintext.Find(s, multiline)
	return !bad
}

// textNote ends a refusal by naming the character textOK refuses and where it is ("" when the
// text holds none).
func textNote(s string, multiline bool) string {
	if p := plaintext.Problem(s, multiline); p != "" {
		return "; " + p
	}
	return ""
}

// Validate checks an issue's form; the body is checked with its footer.
func (i Issue) Validate() error {
	switch {
	case !ValidName(i.Repository):
		return fmt.Errorf("%q is not a repository name (owner/name, lower case)", i.Repository)
	case strings.TrimSpace(i.Title) == "" || i.Title != strings.TrimSpace(i.Title):
		return errors.New("the title is empty or has surrounding space")
	case utf8.RuneCountInString(i.Title) > MaxIssueTitle:
		return fmt.Errorf("the title is longer than %d characters", MaxIssueTitle)
	case !textOK(i.Title, false):
		return errors.New("the title contains a control character or a line break" + textNote(i.Title, false))
	case len(i.Body) > MaxIssueBody:
		return fmt.Errorf("the body is longer than %d bytes", MaxIssueBody)
	case !textOK(i.Body, true):
		return errors.New("the body contains a control character (only newlines and tabs are allowed)" + textNote(i.Body, true))
	case len(i.Labels) > MaxIssueLabels || !slices.Equal(i.Labels, SortedSet(i.Labels)):
		return fmt.Errorf("at most %d labels, sorted and distinct", MaxIssueLabels)
	}
	for _, l := range i.Labels {
		if l == "" || l != strings.TrimSpace(l) || utf8.RuneCountInString(l) > 50 || !textOK(l, false) {
			return fmt.Errorf("%q is not a label name", l)
		}
	}
	return nil
}

// Footer is the line the broker appends to an issue's body, naming who asked: shown on the
// card and part of what is signed.
func Footer(host, ref string) string {
	return "\n\n---\n_Filed through aqmas by an agent on " + host + " (Ref " + ref + ")._"
}

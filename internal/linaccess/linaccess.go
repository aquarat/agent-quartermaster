// Package linaccess is the vocabulary of Linear grants (docs/LINEAR.md §2), shared by aqmasd,
// the aqmas CLI and, mirrored in web/src/linaccess.ts, the approval page: the three levels,
// the capabilities and whether each is high risk, when a grant covers what a call needs, and
// an item's bounds. It has no I/O.
//
// Calls act as the owner (the item holds the owner's personal API key). Team scoping lives in
// Linear: each item is one key restricted there to a set of teams, so a grant names only a
// level and capabilities (decision 261215-140000-02).
package linaccess

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Levels, in order: each includes the ones before.
const (
	LevelRead    = "read"
	LevelComment = "comment"
	LevelWrite   = "write"
)

// Levels lists the levels in order.
var Levels = []string{LevelRead, LevelComment, LevelWrite}

// LevelRank orders levels; an unknown level is -1.
func LevelRank(l string) int { return slices.Index(Levels, l) }

// LevelTitles are the card's words for each level.
var LevelTitles = map[string]string{
	LevelRead:    "read everything the key reaches",
	LevelComment: "read, and write comments and reactions (a mention notifies its user)",
	LevelWrite:   "read, comment, and create and edit issues, their relations, links and subscribers, and project status updates",
}

// Capabilities beyond a level. High-risk ones need an individual red-card tap, a grant of at
// most HighRiskMaxSeconds and never "don't ask again".
const (
	CapAccount     = "account"     // the identity's own inbox, favourites, saved views, settings and profile (normal)
	CapFiles       = "files"       // fileUpload (normal)
	CapProjects    = "projects"    // create and edit projects, milestones, documents and project links (normal)
	CapCycles      = "cycles"      // create and edit cycles (normal)
	CapMove        = "move"        // move issues to another team (normal)
	CapDelete      = "delete"      // archive, delete and restore (high)
	CapLabels      = "labels"      // labels, workflow states and project statuses (high)
	CapTeamAdmin   = "team-admin"  // team settings, memberships, templates, triage, intake, Git automation, sharing (high)
	CapInitiatives = "initiatives" // read and write initiatives (high)
)

// Capability describes one capability; Title is the card's short wording.
type Capability struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	High  bool   `json:"high_risk"`
}

// Capabilities is the catalogue, in the order cards list them.
var Capabilities = []Capability{
	{CapAccount, "your own Linear account: inbox and notifications, favourites, saved views, view preferences, settings and profile", false},
	{CapFiles, "upload files (fileUpload) to attach to issues and comments", false},
	{CapProjects, "create and edit projects, milestones, documents and project links", false},
	{CapCycles, "create and edit cycles", false},
	{CapMove, "move issues to another team the key reaches", false},
	{CapDelete, "archive, delete and restore issues, comments, documents, projects, milestones and cycles", true},
	{CapLabels, "create, edit and delete labels, workflow states and project statuses", true},
	{CapTeamAdmin, "team settings, teams, memberships, templates, triage, intake addresses, schedules, Git automation, and who an issue or document is shared with", true},
	{CapInitiatives, "read and write initiatives and their updates (workspace-wide)", true},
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

// Limits (docs/LINEAR.md §2.5). Linear allows a personal key's user 2,500 requests and
// 3,000,000 complexity points an hour, shared by all the owner's keys; a grant gets a share.
const (
	HighRiskMaxSeconds  = 3600
	MaxTTLSeconds       = 8 * 3600
	MinTTLSeconds       = 60
	DefaultTTLSeconds   = 3600
	MaxStandingSeconds  = 2592000 // 720 hours, the most [ttl] rule_max_hours allows; the broker checks the configured ceiling
	MaxRequestsPerHour  = 30      // grant requests per host
	MaxProxyPerMinute   = 120     // proxied calls per host
	MaxWritesPerMinute  = 30      // proxied mutations per host
	MaxCallsPerGrantHr  = 600
	MaxPointsPerGrantHr = 1_000_000 // estimated complexity points per grant
	MaxComplexity       = 9000      // estimated points of one call (Linear refuses over 10,000)
	MaxBodyBytes        = 1 << 20   // a call's request body
	MaxQueryBytes       = 64 << 10  // its GraphQL document
	MaxResponseBytes    = 16 << 20  // an answer
	MaxMutationFields   = 10        // root fields of one mutation
)

// Per-host caps in a rolling hour, across all of one host's grants and items: the broker's
// [linear] host_calls_per_hour and host_points_per_hour (docs/LINEAR.md §2.5). Each grant has
// its own budget above, and a "don't ask again" rule approves new grants without a tap; these
// keep one host from spending more than a share of the owner's Linear quota however many
// grants it holds. The defaults are 40% and 50% of what Linear allows the owner's keys an
// hour, so one host running away leaves the rest for the others.
const (
	DefaultHostCallsPerHour  = 1000
	DefaultHostPointsPerHour = 1_500_000
	MaxHostCallsPerHour      = 100_000
	MaxHostPointsPerHour     = 100_000_000
)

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

// Access is what a request asks for and a grant allows. Caps sorted and distinct.
type Access struct {
	Level string   `json:"level"`
	Caps  []string `json:"caps"`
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

// Validate checks the form: a known level and known, sorted, distinct capabilities.
func (a Access) Validate() error {
	if LevelRank(a.Level) < 0 {
		return fmt.Errorf("unknown level %q (read, comment or write)", a.Level)
	}
	if !slices.Equal(a.Caps, SortedSet(a.Caps)) {
		return errors.New("capabilities must be sorted and distinct")
	}
	for _, c := range a.Caps {
		if _, ok := Lookup(c); !ok {
			return fmt.Errorf("unknown capability %q", c)
		}
	}
	return nil
}

// Within reports whether a asks for no more than b allows: a level not above b's and
// capabilities a subset.
func (a Access) Within(b Access) bool {
	if LevelRank(a.Level) < 0 || LevelRank(a.Level) > LevelRank(b.Level) {
		return false
	}
	for _, c := range a.Caps {
		if !slices.Contains(b.Caps, c) {
			return false
		}
	}
	return true
}

// Need is what one proxied call needs (internal/server/linscope decides it).
type Need struct {
	Level string   `json:"level"`
	Caps  []string `json:"caps,omitempty"`
	// Write: a mutation; audited and counted as Mutations writes.
	Write bool `json:"write"`
	// Mutations is the number of root fields of a mutation (each counts as a write).
	Mutations int `json:"mutations,omitempty"`
	// Operation is the audit line's summary: "query NAME: issue,viewer" or "mutation NAME:
	// issueUpdate".
	Operation string `json:"operation"`
	// Points is aqmas's estimate of the call's complexity in Linear's terms.
	Points int `json:"points"`
	// Body is the request this decision was made on, re-serialised: the named operation and
	// the fragments it uses, its declared variables and its name. The proxy forwards exactly
	// these bytes.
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
	return true
}

// Missing says, for a refusal, what a grant would need, as `aqmas linear` flags.
func Missing(g Access, n Need) string {
	var parts []string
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

// Bounds are an item's signed ceiling on what hosts may ask for (docs/LINEAR.md §2.5).
type Bounds struct {
	Levels      []string `json:"levels"`
	Caps        []string `json:"caps"`
	DefaultTTL  int      `json:"default_ttl_seconds"`
	MaxTTL      int      `json:"max_ttl_seconds"`
	StandingCap int      `json:"standing_cap_seconds"`
}

// DefaultBounds is a new item's: every level, every capability, one hour, no "don't ask
// again".
func DefaultBounds() Bounds {
	return Bounds{Levels: slices.Clone(Levels), Caps: SortedSet(CapNames()), DefaultTTL: DefaultTTLSeconds, MaxTTL: DefaultTTLSeconds}
}

// Validate checks bounds.
func (b Bounds) Validate() error {
	if len(b.Levels) == 0 || len(b.Levels) > len(Levels) || !slices.Equal(b.Levels, Levels[:len(b.Levels)]) {
		return errors.New("levels are read; read and comment; or read, comment and write")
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
	if err := a.Validate(); err != nil {
		return err
	}
	if !slices.Contains(b.Levels, a.Level) {
		return fmt.Errorf("this item does not offer level %s", a.Level)
	}
	for _, c := range a.Caps {
		if !slices.Contains(b.Caps, c) {
			return fmt.Errorf("this item does not offer the capability %s", c)
		}
	}
	return nil
}

// Team is one team the item's key reaches, as Linear named it when the key was checked.
type Team struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
}

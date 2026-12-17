// Package treepath is the path syntax of aqmas's data tree (docs/TREE.md): what an agent
// names when it asks to read a branch or to write a setting, and how a grant on a branch
// covers the paths below it.
//
// A path is one to MaxDepth segments joined by "/". A segment starts with an ASCII letter or
// digit and continues with letters, digits, ".", "_" and "-", at most 128 bytes. So there is
// no empty segment, no "." or "..", no leading or trailing "/", no percent-encoding, no
// backslash, no space and nothing outside ASCII: a path has exactly one spelling, and two
// paths name the same node only if they are the same string. Covering compares whole
// segments, never prefixes of strings: a grant on "fleet/hosts/web-0" does not cover
// "fleet/hosts/web-01".
package treepath

import (
	"errors"
	"regexp"
	"strings"
)

// Limits.
const (
	MaxDepth = 10
	MaxBytes = 256
)

// Roots are the top-level branches; every path starts with one.
var Roots = []string{"approvals", "audit", "catalogue", "fleet", "hosts", "seal"}

var segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrInvalid is the answer to any path that is not in canonical form.
var ErrInvalid = errors.New(`a tree path is 1 to 10 segments joined by "/" (each a letter or digit, then letters, digits, ".", "_" or "-"), starting with approvals, audit, catalogue, fleet, hosts or seal`)

// Path is a parsed, canonical path.
type Path []string

// Parse checks s and splits it into segments. It refuses rather than repairs: no trimming,
// no decoding, no folding of case.
func Parse(s string) (Path, error) {
	if s == "" || len(s) > MaxBytes {
		return nil, ErrInvalid
	}
	segs := strings.Split(s, "/")
	if len(segs) > MaxDepth {
		return nil, ErrInvalid
	}
	for _, x := range segs {
		if !segment.MatchString(x) {
			return nil, ErrInvalid
		}
	}
	root := false
	for _, r := range Roots {
		root = root || segs[0] == r
	}
	if !root {
		return nil, ErrInvalid
	}
	return Path(segs), nil
}

// ValidSegment reports whether s may be one segment of a path (a name the tree would use as
// a child must pass it, or the child is left out).
func ValidSegment(s string) bool { return segment.MatchString(s) }

// String joins the segments.
func (p Path) String() string { return strings.Join(p, "/") }

// Covers reports whether a grant on p covers q: p's segments are the first segments of q.
func (p Path) Covers(q Path) bool {
	if len(p) == 0 || len(p) > len(q) {
		return false
	}
	for i := range p {
		if p[i] != q[i] {
			return false
		}
	}
	return true
}

var (
	wholeNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)
	word        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// ErrValue is the answer to a written value that is not a scalar the tree takes.
var ErrValue = errors.New("a written value is true, false, a whole number, or a lowercase word (letters, digits and hyphens, at most 32)")

// Value checks a written value and returns its one canonical JSON spelling: true or false, a
// whole number without exponent, fraction or leading zero (at most 18 digits), or a quoted
// lowercase word. Nothing else is ever written through the tree: no free text, no lists, no
// objects, no null.
func Value(raw []byte) ([]byte, error) {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "true" || s == "false":
		return []byte(s), nil
	case wholeNumber.MatchString(s) && s != "-0":
		return []byte(s), nil
	case len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && word.MatchString(s[1:len(s)-1]):
		return []byte(s), nil
	}
	return nil, ErrValue
}

// Absent is the old value of a write that creates what is not there yet (an empty service or
// set): JSON null. It is never a new value.
var Absent = []byte("null")

// OldValue is Value, or Absent for null: the value a write replaces.
func OldValue(raw []byte) ([]byte, error) {
	if strings.TrimSpace(string(raw)) == "null" {
		return Absent, nil
	}
	return Value(raw)
}

// Match reports whether p matches pattern, whose "*" segments match exactly one segment.
func (p Path) Match(pattern string) bool {
	ps := strings.Split(pattern, "/")
	if len(ps) != len(p) {
		return false
	}
	for i := range ps {
		if ps[i] != "*" && ps[i] != p[i] {
			return false
		}
	}
	return true
}

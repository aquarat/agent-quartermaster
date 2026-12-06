// Package release defines the small, closed vocabulary shared by both update paths.
package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var Version = "dev"
var Commit = "unknown"

const Daemon = "aqmasd-linux-arm64"

// Assets are the files SHA256SUMS lists, exactly. Brokers of 0.9.0 to 0.9.2 parse that file
// strictly (these four names, nothing else), so it never gains a line: a build added later
// is listed in ExtraSums instead, which those brokers never fetch.
var Assets = [...]string{"aqmas-darwin-arm64", "aqmas-linux-amd64", "aqmas-linux-arm64", Daemon}

// DarwinAMD is the macOS x86-64 CLI, published from 0.9.3 on.
const DarwinAMD = "aqmas-darwin-amd64"

// ExtraAssets are the builds listed in ExtraSums (SHA256SUMS.extra) rather than SHA256SUMS.
var ExtraAssets = [...]string{DarwinAMD}

// ExtraSums is the name of the second checksum file. A release before 0.9.3 has none.
const ExtraSums = "SHA256SUMS.extra"

// ExtraSince is the first release that publishes ExtraSums. From it on the file is
// required: a source that leaves it out is refused, so it cannot be stripped to push the
// builds it lists back onto an unrecorded check.
const ExtraSince = "0.9.3"

// NeedsExtra reports whether a release of version v must publish ExtraSums.
func NeedsExtra(v string) bool { return ValidVersion(v) && !Newer(ExtraSince, v) }

// LinuxARM is the 32-bit ARM Linux CLI (GOARM=6: ARMv6 and later, hard-float), published
// from 0.18.0 on.
const LinuxARM = "aqmas-linux-arm"

// MoreAssets are the builds listed in MoreSums (SHA256SUMS.more) that this version knows.
//
// SHA256SUMS.extra cannot gain a line either: every broker up to 0.17.1 parses it as strictly
// as SHA256SUMS. MoreSums is the last such file. Its readers record the names they know and
// skip any other well-formed name, so a build added later is a new line in MoreSums: brokers
// and CLIs that do not know it keep working and only do not learn about it.
var MoreAssets = [...]string{LinuxARM}

// MoreSums is the name of the third checksum file. A release before 0.18.0 has none.
const MoreSums = "SHA256SUMS.more"

// MoreSince is the first release that publishes MoreSums. From it on the file is required,
// as ExtraSums is from ExtraSince.
const MoreSince = "0.18.0"

// NeedsMore reports whether a release of version v must publish MoreSums.
func NeedsMore(v string) bool { return ValidVersion(v) && !Newer(MoreSince, v) }

// CLIAssets are every CLI build a release may carry.
var CLIAssets = [...]string{"aqmas-darwin-arm64", DarwinAMD, "aqmas-linux-amd64", "aqmas-linux-arm64", LinuxARM}

// moreNameRE is every name MoreSums may list, known to this version or not: any plain file
// name (a CLI or broker build, and later perhaps a variant, a signature or an SBOM). It is as
// wide as it can safely be because it can never be widened: a reader refuses a whole file with
// a name outside it, so a later release that needed a wider pattern would be undiscoverable by
// every reader of this one. The same holds for the file's size cap (4096 bytes, MoreMaxBytes).
var moreNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// MoreMaxBytes is the most a MoreSums file may hold (about 30 lines). Like moreNameRE it can
// never be raised: a larger file is refused by every reader of this version.
const MoreMaxBytes = 4096

// ValidMoreName reports whether s may be listed in MoreSums. A build listed in SHA256SUMS or
// ExtraSums never is: each build is in exactly one checksum file.
func ValidMoreName(s string) bool {
	return moreNameRE.MatchString(s) && !slices.Contains(Assets[:], s) && !slices.Contains(ExtraAssets[:], s)
}

var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidVersion(s string) bool { return len(s) <= 64 && versionRE.MatchString(s) }
func ValidCommit(s string) bool  { return commitRE.MatchString(s) }
func ValidHash(s string) bool    { return digestRE.MatchString(s) }
func Newer(a, b string) bool {
	if !ValidVersion(a) || !ValidVersion(b) {
		return false
	}
	aa, bb := strings.Split(a, "."), strings.Split(b, ".")
	for i, s := range aa {
		if len(s) != len(bb[i]) {
			return len(s) > len(bb[i])
		}
		if s != bb[i] {
			return s > bb[i]
		}
	}
	return false
}

type Sums map[string]string

func (s Sums) Valid() bool {
	if len(s) != len(Assets) {
		return false
	}
	for _, a := range Assets {
		if !ValidHash(s[a]) {
			return false
		}
	}
	return true
}
func (s Sums) Agrees(t Sums) bool { return s.Valid() && maps.Equal(s, t) }
func Parse(b []byte) (Sums, error) {
	s := Sums{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || !slices.Contains(Assets[:], name) || s[name] != "" || !ValidHash(hash) {
			return nil, errors.New("invalid or duplicate SHA256SUMS entry")
		}
		s[name] = hash
	}
	if !s.Valid() {
		return nil, errors.New("incomplete SHA256SUMS")
	}
	return s, nil
}
func (s Sums) Text() string {
	var b strings.Builder
	for _, name := range Assets {
		fmt.Fprintf(&b, "%s  %s\n", s[name], name)
	}
	return b.String()
}

// ValidExtra reports whether s is a complete ExtraSums manifest.
func (s Sums) ValidExtra() bool {
	if len(s) != len(ExtraAssets) {
		return false
	}
	for _, a := range ExtraAssets {
		if !ValidHash(s[a]) {
			return false
		}
	}
	return true
}

// ParseExtra parses ExtraSums as strictly as Parse parses SHA256SUMS.
func ParseExtra(b []byte) (Sums, error) {
	s := Sums{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || !slices.Contains(ExtraAssets[:], name) || s[name] != "" || !ValidHash(hash) {
			return nil, errors.New("invalid or duplicate " + ExtraSums + " entry")
		}
		s[name] = hash
	}
	if !s.ValidExtra() {
		return nil, errors.New("incomplete " + ExtraSums)
	}
	return s, nil
}

// ExtraText is ExtraSums as published.
func (s Sums) ExtraText() string {
	var b strings.Builder
	for _, name := range ExtraAssets {
		fmt.Fprintf(&b, "%s  %s\n", s[name], name)
	}
	return b.String()
}

// ParseMore parses MoreSums: every line "<sha256>  <name>" with a valid digest and a valid
// name (ValidMoreName), no name twice, at least one line. It returns every entry, including
// names this version does not know: a malformed file is refused, an unknown build is not.
// KnownMore keeps the ones this version knows.
func ParseMore(b []byte) (Sums, error) {
	s := Sums{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || !ValidMoreName(name) || s[name] != "" || !ValidHash(hash) {
			return nil, errors.New("invalid or duplicate " + MoreSums + " entry")
		}
		s[name] = hash
	}
	return s, nil
}

// KnownMore is the MoreAssets entries of s, or nil when it has none.
func (s Sums) KnownMore() Sums {
	var k Sums
	for _, a := range MoreAssets {
		if h, ok := s[a]; ok {
			if k == nil {
				k = Sums{}
			}
			k[a] = h
		}
	}
	return k
}

// ValidMore reports whether s is acceptable as a record's MoreSums digests: at least one
// entry, and a valid digest for every build this version knows. Other names are not checked
// and never used: a record may come from a newer bastion, which knows builds (and perhaps
// names) this version cannot judge.
func (s Sums) ValidMore() bool {
	if len(s) == 0 {
		return false
	}
	for _, name := range MoreAssets {
		if h, ok := s[name]; ok && !ValidHash(h) {
			return false
		}
	}
	return true
}

// MoreText is the known entries of s as MoreSums lists them, in MoreAssets order.
func (s Sums) MoreText() string {
	var b strings.Builder
	for _, name := range MoreAssets {
		if h, ok := s[name]; ok {
			fmt.Fprintf(&b, "%s  %s\n", h, name)
		}
	}
	return b.String()
}

// Metadata is a verified release identity: what the bastion caches as latest.json, hands to
// its installer and serves to fleet CLIs. GitHub is the manifest every installation checks.
// Second is the manifest of the configured second source and is absent without one; when
// present it must be identical.
//
// Extra holds the ExtraSums digests (absent for a release without that file). Every
// configured source must publish the same ExtraSums, or none: Fill refuses anything else, so
// a record with Second and Extra means both sources agreed on Extra too. It is a member of
// its own because CLIs and brokers of 0.9.2 and earlier require GitHub to hold exactly the
// four SHA256SUMS names, and ignore a member they do not know.
//
// More holds the MoreSums digests this version knows (absent for a release before 0.18.0, or
// one whose MoreSums lists no build known here). Every configured source must publish the
// same MoreSums, every line of it, or none. Brokers up to 0.17.1 ignore the member.
type Metadata struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	GitHub  Sums   `json:"github"`
	Second  Sums   `json:"second,omitempty"`
	Extra   Sums   `json:"extra,omitempty"`
	More    Sums   `json:"more,omitempty"`
}

// Hash is the verified digest of any asset of the release ("" when it has none).
func (m Metadata) Hash(asset string) string {
	switch {
	case slices.Contains(ExtraAssets[:], asset):
		return m.Extra[asset]
	case slices.Contains(MoreAssets[:], asset):
		return m.More[asset]
	}
	return m.GitHub[asset]
}

// record is Metadata on disk and on the wire. Sources (1 or 2) marks a record written by
// this format. Records of 0.8.1 and earlier have no such field: they named the second
// source "forgejo" and always had one.
type record struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	GitHub  Sums   `json:"github"`
	Second  Sums   `json:"second,omitempty"`
	Extra   Sums   `json:"extra,omitempty"`
	More    Sums   `json:"more,omitempty"`
	Sources int    `json:"sources,omitempty"`
	Legacy  Sums   `json:"forgejo,omitempty"`
}

func (m Metadata) MarshalJSON() ([]byte, error) {
	return json.Marshal(record{Version: m.Version, Commit: m.Commit, GitHub: m.GitHub, Second: m.Second, Extra: m.Extra, More: m.More, Sources: m.Compared()})
}

// LegacyJSON is the record with the verified digests repeated under "forgejo", where a CLI
// of 0.8.1 or earlier looks for them (and refuses a reply without them). Current readers
// ignore that key because the record says how many sources it holds.
//
// Know what this tells an old CLI: it copies GitHub's digests under "forgejo" even when the
// bastion compared GitHub alone, so a 0.8.1 CLI believes two sources agreed where there was
// one (plus the bastion's rebuild). That is accepted for compatibility, so that old CLIs can
// still upgrade themselves. It does not weaken their own check: the old CLI still fetches
// GitHub's manifest itself and refuses a mismatch.
func (m Metadata) LegacyJSON() ([]byte, error) {
	return json.Marshal(record{Version: m.Version, Commit: m.Commit, GitHub: m.GitHub, Second: m.Second, Extra: m.Extra, More: m.More, Sources: m.Compared(), Legacy: m.GitHub})
}

func (m *Metadata) UnmarshalJSON(b []byte) error {
	var v record
	if e := json.Unmarshal(b, &v); e != nil {
		return e
	}
	switch {
	case v.Sources == 0 && v.Second == nil:
		v.Second = v.Legacy
	case v.Sources == 1 && v.Second == nil, v.Sources == 2 && v.Second != nil:
	default:
		return errors.New("release metadata does not hold the sources it counts")
	}
	*m = Metadata{Version: v.Version, Commit: v.Commit, GitHub: v.GitHub, Second: v.Second, Extra: v.Extra, More: v.More}
	return nil
}

func (m Metadata) Valid() bool {
	return ValidVersion(m.Version) && ValidCommit(m.Commit) && m.GitHub.Valid() && (m.Second == nil || m.Second.Agrees(m.GitHub)) && (m.Extra == nil || m.Extra.ValidExtra()) && (m.More == nil || m.More.ValidMore())
}

// Compared is how many published sources the record holds agreeing manifests of.
func (m Metadata) Compared() int {
	if m.Second != nil {
		return 2
	}
	return 1
}

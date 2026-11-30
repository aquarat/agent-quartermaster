package api

import (
	"regexp"
	"strings"
	"time"
)

// Fleet CLI upgrades (docs/UPDATES.md "Automatic fleet upgrades", docs/API.md "Fleet CLI
// upgrades"). Everything here is additive: a CLI that sends none of it and a bastion that
// answers none of it keep working with each other.

// ClientHeader is sent by the CLI (0.13.0 on) on every agent API request next to its
// User-Agent ("aqmas/VERSION"): "os=linux; arch=arm64; install=user; autoupgrade=user".
// It is informational only: the bastion shows it on the Hosts page and decides nothing by it.
const ClientHeader = "X-Aqmas-Client"

// Install kinds: where the running executable lives.
const (
	InstallUser   = "user"   // a directory the user owns (~/.local/bin): upgraded without sudo
	InstallSystem = "system" // a root-owned directory (/usr/local/bin): upgraded as root
	InstallOther  = "other"  // anything else (a group-writable directory, a package manager's)
)

// Fleet upgrade modes the owner can set.
const (
	FleetOff    = "off"
	FleetFollow = "follow" // keep opted-in hosts at the bastion's verified release
)

// Outcomes a host reports after an automatic upgrade attempt.
const (
	FleetUpgraded = "upgraded"
	FleetFailed   = "failed"
)

// ClientInfo is what a CLI says about itself.
type ClientInfo struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Install     string `json:"install"`     // InstallUser, InstallSystem, InstallOther
	AutoUpgrade string `json:"autoupgrade"` // "" (off), "user" (a user timer), "system" (a root timer)
}

var tokenRE = regexp.MustCompile(`^[a-z0-9_-]{1,16}$`)

// Valid reports whether every field is a short lowercase token (or empty).
func (c ClientInfo) Valid() bool {
	for _, v := range []string{c.OS, c.Arch, c.Install, c.AutoUpgrade} {
		if v != "" && !tokenRE.MatchString(v) {
			return false
		}
	}
	switch c.Install {
	case "", InstallUser, InstallSystem, InstallOther:
	default:
		return false
	}
	switch c.AutoUpgrade {
	case "", InstallUser, InstallSystem:
	default:
		return false
	}
	return true
}

// Header is the ClientHeader value for c.
func (c ClientInfo) Header() string {
	auto := c.AutoUpgrade
	if auto == "" {
		auto = "off"
	}
	return "os=" + c.OS + "; arch=" + c.Arch + "; install=" + c.Install + "; autoupgrade=" + auto
}

// ParseClientHeader reads a ClientHeader value; ok is false for anything malformed (the
// bastion then ignores the header).
func ParseClientHeader(v string) (ClientInfo, bool) {
	var c ClientInfo
	if v == "" || len(v) > 256 {
		return c, false
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || seen[k] || !tokenRE.MatchString(val) {
			return ClientInfo{}, false
		}
		seen[k] = true
		switch k {
		case "os":
			c.OS = val
		case "arch":
			c.Arch = val
		case "install":
			c.Install = val
		case "autoupgrade":
			if val != "off" {
				c.AutoUpgrade = val
			}
		default:
			// A later CLI may say more; what this bastion does not know it skips.
		}
	}
	return c, c.Valid()
}

var clientVersionRE = regexp.MustCompile(`^aqmas/([0-9A-Za-z][0-9A-Za-z.+-]{0,31})$`)

// ClientVersion is the version in an aqmas User-Agent ("aqmas/0.13.0"); ok is false for any
// other agent (a command's own requests that a local proxy forwards keep their own).
func ClientVersion(userAgent string) (string, bool) {
	m := clientVersionRE.FindStringSubmatch(userAgent)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// FleetCheckin is POST /v1/fleet/checkin: the host's CLI says what it runs and, after an
// automatic upgrade attempt, how it went.
type FleetCheckin struct {
	Version string `json:"version"`
	ClientInfo
	Result *FleetResult `json:"result,omitempty"`
}

// FleetResult is the outcome of one automatic upgrade attempt.
type FleetResult struct {
	Outcome string `json:"outcome"` // FleetUpgraded or FleetFailed
	From    string `json:"from"`
	To      string `json:"to"`
	Error   string `json:"error,omitempty"`
}

// FleetOrder is the answer to a check-in: what the owner ordered for this host.
type FleetOrder struct {
	// Mode is FleetOff or FleetFollow.
	Mode string `json:"mode"`
	// Version is the release to run (FleetFollow with a verified release record only).
	Version string `json:"version,omitempty"`
	// Asset and SHA256 name this host's build of Version and the digest the bastion verified
	// for it ("" when the record has none for this platform).
	Asset  string `json:"asset,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	// IntervalSeconds is how often the host should check in.
	IntervalSeconds int `json:"interval_seconds"`
	// Note explains an order that cannot be carried out now (no verified release record).
	Note string `json:"note,omitempty"`
}

// MaxFleetError bounds the error text a host may report.
const MaxFleetError = 500

// FleetHost is one enrolled host as the Hosts page shows it (GET /api/ui/fleet).
type FleetHost struct {
	ID          string     `json:"id"` // enrollment id, as in HostInfo
	Name        string     `json:"name"`
	Class       string     `json:"class"`
	Version     string     `json:"version"` // "" until the host has talked to this bastion
	OS          string     `json:"os"`
	Arch        string     `json:"arch"`
	Install     string     `json:"install"`
	AutoUpgrade string     `json:"autoupgrade"`
	SeenAt      *time.Time `json:"seen_at"`
	CheckinAt   *time.Time `json:"checkin_at"`
	Result      string     `json:"result"`
	ResultFrom  string     `json:"result_from"`
	ResultTo    string     `json:"result_to"`
	ResultError string     `json:"result_error"`
	ResultAt    *time.Time `json:"result_at"`
	// Behind: the host reported a version older than the target.
	Behind bool `json:"behind"`
}

// FleetView is GET /api/ui/fleet.
type FleetView struct {
	// BastionVersion is the release aqmasd runs ("" for a development build).
	BastionVersion string `json:"bastion_version"`
	// Target is the verified release record fleet CLIs upgrade to ("" without one).
	Target       string            `json:"target"`
	TargetSHA256 map[string]string `json:"target_sha256,omitempty"`
	Mode         string            `json:"mode"`
	// OrderVersion is the target the owner saw when turning automatic upgrades on.
	OrderVersion string      `json:"order_version,omitempty"`
	OrderSetAt   *time.Time  `json:"order_set_at,omitempty"`
	Revision     int         `json:"revision"`
	Hosts        []FleetHost `json:"hosts"`
}

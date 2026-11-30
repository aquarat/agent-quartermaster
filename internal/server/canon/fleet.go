package canon

import (
	"github.com/aquarat/agent-quartermaster/internal/release"
)

// FleetFollow is the only mode a signed fleet order sets: turning automatic upgrades off
// only reduces what happens, so it needs no passkey.
const FleetFollow = "follow"

// FleetParams is the one accepted encoding of a fleet order's params: keys sorted, no
// whitespace. version is the bastion's verified release when the owner signed.
func FleetParams(version string) string {
	return `{"mode":"` + FleetFollow + `","version":"` + version + `"}`
}

// ValidFleetParams reports whether p is exactly FleetParams of a valid version.
func ValidFleetParams(p string) bool {
	v, ok := FleetVersion(p)
	return ok && release.ValidVersion(v)
}

// FleetVersion extracts the version of fleet params in their canonical form.
func FleetVersion(p string) (string, bool) {
	const pre, post = `{"mode":"` + FleetFollow + `","version":"`, `"}`
	if len(p) > 128 || len(p) < len(pre)+len(post) || p[:len(pre)] != pre || p[len(p)-len(post):] != post {
		return "", false
	}
	v := p[len(pre) : len(p)-len(post)]
	if !release.ValidVersion(v) || FleetParams(v) != p {
		return "", false
	}
	return v, true
}

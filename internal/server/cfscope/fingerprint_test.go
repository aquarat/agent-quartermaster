package cfscope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// What every scope shows is in the personal catalogue's pinned fingerprint
// (organisations.PublicConfig.Scopes): a changed title, description, risk or TTL makes every
// installation's configuration differ from its pin at the upgrade, and a supervised start (a
// seal or bucket migration) refuses to serve. This digest is the catalogue as releases up to
// 0.23.0 pinned it. Change it only with a decision that every installation re-pins.
func TestCatalogueFingerprintStable(t *testing.T) {
	cat, err := NewCatalogue(&config.Defaults().Cloudflare)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(cat.API().Scopes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != catalogueFingerprint {
		t.Fatalf("the scopes as the pin sees them changed (%s): every installation's configuration would differ from its pin; keep the text and say what is new in web/src/cfscopes.ts and the docs", got)
	}
}

const catalogueFingerprint = "dbb28829dbb2522a51b670d9c5fee91db3d786ab01413a32d54524bcf256cb7f"

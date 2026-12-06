package server

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// targetVector is one signed text of an SSH target change as the page rebuilds it
// (web/src/targetProposals.ts expectedTargetText) from the preview's own strings.
type targetVector struct {
	Name     string             `json:"name"`
	Change   api.TargetChange   `json:"change"`
	Preview  api.TargetPreview  `json:"preview"`
	Seal     *map[string]string `json:"seal"`
	Issued   string             `json:"issued_at"`
	Nonce    string             `json:"nonce"`
	Expected string             `json:"canonical"`
}

const targetVectorsFile = "../../web/test/fixtures/target-vectors.json"

// The broker's signed texts for the three actions, from fixed plans: the TypeScript test checks
// that the page builds the same bytes from the same preview. AQMAS_WRITE_VECTORS=1 rewrites
// the file.
func TestTargetVectors(t *testing.T) {
	prop := api.TargetProposal{ID: "01KBTARGET0000000000000001", Ref: "000001", Host: "build-1", Address: "192.0.2.21",
		Target: api.ProposedTarget{Name: "frame-2", Address: "192.0.2.98", Port: 22, Users: []string{"root"}, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDoN0MHxkXUOSy5gzSs2fuFJPhkqzbHHmIGBfJEKUhvJ"}}
	key := &api.TargetKeyCheck{Match: "match", Pinned: prop.Target.HostKey}
	review := `{"pinned_sha256":"aa","config_sha256":"bb","pinned_verified":true,"complete":true,"targets":[{"name":"frame-2","change":"added","fields":[{"key":"address","old":"","new":"\"192.0.2.98\""}]}],"sections":[],"effects":[{"path":"personal/fleet/frame-2","effect":"add"}],"held":{"targets":["frame-2"],"all_targets":false,"cloudflare":false,"ttl":false}}`
	pinned, cand := &organisations.Pinned{SHA: "aa"}, &organisations.Plan{ConfigHash: "bb"}
	web := proposedTarget(prop.Target, prop.Target.HostKey)
	seal := map[string]string{"installation": "inst-1", "epoch": "ep-7"}
	cases := []struct {
		name string
		pl   *targetPlan
		seal bool
	}{
		{"add", &targetPlan{in: api.TargetChange{Action: "add", ID: prop.ID, PinnedSHA: "aa"}, proposal: &store.TargetProposalRow{P: prop}, key: key, pinned: pinned, cand: cand, review: &organisations.ConfigReview{}, text: review}, true},
		{"deny", &targetPlan{in: api.TargetChange{Action: "deny", ID: prop.ID, PinnedSHA: "aa"}, proposal: &store.TargetProposalRow{P: prop}}, false},
		{"remove", &targetPlan{in: api.TargetChange{Action: "remove", Name: "frame-2", PinnedSHA: "aa"}, remove: &web, pinned: pinned, cand: cand, review: &organisations.ConfigReview{}, text: review}, true},
	}
	var got []targetVector
	for _, c := range cases {
		id, f := c.pl.fields()
		m := map[string]any{"v": 3, "object": "target", "action": c.pl.in.Action, "id": id, "issued_at": "2026-12-06T12:00:00Z", "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}
		v := targetVector{Name: c.name, Change: c.pl.in, Issued: "2026-12-06T12:00:00Z", Nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}
		if c.seal {
			m["installation"], m["epoch"] = seal["installation"], seal["epoch"]
			v.Seal = &seal
		}
		for k, x := range f {
			m[k] = x
		}
		text, err := reviewJSON(m)
		requireNoError(t, err)
		v.Expected = text
		v.Preview = api.TargetPreview{Action: c.pl.in.Action, Key: c.pl.key, PinnedSHA: "aa", Problems: []string{}, Warnings: []string{}}
		if c.pl.review != nil {
			v.Preview.ConfigSHA, v.Preview.Review = "bb", review
		}
		v.Preview.ProposalText, _ = f["proposal"].(string)
		v.Preview.TargetText, _ = f["target"].(string)
		got = append(got, v)
	}
	b, err := json.MarshalIndent(got, "", "  ")
	requireNoError(t, err)
	b = append(b, '\n')
	if os.Getenv("AQMAS_WRITE_VECTORS") == "1" {
		requireNoError(t, os.WriteFile(targetVectorsFile, b, 0o644))
		return
	}
	want, err := os.ReadFile(targetVectorsFile)
	requireNoError(t, err)
	if string(want) != string(b) {
		t.Fatalf("%s is stale: run AQMAS_WRITE_VECTORS=1 go test -run TestTargetVectors ./internal/server/\n%s", targetVectorsFile, b)
	}
}

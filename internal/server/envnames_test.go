//go:build linux

package server

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// Names outside the default names (Forgejo #3): a proposal lists them, the owner's tap
// signs the list, and once committed they are the set's names: a later edit that keeps
// them lists nothing, one that adds another lists that one. A CLI older than 0.13.0 is
// refused such a set before the owner is asked.
func TestEnvNamesOutsideDefaults(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "RAILS_ENV", Value: "development"}, {Name: "PORT", Value: "3000"}, {Name: "GOOGLE_API_KEY", Value: "g"}}, false)
	if !slices.Equal(p.OutsideDefaults, []string{"PORT", "RAILS_ENV"}) {
		t.Fatalf("outside defaults: %v", p.OutsideDefaults)
	}
	listed := v.ownerProposals()
	if len(listed) != 1 || !slices.Equal(listed[0].OutsideDefaults, p.OutsideDefaults) {
		t.Fatalf("owner's list: %+v", listed)
	}
	if !v.audited("env_proposal", "outside_defaults=PORT,RAILS_ENV") {
		t.Fatal("not audited")
	}
	canonical, st := v.envDecide(map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0})
	mustStatus(t, "commit", st, 200)
	var c struct{ Metadata string }
	requireNoError(t, json.Unmarshal([]byte(canonical), &c))
	if !strings.HasSuffix(c.Metadata, `"result_revision":0,"outside_defaults":["PORT","RAILS_ENV"]}`) {
		t.Fatalf("the signed record does not end with the names: %s", c.Metadata)
	}

	// Allowed for the set now: replacing one lists nothing.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "RAILS_ENV", Value: "test"}}, false)
	if p.OutsideDefaults == nil || len(p.OutsideDefaults) != 0 {
		t.Fatalf("replace: %v", p.OutsideDefaults)
	}
	mustStatus(t, "commit put", v.decideProposal(p.ID, "commit"), 200)
	// Adding another needs its own tap, and the commit applies exactly the signed list.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "LOG_LEVEL", Value: "debug"}}, false)
	if !slices.Equal(p.OutsideDefaults, []string{"LOG_LEVEL"}) {
		t.Fatalf("add: %v", p.OutsideDefaults)
	}
	_, err := v.s.store.DB().Exec(`UPDATE env_proposals SET metadata=json_set(metadata,'$.proposal.outside_defaults',json('[]')) WHERE id=?`, p.ID)
	requireNoError(t, err)
	if st := v.web("POST", "/api/ui/seal/env/challenge", map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0}, nil); st != 409 {
		t.Fatalf("a record that does not list the new name was offered for a tap: %d", st)
	}
	mustStatus(t, "discard", v.decideProposal(p.ID, "discard"), 200)

	// Delivery: an older CLI (no name_rules) is refused before anything waits for the
	// owner; this version's request delivers every name.
	st, body := v.rawPost(v.agent, "/v2/env/requests", propPath, "process")
	if st != 409 || !strings.Contains(body, "upgrade_required") {
		t.Fatalf("older CLI: %d %s", st, body)
	}
	if n := v.count(`SELECT count(*) FROM env_releases WHERE status='pending'`); n != 0 {
		t.Fatalf("%d releases wait for the owner", n)
	}
	entries := v.valuesOf(v.agent, propPath)
	if !slices.Equal(envset.Names(entries), []string{"APP_TOKEN", "GOOGLE_API_KEY", "PORT", "RAILS_ENV"}) {
		t.Fatalf("delivered %v", envset.Names(entries))
	}

	// The Vault form signs the same list, only when there is one (commitChallenge checks
	// the broker's canonical against metadata with outside_defaults ["SIDEKIQ_CONCURRENCY"]).
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "SIDEKIQ_CONCURRENCY", Value: "5"}, {Name: "PORT", Value: "4000"}}}, envset.Names(entries))
	if got := v.valuesOf(v.agent, propPath); !slices.Contains(envset.Names(got), "SIDEKIQ_CONCURRENCY") {
		t.Fatalf("after the Vault save: %v", envset.Names(got))
	}
}

// A set that holds only names 0.12 accepted is delivered to an older CLI as before.
func TestEnvNamesOlderCLIUnchanged(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "DATABASE_URL", Value: "postgres://x"}}, false)
	if len(p.OutsideDefaults) != 0 {
		t.Fatalf("default names listed: %v", p.OutsideDefaults)
	}
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	if st, body := v.rawPost(v.agent, "/v2/env/requests", propPath, "process"); st != 200 {
		t.Fatalf("older CLI refused a set of default names: %d %s", st, body)
	}
}

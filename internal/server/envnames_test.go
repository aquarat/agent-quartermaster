//go:build linux

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// signedEnv is the env canonical's fields a commit adds (decision 261201-03).
type signedEnv struct {
	Metadata string      `json:"metadata"`
	Drop     []string    `json:"drop"`
	Rename   [][2]string `json:"rename"`
	Changes  string      `json:"result_changes"`
	Names    []string    `json:"result_names"`
	Withheld []string    `json:"result_withheld"`
}

func valueOf(entries []envset.Entry, name string) (string, bool) {
	for _, e := range entries {
		if e.Name == name {
			return e.Value, true
		}
	}
	return "", false
}

// collectAll asks for path (as this version's CLI does), has the owner approve, and
// collects: the whole Collection, with what was withheld.
func (v *vaultEnv) collectAll(path string, standing int) envset.Collection {
	v.t.Helper()
	rel, st := v.ask(v.agent, path, "process")
	mustStatus(v.t, "release", st, 200)
	out, _ := v.deliverWith(v.agent, rel, standing)
	return out
}

// storeBlocked writes name into the set's next revision as a release before 0.13.0 could
// have (a name that was allowed then and is blocked now): sealed, without the owner.
func (v *vaultEnv) storeBlocked(name, value string) {
	v.t.Helper()
	ctx := context.Background()
	requireNoError(v.t, v.s.store.Tx(ctx, func(q *store.Q) error {
		t, err := q.VaultSet(ctx, v.set)
		if err != nil {
			return err
		}
		b := t.Binding()
		old, row, err := v.s.revisionRecords(ctx, q, b)
		if err != nil {
			return err
		}
		sealed, err := v.s.sealEntries(v.s.sealBucket(*row), v.set, []envset.Entry{{Name: name, Value: value}})
		if err != nil {
			return err
		}
		// Not writeRevision: it refuses a blocked name, as every write path must now.
		recs := mergeRecords(old, "put", sealed, nil)
		payload, err := recordsJSON(recs)
		if err != nil {
			return err
		}
		blob := seal.RandomID()
		return q.ReplaceEnv(ctx, b, recordNames(recs), store.CipherRecord{Blob: blob[:], Payload: payload, Wrap: row.ID})
	}))
}

// A blocked name arrives on the card; the commit can be signed only once it is dropped or
// renamed. The owner may drop and rename any name; the signed text is the outcome, and
// the bastion stores exactly that, the sealed values relabelled.
func TestEnvNamesReviewOnCommit(t *testing.T) {
	v := newVault(t)
	nodeOpts := "--require ./sentinel-node-options.js"
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "NODE_OPTIONS", Value: nodeOpts}, {Name: "PORT", Value: "3000"}, {Name: "RAILS_ENV", Value: "development"}}, false)
	if p.Changes != "APP_TOKEN:add,NODE_OPTIONS:add,PORT:add,RAILS_ENV:add" || len(p.Dropped)+len(p.Renamed) != 0 {
		t.Fatalf("proposal: %+v", p)
	}
	if !v.audited("env_proposal", "blocked=NODE_OPTIONS") {
		t.Fatal("blocked names not audited")
	}
	challenge := func(choice map[string]any) int {
		return v.web("POST", "/api/ui/seal/env/challenge", choice, nil)
	}
	base := map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0}
	for name, extra := range map[string]map[string]any{
		"blocked name kept":          {},
		"rename into a blocked name": {"rename": [][2]string{{"NODE_OPTIONS", "NODE_PATH"}}},
		"rename into a kept name":    {"rename": [][2]string{{"NODE_OPTIONS", "PORT"}}},
		"drop of a name not sent":    {"drop": []string{"NODE_OPTIONS", "OTHER"}},
		"everything dropped":         {"drop": []string{"APP_TOKEN", "NODE_OPTIONS", "PORT", "RAILS_ENV"}},
		"a review on a discard":      {"action": "proposal-discard", "drop": []string{"PORT"}},
		"a lower-case rename":        {"rename": [][2]string{{"NODE_OPTIONS", "node_settings"}}},
		"renames given out of order": {"rename": [][2]string{{"PORT", "B_PORT"}, {"NODE_OPTIONS", "A_SETTINGS"}}},
	} {
		if st := challenge(with(base, flat(extra)...)); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	canonical, st := v.envDecide(with(base, "drop", []string{"PORT"}, "rename", [][2]string{{"NODE_OPTIONS", "APP_NODE_SETTINGS"}}))
	mustStatus(t, "commit", st, 200)
	var c signedEnv
	requireNoError(t, json.Unmarshal([]byte(canonical), &c))
	if !slices.Equal(c.Drop, []string{"PORT"}) || len(c.Rename) != 1 || c.Rename[0] != [2]string{"NODE_OPTIONS", "APP_NODE_SETTINGS"} ||
		c.Changes != "APP_NODE_SETTINGS:add,APP_TOKEN:add,RAILS_ENV:add" || !slices.Equal(c.Names, []string{"APP_NODE_SETTINGS", "APP_TOKEN", "RAILS_ENV"}) || c.Withheld == nil || len(c.Withheld) != 0 {
		t.Fatalf("signed: %s", canonical)
	}
	got, st := v.proposal(v.agent, p.ID)
	if st != 200 || got.Status != "committed" || !slices.Equal(got.Dropped, []string{"PORT"}) || len(got.Renamed) != 1 || got.Renamed[0] != (envset.Rename{From: "NODE_OPTIONS", To: "APP_NODE_SETTINGS"}) {
		t.Fatalf("the host's view: %+v", got)
	}
	out := v.collectAll(propPath, 0)
	if val, ok := valueOf(out.Entries, "APP_NODE_SETTINGS"); !ok || val != nodeOpts || len(out.Entries) != 3 || len(out.Withheld) != 0 {
		t.Fatalf("delivered %v withheld %v", envset.Names(out.Entries), out.Withheld)
	}
	// A plain commit signs an empty review and the outcome.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "LOG_LEVEL", Value: "debug"}}, false)
	canonical, st = v.envDecide(map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0})
	mustStatus(t, "plain commit", st, 200)
	requireNoError(t, json.Unmarshal([]byte(canonical), &c))
	if c.Drop == nil || len(c.Drop) != 0 || c.Rename == nil || len(c.Rename) != 0 || c.Changes != "LOG_LEVEL:add" {
		t.Fatalf("plain commit signed: %s", canonical)
	}
	// A put renamed onto a name the set holds replaces that value, and says so.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "RAILS_ENVIRONMENT", Value: "test"}}, false)
	canonical, st = v.envDecide(map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0, "rename": [][2]string{{"RAILS_ENVIRONMENT", "RAILS_ENV"}}})
	mustStatus(t, "rename onto a held name", st, 200)
	requireNoError(t, json.Unmarshal([]byte(canonical), &c))
	if c.Changes != "RAILS_ENV:replace" {
		t.Fatalf("signed: %s", canonical)
	}
	if val, _ := valueOf(v.collectAll(propPath, 0).Entries, "RAILS_ENV"); val != "test" {
		t.Fatal("the renamed value did not replace the held one")
	}
	// An older CLI is refused a set it could not deliver, before the owner is asked.
	if st, body := v.rawPost(v.agent, "/v2/env/requests", propPath, "process"); st != 409 || !strings.Contains(body, "upgrade_required") {
		t.Fatalf("older CLI: %d %s", st, body)
	}
}

// with's arguments from a map.
func flat(m map[string]any) []any {
	var out []any
	for k, x := range m {
		out = append(out, k, x)
	}
	return out
}

// A set holding a name that is blocked now (stored before the rule): the name is withheld
// from every delivery, a "don't ask again" rule included, until the owner renames it in
// the Vault (the sealed value is relabelled) or drops it.
func TestEnvNamesWithheld(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_TOKEN", Value: "t"}}, false)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	v.storeBlocked("PIP_INDEX_URL", "https://user:sentinel@pypi.example.com/simple")

	out := v.collectAll(propPath, 3600)
	if !slices.Equal(envset.Names(out.Entries), []string{"APP_TOKEN"}) || !slices.Equal(out.Withheld, []string{"PIP_INDEX_URL"}) {
		t.Fatalf("delivered %v withheld %v", envset.Names(out.Entries), out.Withheld)
	}
	if !v.audited("env_collect_process", "withheld=PIP_INDEX_URL") {
		t.Fatal("withholding not audited")
	}
	// The rule approves the next request without a tap: still withheld.
	rel, st := v.ask(v.agent, propPath, "process")
	mustStatus(t, "release", st, 200)
	got := v.relStatus(v.agent, rel)
	if got.Status != "approved" {
		t.Fatalf("not approved by the rule: %+v", got)
	}
	var auto envset.Collection
	mustStatus(t, "collect", v.host(v.agent, "POST", "/v2/grants/"+got.Grant+"/collect", map[string]any{}, &auto), 200)
	if _, ok := valueOf(auto.Entries, "PIP_INDEX_URL"); ok || !slices.Equal(auto.Withheld, []string{"PIP_INDEX_URL"}) {
		t.Fatalf("a don't-ask-again release delivered a withheld name: %v", envset.Names(auto.Entries))
	}
	// An older CLI (it would not expect a name withheld) is refused.
	if st, body := v.rawPost(v.agent, "/v2/env/requests", propPath, "process"); st != 409 || !strings.Contains(body, "upgrade_required") {
		t.Fatalf("older CLI: %d %s", st, body)
	}

	// Rename in the Vault: refused into a blocked or a held name; then the value is
	// delivered under the new name.
	rename := func(pairs [][2]string) (vaultReviewResp, int) {
		var r vaultReviewResp
		st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "rename", "id": v.set, "rename": pairs}, &r)
		return r, st
	}
	for _, bad := range [][][2]string{{{"PIP_INDEX_URL", "UV_INDEX_URL"}}, {{"PIP_INDEX_URL", "APP_TOKEN"}}, {{"MISSING", "X_KEY"}}, {}} {
		if _, st := rename(bad); st != 400 {
			t.Errorf("rename %v: %d", bad, st)
		}
	}
	r, st := rename([][2]string{{"PIP_INDEX_URL", "PRIVATE_INDEX_CREDENTIAL"}})
	mustStatus(t, "rename challenge", st, 200)
	rev := v.revision()
	v.expect(r, "rename", v.set, with(v.target, "revision", rev, "rename", [][2]string{{"PIP_INDEX_URL", "PRIVATE_INDEX_CREDENTIAL"}}, "names", []string{"APP_TOKEN", "PRIVATE_INDEX_CREDENTIAL"}, "result_revision", rev+1))
	mustStatus(t, "rename", v.tap(r, nil), 200)
	out = v.collectAll(propPath, 0)
	if val, _ := valueOf(out.Entries, "PRIVATE_INDEX_CREDENTIAL"); val != "https://user:sentinel@pypi.example.com/simple" || len(out.Withheld) != 0 {
		t.Fatalf("after the rename: %v withheld %v", envset.Names(out.Entries), out.Withheld)
	}
	if !v.audited("vault_rename", "rename=PIP_INDEX_URL>PRIVATE_INDEX_CREDENTIAL") {
		t.Fatal("rename not audited")
	}

	// A set whose every name is blocked delivers nothing: refused at once.
	v.storeBlocked("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/x.json")
	v.commit(envset.Edit{Op: "merge", Remove: []string{"APP_TOKEN", "PRIVATE_INDEX_CREDENTIAL"}}, []string{"APP_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "PRIVATE_INDEX_CREDENTIAL"})
	if _, st := v.ask(v.agent, propPath, "process"); st != 409 {
		t.Fatalf("all withheld: %d", st)
	}
}

// The owner's own forms rename or drop a blocked name before anything is sealed: the
// broker refuses one that still holds it.
func TestEnvNamesOwnerForms(t *testing.T) {
	v := newVault(t)
	if _, st := v.commitChallenge(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "KUBECONFIG", Value: "/tmp/k"}}}, nil); st != 400 {
		t.Fatalf("form save with a blocked name: %d", st)
	}
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "RAILS_ENV", Value: "development"}}}, nil)
	if _, st := v.createSecretChallenge(secretID, "kube", "Kube", "KUBECONFIG", "x", "", ""); st != 400 {
		t.Fatalf("secret with a blocked name: %d", st)
	}
}

// The owner-device draft path takes the same review as a proposal.
func TestEnvNamesDraftReview(t *testing.T) {
	v := newVault(t)
	_, err := v.s.store.DB().Exec(`UPDATE enrollments SET class='owner-device' WHERE id=(SELECT enrollment_id FROM hosts WHERE name='other')`)
	requireNoError(t, err)
	var enrollment string
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT enrollment_id FROM hosts WHERE name='other'`).Scan(&enrollment))
	var tk struct {
		Ticket string       `json:"ticket"`
		Draft  envset.Draft `json:"draft"`
	}
	mustStatus(t, "ticket", v.web("POST", "/api/ui/seal/env/ticket", map[string]any{"path": propPath, "operation": "import", "enrollment": enrollment}, &tk), 200)
	var b envset.Binding
	mustStatus(t, "binding", v.host(v.other, "GET", "/v2/env/set?path="+propPath, nil, &b), 200)
	edit := envset.Edit{Op: "import", Salt: make([]byte, 32), Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "LD_PRELOAD", Value: "/tmp/sentinel.so"}}}
	_, _ = rand.Read(edit.Salt)
	commit, err := edit.Commit(b)
	requireNoError(t, err)
	var d envset.Draft
	mustStatus(t, "upload", v.host(v.other, "POST", "/v2/env/upload", envset.Upload{Ticket: tk.Ticket, Edit: edit, Commitment: commit}, &d), 200)
	if st := v.web("POST", "/api/ui/seal/env/challenge", map[string]any{"id": d.ID, "action": "commit", "ttl_seconds": 0}, nil); st != 400 {
		t.Fatalf("draft committed with a blocked name kept: %d", st)
	}
	canonical, st := v.envDecide(map[string]any{"id": d.ID, "action": "commit", "ttl_seconds": 0, "drop": []string{"LD_PRELOAD"}})
	mustStatus(t, "draft commit", st, 200)
	var c signedEnv
	requireNoError(t, json.Unmarshal([]byte(canonical), &c))
	if c.Changes != "APP_TOKEN:add" || !slices.Equal(c.Names, []string{"APP_TOKEN"}) {
		t.Fatalf("signed: %s", canonical)
	}
	out := v.collectAll(propPath, 0)
	if !slices.Equal(envset.Names(out.Entries), []string{"APP_TOKEN"}) {
		t.Fatalf("delivered %v", envset.Names(out.Entries))
	}
	if bytes.Contains(v.seen.Bytes(), []byte("sentinel.so")) {
		t.Fatal("a value was answered")
	}
}

//go:build linux

package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// payloadRecords is the current revision's record list as stored.
func (v *vaultEnv) payloadRecords() []envRecord {
	v.t.Helper()
	rec, err := v.s.store.Q().EnvCipher(context.Background(), v.set, v.revision())
	requireNoError(v.t, err)
	recs, err := parseRecords(rec.Payload, true)
	requireNoError(v.t, err)
	return recs
}

func relabelled(recs []envRecord) []string {
	var out []string
	for _, r := range recs {
		if r.S != "" {
			out = append(out, r.N+"<"+r.S)
		}
	}
	return out
}

func deliveredValues(out envset.Collection) map[string]string {
	m := map[string]string{}
	for _, e := range out.Entries {
		m[e.Name] = e.Value
	}
	return m
}

// Swap, cycle and rename onto a dropped name, end to end: what is delivered is the value the
// host sent under the name the owner chose. The relabelled records are sealed again under
// their names at the first delivery (no s left), which the store shows.
func TestEnvNamesSwapCycleAndReseal(t *testing.T) {
	v := newVault(t)
	commit := func(entries []envset.Entry, rv map[string]any) {
		t.Helper()
		p := v.propose(v.agent, propPath, "import", entries, false)
		_, st := v.envDecide(with(map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0}, flat(rv)...))
		mustStatus(t, "commit", st, 200)
	}
	commit([]envset.Entry{{Name: "A_KEY", Value: "a"}, {Name: "B_KEY", Value: "b"}}, map[string]any{"rename": [][2]string{{"A_KEY", "B_KEY"}, {"B_KEY", "A_KEY"}}})
	if got := relabelled(v.payloadRecords()); !slices.Equal(got, []string{"A_KEY<B_KEY", "B_KEY<A_KEY"}) {
		t.Fatalf("swap stored: %v", got)
	}
	if got := deliveredValues(v.collectAll(propPath, 0)); got["A_KEY"] != "b" || got["B_KEY"] != "a" {
		t.Fatalf("swap delivered %v", got)
	}
	if got := relabelled(v.payloadRecords()); len(got) != 0 {
		t.Fatalf("not sealed again under their names: %v", got)
	}
	if !v.audited("env_reseal", "names=A_KEY,B_KEY") {
		t.Fatal("reseal not audited")
	}
	if got := deliveredValues(v.collectAll(propPath, 0)); got["A_KEY"] != "b" || got["B_KEY"] != "a" {
		t.Fatalf("after the reseal: %v", got)
	}
	commit([]envset.Entry{{Name: "A_KEY", Value: "1"}, {Name: "B_KEY", Value: "2"}, {Name: "C_KEY", Value: "3"}}, map[string]any{"rename": [][2]string{{"A_KEY", "B_KEY"}, {"B_KEY", "C_KEY"}, {"C_KEY", "A_KEY"}}})
	if got := deliveredValues(v.collectAll(propPath, 0)); got["B_KEY"] != "1" || got["C_KEY"] != "2" || got["A_KEY"] != "3" {
		t.Fatalf("cycle delivered %v", got)
	}
	commit([]envset.Entry{{Name: "A_KEY", Value: "kept"}, {Name: "B_KEY", Value: "dropped"}}, map[string]any{"drop": []string{"B_KEY"}, "rename": [][2]string{{"A_KEY", "B_KEY"}}})
	if got := deliveredValues(v.collectAll(propPath, 0)); len(got) != 1 || got["B_KEY"] != "kept" {
		t.Fatalf("rename onto a dropped name delivered %v", got)
	}
}

// A rename in the Vault, then a form save: a replaced key gets a fresh record (no s), an
// untouched relabelled one keeps s until the next delivery; a rekey keeps it readable.
func TestEnvNamesRenameThenFormAndRekey(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "A_KEY", Value: "a"}, {Name: "B_KEY", Value: "b"}}}, nil)
	rename := func(pairs [][2]string, names []string) {
		t.Helper()
		var r vaultReviewResp
		mustStatus(t, "rename challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "rename", "id": v.set, "rename": pairs}, &r), 200)
		mustStatus(t, "rename", v.tap(r, nil), 200)
	}
	rename([][2]string{{"A_KEY", "X_KEY"}, {"B_KEY", "Y_KEY"}}, nil)
	if got := relabelled(v.payloadRecords()); !slices.Equal(got, []string{"X_KEY<A_KEY", "Y_KEY<B_KEY"}) {
		t.Fatalf("after rename: %v", got)
	}
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "X_KEY", Value: "new"}}}, []string{"X_KEY", "Y_KEY"})
	if got := relabelled(v.payloadRecords()); !slices.Equal(got, []string{"Y_KEY<B_KEY"}) {
		t.Fatalf("after a form save: %v", got)
	}
	var res struct{ OK bool }
	mustStatus(t, "rekey", v.control(map[string]any{"action": "rekey", "scope": v.org}, &res), 200)
	if got := relabelled(v.payloadRecords()); !slices.Equal(got, []string{"Y_KEY<B_KEY"}) {
		t.Fatalf("after a rekey: %v", got)
	}
	if got := v.reveal([]string{"X_KEY", "Y_KEY"}); len(got) != 2 || got[0].Value != "new" || got[1].Value != "b" {
		t.Fatalf("revealed after the rekey: %v", got)
	}
	if got := relabelled(v.payloadRecords()); len(got) != 0 {
		t.Fatalf("the reveal did not seal again: %v", got)
	}
}

// The outcome is part of what is signed: a canonical whose outcome is not the one the
// commit gives is refused at finish, and nothing is written.
func TestEnvNamesFinishChecksTheOutcome(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "A_KEY", Value: "a"}, {Name: "NODE_OPTIONS", Value: "x"}}, false)
	var r tapResp
	mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/env/challenge", map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0, "drop": []string{"NODE_OPTIONS"}}, &r), 200)
	for _, c := range [][2]string{{`"result_names":["A_KEY"]`, `"result_names":["B_KEY"]`}, {`"result_changes":"A_KEY:add"`, `"result_changes":"B_KEY:add"`}, {`"drop":["NODE_OPTIONS"]`, `"drop":[]`}} {
		changed := strings.Replace(r.Canonical, c[0], c[1], 1)
		if changed == r.Canonical {
			t.Fatalf("%s not in %s", c[0], r.Canonical)
		}
		_, err := v.s.store.DB().Exec(`UPDATE challenges SET canonical=? WHERE id=?`, changed, r.ChallengeID)
		requireNoError(t, err)
		if st := v.web("POST", "/api/ui/seal/env/finish", map[string]any{"challenge_id": r.ChallengeID, "assertion": v.auth.Assert(sha256Bytes(changed))}, nil); st != 409 {
			t.Fatalf("%s: %d, want 409 (the outcome differs)", c[1], st)
		}
		if v.revision() != 0 || v.proposalStatus(p.ID) != "pending" {
			t.Fatal("written")
		}
		mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/env/challenge", map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0, "drop": []string{"NODE_OPTIONS"}}, &r), 200)
	}
}

// writeRevision is the one place every write passes: a new or relabelled record with a
// blocked name is refused, a kept one is not.
func TestWriteRevisionRefusesBlockedNames(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "A_KEY", Value: "a"}}}, nil)
	v.storeBlocked("PIP_INDEX_URL", "x")
	ctx := context.Background()
	err := v.s.store.Tx(ctx, func(q *store.Q) error {
		t, err := q.VaultSet(ctx, v.set)
		if err != nil {
			return err
		}
		b := t.Binding()
		old, row, err := v.s.revisionRecords(ctx, q, b)
		if err != nil {
			return err
		}
		sealed, err := v.s.sealEntries(v.s.sealBucket(*row), v.set, []envset.Entry{{Name: "UV_INDEX_URL", Value: "y"}})
		if err != nil {
			return err
		}
		if err := v.s.writeRevision(ctx, q, b, *row, mergeRecords(old, "put", sealed, nil)); err == nil {
			return errBad("a new blocked record was written")
		}
		moved := slices.Clone(old)
		moved[0] = moved[0].relabel("GOOGLE_APPLICATION_CREDENTIALS")
		if err := v.s.writeRevision(ctx, q, b, *row, moved); err == nil {
			return errBad("a record relabelled to a blocked name was written")
		}
		// Kept as it was (the withheld PIP_INDEX_URL) is fine.
		return v.s.writeRevision(ctx, q, b, *row, old)
	})
	requireNoError(t, err)
}

func TestParseRecordsSealedAs(t *testing.T) {
	ok, _ := json.Marshal([]envRecord{{N: "B_KEY", I: "i", C: "c", S: "A_KEY"}})
	if _, err := parseRecords(ok, true); err != nil {
		t.Fatal(err)
	}
	for _, r := range []envRecord{{N: "A_KEY", I: "i", C: "c", S: "A_KEY"}, {N: "A_KEY", I: "i", C: "c", S: "a_key"}} {
		raw, _ := json.Marshal([]envRecord{r})
		if _, err := parseRecords(raw, true); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
}

//go:build linux

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// What `aqmas checkout --file` can do with a revision is recorded where the broker sees the
// plaintext, by name only, and a file checkout that cannot be written is refused before the
// owner is asked (decision 261201-234500-02).

// fileSetView is GET /v2/env/set as a 0.15 CLI reads it.
type fileSetView struct {
	envset.Binding
	FileDelivery *envset.FileDelivery `json:"file_delivery"`
}

func (v *vaultEnv) setFiles(path string) fileSetView {
	v.t.Helper()
	var s fileSetView
	mustStatus(v.t, "binding", v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, &s), 200)
	return s
}

// askFile asks for a file checkout as a 0.15 CLI does (quote: --quote).
func (v *vaultEnv) askFile(path string, quote bool) (envset.Release, int, string) {
	v.t.Helper()
	s := v.setFiles(path)
	req := map[string]any{"binding": s.Binding, "mode": "file", "reason": "start the dev server", "ttl_seconds": 600, "name_rules": 2}
	if quote {
		req["file_quote"] = true
	}
	n := len(v.seen.Bytes())
	var rel envset.Release
	st := v.host(v.agent, "POST", "/v2/env/requests", req, &rel)
	return rel, st, string(v.seen.Bytes()[n:])
}

func (v *vaultEnv) cardFiles() map[string]envset.FileDelivery {
	v.t.Helper()
	var s struct {
		Files map[string]envset.FileDelivery `json:"file_delivery"`
	}
	mustStatus(v.t, "env state", v.web("GET", "/api/ui/seal/env/state", nil, &s), 200)
	if s.Files == nil {
		v.t.Fatal("env state has no file_delivery")
	}
	return s.Files
}

func sameDelivery(d envset.FileDelivery, quote, process, unknown []string) bool {
	return slices.Equal(d.Quote, quote) && slices.Equal(d.Process, process) && slices.Equal(d.Unknown, unknown) && d.Quote != nil && d.Process != nil && d.Unknown != nil
}

func TestFileDeliveryFromAProposal(t *testing.T) {
	v := newVault(t)
	const pem = "-----BEGIN KEY-----\nsentinel-pem-4b1e\n-----END KEY-----"
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_ID", Value: "42"}, {Name: "APP_URL", Value: "https://example.net/x?a=b c"}, {Name: "APP_PEM", Value: pem}, {Name: "APP_PW", Value: "pa$$word"}}, false)
	// The card knows before the tap, by name.
	if d := v.cardFiles()[p.ID]; !sameDelivery(d, []string{"APP_URL"}, []string{"APP_PEM", "APP_PW"}, []string{}) {
		t.Fatalf("proposal card: %+v", d)
	}
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	if s := v.setFiles(propPath); s.FileDelivery == nil || !sameDelivery(*s.FileDelivery, []string{"APP_URL"}, []string{"APP_PEM", "APP_PW"}, []string{}) {
		t.Fatalf("binding: %+v", s.FileDelivery)
	}
	// The binding the CLI echoes back is unchanged: the view only adds a field beside it.
	var plain map[string]any
	mustStatus(t, "binding", v.host(v.agent, "GET", "/v2/env/set?path="+propPath, nil, &plain), 200)
	if len(plain) != 17 {
		t.Fatalf("GET /v2/env/set has %d keys", len(plain))
	}

	// Refused up front, with or without --quote: no release, no card, no notice.
	before := v.count(`SELECT count(*) FROM env_releases`)
	for _, quote := range []bool{false, true} {
		_, st, body := v.askFile(propPath, quote)
		if st != 409 || !strings.Contains(body, "needs_process_delivery") || !strings.Contains(body, "APP_PEM, APP_PW") || !strings.Contains(body, "aqmas run") || strings.Contains(body, "sentinel") {
			t.Fatalf("file checkout quote=%t: %d %s", quote, st, body)
		}
	}
	if n := v.count(`SELECT count(*) FROM env_releases`); n != before {
		t.Fatal("a refused file checkout created a release")
	}
	// Process and shell delivery are not affected.
	if _, st := v.ask(v.agent, propPath, "process"); st != 200 {
		t.Fatalf("process: %d", st)
	}

	// Without the process-only values only --quote is needed.
	p = v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_ID", Value: "42"}, {Name: "APP_URL", Value: "https://example.net/x?a=b c"}}, false)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	// The broker cannot tell whether the CLI has --quote: its message says to upgrade first.
	if _, st, body := v.askFile(propPath, false); st != 409 || !strings.Contains(body, "needs_quote") || !strings.Contains(body, "--quote (aqmas 0.15.0 or later") || !strings.Contains(body, "APP_URL") {
		t.Fatalf("file checkout without --quote: %d %s", st, body)
	}
	rel, st, body := v.askFile(propPath, true)
	if st != 200 || rel.Status != "pending" || rel.Mode != "file" {
		t.Fatalf("file checkout with --quote: %d %s", st, body)
	}
	// The release card says what is quoted.
	if d := v.cardFiles()[rel.ID]; !sameDelivery(d, []string{"APP_URL"}, []string{}, []string{}) {
		t.Fatalf("release card: %+v", d)
	}
	// A put keeps the other values' classes and records its own.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "APP_ID", Value: "it's"}}, false)
	if d := v.cardFiles()[p.ID]; !sameDelivery(d, []string{}, []string{"APP_ID"}, []string{}) {
		t.Fatalf("put card: %+v", d)
	}
	mustStatus(t, "commit put", v.decideProposal(p.ID, "commit"), 200)
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{"APP_URL"}, []string{"APP_ID"}, []string{}) {
		t.Fatalf("after put: %+v", s.FileDelivery)
	}
	// Renamed at review: the value keeps its class under its new name.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "APP_NOTE", Value: "a b"}}, false)
	_, st = v.envDecide(map[string]any{"id": p.ID, "action": "proposal-commit", "ttl_seconds": 0, "rename": [][2]string{{"APP_NOTE", "APP_TEXT"}}})
	mustStatus(t, "commit with a rename", st, 200)
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{"APP_TEXT", "APP_URL"}, []string{"APP_ID"}, []string{}) {
		t.Fatalf("after rename: %+v", s.FileDelivery)
	}
	if where := v.leaked([]byte("sentinel-pem-4b1e")); where != "" {
		t.Fatalf("value leaked into %s", where)
	}
}

// The Vault form and the owner-device ticket upload record the classes too; so does a secret.
func TestFileDeliveryFromTheVaultAndATicket(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "t0k3n"}, {Name: "APP_KEY", Value: vaultPEM}, {Name: "APP_NAME", Value: "my app"}}}, nil)
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{"APP_NAME"}, []string{"APP_KEY"}, []string{}) {
		t.Fatalf("vault form: %+v", s.FileDelivery)
	}

	_, err := v.s.store.DB().Exec(`UPDATE enrollments SET class='owner-device' WHERE id=(SELECT enrollment_id FROM hosts WHERE name='other')`)
	requireNoError(t, err)
	var enrollment string
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT enrollment_id FROM hosts WHERE name='other'`).Scan(&enrollment))
	var tk struct {
		Ticket string `json:"ticket"`
	}
	mustStatus(t, "ticket", v.web("POST", "/api/ui/seal/env/ticket", map[string]any{"path": propPath, "operation": "import", "enrollment": enrollment}, &tk), 200)
	var b envset.Binding
	mustStatus(t, "binding", v.host(v.other, "GET", "/v2/env/set?path="+propPath, nil, &b), 200)
	edit := envset.Edit{Op: "import", Salt: make([]byte, 32), Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "x y"}, {Name: "APP_PASSWORD", Value: `C:\app`}}}
	_, _ = rand.Read(edit.Salt)
	commit, err := edit.Commit(b)
	requireNoError(t, err)
	var d envset.Draft
	mustStatus(t, "upload", v.host(v.other, "POST", "/v2/env/upload", envset.Upload{Ticket: tk.Ticket, Edit: edit, Commitment: commit}, &d), 200)
	if fd := v.cardFiles()[d.ID]; !sameDelivery(fd, []string{"APP_TOKEN"}, []string{"APP_PASSWORD"}, []string{}) {
		t.Fatalf("draft card: %+v", fd)
	}
	n := len(v.seen.Bytes())
	_, st := v.envDecide(map[string]any{"id": d.ID, "action": "commit", "ttl_seconds": 0})
	if st != 200 {
		t.Fatalf("draft commit: %d %s", st, v.seen.Bytes()[n:])
	}
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{"APP_TOKEN"}, []string{"APP_PASSWORD"}, []string{}) {
		t.Fatalf("ticket upload: %+v", s.FileDelivery)
	}

	// A secret, created in the Vault: listed with its class.
	mustStatus(t, "listing on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	v.createSecret(secretID, "tailnet", "Tailnet API key", "TAILNET_API_KEY", "tskey abc", "", "")
	cat, _ := v.hostCatalogue(v.agent)
	found := 0
	for _, c := range cat.Credentials {
		switch c.Path {
		case "client-a/paas/tailnet":
			found++
			if c.FileDelivery == nil || !sameDelivery(*c.FileDelivery, []string{"TAILNET_API_KEY"}, []string{}, []string{}) {
				t.Fatalf("secret listed: %+v", c.FileDelivery)
			}
		case propPath:
			found++
			if c.FileDelivery == nil || !sameDelivery(*c.FileDelivery, []string{"APP_TOKEN"}, []string{"APP_PASSWORD"}, []string{}) {
				t.Fatalf("set listed: %+v", c.FileDelivery)
			}
		}
	}
	if found != 2 {
		t.Fatalf("listing: %+v", cat.Credentials)
	}
}

// A revision sealed before the classes were recorded says "unknown": the file checkout is
// not refused up front (the CLI checks after collecting, as before), and the card says so.
func TestFileDeliveryUnknownForOldRevisions(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_ID", Value: "42"}, {Name: "APP_PEM", Value: "a\nb"}}, false)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	// As an earlier broker wrote it: the records without "f".
	var payload []byte
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT payload FROM env_revisions WHERE set_id=? AND revision=1`, vSet).Scan(&payload))
	var recs []map[string]any
	requireNoError(t, json.Unmarshal(payload, &recs))
	for _, r := range recs {
		if r["f"] == nil {
			t.Fatalf("record without a class: %v", r["n"])
		}
		delete(r, "f")
	}
	old, _ := json.Marshal(recs)
	_, err := v.s.store.DB().Exec(`UPDATE env_revisions SET payload=? WHERE set_id=? AND revision=1`, old, vSet)
	requireNoError(t, err)
	if bytes.Contains(old, []byte(`"f"`)) {
		t.Fatal("still classified")
	}
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{}, []string{}, []string{"APP_ID", "APP_PEM"}) {
		t.Fatalf("old revision: %+v", s.FileDelivery)
	}
	rel, st, body := v.askFile(propPath, false)
	if st != 200 {
		t.Fatalf("an unknown class refused a file checkout up front: %d %s", st, body)
	}
	if d := v.cardFiles()[rel.ID]; !sameDelivery(d, []string{}, []string{}, []string{"APP_ID", "APP_PEM"}) {
		t.Fatalf("release card: %+v", d)
	}
	// The values are still delivered as they were: the classes only decide refusals.
	out, _ := v.deliver(v.agent, rel)
	if len(out.Entries) != 2 || out.Entries[1].Value != "a\nb" {
		t.Fatalf("collected %d entries", len(out.Entries))
	}
}

// An unrecognised class (a newer broker wrote it, or the row was edited) is "unknown": it
// never stops a delivery, a file checkout up front, or a rekey.
func TestFileDeliveryUnrecognisedClassIsUnknown(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_ID", Value: "42"}, {Name: "APP_NAME", Value: "my app"}}, false)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	var payload []byte
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT payload FROM env_revisions WHERE set_id=? AND revision=1`, vSet).Scan(&payload))
	var recs []map[string]any
	requireNoError(t, json.Unmarshal(payload, &recs))
	for _, r := range recs {
		r["f"] = "multiline-ok"
	}
	odd, _ := json.Marshal(recs)
	_, err := v.s.store.DB().Exec(`UPDATE env_revisions SET payload=? WHERE set_id=? AND revision=1`, odd, vSet)
	requireNoError(t, err)
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{}, []string{}, []string{"APP_ID", "APP_NAME"}) {
		t.Fatalf("odd classes: %+v", s.FileDelivery)
	}
	// aqmas run still gets the values; a file checkout is asked for (and checked after).
	if got := v.valuesOf(v.agent, propPath); len(got) != 2 || got[1].Value != "my app" {
		t.Fatalf("delivered %d values", len(got))
	}
	if _, st, body := v.askFile(propPath, false); st != 200 {
		t.Fatalf("file checkout: %d %s", st, body)
	}
	// A put onto it keeps the other record (now without the odd class) and records its own.
	p = v.propose(v.agent, propPath, "put", []envset.Entry{{Name: "APP_ID", Value: "43"}}, false)
	mustStatus(t, "commit put", v.decideProposal(p.ID, "commit"), 200)
	if s := v.setFiles(propPath); !sameDelivery(*s.FileDelivery, []string{}, []string{}, []string{"APP_NAME"}) {
		t.Fatalf("after put: %+v", s.FileDelivery)
	}
}

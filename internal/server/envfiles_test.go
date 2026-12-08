//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// File entries and releases of some keys only (decision 261208-130000-01, issue #9).

type filesSetView struct {
	envset.Binding
	Files []string `json:"files"`
}

// askOnly asks for a release of only (nil: all) with or without files; it returns the
// release, the status and the body.
func (v *vaultEnv) askOnly(path, mode string, only []string, files bool) (envset.Release, int, string) {
	v.t.Helper()
	var b envset.Binding
	mustStatus(v.t, "binding", v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, &b), 200)
	req := map[string]any{"binding": b, "mode": mode, "reason": "deploy the certificate", "ttl_seconds": 600, "name_rules": 2}
	if only != nil {
		req["only"] = only
	}
	if files {
		req["files"] = true
	}
	n := len(v.seen.Bytes())
	var rel envset.Release
	st := v.host(v.agent, "POST", "/v2/env/requests", req, &rel)
	return rel, st, string(v.seen.Bytes()[n:])
}

func fileBytes(n int, seed byte) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7) ^ seed // every byte value, NUL among them
	}
	return string(b)
}

func TestFileEntriesAndOnly(t *testing.T) {
	v := newVault(t)
	certA, keyA := "-----BEGIN CERTIFICATE-----\nsentinel-cert-a\n-----END CERTIFICATE-----\n", fileBytes(60<<10, 1)
	certB, keyB := "-----BEGIN CERTIFICATE-----\nsentinel-cert-b\n-----END CERTIFICATE-----\n", fileBytes(1200, 2)
	entries := []envset.Entry{
		{Name: "APP_URL", Value: "https://example.net/"},
		{Name: "SITE_A_CERT", Value: certA, File: "a.crt"}, {Name: "SITE_A_KEY", Value: keyA, File: "a.key"},
		{Name: "SITE_B_CERT", Value: certB, File: "b.crt"}, {Name: "SITE_B_KEY", Value: keyB, File: "b.key"},
	}
	// The body is larger than the 64 KiB every other route takes.
	p := v.propose(v.agent, propPath, "import", entries, false)
	if !slices.Equal(p.Files, []string{"SITE_A_CERT", "SITE_A_KEY", "SITE_B_CERT", "SITE_B_KEY"}) {
		t.Fatalf("proposal files: %v", p.Files)
	}
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)

	var s filesSetView
	mustStatus(t, "binding", v.host(v.agent, "GET", "/v2/env/set?path="+propPath, nil, &s), 200)
	if !slices.Equal(s.Files, p.Files) {
		t.Fatalf("binding files: %v", s.Files)
	}
	var state struct {
		Sets []struct {
			SetSlug string          `json:"set_slug"`
			Files   []vaultFileView `json:"files"`
		} `json:"sets"`
	}
	mustStatus(t, "vault", v.web("GET", "/api/ui/seal/vault/state", nil, &state), 200)
	i := slices.IndexFunc(state.Sets, func(x struct {
		SetSlug string          `json:"set_slug"`
		Files   []vaultFileView `json:"files"`
	}) bool {
		return x.SetSlug == "staging"
	})
	if i < 0 || !slices.Equal(state.Sets[i].Files, []vaultFileView{{"SITE_A_CERT", "a.crt", len(certA)}, {"SITE_A_KEY", "a.key", len(keyA)}, {"SITE_B_CERT", "b.crt", len(certB)}, {"SITE_B_KEY", "b.key", len(keyB)}}) {
		t.Fatalf("vault files: %+v", state.Sets)
	}

	// Without --files a release that includes a file is refused before the owner is asked.
	before := v.count(`SELECT count(*) FROM env_releases`)
	for _, mode := range []string{"process", "file", "shell"} {
		if _, st, body := v.askOnly(propPath, mode, nil, false); st != 409 || !strings.Contains(body, "needs_files") || !strings.Contains(body, "--files") || strings.Contains(body, "sentinel") {
			t.Fatalf("%s without files: %d %s", mode, st, body)
		}
	}
	if v.count(`SELECT count(*) FROM env_releases`) != before {
		t.Fatal("a refused request created a release")
	}
	// Bad only lists.
	for _, only := range [][]string{{}, {"SITE_A_KEY", "SITE_A_CERT"}, {"NOPE"}, {"APP_URL", "APP_URL"}} {
		if _, st, _ := v.askOnly(propPath, "process", only, true); st != 400 {
			t.Fatalf("only %v: %d", only, st)
		}
	}

	// One pair: the card (the signed text) says which keys and which are files.
	rel, st, body := v.askOnly(propPath, "process", []string{"SITE_A_CERT", "SITE_A_KEY"}, true)
	if st != 200 || !slices.Equal(rel.Only, []string{"SITE_A_CERT", "SITE_A_KEY"}) || !slices.Equal(rel.Files, []string{"SITE_A_CERT", "SITE_A_KEY"}) {
		t.Fatalf("pair: %d %s %+v", st, body, rel)
	}
	out, canonical := v.deliverWith(v.agent, rel, 3600)
	if !strings.Contains(canonical, `\"only\":[\"SITE_A_CERT\",\"SITE_A_KEY\"],\"files\":[\"SITE_A_CERT\",\"SITE_A_KEY\"]`) {
		t.Fatalf("canonical: %s", canonical)
	}
	want := []envset.Entry{{Name: "SITE_A_CERT", Value: certA, File: "a.crt"}, {Name: "SITE_A_KEY", Value: keyA, File: "a.key"}}
	if !slices.Equal(out.Entries, want) {
		t.Fatalf("collected %d entries", len(out.Entries))
	}
	// The other pair's bytes never left the broker.
	raw, _ := json.Marshal(out)
	if bytes.Contains(raw, []byte("sentinel-cert-b")) {
		t.Fatal("the other pair was delivered")
	}

	// The rule made with that approval covers a request for some of those keys...
	rel, st, _ = v.askOnly(propPath, "process", []string{"SITE_A_KEY"}, true)
	if st != 200 || v.relStatus(v.agent, rel).Status != "approved" {
		t.Fatalf("subset of the rule: %d %s", st, v.relStatus(v.agent, rel).Status)
	}
	// ...but not the other pair, nor the whole set.
	for _, only := range [][]string{{"SITE_B_CERT", "SITE_B_KEY"}, nil} {
		rel, st, _ = v.askOnly(propPath, "process", only, true)
		if st != 200 || v.relStatus(v.agent, rel).Status != "pending" {
			t.Fatalf("outside the rule %v: %d %s", only, st, v.relStatus(v.agent, rel).Status)
		}
	}

	// A text key alone needs no --files, and is delivered without the files.
	rel, st, body = v.askOnly(propPath, "file", []string{"APP_URL"}, false)
	if st != 200 || rel.Files != nil {
		t.Fatalf("text only: %d %s", st, body)
	}
	out, _ = v.deliver(v.agent, rel)
	if !slices.Equal(out.Entries, []envset.Entry{{Name: "APP_URL", Value: "https://example.net/"}}) {
		t.Fatalf("text only: %+v", out.Entries)
	}

	// get: one key of a set with only; not two.
	if _, st, _ = v.askOnly(propPath, "get", []string{"SITE_B_CERT", "SITE_B_KEY"}, true); st != 400 {
		t.Fatalf("get of two keys: %d", st)
	}
	rel, st, body = v.askOnly(propPath, "get", []string{"SITE_B_KEY"}, true)
	if st != 200 {
		t.Fatalf("get one key: %d %s", st, body)
	}
	out, _ = v.deliver(v.agent, rel)
	if len(out.Entries) != 1 || out.Entries[0].Value != keyB || out.Entries[0].File != "b.key" {
		t.Fatal("get one file")
	}
}

// A file record's file name and kind are sealed: an edited record does not open.
func TestFileRecordsAreBound(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"file name":   func(r map[string]any) { r["fn"] = "other.pem" },
		"not a file":  func(r map[string]any) { delete(r, "fn") },
		"a text file": nil, // the text record gains a file name (below)
	} {
		t.Run(name, func(t *testing.T) {
			v := newVault(t)
			p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "APP_URL", Value: "https://example.net/"}, {Name: "TLS_CERT", Value: "cert-bytes", File: "cert.pem"}}, false)
			mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
			var payload []byte
			requireNoError(t, v.s.store.DB().QueryRow(`SELECT payload FROM env_revisions WHERE payload IS NOT NULL`).Scan(&payload))
			var recs []map[string]any
			requireNoError(t, json.Unmarshal(payload, &recs))
			for _, r := range recs {
				switch {
				case edit == nil && r["n"] == "APP_URL":
					r["fn"] = "url.txt"
					delete(r, "f")
				case edit != nil && r["n"] == "TLS_CERT":
					edit(r)
				}
			}
			changed, _ := json.Marshal(recs)
			_, err := v.s.store.DB().Exec(`UPDATE env_revisions SET payload=? WHERE payload IS NOT NULL`, changed)
			requireNoError(t, err)
			rel, st, body := v.askOnly(propPath, "process", nil, true)
			if st != 200 {
				t.Fatalf("ask: %d %s", st, body)
			}
			choice := map[string]any{"id": rel.ID, "action": "approve", "ttl_seconds": 600}
			_, st = v.envDecide(choice)
			mustStatus(t, "approve", st, 200)
			got := v.relStatus(v.agent, rel)
			var c envset.Collection
			if st := v.host(v.agent, "POST", "/v2/grants/"+got.Grant+"/collect", map[string]any{}, &c); st == 200 {
				t.Fatalf("an edited record was delivered: %+v", c.Entries)
			}
		})
	}
}

// A set holding files is not released with other sets yet: on its own only.
func TestFileSetsNotInGroups(t *testing.T) {
	v := newVault(t)
	p := v.propose(v.agent, propPath, "import", []envset.Entry{{Name: "TLS_CERT", Value: "cert-bytes", File: "cert.pem"}}, false)
	mustStatus(t, "commit", v.decideProposal(p.ID, "commit"), 200)
	why, err := v.s.deliverableAs(t.Context(), v.s.store.Q(), mustBinding(t, v, propPath), "process", false)
	if err != nil || why == nil || !strings.Contains(why.Error(), "holds files") {
		t.Fatalf("%v %v", why, err)
	}
}

func mustBinding(t *testing.T, v *vaultEnv, path string) envset.Binding {
	t.Helper()
	var b envset.Binding
	mustStatus(t, "binding", v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, &b), 200)
	return b
}

//go:build linux

package server

import (
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/plaintext"
)

// A line for an audit row keeps every character plain text may not hold, written out; a line
// for a browser notice drops it. Both use the list the input filter uses.
func TestAuditAndNoticeLines(t *testing.T) {
	const mixed = "a\u202eb\u200bc\x1bd\U000e0041e\ufe0ff\ng"
	if got := auditLine(mixed); got != "a⟨U+202E⟩b⟨U+200B⟩c⟨U+001B⟩d⟨U+E0041⟩e⟨U+FE0F⟩f⟨U+000A⟩g" {
		t.Errorf("auditLine = %q", got)
	}
	if got := auditLine("POST api.github.com/repos/{o}/{r}/issues repositories=acme/web status=201"); got != "POST api.github.com/repos/{o}/{r}/issues repositories=acme/web status=201" {
		t.Errorf("a plain line changed: %q", got)
	}
	if got := cleanLine(mixed, 100); got != "abcdefg" {
		t.Errorf("cleanLine = %q", got)
	}
}

// auditDetails are the details of the audit rows with one of the actions, oldest first.
func (v *vaultEnv) auditDetails(actions ...string) []string {
	v.t.Helper()
	var out []string
	for _, a := range actions {
		rows, err := v.s.store.DB().Query(`SELECT detail FROM audit WHERE action=? ORDER BY id`, a)
		requireNoError(v.t, err)
		for rows.Next() {
			var d string
			requireNoError(v.t, rows.Scan(&d))
			out = append(out, d)
		}
		requireNoError(v.t, rows.Close())
	}
	return out
}

// plainRows fails for an audit detail that is not one line of plain text, and reports whether
// one of the rows holds every fragment.
func plainRows(t *testing.T, rows []string, fragments ...string) bool {
	t.Helper()
	found := false
	for _, d := range rows {
		if r, at, bad := plaintext.Find(d, false); bad {
			t.Errorf("an audit row holds U+%04X at character %d: %q", r, at, d)
		}
		all := true
		for _, f := range fragments {
			all = all && strings.Contains(d, f)
		}
		found = found || all
	}
	return found
}

// What a host writes in a path reaches the audit row of the call, forwarded or refused. The row
// is one line: a line feed, a direction override or an invisible character from the path is
// written as ⟨U+XXXX⟩, so the row says what was sent and cannot read as anything else.
func TestGitHubAuditRowsArePlain(t *testing.T) {
	v := newVault(t)
	grant := ghWireGrant(t, v, &ghWire{})
	// A write on a route the catalogue does not name (forwarded or refused, it is audited).
	v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/web/x%0Aforged%20audit%20line%E2%80%AE%E2%80%8B", `{}`)
	// A write the grant does not cover: refused, and audited with its path.
	v.ghCall(v.agent, grant, "POST", "api.github.com", "/repos/acme/docs/x%0Aforged%20audit%20line%E2%80%AE%E2%80%8B", `{}`)
	rows := v.auditDetails("github_write", "github_call_refused")
	if len(rows) < 2 {
		t.Fatalf("%d audit rows", len(rows))
	}
	// Every row is plain; the path is there decoded with its characters written out, or as it
	// was escaped on the wire.
	plainRows(t, rows)
	for _, d := range rows {
		if strings.Contains(d, "forged") && !strings.Contains(d, "x⟨U+000A⟩forged audit line⟨U+202E⟩⟨U+200B⟩") && !strings.Contains(d, "x%0Aforged%20audit%20line%E2%80%AE%E2%80%8B") {
			t.Errorf("a row shows the path as neither: %q", d)
		}
	}
}

// The Forgejo proxy refuses a route it does not know and its row quotes the path as it was
// escaped on the wire: its rows are one plain line as well.
func TestForgejoAuditRowsArePlain(t *testing.T) {
	v := newVault(t)
	_, base := newForgejo(t, v)
	v.fjCreate("ffffffffffffffffffffffffffffffff", "fj", base, fjaccess.DefaultBounds())
	b := v.fjBinding(v.agent, "client-a/paas/fj")
	var req api.FJRequest
	mustStatus(t, "request", v.host(v.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: b, Reason: "test forgejo", Repositories: []string{"aquarat/web"}, Level: "write", TTLSeconds: 1800}, &req), 200)
	mustStatus(t, "approve", v.fjDecide("forgejo-approve", req.ID, map[string]any{"repositories": []string{"aquarat/web"}, "level": "write", "ttl_seconds": 900}, ""), 200)
	var got api.FJRequest
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/forgejo/requests/"+req.ID, nil, &got), 200)
	grant := got.Grant.ID
	v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/issues/1/x%E2%80%AEforged%E2%80%8B", `{}`)
	v.fjCall(v.agent, grant, "POST", "/repos/aquarat/other%E2%80%AE/issues", `{}`)
	v.fjCall(v.agent, grant, "POST", "/repos/aquarat/web/labels%E2%80%AE", `{}`)
	rows := v.auditDetails("forgejo_write", "forgejo_call_refused")
	if len(rows) < 2 || !plainRows(t, rows, "x%E2%80%AEforged%E2%80%8B") {
		t.Fatalf("audit rows: %q", rows)
	}
}

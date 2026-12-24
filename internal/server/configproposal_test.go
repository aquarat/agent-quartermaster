package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/maint"
)

const proposalFile = `public_base_url = "https://approvals.example.com"
owner_name = "alice"

[[targets]]
name = "db-1"
address = "192.0.2.61"
users = ["alice"]
`

// Configuration proposals (decision 261206-150000-01): a host reads the file, proposes a new
// one as the queued task config-apply, and the broker refuses what the runner would refuse.
func TestConfigProposals(t *testing.T) {
	b := newBastion(t, nil)
	organise(t, b.env)
	file := filepath.Join(t.TempDir(), "config.toml")
	requireNoError(t, os.WriteFile(file, []byte(proposalFile), 0o600))
	b.s.configPath = file
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	propose := func(old, text string) (int, string) {
		t.Helper()
		st, e := agentErr(t, b.host, "POST", b.agent.URL+"/v1/setup-requests", map[string]any{"task": maint.TaskConfigApply, "params": map[string]any{"old_sha256": old, "config": text},
			"reason": "add the photo frame", "requester": map[string]any{"tool": "other", "user": "agent"}})
		return st, e.Message
	}
	added := proposalFile + "\n[[targets]]\nname = \"frame-2\"\naddress = \"192.0.2.98\"\nusers = [\"root\"]\n"

	// Without the runner nobody could apply it: refused before the owner is asked.
	if st, _ := propose(sum(proposalFile), added); st != http.StatusConflict {
		t.Fatalf("without a runner: %d", st)
	}
	b.installRunner()

	// The agent reads the file and its digest.
	var f api.ConfigFile
	st, err := agentDo(t, b.host, "GET", b.agent.URL+"/v2/config", nil, &f)
	requireNoError(t, err)
	if st != 200 || f.Text != proposalFile || f.SHA256 != sum(proposalFile) || f.MaxBytes != maint.ConfigApplyMax {
		t.Fatalf("show: %d %+v", st, f)
	}
	for name, c := range map[string]struct {
		old, text string
		want      int
		says      string
	}{
		"stale":     {strings.Repeat("0", 64), added, 409, "changed since"},
		"unchanged": {sum(proposalFile), proposalFile, 400, "current file"},
		"locked":    {sum(proposalFile), strings.Replace(added, "approvals.example.com", "evil.example.com", 1), 403, "public_base_url"},
		"ntfy":      {sum(proposalFile), added + "\n[ntfy]\ntopic_url = \"https://ntfy.example.com/x\"\n", 403, "[ntfy]"},
		"invalid":   {sum(proposalFile), "public_base_url = 1", 400, ""},
		"owner":     {sum(proposalFile), strings.Replace(added, `owner_name = "alice"`, `owner_name = "mallory"`, 1), 403, "owner_name"},
		"multiline": {sum(proposalFile), added + "\n[[targets]]\nname = \"x\"\naddress = \"192.0.2.9\"\nusers = [\"a\"]\n# \"\"\"\n", 400, "multi-line"},
		"controls":  {sum(proposalFile), added + "# ‮\n", 400, ""},
	} {
		if st, msg := propose(c.old, c.text); st != c.want || !strings.Contains(msg, c.says) {
			t.Errorf("%s: %d %q", name, st, msg)
		}
	}
	if st, msg := propose(sum(proposalFile), added); st != http.StatusCreated {
		t.Fatalf("proposal: %d %s", st, msg)
	}
	// The card carries exactly the file; the owner's page reads the current one to compare.
	p := pendingSetup(t, b.env, maint.TaskConfigApply)
	if p == nil || !strings.Contains(p.Setup.Params, `"config":"public_base_url`) || !strings.Contains(p.Setup.Params, sum(proposalFile)) {
		t.Fatalf("pending %+v", p)
	}
	var owner api.ConfigFile
	mustStatus(t, "owner file", b.webDo("GET", "/api/ui/config/file", nil, &owner), 200)
	if owner.SHA256 != sum(proposalFile) {
		t.Fatalf("owner file %+v", owner)
	}
	// A file that holds the notification topic URL is never handed out.
	requireNoError(t, os.WriteFile(file, []byte(proposalFile+"\n[ntfy]\ntopic_url = \"https://ntfy.example.com/secret\"\n"), 0o600))
	if st, _ := agentDo(t, b.host, "GET", b.agent.URL+"/v2/config", nil, nil); st != http.StatusConflict {
		t.Fatalf("show with a topic URL: %d", st)
	}
}

// The owner's page reads the file with a session alone, so it is refused the file a host is
// refused: one that holds the notification topic URL (shown only after a passkey tap of its
// own). A read that is answered is audited once per session and version of the file.
func TestOwnerConfigFileWithholdsTopic(t *testing.T) {
	const topic = "https://ntfy.example.com/aqmas-sentinel-topic?auth=sentinel"
	for _, organised := range []bool{false, true} {
		b := newBastion(t, nil)
		if organised {
			organise(t, b.env)
		}
		file := filepath.Join(t.TempDir(), "config.toml")
		b.s.configPath = file
		reads := func() (n int, detail string) {
			t.Helper()
			rows, err := b.s.store.DB().Query(`SELECT detail FROM audit WHERE action='config_file_read' AND actor='owner' AND object='config' ORDER BY id`)
			requireNoError(t, err)
			defer rows.Close()
			for rows.Next() {
				requireNoError(t, rows.Scan(&detail))
				n++
			}
			requireNoError(t, rows.Err())
			return n, detail
		}
		get := func() (int, string) {
			t.Helper()
			req, err := http.NewRequest("GET", b.web.URL+"/api/ui/config/file", nil)
			requireNoError(t, err)
			req.Header.Set("Cookie", sessionCookie+"="+b.sess)
			resp, err := http.DefaultClient.Do(req)
			requireNoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			requireNoError(t, err)
			return resp.StatusCode, string(body)
		}

		// With the topic in it: refused, nothing of the file in the answer, nothing recorded
		// as read.
		requireNoError(t, os.WriteFile(file, []byte(proposalFile+"\n[ntfy]\ntopic_url = \""+topic+"\"\n"), 0o600))
		if st, body := get(); st != http.StatusConflict || strings.Contains(body, "sentinel") || strings.Contains(body, "db-1") || !strings.Contains(body, "notification topic URL") {
			t.Fatalf("organised=%t: a file with the topic URL: %d %s", organised, st, body)
		}
		// A file that does not parse cannot be checked for the topic: refused as well.
		requireNoError(t, os.WriteFile(file, []byte("[ntfy\ntopic_url = \""+topic+"\"\n"), 0o600))
		if st, body := get(); st != http.StatusConflict || strings.Contains(body, "sentinel") {
			t.Fatalf("organised=%t: a file that does not parse: %d %s", organised, st, body)
		}
		if n, _ := reads(); n != 0 {
			t.Fatalf("organised=%t: %d refused reads were recorded as reads", organised, n)
		}

		// Without it: handed out as before, and audited once however often the page asks.
		requireNoError(t, os.WriteFile(file, []byte(proposalFile), 0o600))
		var f api.ConfigFile
		for range 3 {
			mustStatus(t, "owner file", b.webDo("GET", "/api/ui/config/file", nil, &f), 200)
		}
		if f.Text != proposalFile || f.SHA256 != sha256Hex([]byte(proposalFile)) || f.MaxBytes != maint.ConfigApplyMax {
			t.Fatalf("organised=%t: owner file %+v", organised, f)
		}
		if n, d := reads(); n != 1 || !strings.HasPrefix(d, "sha256="+f.SHA256+" passkey=") {
			t.Fatalf("organised=%t: audit of the read: %d rows, last %q", organised, n, d)
		}
		// Another version of the file, or another session, is another read.
		edited := proposalFile + "# edited\n"
		requireNoError(t, os.WriteFile(file, []byte(edited), 0o600))
		mustStatus(t, "owner file, edited", b.webDo("GET", "/api/ui/config/file", nil, &f), 200)
		b.login()
		mustStatus(t, "owner file, second session", b.webDo("GET", "/api/ui/config/file", nil, &f), 200)
		if n, d := reads(); n != 3 || !strings.HasPrefix(d, "sha256="+sha256Hex([]byte(edited))+" passkey=") {
			t.Fatalf("organised=%t: audit after an edit and a second session: %d rows, last %q", organised, n, d)
		}
	}
}

func pendingSetup(t *testing.T, e *env, task string) *api.PendingItem {
	t.Helper()
	var s api.UIState
	mustStatus(t, "state", e.webDo("GET", "/api/ui/state", nil, &s), 200)
	for i := range s.Pending {
		if s.Pending[i].Setup != nil && s.Pending[i].Setup.Task == task {
			return &s.Pending[i]
		}
	}
	return nil
}

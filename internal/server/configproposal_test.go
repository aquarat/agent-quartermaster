package server

import (
	"crypto/sha256"
	"encoding/hex"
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

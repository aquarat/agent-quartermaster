package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
)

// Commands as root on the bastion itself ([bastion] exec, decision 261206-160000-01): exec
// only, high tier, aqmasd's helper, and only from hosts on root's own allowlist (at request,
// challenge and apply).
func TestBastionExec(t *testing.T) {
	x := newExecEnvWith(t, func(c *config.Config) { c.Bastion = testBastion; c.Bastion.Exec = true })
	x.s.bastionAllowFile = filepath.Join(t.TempDir(), "bastion-allow.json")
	h, err := x.s.store.Q().ActiveHostByName(t.Context(), "workload")
	requireNoError(t, err)
	allow := func(on bool) {
		hosts := []maint.AllowedHost{}
		if on {
			hosts = append(hosts, maint.AllowedHost{ID: h.EnrollmentID, Name: "workload", Address: "127.0.0.1"})
		}
		text, err := maint.Canonical(maint.TaskBastionAllow, maint.BastionAllowParams{Hosts: hosts})
		requireNoError(t, err)
		requireNoError(t, os.WriteFile(x.s.bastionAllowFile, []byte(text), 0o640))
	}
	argv := []string{"systemctl", "restart", "aqmasd.service"}

	// Not on the allowlist: refused before the owner is asked.
	allow(false)
	if _, _, st := x.ask("bastion", "root", argv, nil); st != 403 {
		t.Fatalf("not allowed: %d", st)
	}
	// Any host admitted to Personal does not extend to commands as root (one tap each): they
	// stay with an explicit list (decision 261210-190000-01).
	text, err := maint.Canonical(maint.TaskBastionAllow, maint.BastionAllowParams{Hosts: []maint.AllowedHost{}, AnyPersonal: true})
	requireNoError(t, err)
	requireNoError(t, os.WriteFile(x.s.bastionAllowFile, []byte(text), 0o640))
	if _, _, st := x.ask("bastion", "root", argv, nil); st != 403 {
		t.Fatalf("any Personal host ran a command as root: %d", st)
	}
	allow(true)
	rc, _, st := x.ask("bastion", "root", argv, nil)
	mustStatus(t, "request", st, 201)
	var item api.PendingItem
	mustStatus(t, "card", x.webDo("GET", "/api/ui/requests/"+rc.ID, nil, &item), 200)
	if item.Exec == nil || item.Exec.Helper != config.BastionExecHelper || item.Exec.Tier != "high" || item.Exec.LoginUser != "root" {
		t.Fatalf("card %+v", item.Exec)
	}
	// Taken off the list before the tap: the approval is refused.
	allow(false)
	if _, st := x.decideExec(rc.ID, api.ChallengeRequest{Action: "approve"}); st != 409 {
		t.Fatalf("approve after removal: %d", st)
	}
	allow(true)
	_, st = x.decideExec(rc.ID, api.ChallengeRequest{Action: "approve"})
	mustStatus(t, "approve", st, 200)
	rs, _ := x.status(x.agent, rc.ID, "")
	cert := x.certOf(rs)
	hp, target, tok, err := execspec.ParseForceCommand(cert.CriticalOptions["force-command"])
	requireNoError(t, err)
	tk, err := execspec.ParseTicket(tok, x.s.pki.SSHPublic)
	requireNoError(t, err)
	if hp.Path != config.BastionExecHelper || target != "bastion" || tk.User != "root" || tk.Tier != "high" || cert.ValidPrincipals[0] != "root@bastion" || len(cert.Extensions) != 0 {
		t.Fatalf("certificate %+v ticket %+v", cert.Permissions, tk)
	}
	// Never a login certificate for it.
	_, line := newSSHKey(t)
	if st, _ := agentErr(t, x.agent, "POST", x.env.agent.URL+"/v1/requests", api.AccessRequest{Kind: api.KindSSH, SSH: &api.SSHRequest{TargetHost: "bastion", LoginUser: "root", PublicKey: line}, Reason: "x", TTLSeconds: 600, Requester: api.Requester{Tool: "other"}}); st != 400 {
		t.Fatalf("login certificate for the root target: %d", st)
	}
	// A configured target may not borrow aqmasd's helper.
	c := testConfig(t.TempDir())
	c.Targets[0].ExecHelper = config.BastionExecHelper
	if c.Validate() == nil {
		t.Fatal("a configured target with aqmasd's helper")
	}
}

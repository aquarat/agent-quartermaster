package server

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/maint"
	"github.com/aquarat/agent-quartermaster/internal/server/cfproxy"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/signer"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// withheldCase is one input the feeder builds, and what each field group names in it: strings
// that are in the input as built with nothing withheld, wherever the builder puts them.
type withheldCase struct {
	kind  string
	feed  *vetFeed
	event vetEvent
	names map[string][]string
}

// built returns the whole input of c, as the vetting service would receive it, with every
// scope withholding groups.
func (c withheldCase) built(t *testing.T, groups ...string) string {
	t.Helper()
	st, _, err := c.feed.s.vetSettings(t.Context())
	requireNoError(t, err)
	for i := range st.Scopes {
		st.Scopes[i].Withheld = slices.Clone(groups)
	}
	in, _, err := c.feed.build(t.Context(), c.event, st)
	requireNoError(t, err)
	if in.Kind != c.kind || len(in.Withheld) != len(groups) || (len(groups) > 0 && !slices.Equal(in.Withheld, groups)) {
		t.Fatalf("%s: kind %s, withheld %v, want %v", c.kind, in.Kind, in.Withheld, groups)
	}
	raw, err := json.Marshal(in)
	requireNoError(t, err)
	return string(raw)
}

// The requester every request of this test names.
var withheldRequester = api.Requester{Tool: "tool-w-sentinel", SessionID: "session-w-sentinel", CWD: "/srv/cwd-w-sentinel", PID: 4242, User: "user-w-sentinel"}

// What the group "requester" names in an input made with withheldRequester.
var withheldRequesterNames = []string{"tool-w-sentinel", "session-w-sentinel", "cwd-w-sentinel", "user-w-sentinel", `"pid"`}

// withheldCases makes one request of every kind the feeder builds an input for, each with
// distinct text in every field a group covers, and has the feeder record them (so that later
// inputs carry them as history).
func withheldCases(t *testing.T) []withheldCase {
	t.Helper()
	var out []withheldCase
	vetOn := func(c *config.Config) { c.Vetting.Socket = filepath.Join(c.DataDir, "vet.sock") }
	created := func(feed *vetFeed, kind, id string, names map[string][]string) {
		out = append(out, withheldCase{kind: kind, feed: feed, event: vetEvent{kind: kind, id: id, event: vetapi.EventCreated, at: feed.s.now()}, names: names})
	}
	asked := func(why string) map[string][]string {
		return map[string][]string{vetapi.GroupReason: {why}, vetapi.GroupRequester: withheldRequesterNames}
	}

	// Enrollment, SSH, the bastion, a Setup task and a Cloudflare write.
	b := newBastion(t, vetOn)
	b.s.vet.client, b.s.vet.api = &fakeVet{}, nil
	b.installRunner()
	_, csr := newCSR(t, "host-w")
	var er api.EnrollResponse
	st, err := agentDo(t, b.agentClient(nil), "POST", b.agent.URL+"/v1/enroll", api.EnrollRequest{Class: api.ClassAgent, Hostname: "host-w", CSRPEM: csr, Note: "enrol-why-sentinel"}, &er)
	requireNoError(t, err)
	mustStatus(t, "enroll", st, 201)
	created(b.s.vet, vetapi.KindEnrollment, er.ID, map[string][]string{vetapi.GroupReason: {"enrol-why-sentinel"}})
	var rc api.RequestCreated
	_, line := newSSHKey(t)
	st, err = agentDo(t, b.host, "POST", b.agent.URL+"/v1/requests", api.AccessRequest{Kind: api.KindSSH, SSH: &api.SSHRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line},
		Reason: "ssh-why-sentinel", TTLSeconds: 600, Requester: withheldRequester}, &rc)
	requireNoError(t, err)
	mustStatus(t, "ssh", st, 201)
	created(b.s.vet, vetapi.KindSSH, rc.ID, asked("ssh-why-sentinel"))
	_, line = newSSHKey(t)
	st, err = agentDo(t, b.host, "POST", b.agent.URL+"/v1/bastion/requests", api.BastionRequest{Level: "inspect", PublicKey: line, Reason: "bastion-why-sentinel", Requester: withheldRequester}, &rc)
	requireNoError(t, err)
	mustStatus(t, "bastion", st, 201)
	created(b.s.vet, vetapi.KindBastion, rc.ID, asked("bastion-why-sentinel"))
	st, err = agentDo(t, b.host, "POST", b.agent.URL+"/v1/setup-requests", map[string]any{"task": maint.TaskDiskUsage, "reason": "setup-why-sentinel", "requester": withheldRequester}, &rc)
	requireNoError(t, err)
	mustStatus(t, "setup", st, 201)
	created(b.s.vet, vetapi.KindSetup, rc.ID, asked("setup-why-sentinel"))
	drain(b.env)
	// The write as the proxy's hook hands it over: the allow-listed fields of a DNS record and
	// the body's digest.
	h, err := b.s.store.Q().ActiveHostByName(t.Context(), "dev-1")
	requireNoError(t, err)
	digest := strings.Repeat("5e", 32)
	b.s.vetCFWrite(cfproxy.WriteEvent{HostID: h.ID, PeerAddress: "192.0.2.10", Scope: "cf.dns.edit", Route: "POST /zones/{zone}/dns_records",
		Method: "POST", Path: "/zones/0123456789abcdef0123456789abcdef/dns_records",
		Fields: []byte(`{"content":"198.51.100.7","name":"record-w-sentinel.example.com","type":"A"}`), BodySHA256: digest, BodySize: 80, Status: 200})
	out = append(out, withheldCase{kind: vetapi.KindCFWrite, feed: b.s.vet, event: <-b.s.vet.ch,
		names: map[string][]string{vetapi.GroupCFBodies: {"record-w-sentinel.example.com", "198.51.100.7", digest}}})

	// A command-bound exec request.
	x := newExecEnvWith(t, vetOn)
	x.s.vet.client, x.s.vet.api = &fakeVet{}, nil
	_, line = newSSHKey(t)
	st, err = agentDo(t, x.agent, "POST", x.env.agent.URL+"/v1/requests", api.AccessRequest{Kind: api.KindExec,
		Exec:   &api.ExecRequest{TargetHost: "db-1", LoginUser: "alice", PublicKey: line, Argv: []string{"echo", "argv-w-sentinel"}, Env: []string{"COLUMNS=env-w-sentinel"}},
		Reason: "exec-why-sentinel", Requester: withheldRequester}, &rc)
	requireNoError(t, err)
	mustStatus(t, "exec", st, 201)
	names := asked("exec-why-sentinel")
	names[vetapi.GroupCommands] = []string{"argv-w-sentinel", "env-w-sentinel"}
	created(x.s.vet, vetapi.KindExec, rc.ID, names)
	drain(x.env)

	// A Cloudflare request.
	cfg := cfConfig(t, false)
	vetOn(cfg)
	ce := newCFEnv(t, cfg)
	ce.s.vet.client, ce.s.vet.api = &fakeVet{}, nil
	ce.setupOwner()
	cc := ce.agentClient(ptr(ce.enrollHost("hosta")))
	st, err = agentDo(t, cc, "POST", ce.agent.URL+"/v1/requests", api.AccessRequest{Kind: api.KindCloudflare, Cloudflare: &api.CloudflareRequest{Scope: "cf.read"},
		Reason: "cloudflare-why-sentinel", Requester: withheldRequester}, &rc)
	requireNoError(t, err)
	mustStatus(t, "cloudflare", st, 201)
	created(ce.s.vet, vetapi.KindCloudflare, rc.ID, asked("cloudflare-why-sentinel"))
	drain(ce.env)

	// An organisation's env release, env proposal, signing request and SSH key request. Their
	// reasons are the request helpers' own.
	v := newVault(t)
	requireNoError(t, v.s.store.InitVetting(t.Context()))
	v.s.vet = newVetFeed(v.s, filepath.Join(v.cfg.DataDir, "vet.sock"))
	v.s.vet.client, v.s.vet.api = &fakeVet{}, nil
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "KEY_W_SENTINEL", Value: "value"}}}, nil)
	rel, st := v.ask(v.agent, "client-a/paas/staging", "process")
	mustStatus(t, "env request", st, 200)
	created(v.s.vet, vetapi.KindEnvRelease, rel.ID, map[string][]string{vetapi.GroupPaths: {"client-a", "paas/staging"}, vetapi.GroupKeyNames: {"KEY_W_SENTINEL"}, vetapi.GroupReason: {"use the API key"}})
	prop := v.propose(v.agent, "client-a/paas/staging", "put", []envset.Entry{{Name: "NEW_W_SENTINEL", Value: "value"}}, false)
	created(v.s.vet, vetapi.KindEnvProposal, prop.ID, map[string][]string{vetapi.GroupPaths: {"client-a", "paas/staging"}, vetapi.GroupKeyNames: {"NEW_W_SENTINEL"}, vetapi.GroupReason: {"rotate the staging values"}})
	sig := v.createSigner("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "release-key", "ed25519", "")
	sreq, st := v.askSign(v.agent, sig, 0, 0, signItemFor(sig.scheme, "artifact-w-sentinel.bin", []byte("message")))
	mustStatus(t, "sign request", st, 200)
	created(v.s.vet, vetapi.KindSign, sreq.ID, map[string][]string{vetapi.GroupPaths: {"client-a", "paas/release-key"}, vetapi.GroupArtifactNames: {"artifact-w-sentinel.bin"}, vetapi.GroupReason: {"release build"}})
	key := v.createSSHKey("dddddddddddddddddddddddddddddd02", "deploy-key", signer.SSHEd25519, false, "")
	kreq, st := v.askSSH(v.agent, key, signer.UseSSHAgent, 600, 5)
	mustStatus(t, "ssh key request", st, 200)
	created(v.s.vet, vetapi.KindSSHKey, kreq.ID, map[string][]string{vetapi.GroupPaths: {"client-a", "paas/deploy-key"}, vetapi.GroupReason: {"clone the deploy repository"}})
	drain(v.env)
	return out
}

// Withholding a field group takes what the group names out of every kind of input: built with
// the group withheld, an input holds none of it, in any section. Every kind the feeder builds
// and every group there is must be covered, so a new kind, a new group, or a field that moves
// to another key has to be accounted for here.
func TestVettingWithheldGroupsEveryKind(t *testing.T) {
	cases := withheldCases(t)
	for _, k := range vetapi.Kinds {
		if k != vetapi.KindGitHub && !slices.ContainsFunc(cases, func(c withheldCase) bool { return c.kind == k }) { // nothing builds github inputs yet
			t.Errorf("no input of kind %s is checked", k)
		}
	}
	for _, g := range vetapi.Groups {
		covered := 0
		for _, c := range cases {
			plain, withheld := c.built(t), c.built(t, g)
			for _, name := range c.names[g] {
				covered++
				if !strings.Contains(plain, name) {
					t.Errorf("%s: %q is not in the input with nothing withheld, so this test checks nothing for group %s: %s", c.kind, name, g, plain)
				}
				if strings.Contains(withheld, name) {
					t.Errorf("%s: group %s is withheld and the input still carries %q: %s", c.kind, g, name, withheld)
				}
			}
			for other, names := range c.names {
				// The rest of the input is as it was: withholding one group is not withholding all.
				for _, name := range names {
					if other != g && !strings.Contains(withheld, name) && !slices.Contains(c.names[g], name) {
						t.Errorf("%s: withholding %s also removed %q (group %s)", c.kind, g, name, other)
					}
				}
			}
		}
		if covered == 0 {
			t.Errorf("no input carries anything group %s names: the group withholds nothing", g)
		}
	}
	// All groups at once.
	for _, c := range cases {
		all := slices.Clone(vetapi.Groups)
		slices.Sort(all)
		withheld := c.built(t, all...)
		for g, names := range c.names {
			for _, name := range names {
				if strings.Contains(withheld, name) {
					t.Errorf("%s: every group is withheld and the input still carries %q (group %s)", c.kind, name, g)
				}
			}
		}
	}
}

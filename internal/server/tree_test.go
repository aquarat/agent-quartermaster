//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/server/vauth"
	"github.com/aquarat/agent-quartermaster/internal/treepath"
)

// aqmas's own data tree (docs/TREE.md, Forgejo issue #22): reads within the organisation
// boundary and without secrets, read grants and "don't ask again" for reads, and batches of
// narrowing writes applied through the canonical actions, all or none.

const treeOrgB = "abababababababababababababababab"

// treeVault is newVault plus a second organisation, client-b, that admits only the "other"
// host, with an item and a rule of its own.
func treeVault(t *testing.T) *vaultEnv {
	v := newVault(t)
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + treeOrgB + `','client-b','Client B',1)`,
		`INSERT INTO org_policies VALUES('` + treeOrgB + `',1,3600,86400,1,3600,86400,1)`,
		`INSERT INTO org_approvers SELECT '` + treeOrgB + `',id,'approver',1 FROM people WHERE owner=1`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee','` + treeOrgB + `','billing','Billing','application',1)`,
		`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('ffffffffffffffffffffffffffffffff','eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee','application','prod-secret-holder','B prod','env-set',0)`,
		`INSERT INTO org_hosts SELECT '` + treeOrgB + `',id,1,1 FROM hosts WHERE name='other'`,
	} {
		_, err := v.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	return v
}

// treeCall is one agent call: status, body.
func (v *vaultEnv) treeCall(c *http.Client, method, path string, body, out any) (int, string) {
	v.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, v.env.agent.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	requireNoError(v.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	v.seen.Write(b)
	if out != nil && resp.StatusCode < 300 {
		requireNoError(v.t, json.Unmarshal(b, out))
	}
	return resp.StatusCode, string(b)
}

func (v *vaultEnv) treeAsk(c *http.Client, path string, ttl int) (api.TreeRequest, int, string) {
	v.t.Helper()
	var out api.TreeRequest
	st, body := v.treeCall(c, "POST", "/v2/tree/requests", api.TreeReadIn{Path: path, TTLSeconds: ttl, Reason: "find out why the macOS hosts do not upgrade"}, &out)
	return out, st, body
}

func (v *vaultEnv) treeGet(c *http.Client, path string) (api.TreeGet, int, string) {
	v.t.Helper()
	var out api.TreeGet
	st, body := v.treeCall(c, "GET", "/v2/tree?path="+path, nil, &out)
	return out, st, body
}

func (v *vaultEnv) treePropose(c *http.Client, writes ...api.TreeWriteItem) (api.TreeRequest, int, string) {
	v.t.Helper()
	var out api.TreeRequest
	st, body := v.treeCall(c, "POST", "/v2/tree/writes", api.TreeWriteIn{Writes: writes, Reason: "turn auto-upgrade off while the fleet is investigated"}, &out)
	return out, st, body
}

// treeAudited returns the detail of the newest audit entry with this action and object.
func (v *vaultEnv) treeAudited(action, object string) (string, bool) {
	v.t.Helper()
	var d string
	err := v.s.store.DB().QueryRow(`SELECT detail FROM audit WHERE action=? AND object=? ORDER BY id DESC LIMIT 1`, action, object).Scan(&d)
	return d, err == nil
}

func treeW(path, value string) api.TreeWriteItem {
	return api.TreeWriteItem{Path: path, Value: json.RawMessage(value)}
}

// treeCard is the record the owner's card signs, rebuilt from what the card shows.
func treeCard(t api.TreeRequest, ttl, standing int) any {
	if t.Kind == api.TreeRead {
		return api.TreeReadRecord{Address: t.Address, Enrollment: t.Enrollment, Host: t.Host, Path: t.Path, Request: t.ID, StandingSeconds: standing, TTLSeconds: ttl}
	}
	return api.TreeWriteRecord{Address: t.Address, Enrollment: t.Enrollment, Host: t.Host, Request: t.ID, Writes: t.Writes}
}

func (v *vaultEnv) treePending(id string) api.TreeRequest {
	v.t.Helper()
	var view api.TreeView
	mustStatus(v.t, "tree view", v.web("GET", "/api/ui/tree", nil, &view), 200)
	for _, t := range view.Pending {
		if t.ID == id {
			return t
		}
	}
	v.t.Fatalf("%s is not waiting on the tree panel", id)
	return api.TreeRequest{}
}

// treeTap plays the page: challenge, the UI's checks, the signed record rebuilt from the card
// and required byte for byte, then the tap.
func (v *vaultEnv) treeTap(action, id string, ttl, standing int, note string) (api.TreeRequest, int, string) {
	v.t.Helper()
	card := v.treePending(id)
	var cr challengeResp
	if st := v.web("POST", "/api/ui/tree/challenge", api.TreeChallengeIn{Action: action, ID: id, TTLSeconds: ttl, StandingSeconds: standing}, &cr); st != 200 {
		return api.TreeRequest{}, st, ""
	}
	c := uiCheck(v.t, cr)
	if !strings.HasSuffix(action, "-approve") {
		ttl, standing = card.TTLSeconds, 0
	}
	want, err := canon.TreeParams(treeCard(card, ttl, standing))
	requireNoError(v.t, err)
	if c["params"] != want || c["action"] != action || c["id"] != id || c["object"] != "tree" {
		v.t.Fatalf("signed text is not what the card shows:\n got %s\nwant params %s", cr.Canonical, want)
	}
	as, err := v.auth.AssertOptions(cr.PublicKey)
	requireNoError(v.t, err)
	var out api.TreeRequest
	var raw json.RawMessage
	st := v.web("POST", "/api/ui/tree/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as, Note: note}, &raw)
	if st == 200 {
		requireNoError(v.t, json.Unmarshal(raw, &out))
	}
	return out, st, string(raw)
}

func (v *vaultEnv) treeStatus(c *http.Client, id string) api.TreeRequest {
	v.t.Helper()
	var out api.TreeRequest
	st, body := v.treeCall(c, "GET", "/v2/tree/requests/"+id, nil, &out)
	mustStatus(v.t, "tree status "+body, st, 200)
	return out
}

func TestTreeReads(t *testing.T) {
	v := treeVault(t)

	// Without a grant nothing is read, and the answer does not depend on whether the path
	// exists.
	for _, p := range []string{"fleet", "catalogue/client-a", "catalogue/client-b", "catalogue/nope"} {
		if _, st, body := v.treeGet(v.agent, p); st != 403 || !strings.Contains(body, "no_grant") {
			t.Fatalf("read %s without a grant: %d %s", p, st, body)
		}
	}
	// Paths are canonical; tricks are refused before anything is looked up.
	for _, p := range []string{"fleet/../audit", "catalogue/client-a/", "catalogue//client-a", "catalogue/client-a%2fpolicy", "Fleet", "secrets"} {
		if _, st, _ := v.treeAsk(v.agent, p, 0); st != 400 {
			t.Fatalf("request %q: %d, want 400", p, st)
		}
	}
	// Another client's organisation reads exactly like one that does not exist.
	_, stB, bodyB := v.treeAsk(v.agent, "catalogue/client-b", 0)
	_, stN, bodyN := v.treeAsk(v.agent, "catalogue/nope", 0)
	if stB != 404 || stN != 404 || bodyB != bodyN {
		t.Fatalf("other organisation: %d %s / missing: %d %s", stB, bodyB, stN, bodyN)
	}

	// Ask for client-a; the owner shortens the grant and adds "don't ask again" for two hours.
	r, st, body := v.treeAsk(v.agent, "catalogue/client-a", 1800)
	if st != 201 || r.Status != api.StatusPending || r.Path != "catalogue/client-a" || r.TTLSeconds != 1800 || r.Host != "workload" || r.Ref == "" {
		t.Fatalf("request: %d %s", st, body)
	}
	card := v.treePending(r.ID)
	if card.Reason != "find out why the macOS hosts do not upgrade" || card.Address == "" {
		t.Fatalf("card: %+v", card)
	}
	// The owner cannot grant longer than asked, nor "don't ask again" beyond the ceiling (a day
	// by default, TestTreeRuleAboveDay) or what any ceiling allows.
	if _, st, _ := v.treeTap(canon.TreeReadApprove, r.ID, 3600, 0, ""); st != 400 {
		t.Fatalf("longer than asked: %d", st)
	}
	if _, st, _ := v.treeTap(canon.TreeReadApprove, r.ID, 900, api.TreeMaxRuleSeconds+1, ""); st != 400 {
		t.Fatalf("rule beyond what any ceiling allows: %d", st)
	}
	// A passkey that is not the owner's decides nothing.
	var cr challengeResp
	mustStatus(t, "challenge", v.web("POST", "/api/ui/tree/challenge", api.TreeChallengeIn{Action: canon.TreeReadApprove, ID: r.ID, TTLSeconds: 900}, &cr), 200)
	as, err := vauth.New(testBase).AssertOptions(cr.PublicKey)
	requireNoError(t, err)
	if st := v.web("POST", "/api/ui/tree/decide", api.DecideRequest{ChallengeID: cr.ChallengeID, Assertion: as}, nil); st == 200 {
		t.Fatal("a stranger's passkey approved a read")
	}
	got, st, body := v.treeTap(canon.TreeReadApprove, r.ID, 900, 7200, "")
	mustStatus(t, "approve "+body, st, 200)
	if got.Status != api.StatusApproved || got.GrantSeconds != 900 || got.Until != v.clock.Now().Add(900*time.Second).UnixMilli() || got.StandingUntil != v.clock.Now().Add(2*time.Hour).UnixMilli() {
		t.Fatalf("approved: %+v", got)
	}

	// The grant covers the branch and nothing beside it.
	g, st, body := v.treeGet(v.agent, "catalogue/client-a/policy/default_seconds")
	if st != 200 || g.Grant != r.ID || g.Node.Value != float64(3600) || !g.Node.Writable {
		t.Fatalf("read leaf: %d %s", st, body)
	}
	g, st, _ = v.treeGet(v.agent, "catalogue/client-a")
	if st != 200 || g.Node.Children["policy"] == nil || g.Node.Children["title"].Value != "Client A" {
		t.Fatalf("read branch: %+v", g.Node)
	}
	for _, p := range []string{"catalogue", "catalogue/client-b", "fleet", "audit"} {
		if _, st, _ := v.treeGet(v.agent, p); st != 403 {
			t.Fatalf("%s outside the grant: %d", p, st)
		}
	}
	if _, st, _ := v.treeGet(v.agent, "catalogue/client-a/nope"); st != 404 {
		t.Fatalf("missing node under the grant: %d", st)
	}
	// Grants are per host: the other host has none.
	if _, st, _ := v.treeGet(v.other, "catalogue/client-a"); st != 403 {
		t.Fatalf("other host: %d", st)
	}
	// Another host's request is not found.
	if st, _ := v.treeCall(v.other, "GET", "/v2/tree/requests/"+r.ID, nil, nil); st != 404 {
		t.Fatalf("other host's view of the request: %d", st)
	}
	if d, ok := v.treeAudited("tree_read", "tree:"+r.ID); !ok || !strings.Contains(d, "path=catalogue/client-a") {
		t.Fatalf("read not audited: %q", d)
	}

	// "Don't ask again": a read below the branch, no longer than the grant, needs no card.
	auto, st, body := v.treeAsk(v.agent, "catalogue/client-a/policy", 600)
	if st != 201 || auto.Status != api.StatusApproved || auto.Rule != r.ID || auto.GrantSeconds != 600 {
		t.Fatalf("rule: %d %s", st, body)
	}
	// Longer than the rule's grant, or beside the branch: a card again.
	longer, st, _ := v.treeAsk(v.agent, "catalogue/client-a/policy", 1200)
	if st != 201 || longer.Status != api.StatusPending {
		t.Fatalf("longer than the rule: %+v", longer)
	}
	mustStatus(t, "cancel", func() int {
		st, _ := v.treeCall(v.agent, "POST", "/v2/tree/requests/"+longer.ID+"/cancel", struct{}{}, nil)
		return st
	}(), 200)
	if st, _ := v.treeCall(v.agent, "POST", "/v2/tree/requests/"+longer.ID+"/cancel", struct{}{}, nil); st != 409 {
		t.Fatalf("cancel twice: %d", st)
	}
	// The other host gets no benefit of this host's rule.
	if o, st, _ := v.treeAsk(v.other, "catalogue/client-a/policy", 600); st != 201 || o.Status != api.StatusPending {
		t.Fatalf("other host and this host's rule: %+v", o)
	} else {
		_, st, _ := v.treeTap(canon.TreeReadDeny, o.ID, 0, 0, "not for this task")
		mustStatus(t, "deny", st, 200)
		if s := v.treeStatus(v.other, o.ID); s.Status != api.StatusDenied || s.OwnerNote != "not for this task" {
			t.Fatalf("denied: %+v", s)
		}
	}

	// Ending the grant ends its rule too, and the grant the rule approved with it.
	mustStatus(t, "end", func() int {
		st, _ := v.treeCall(v.agent, "POST", "/v2/tree/requests/"+r.ID+"/end", struct{}{}, nil)
		return st
	}(), 200)
	if _, st, _ := v.treeGet(v.agent, "catalogue/client-a/policy/indefinite"); st != 403 {
		t.Fatalf("a grant outlived the rule that approved it: %d", st)
	}
	if s := v.treeStatus(v.agent, auto.ID); s.Status != api.StatusRevoked {
		t.Fatalf("the grant the rule approved: %+v", s)
	}
	again, st, _ := v.treeAsk(v.agent, "catalogue/client-a/policy", 60)
	if st != 201 || again.Status != api.StatusPending {
		t.Fatalf("after the rule ended: %+v", again)
	}
	// The owner approves that one, reads work again, and the owner revokes it; then nothing
	// is readable.
	_, st, _ = v.treeTap(canon.TreeReadApprove, again.ID, 60, 0, "")
	mustStatus(t, "approve again", st, 200)
	if _, st, _ := v.treeGet(v.agent, "catalogue/client-a/policy/indefinite"); st != 200 {
		t.Fatalf("under the new grant: %d", st)
	}
	var view api.TreeView
	mustStatus(t, "revoke", v.web("POST", "/api/ui/tree/revoke", api.TreeRevokeIn{ID: again.ID}, &view), 200)
	if _, st, _ := v.treeGet(v.agent, "catalogue/client-a/policy/indefinite"); st != 403 {
		t.Fatalf("after revoke: %d", st)
	}
	// Grants lapse.
	r2, _, _ := v.treeAsk(v.agent, "fleet", 120)
	_, st, _ = v.treeTap(canon.TreeReadApprove, r2.ID, 120, 0, "")
	mustStatus(t, "approve fleet", st, 200)
	if g, st, _ := v.treeGet(v.agent, "fleet/hosts/workload/version"); st != 200 || g.Node == nil {
		t.Fatalf("own fleet entry: %d", st)
	}
	v.clock.Advance(121 * time.Second)
	if _, st, _ := v.treeGet(v.agent, "fleet"); st != 403 {
		t.Fatalf("lapsed grant: %d", st)
	}
}

// treeWalk lists every node path with a value.
func treeWalk(prefix string, n *api.TreeNode, out map[string]any) {
	if n == nil {
		return
	}
	if n.Value != nil {
		out[prefix] = n.Value
	}
	for k, c := range n.Children {
		treeWalk(prefix+"/"+k, c, out)
	}
}

// TestTreeNoSecretsAndBoundary walks every path of the whole tree, as each host sees it, and
// checks: every value is at a path on the allowlist (treeFields), no secret is reachable
// (planted values, token-like fields), and nothing of an organisation that does not admit the
// host appears.
func TestTreeNoSecretsAndBoundary(t *testing.T) {
	v := treeVault(t)
	const sentinel = "tree-secret-sentinel-5c1e"
	v.createSecret("99999999999999999999999999999999", "db-password", "DB password", "DB_PASSWORD", sentinel, "note "+sentinel, "")
	ctx := t.Context()
	// Live grants and rules of the host, so approvals/* has content.
	r, _, _ := v.treeAsk(v.agent, "audit", 0)
	_, st, _ := v.treeTap(canon.TreeReadApprove, r.ID, 3600, 3600, "")
	mustStatus(t, "approve audit", st, 200)
	// Discovery on for client-a so its items and rules are in the tree.
	mustStatus(t, "discovery", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	mustStatus(t, "discovery b", v.setPolicy("client-b", func(p *api.DurationPolicy) { p.Discovery = true }), 200)

	for _, host := range []string{"workload", "other"} {
		var id int64
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT id FROM hosts WHERE name=? AND revoked_at IS NULL`, host).Scan(&id))
		h, err := v.s.store.Q().GetHost(ctx, id)
		requireNoError(t, err)
		sc, err := v.s.treeScopeOf(ctx, v.s.store.Q(), h)
		requireNoError(t, err)
		all := map[string]any{}
		var whole bytes.Buffer
		for _, root := range treepath.Roots {
			n, err := v.s.treeRoot(ctx, v.s.store.Q(), sc, root, treeAuditOpts{limit: api.TreeAuditMax})
			requireNoError(t, err)
			treeWalk(root, n, all)
			b, _ := json.Marshal(n)
			whole.Write(b)
		}
		for p := range all {
			pp, err := treepath.Parse(p)
			if err != nil {
				t.Fatalf("%s: tree path %q is not canonical", host, p)
			}
			if !slices.ContainsFunc(treeFields, func(f string) bool { return pp.Match(f) }) {
				t.Errorf("%s: %s carries a value but is not on the allowlist", host, p)
			}
			// Writable nodes are exactly the writable allowlist (less the paths that only
			// create what is not there yet: an existing title is never rewritten).
			w, werr := treeWritableFor(pp)
			n, _ := v.s.treeNodeAt(ctx, v.s.store.Q(), sc, pp, treeAuditOpts{})
			if want := werr == nil && w.dir != treeCreate; n != nil && n.Writable != want {
				t.Errorf("%s: %s writable=%v but the write allowlist says %v", host, p, n.Writable, want)
			}
		}
		text := whole.String()
		for _, bad := range []string{sentinel, "BEGIN", "PRIVATE", "token", "topic_url", "\"value\":\"" + sentinel} {
			if strings.Contains(text, bad) {
				t.Errorf("%s: the tree contains %q", host, bad)
			}
		}
		seesB := strings.Contains(text, "client-b") || strings.Contains(text, "prod-secret-holder") || strings.Contains(text, treeOrgB)
		if host == "workload" && seesB {
			t.Errorf("workload sees client-b, which does not admit it")
		}
		if host == "other" && !seesB {
			t.Errorf("other does not see client-b, which admits it")
		}
		if all["catalogue/client-a/services/paas/staging/kind"] != "env-set" {
			t.Errorf("%s: items missing: %v", host, all["catalogue/client-a/services/paas/staging/kind"])
		}
		// Another host's admissions elsewhere stay hidden.
		if host == "workload" {
			if _, ok := all["hosts/other/orgs/client-b"]; ok {
				t.Error("workload learns where other is admitted beyond its own organisations")
			}
			if _, ok := all["hosts/other/orgs/client-a"]; !ok {
				t.Error("hosts/other/orgs/client-a missing for a host in the same organisation")
			}
		}
	}
	// No path in the write allowlist is under a never-writable branch.
	for _, w := range treeWritables {
		p, err := treepath.Parse(strings.ReplaceAll(w.pattern, "*", "x"))
		requireNoError(t, err)
		for _, n := range treeNever {
			np := strings.Split(n.prefix, "/")
			if len(np) <= len(p) && p[:len(np)].Match(n.prefix) {
				t.Errorf("writable %s is under never-writable %s", w.pattern, n.prefix)
			}
		}
	}
}

func TestTreeWrites(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	// The owner ordered fleet upgrades earlier.
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error { return q.SetFleetOrder(ctx, api.FleetFollow, "1.2.3", 0, 0, v.clock.Now()) }))

	// Refused before a card: not on the allowlist, never writable, widening, unknown, hidden.
	for _, c := range []struct {
		w    api.TreeWriteItem
		want int
		says string
	}{
		{treeW("fleet/autoupgrade", `"follow"`), 403, "only"},
		{treeW("approvals/tree/X/until", `"2026-01-01"`), 403, "decisions"},
		{treeW("approvals/standing/01JAAAAAAAAAAAAAAAAAAAAAAA/expires", `0`), 403, "don't ask again"},
		{treeW("hosts/workload/class", `"agent"`), 403, "identity"},
		{treeW("fleet/hosts/workload/autoupgrade", `"off"`), 403, "reports"},
		{treeW("catalogue/client-a/policy/default_seconds", `99999`), 403, "lower"},
		{treeW("catalogue/client-a/policy/indefinite", `true`), 403, "off"},
		{treeW("catalogue/client-a/policy/deny_get", `false`), 403, "on"},
		{treeW("catalogue/client-a/policy/discovery", `true`), 403, "not writable"},
		{treeW("catalogue/client-b/policy/default_seconds", `60`), 404, ""},
		{treeW("catalogue/client-a/policy/default_seconds", `"short"`), 400, "whole number"},
		{treeW("catalogue/client-a/policy/default_seconds", `6e2`), 400, ""},
		{treeW("audit", `1`), 403, "history"},
	} {
		if _, st, body := v.treePropose(v.agent, c.w); st != c.want || !strings.Contains(body, c.says) {
			t.Errorf("%s=%s: %d %s, want %d %q", c.w.Path, c.w.Value, st, body, c.want, c.says)
		}
	}
	// A stale "old" is refused at once.
	stale := treeW("catalogue/client-a/policy/default_seconds", `600`)
	stale.Old = json.RawMessage(`1800`)
	if _, st, _ := v.treePropose(v.agent, stale); st != 409 {
		t.Fatalf("stale old: %d", st)
	}
	// A default above the new soft cap is refused before a card.
	if _, st, _ := v.treePropose(v.agent, treeW("catalogue/client-a/policy/soft_cap_seconds", `600`)); st != 400 {
		t.Fatalf("soft cap below the default: %d", st)
	}

	// The motivating case plus a narrowing of client-a's policy, in one batch and one tap.
	b, st, body := v.treePropose(v.agent, treeW("fleet/autoupgrade", `"off"`), treeW("catalogue/client-a/policy/default_seconds", `600`),
		treeW("catalogue/client-a/policy/soft_cap_seconds", `7200`), treeW("catalogue/client-a/policy/indefinite", `false`), treeW("catalogue/client-a/policy/deny_get", `true`))
	if st != 201 || b.Status != api.StatusPending || len(b.Writes) != 5 {
		t.Fatalf("propose: %d %s", st, body)
	}
	card := v.treePending(b.ID)
	byPath := map[string]api.TreeChange{}
	for _, c := range card.Writes {
		byPath[c.Path] = c
	}
	if c := byPath["fleet/autoupgrade"]; string(c.Old) != `"follow"` || string(c.New) != `"off"` || c.Action != canon.TreeActionFleetOff || c.Revision != 1 {
		t.Fatalf("fleet change: %+v", c)
	}
	if c := byPath["catalogue/client-a/policy/default_seconds"]; string(c.Old) != `3600` || string(c.New) != `600` || c.Action != canon.TreeActionOrgPolicy || c.Revision != 1 {
		t.Fatalf("policy change: %+v", c)
	}
	// A batch has no duration and no "don't ask again".
	if st := v.web("POST", "/api/ui/tree/challenge", api.TreeChallengeIn{Action: canon.TreeWriteApprove, ID: b.ID, StandingSeconds: 3600}, nil); st != 400 {
		t.Fatalf("write with a rule: %d", st)
	}
	got, st, body := v.treeTap(canon.TreeWriteApprove, b.ID, 0, 0, "")
	if st != 200 || got.Status != api.StatusApplied {
		t.Fatalf("apply: %d %s", st, body)
	}
	o, err := v.s.store.Q().GetFleetOrder(ctx)
	requireNoError(t, err)
	if o.Mode != api.FleetOff {
		t.Fatalf("fleet order: %+v", o)
	}
	pol, err := v.s.store.Q().OrgPolicy(ctx, vOrg, 2)
	requireNoError(t, err)
	if pol.Default != 600 || pol.Soft != 7200 || pol.Indefinite || !pol.DenyGet || !pol.StandingIndefinite || pol.StandingSoft != 86400 {
		t.Fatalf("policy after: %+v", pol)
	}
	// Through the action's own apply path, audited as such and as the batch.
	if d, ok := v.treeAudited("org_policy_replace", "org_policy:"+vOrg); !ok || !strings.Contains(d, "via=tree:"+b.ID) {
		t.Fatalf("org_policy audit: %q", d)
	}
	if _, ok := v.treeAudited("tree_write_approve", "tree:"+b.ID); !ok {
		t.Fatal("batch not audited")
	}
	if s := v.treeStatus(v.agent, b.ID); s.Status != api.StatusApplied {
		t.Fatalf("agent's view: %+v", s)
	}

	// Compare and swap: the policy moved after the proposal, so nothing applies.
	c2, st, _ := v.treePropose(v.agent, treeW("catalogue/client-a/policy/default_seconds", `300`), treeW("catalogue/client-a/policy/standing_indefinite", `false`))
	mustStatus(t, "propose 2", st, 201)
	mustStatus(t, "owner changes the policy", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.StandingSoft = 43200 }), 200)
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, c2.ID, 0, 0, ""); st != 409 && st != 0 {
		t.Fatalf("stale batch: %d", st)
	}
	if s := v.treeStatus(v.agent, c2.ID); s.Status != api.StatusStale || !strings.Contains(s.Note, "changed since it was proposed") {
		t.Fatalf("stale status: %+v", s)
	}
	pol, err = v.s.store.Q().OrgPolicy(ctx, vOrg, 3)
	requireNoError(t, err)
	if pol.Default != 600 || !pol.StandingIndefinite {
		t.Fatalf("a stale batch changed something: %+v", pol)
	}

	// All or none: a batch whose second write fails at apply time changes nothing. The
	// fleet order is turned on again between the proposal and the tap... and the policy
	// moves, so the whole batch is stale and the fleet order stays as it is.
	requireNoError(t, v.s.store.Tx(ctx, func(q *store.Q) error { return q.SetFleetOrder(ctx, api.FleetFollow, "1.2.3", 0, 2, v.clock.Now()) }))
	c3, st, body := v.treePropose(v.agent, treeW("fleet/autoupgrade", `"off"`), treeW("catalogue/client-a/policy/default_seconds", `300`))
	mustStatus(t, "propose 3 "+body, st, 201)
	_, err = v.s.store.DB().Exec(`UPDATE organisations SET revision=revision WHERE id=?`, vOrg) // no-op
	requireNoError(t, err)
	mustStatus(t, "policy moves", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.StandingDefault = 1800 }), 200)
	if _, st, _ := v.treeTap(canon.TreeWriteApprove, c3.ID, 0, 0, ""); st == 200 {
		t.Fatal("a batch with a stale part applied")
	}
	if o, _ := v.s.store.Q().GetFleetOrder(ctx); o.Mode != api.FleetFollow {
		t.Fatalf("part of a stale batch applied: %+v", o)
	}

	// Refusal with a reason.
	d, st, _ := v.treePropose(v.agent, treeW("fleet/autoupgrade", `"off"`))
	mustStatus(t, "propose 4", st, 201)
	_, st, _ = v.treeTap(canon.TreeWriteDeny, d.ID, 0, 0, "leave it on")
	mustStatus(t, "deny", st, 200)
	if s := v.treeStatus(v.agent, d.ID); s.Status != api.StatusDenied || s.OwnerNote != "leave it on" {
		t.Fatalf("denied: %+v", s)
	}
	if o, _ := v.s.store.Q().GetFleetOrder(ctx); o.Mode != api.FleetFollow {
		t.Fatalf("a refused batch applied: %+v", o)
	}
	// Writes never need nor give a read grant, and there is no "don't ask again" for them:
	// the same proposal again is another card.
	again, st, _ := v.treePropose(v.agent, treeW("fleet/autoupgrade", `"off"`))
	if st != 201 || again.Status != api.StatusPending {
		t.Fatalf("again: %d %+v", st, again)
	}
}

// Tree reads and write batches count where the Approvals page lists them (issue #17): in the
// push and phone count while the tree is served, and not while it is not (maintenance: the
// page's /api/ui/tree view is empty then).
func TestTreeCountsAsListed(t *testing.T) {
	v := treeVault(t)
	ctx := t.Context()
	r, st, body := v.treeAsk(v.agent, "catalogue/client-a", 1800)
	if st != 201 {
		t.Fatalf("read request: %d %s", st, body)
	}
	b, st, body := v.treePropose(v.agent, treeW("catalogue/client-a/policy/default_seconds", `600`))
	if st != 201 {
		t.Fatalf("write batch: %d %s", st, body)
	}
	snap, err := v.s.store.Q().PendingSnapshot(ctx, v.clock.Now(), "", time.Hour, time.Hour)
	requireNoError(t, err)
	kinds := map[string]string{}
	for _, p := range v.s.asListed(append([]store.PendingNote(nil), snap...)) {
		kinds[p.ID] = p.Kind
	}
	if len(kinds) != 2 || kinds[r.ID] != pkTreeRead || kinds[b.ID] != pkTreeWrite {
		t.Fatalf("listed: %+v", kinds)
	}
	v.s.maintenance = true
	got := v.s.asListed(append([]store.PendingNote(nil), snap...))
	v.s.maintenance = false
	if len(got) != 0 {
		t.Fatalf("listed while the tree is not served: %+v", got)
	}
}

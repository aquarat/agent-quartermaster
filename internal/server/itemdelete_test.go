package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// askDelete files a deletion request as a host.
func (v *vaultEnv) askDelete(c *http.Client, in api.ItemDeleteIn) (api.ItemDeletion, int) {
	v.t.Helper()
	if in.Reason == "" {
		in.Reason = "a duplicate of the item the host uses"
	}
	var out api.ItemDeletion
	st := v.host(c, "POST", "/v2/items/deletions", in, &out)
	return out, st
}

// deletionSeen is a deletion request as its host sees it now.
func (v *vaultEnv) deletionSeen(c *http.Client, id string) api.ItemDeletion {
	v.t.Helper()
	var out api.ItemDeletion
	mustStatus(v.t, "deletion status", v.host(c, "GET", "/v2/items/deletions/"+id, nil, &out), 200)
	return out
}

// ownerDeletions is the Vault state's list of pending deletion requests.
func (v *vaultEnv) ownerDeletions() []api.ItemDeletionOwner {
	v.t.Helper()
	var state struct {
		Deletions []api.ItemDeletionOwner `json:"item_deletions"`
	}
	mustStatus(v.t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &state), 200)
	return state.Deletions
}

// liveSet reports whether the Vault still holds the set as a live item.
func (v *vaultEnv) liveSet(id string) bool {
	_, err := v.s.store.Q().VaultSet(v.t.Context(), id)
	return err == nil
}

// Asking changes nothing; denial and expiry leave the item as it was; the form is checked
// before any card.
func TestItemDeleteRequestDenyExpire(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "kept-through-requests"}}}, nil)
	const path = "client-a/paas/staging"

	// Refused before any card: a bad path, no reason, a control character, an unknown path, a
	// signer through set delete, a set ID that is not the path's.
	for _, c := range []struct {
		in   api.ItemDeleteIn
		want int
	}{
		{api.ItemDeleteIn{Path: "client-a/paas"}, 400},
		{api.ItemDeleteIn{Path: path, Reason: " "}, 400},
		{api.ItemDeleteIn{Path: path, Reason: "two\nlines"}, 400},
		{api.ItemDeleteIn{Path: "client-a/paas/nope"}, 404},
		{api.ItemDeleteIn{Path: path, Only: "github"}, 400},
		{api.ItemDeleteIn{Path: path, SetID: strings.Repeat("f", 32)}, 409},
	} {
		if _, st := v.askDelete(v.agent, c.in); st != c.want {
			t.Fatalf("%+v: %d, want %d", c.in, st, c.want)
		}
	}
	if n := len(v.ownerDeletions()); n != 0 {
		t.Fatalf("a refused request reached the owner: %d", n)
	}

	// A request: pending, pinned to the set and its revision; nothing changed.
	d, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path, Only: api.ItemDeleteEnvOnly, SetID: vSet})
	mustStatus(t, "request", st, 200)
	if d.Status != "pending" || d.SetID != vSet || d.Kind != "env-set" || d.Revision != 1 || d.Path != path || d.Ref != ref(d.ID) {
		t.Fatalf("request %+v", d)
	}
	if _, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path}); st != 409 {
		t.Fatalf("a second request for the same item: %d", st)
	}
	if !v.liveSet(vSet) || v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, nil) != 200 {
		t.Fatal("asking changed the item")
	}
	if !v.audited("item_delete_request", path) {
		t.Fatal("the request was not audited")
	}
	// The other host cannot see or cancel it.
	if st := v.host(v.other, "GET", "/v2/items/deletions/"+d.ID, nil, nil); st != 404 {
		t.Fatalf("another host saw the request: %d", st)
	}
	if st := v.host(v.other, "POST", "/v2/items/deletions/"+d.ID+"/cancel", map[string]any{}, nil); st != 404 {
		t.Fatalf("another host cancelled the request: %d", st)
	}
	// The owner's card: the item as it is, who asked and why.
	ds := v.ownerDeletions()
	if len(ds) != 1 || ds[0].ID != d.ID || ds[0].ItemKind != "env-set" || ds[0].Host != "workload" || ds[0].Reason != "a duplicate of the item the host uses" || ds[0].Stale != "" || ds[0].Revision != 1 {
		t.Fatalf("owner list %+v", ds)
	}
	// The signed text names the exact item: its set ID and revision.
	var r vaultReviewResp
	mustStatus(t, "approve challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "item-delete-approve", "id": d.ID}, &r), 200)
	v.expect(r, "item-delete-approve", d.ID, with(v.target, "revision", 1, "request_id", d.ID, "host", "workload", "enrollment", ds[0].Enrollment, "address", ds[0].Address,
		"admission_generation", ds[0].AdmissionGeneration, "path", path, "fingerprint", "", "bin_seconds", 604800))
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "item-delete-approve", "id": d.ID, "revision": 1}, nil); st != 400 {
		t.Fatalf("a choice on a deletion request: %d", st)
	}

	// Denied with a reason: the item is intact and the host is told why.
	mustStatus(t, "deny", v.fjDecide("item-delete-deny", d.ID, nil, "Keep it: the other one is the duplicate."), 200)
	seen := v.deletionSeen(v.agent, d.ID)
	if seen.Status != "denied" || seen.OwnerNote != "Keep it: the other one is the duplicate." {
		t.Fatalf("denied request %+v", seen)
	}
	if !v.liveSet(vSet) || v.revision() != 1 || v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, nil) != 200 {
		t.Fatal("a denial changed the item")
	}
	if !v.audited("vault_item_delete_deny", path) {
		t.Fatal("the denial was not audited")
	}
	if st := v.fjDecide("item-delete-approve", d.ID, nil, ""); st != 409 {
		t.Fatalf("approved a denied request: %d", st)
	}

	// Expired: nobody decided in time; the item is intact and approval is refused.
	d2, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path})
	mustStatus(t, "second request", st, 200)
	mustStatus(t, "challenge before expiry", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "item-delete-approve", "id": d2.ID}, &r), 200)
	_, err := v.s.store.DB().Exec(`UPDATE item_deletions SET deadline=? WHERE id=?`, v.s.now().Add(-1e9).UnixMilli(), d2.ID)
	requireNoError(t, err)
	if seen := v.deletionSeen(v.agent, d2.ID); seen.Status != "expired" {
		t.Fatalf("an overdue request %+v", seen)
	}
	if st := v.tap(r, nil); st != 409 {
		t.Fatalf("approved an expired request: %d", st)
	}
	if !v.liveSet(vSet) || len(v.ownerDeletions()) != 0 {
		t.Fatal("expiry changed the item, or the card stayed")
	}

	// Cancelled by the host (Ctrl-C): gone from the owner's list.
	d3, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path})
	mustStatus(t, "third request", st, 200)
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/items/deletions/"+d3.ID+"/cancel", map[string]any{}, nil), 200)
	if seen := v.deletionSeen(v.agent, d3.ID); seen.Status != "cancelled" || len(v.ownerDeletions()) != 0 || !v.liveSet(vSet) {
		t.Fatalf("cancelled request %+v", seen)
	}
}

// The approval binds the exact item: a new revision ends the request, and an item deleted and
// made again under the same path is never deleted by an earlier request.
func TestItemDeleteBindsTheItem(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "one"}}}, nil)
	const path = "client-a/paas/staging"

	// A new revision while the request waits: the request ends, approval is refused.
	d, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path})
	mustStatus(t, "request", st, 200)
	var r vaultReviewResp
	mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "item-delete-approve", "id": d.ID}, &r), 200)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "two"}}}, []string{"APP_TOKEN"})
	if st := v.tap(r, nil); st != 409 {
		t.Fatalf("approved a request about an older revision: %d", st)
	}
	if seen := v.deletionSeen(v.agent, d.ID); seen.Status != "expired" || !v.liveSet(vSet) {
		t.Fatalf("after a new revision %+v", seen)
	}

	// The item is deleted and a new one made at the same path: the old request is over, and
	// a request naming the old set ID is refused before a card.
	d, st = v.askDelete(v.agent, api.ItemDeleteIn{Path: path})
	mustStatus(t, "request 2", st, 200)
	mustStatus(t, "owner deletes", v.fjDecide("delete", vSet, map[string]any{"revision": 2}, ""), 200)
	if seen := v.deletionSeen(v.agent, d.ID); seen.Status != "expired" {
		t.Fatalf("a request about a deleted item %+v", seen)
	}
	const fresh = "abababababababababababababababab"
	_, err := v.s.store.DB().Exec(`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES(?,?,'application','staging','Staging again','env-set',0)`, fresh, vService)
	requireNoError(t, err)
	if st := v.fjDecide("item-delete-approve", d.ID, nil, ""); st != 409 {
		t.Fatalf("an old request approved against a recreated item: %d", st)
	}
	if !v.liveSet(fresh) {
		t.Fatal("the recreated item was deleted")
	}
	if _, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path, SetID: vSet}); st != 409 {
		t.Fatalf("a request pinned to the old set ID: %d", st)
	}
	// Even a row forced back to pending is refused: the set it pinned is not live.
	_, err = v.s.store.DB().Exec(`UPDATE item_deletions SET status='pending',deadline=? WHERE id=?`, v.s.now().Add(600e9).UnixMilli(), d.ID)
	requireNoError(t, err)
	if st := v.fjDecide("item-delete-approve", d.ID, nil, ""); st != 409 {
		t.Fatalf("a forced request approved: %d", st)
	}
	if ds := v.ownerDeletions(); len(ds) != 1 || ds[0].Stale == "" {
		t.Fatalf("a stale request is not marked on its card: %+v", ds)
	}
	if !v.liveSet(fresh) {
		t.Fatal("the recreated item was deleted")
	}

	// A host whose admission ended cannot have its request approved.
	d2, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path})
	mustStatus(t, "request about the new item", st, 200)
	if d2.SetID != fresh {
		t.Fatalf("pinned %s", d2.SetID)
	}
	_, err = v.s.store.DB().Exec(`UPDATE org_hosts SET active=0,generation=generation+1 WHERE org_id=? AND host_id=(SELECT id FROM hosts WHERE name='workload')`, vOrg)
	requireNoError(t, err)
	if st := v.fjDecide("item-delete-approve", d2.ID, nil, ""); st != 409 {
		t.Fatalf("approved after the admission changed: %d", st)
	}
	if !v.liveSet(fresh) {
		t.Fatal("deleted after the admission changed")
	}
}

// Approval ends the item's grants and rules, then bins it: the host's result says what ended,
// the listing no longer shows it, and `aqmas gh` without --item finds the one GitHub item left.
func TestItemDeleteApprove(t *testing.T) {
	v := newVault(t)
	up := &ghUpstream{}
	srv := httptest.NewServer(up)
	defer srv.Close()
	v.s.gh.base = srv.URL
	const first, second = "dddddddddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	const path = "client-a/paas/github"
	v.ghCreate(first, "github", ghMainToken, "")
	v.ghCreate(second, "aquarat", ghMainToken, "")
	// Two identical items: no default for `aqmas gh`.
	if st := v.host(v.agent, "GET", "/v2/github/item", nil, nil); st != 404 {
		t.Fatalf("a default among two GitHub items: %d", st)
	}
	// A live grant and a "don't ask again" rule on the item to delete.
	g, err := v.s.store.Q().GitHubItem(t.Context(), first)
	requireNoError(t, err)
	nb := g.Bounds
	nb.StandingCap = 3600
	mustStatus(t, "bounds with a limit", v.ghDecide("github-bounds", first, map[string]any{"bounds": nb}), 200)
	req, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 600)
	mustStatus(t, "github request", st, 200)
	mustStatus(t, "approve with a rule", v.ghDecide("github-approve", req.ID, map[string]any{"repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 600, "standing_seconds": 3600}), 200)
	var got api.GHRequest
	mustStatus(t, "grant", v.host(v.agent, "GET", "/v2/github/requests/"+req.ID, nil, &got), 200)
	grant := got.Grant.ID
	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 200 {
		t.Fatalf("the grant before the deletion: %d", resp.StatusCode)
	}
	_, err = v.s.store.DB().Exec(`INSERT INTO audit(at,actor,action,object,detail) VALUES(?,'host:other','github_write','grant:x',?)`, v.s.now().UnixMilli(), path+" acme/web")
	requireNoError(t, err)
	// A GitHub item of another organisation, which these hosts are not admitted to: it is no
	// item "left" for them, so the card does not count it.
	const orgB, svcB, setB = "77777777777777777777777777777777", "88888888888888888888888888888888", "99999999999999999999999999999999"
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + orgB + `','client-b','Client B',1)`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('` + svcB + `','` + orgB + `','paas','PaaS','application',1)`,
		`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('` + setB + `','` + svcB + `','application','github','GitHub','env-set',0)`,
		`INSERT INTO signer_keys(set_id,scheme,public_key,origin,created,blob) VALUES('` + setB + `','` + store.GitHubScheme + `',x'00','imported',0,x'0b0b')`,
	} {
		_, err = v.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	if other, err := v.s.store.Q().VaultSet(t.Context(), setB); err != nil || other.Kind != "github" {
		t.Fatalf("the other organisation's GitHub item: %+v %v", other, err)
	}

	// set delete refuses a GitHub item; item delete asks.
	if _, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path, Only: api.ItemDeleteEnvOnly}); st != 400 {
		t.Fatalf("set delete of a GitHub item: %d", st)
	}
	d, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path, SetID: first})
	mustStatus(t, "request", st, 200)
	ds := v.ownerDeletions()
	if len(ds) != 1 {
		t.Fatalf("owner list %+v", ds)
	}
	o := ds[0]
	if o.ItemKind != "github" || o.ActsAs != "octo-owner" || o.OthersOfKind != 1 || o.Stale != "" {
		t.Fatalf("card %+v", o)
	}
	var grants, rules int
	for _, u := range o.Uses {
		if u.What == "github" && u.Host == "workload" {
			switch u.Kind {
			case "grant":
				grants++
			case "rule":
				rules++
			}
		}
	}
	if grants != 1 || rules != 1 {
		t.Fatalf("uses %+v", o.Uses)
	}
	recent := map[string]bool{}
	for _, x := range o.Recent {
		recent[x.Host] = true
	}
	if !recent["other"] || !recent["workload"] {
		t.Fatalf("recent hosts %+v", o.Recent)
	}

	var res struct {
		OK      bool          `json:"ok"`
		Path    string        `json:"path"`
		PurgeAt int64         `json:"purge_at"`
		Ended   api.ItemEnded `json:"ended"`
	}
	mustStatus(t, "approve", v.fjDecideOut("item-delete-approve", d.ID, &res), 200)
	if !res.OK || res.Path != path || res.Ended.Grants != 1 || res.Ended.Standing != 1 || res.PurgeAt <= v.s.now().UnixMilli() {
		t.Fatalf("result %+v", res)
	}
	// The host's answer says what was removed.
	seen := v.deletionSeen(v.agent, d.ID)
	if seen.Status != "deleted" || seen.Ended == nil || seen.Ended.Grants != 1 || seen.Ended.Standing != 1 || seen.PurgeAt != res.PurgeAt {
		t.Fatalf("host sees %+v", seen)
	}
	// Grants and rules ended; the item is gone for every host and in the bin.
	if resp, _ := v.ghCall(v.agent, grant, "GET", "api.github.com", "/repos/acme/web", ""); resp.StatusCode != 403 {
		t.Fatalf("the grant survived the deletion: %d", resp.StatusCode)
	}
	mustStatus(t, "github request after", v.host(v.agent, "GET", "/v2/github/requests/"+req.ID, nil, &got), 200)
	if got.Status != "revoked" {
		t.Fatalf("the rule's request after the deletion %+v", got)
	}
	if v.liveSet(first) {
		t.Fatal("the item is still live")
	}
	if _, err := v.s.store.Q().DeletedSet(t.Context(), first); err != nil {
		t.Fatalf("the item is not in the bin: %v", err)
	}
	if st := v.host(v.agent, "GET", "/v2/github/item?path="+path, nil, nil); st != 404 {
		t.Fatalf("the deleted item resolves: %d", st)
	}
	// aqmas gh without --item: the one item left.
	var b api.GHBinding
	mustStatus(t, "default item", v.host(v.agent, "GET", "/v2/github/item", nil, &b), 200)
	if b.Set != second || b.Path != "client-a/paas/aquarat" {
		t.Fatalf("default item %+v", b)
	}
	// Audited and announced like other Vault changes.
	if !v.audited("vault_item_delete_approve", "request="+d.ID) {
		t.Fatal("the deletion was not audited")
	}
	if len(v.ownerDeletions()) != 0 {
		t.Fatal("the card stayed")
	}
	// The last GitHub item of the organisation: its card says nothing would be left there,
	// although another organisation holds one.
	d2, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: "client-a/paas/aquarat"})
	mustStatus(t, "request for the last item", st, 200)
	if ds := v.ownerDeletions(); len(ds) != 1 || ds[0].ID != d2.ID || ds[0].OthersOfKind != 0 {
		t.Fatalf("last item card %+v", ds)
	}
	// An item deleted on request is restorable from the bin like any other; that leaves a
	// request about another item alone.
	mustStatus(t, "restore", v.fjDecide("restore", first, nil, ""), 200)
	if !v.liveSet(first) {
		t.Fatal("restore did not bring the item back")
	}
	if seen := v.deletionSeen(v.agent, d2.ID); seen.Status != "pending" {
		t.Fatalf("restoring another item ended a request: %+v", seen)
	}
}

func TestItemDeletable(t *testing.T) {
	for _, k := range []string{"env-set", "secret", "signer", "ssh-key", "github", "forgejo"} {
		if why := itemDeletable(k); why != "" {
			t.Errorf("%s: %s", k, why)
		}
	}
	if why := itemDeletable("cloudflare-proxy"); !strings.Contains(why, "Cloudflare page") {
		t.Errorf("a Cloudflare item: %q", why)
	}
	if itemDeletable("ssh-ca") == "" {
		t.Error("an SSH target is deletable")
	}
}

// A host asks only about items of organisations that admit it now; a Cloudflare item is
// refused; an env set deleted on request ends its uncollected release, and restored from the
// bin it is usable again without bringing that release back.
func TestItemDeleteScopeAndEnvCleanup(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "kept"}}}, nil)
	const path = "client-a/paas/staging"
	const orgB, svcB, setB = "77777777777777777777777777777777", "88888888888888888888888888888888", "99999999999999999999999999999999"
	for _, q := range []string{
		`INSERT INTO organisations(id,slug,title,revision) VALUES('` + orgB + `','client-b','Client B',1)`,
		`INSERT INTO services(id,org_id,slug,title,provider,revision) VALUES('` + svcB + `','` + orgB + `','paas','PaaS','application',1)`,
		`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES('` + setB + `','` + svcB + `','application','staging','Staging B','env-set',0)`,
	} {
		_, err := v.s.store.DB().Exec(q)
		requireNoError(t, err)
	}
	// Not admitted to client-b: the item does not exist for this host.
	if _, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: "client-b/paas/staging"}); st != 404 {
		t.Fatalf("an item of an organisation that does not admit the host: %d", st)
	}
	// Admitted once, then removed (generation 2, inactive): still not found.
	_, err := v.s.store.DB().Exec(`INSERT INTO org_hosts SELECT '` + orgB + `',id,1,1 FROM hosts WHERE name='workload'`)
	requireNoError(t, err)
	_, err = v.s.store.DB().Exec(`UPDATE org_hosts SET active=0,generation=2 WHERE org_id=? AND host_id=(SELECT id FROM hosts WHERE name='workload')`, orgB)
	requireNoError(t, err)
	if _, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: "client-b/paas/staging"}); st != 404 {
		t.Fatalf("an item of an organisation whose admission ended: %d", st)
	}
	// A Cloudflare item of client-a: refused, no card.
	const cfSet = "cfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcf"
	_, err = v.s.store.DB().Exec(`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES(?,?,'application','cf','Cloudflare','env-set',1)`, cfSet, vService)
	requireNoError(t, err)
	_, err = v.s.store.DB().Exec(`INSERT INTO cf_items(set_id,revision,kind,token_id,digest,account_id,account_name,status,not_before,expires_on,created,checked_at) VALUES(?,1,'user','t','d','a','A','active','','',0,0)`, cfSet)
	requireNoError(t, err)
	if _, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: "client-a/paas/cf"}); st != 403 {
		t.Fatalf("a Cloudflare item: %d", st)
	}
	if n := len(v.ownerDeletions()); n != 0 {
		t.Fatalf("a refused request reached the owner: %d", n)
	}

	// An approved release that was not collected yet ends with the item.
	grant := v.envApprove(v.envRelease())
	d, st := v.askDelete(v.agent, api.ItemDeleteIn{Path: path, Only: api.ItemDeleteEnvOnly})
	mustStatus(t, "request", st, 200)
	if ds := v.ownerDeletions(); len(ds) != 1 || len(ds[0].Uses) != 1 || ds[0].Uses[0].Kind != "release" {
		t.Fatalf("card %+v", ds)
	}
	var res struct {
		Ended api.ItemEnded `json:"ended"`
	}
	mustStatus(t, "approve", v.fjDecideOut("item-delete-approve", d.ID, &res), 200)
	if res.Ended.Releases != 1 {
		t.Fatalf("ended %+v", res.Ended)
	}
	if st := v.collect(grant); st/100 == 2 {
		t.Fatalf("a release of a deleted item was collected: %d", st)
	}
	if st := v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, nil); st != 404 {
		t.Fatalf("the deleted set resolves: %d", st)
	}
	// Restored: the set is back at its revision, its old release stays ended, and a new
	// request about it is possible.
	mustStatus(t, "restore", v.fjDecide("restore", vSet, nil, ""), 200)
	if !v.liveSet(vSet) || v.revision() != 1 {
		t.Fatal("restore did not bring the set back as it was")
	}
	if st := v.collect(grant); st/100 == 2 {
		t.Fatalf("restoring brought a release back: %d", st)
	}
	if seen := v.deletionSeen(v.agent, d.ID); seen.Status != "deleted" {
		t.Fatalf("after restore the request reads %+v", seen)
	}
	grant = v.envApprove(v.envRelease())
	mustStatus(t, "collect after restore", v.collect(grant), 200)
}

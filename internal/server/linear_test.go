//go:build linux

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/linscope"
)

const (
	linKeySentinel   = "lin_api_owner_key_sentinel_0123456789abcdef"
	linKeySentinel2  = "lin_api_second_key_sentinel_0123456789abcd"
	linOtherUserKey  = "lin_api_other_user_sentinel_0123456789abcd"
	linFakeViewerID  = "0b1d9c5e-1111-4a1b-9d2e-000000000001"
	linFakeWorkspace = "9c1e2d3f-2222-4b2c-8e3f-000000000002"
)

// linUpstream is a small stand-in for Linear's GraphQL endpoint.
type linUpstream struct {
	mu     sync.Mutex
	bodies []string // the bodies of proxied calls
	auths  []string
	teams  string // the teams the key reaches (JSON nodes)
}

func (u *linUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	auth := r.Header.Get("Authorization")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if auth != linKeySentinel && auth != linKeySentinel2 && auth != linOtherUserKey {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"errors":[{"message":"Authentication required, not authenticated","extensions":{"type":"authentication error","code":"AUTHENTICATION_ERROR"}}]}`))
		return
	}
	var req struct {
		Query string `json:"query"`
	}
	_ = json.Unmarshal(b, &req)
	if strings.Contains(req.Query, "AqmasCheck") {
		u.mu.Lock()
		teams := u.teams
		u.mu.Unlock()
		if teams == "" {
			teams = `[{"id":"t-eng","key":"ENG","name":"Engineering"},{"id":"t-ops","key":"OPS","name":"Operations"}]`
		}
		viewer := `{"id":"` + linFakeViewerID + `","name":"Owner Example","admin":false}`
		if auth == linOtherUserKey {
			viewer = `{"id":"0b1d9c5e-3333-4a1b-9d2e-000000000003","name":"Someone Else","admin":true}`
		}
		w.Write([]byte(`{"data":{"viewer":` + viewer + `,"organization":{"id":"` + linFakeWorkspace + `","name":"Example Co","urlKey":"example"},"teams":{"nodes":` + teams + `,"pageInfo":{"hasNextPage":false}}}}`))
		return
	}
	u.mu.Lock()
	u.bodies = append(u.bodies, string(b))
	u.auths = append(u.auths, auth)
	u.mu.Unlock()
	w.Header().Set("X-RateLimit-Requests-Remaining", "2499")
	w.Header().Set("X-Complexity", "12")
	w.Header().Set("Set-Cookie", "must-not-pass=1")
	w.Write([]byte(`{"data":{"ok":true}}`))
}

func (u *linUpstream) last() (string, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.bodies) == 0 {
		return "", ""
	}
	return u.bodies[len(u.bodies)-1], u.auths[len(u.auths)-1]
}

func (u *linUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.bodies)
}

// newLinear starts a fake Linear over TLS and points the broker at it.
func newLinear(t *testing.T, v *vaultEnv) *linUpstream {
	up := &linUpstream{}
	srv := httptest.NewTLSServer(up)
	t.Cleanup(srv.Close)
	c := *srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	v.s.lin.client, v.s.lin.upstream = &c, srv.URL+"/graphql"
	return up
}

func (v *vaultEnv) linCheck(id, key string) (api.LinCheck, string, int) {
	v.t.Helper()
	plain, _ := json.Marshal(map[string]string{"key": key})
	attempt, enc, ct := v.sealUpload("linear-key", id, plain)
	var chk api.LinCheck
	st := v.web("POST", "/api/ui/linear/check", map[string]any{"set_id": id, "attempt_id": attempt, "enc": enc, "ciphertext": ct}, &chk)
	return chk, attempt, st
}

var linTeamsWant = []linaccess.Team{{ID: "t-eng", Key: "ENG", Name: "Engineering"}, {ID: "t-ops", Key: "OPS", Name: "Operations"}}

func (v *vaultEnv) linCreate(id, slug string, bounds linaccess.Bounds) {
	v.t.Helper()
	chk, attempt, st := v.linCheck(id, linKeySentinel)
	mustStatus(v.t, "linear check", st, 200)
	if chk.ViewerID != linFakeViewerID || chk.ViewerName != "Owner Example" || chk.Workspace != "Example Co" || chk.WorkspaceKey != "example" || len(chk.Teams) != 2 || chk.Teams[0] != linTeamsWant[0] || chk.Digest != linDigest(linKeySentinel) {
		v.t.Fatalf("check: %+v", chk)
	}
	var r vaultReviewResp
	mustStatus(v.t, "linear-create challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "linear-create", "id": id, "service_id": v.service, "set_slug": slug, "set_title": slug, "attempt_id": attempt, "linear_bounds": bounds}, &r), 200)
	target := map[string]any{"org_id": vOrg, "org_slug": "client-a", "org_title": "Client A", "service_id": vService, "service_slug": "paas", "service_title": "PaaS", "set_id": id, "set_slug": slug, "set_title": slug, "kind": "linear", "revision": 0}
	v.expect(r, "linear-create", id, with(target, "attempt_id", attempt, "recipient", v.recipient, "viewer_id", linFakeViewerID, "viewer_name", "Owner Example", "admin", false,
		"workspace", "Example Co", "workspace_id", linFakeWorkspace, "workspace_key", "example", "teams", chk.Teams, "digest", chk.Digest, "bounds", asSorted(bounds), "result_revision", 0))
	mustStatus(v.t, "linear-create finish", v.tap(r, nil), 200)
}

func (v *vaultEnv) linBinding(c *http.Client, path string) api.LinBinding {
	v.t.Helper()
	var b api.LinBinding
	mustStatus(v.t, "linear item", v.host(c, "GET", "/v2/linear/item?path="+path, nil, &b), 200)
	return b
}

func (v *vaultEnv) linCall(c *http.Client, grant, body string) (*http.Response, string) {
	v.t.Helper()
	req, _ := http.NewRequest("POST", v.env.agent.URL+"/linear/graphql", strings.NewReader(body))
	req.Header.Set(api.HeaderLinGrant, grant)
	req.Header.Set("Authorization", "placeholder-must-be-dropped")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	requireNoError(v.t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	v.seen.Write(b)
	return resp, string(b)
}

func TestLinearItemGrantsAndProxy(t *testing.T) {
	v := newVault(t)
	up := newLinear(t, v)
	const id = "abababababababababababababababab"
	path := "client-a/paas/linear"

	// A key Linear refuses, and an OAuth token, are refused at the check.
	if _, _, st := v.linCheck(id, "lin_api_unknown_key_0123456789"); st != 400 {
		t.Fatalf("a refused key: %d", st)
	}
	if _, _, st := v.linCheck(id, "lin_oauth_0123456789abcdef"); st != 400 {
		t.Fatalf("an OAuth token: %d", st)
	}
	bounds := linaccess.DefaultBounds()
	bounds.StandingCap = 86400
	v.linCreate(id, "linear", bounds)
	b := v.linBinding(v.agent, path)
	if b.ViewerName != "Owner Example" || b.Workspace != "Example Co" || len(b.Teams) != 2 || b.Bounds.StandingCap != 86400 {
		t.Fatalf("binding %+v", b)
	}
	// The item is no signer or env set for a host.
	if st := v.host(v.agent, "GET", "/v2/sign/key?path="+path, nil, nil); st != 404 {
		t.Fatalf("a Linear item resolved as a signer: %d", st)
	}
	if st := v.host(v.agent, "GET", "/v2/env/set?path="+path, nil, nil); st != 404 {
		t.Fatalf("a Linear item resolved as an env set: %d", st)
	}

	ask := func(level string, caps []string, ttl int) (api.LinRequest, int) {
		var out api.LinRequest
		st := v.host(v.agent, "POST", "/v2/linear/requests", api.LinRequestIn{Binding: b, Reason: "triage the open bugs", Level: level, Caps: caps, TTLSeconds: ttl}, &out)
		return out, st
	}
	if _, st := ask("write", []string{"delete"}, 7200); st != 403 {
		t.Fatalf("a high-risk grant over an hour: %d", st)
	}
	if !v.audited("linear_refused", "TTL is at most") {
		t.Fatal("a refusal was not audited")
	}
	if _, st := ask("admin", nil, 0); st != 400 {
		t.Fatalf("an unknown level: %d", st)
	}
	// A high-risk grant never carries "don't ask again" (break-glass, issue #23), and no rule
	// lasts longer than 24 hours.
	hr, st := ask("write", []string{"delete"}, 1800)
	mustStatus(t, "high-risk request", st, 200)
	if st := v.linDecide("linear-approve", hr.ID, map[string]any{"level": "write", "caps": []string{"delete"}, "ttl_seconds": 900, "standing_seconds": 3600}, ""); st != 400 {
		t.Fatalf("a rule on a high-risk grant: %d", st)
	}
	if st := v.linDecide("linear-approve", hr.ID, map[string]any{"level": "write", "caps": []string{}, "ttl_seconds": 900, "standing_seconds": 86400 + 60}, ""); st != 400 {
		t.Fatalf("a rule of 24 h 1 min: %d", st)
	}
	mustStatus(t, "deny the high-risk request", v.linDecide("linear-deny", hr.ID, nil, ""), 200)
	req, st := ask("write", []string{"projects"}, 1800)
	mustStatus(t, "request", st, 200)
	if req.Status != "pending" || req.ViewerName != "Owner Example" {
		t.Fatalf("request %+v", req)
	}
	// The owner's list shows it.
	var state struct {
		Linear []api.LinOwnerRequest  `json:"linear"`
		Caps   []linaccess.Capability `json:"linear_capabilities"`
	}
	mustStatus(t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &state), 200)
	if len(state.Linear) != 1 || state.Linear[0].Level != "write" || state.Linear[0].Workspace != "Example Co" || len(state.Caps) != len(linaccess.Capabilities) {
		t.Fatalf("owner list %+v", state.Linear)
	}
	// Widening is refused; narrowing works.
	if st := v.linDecide("linear-approve", req.ID, map[string]any{"level": "write", "caps": []string{"delete", "projects"}, "ttl_seconds": 1800}, ""); st == 200 {
		t.Fatal("approved a capability the host did not ask for")
	}
	if st := v.linDecide("linear-approve", req.ID, map[string]any{"level": "comment", "caps": []string{}, "ttl_seconds": 900, "standing_seconds": 3600}, ""); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	var got api.LinRequest
	mustStatus(t, "status", v.host(v.agent, "GET", "/v2/linear/requests/"+req.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil || got.Grant.Level != "comment" || len(got.Grant.Caps) != 0 {
		t.Fatalf("grant %+v", got)
	}
	grant := got.Grant.ID
	// A Linear rule made longer than 24 hours (as before the ceiling) is shortened at start-up.
	{
		db := v.s.store.DB()
		var before int64
		requireNoError(t, db.QueryRow(`SELECT standing_until FROM lin_requests WHERE id=?`, req.ID).Scan(&before))
		_, err := db.Exec(`UPDATE lin_requests SET standing_until=? WHERE id=?`, v.s.now().Add(720*time.Hour).UnixMilli(), req.ID)
		requireNoError(t, err)
		v.s.endLongStanding(t.Context())
		var after int64
		requireNoError(t, db.QueryRow(`SELECT standing_until FROM lin_requests WHERE id=?`, req.ID).Scan(&after))
		if want := v.s.now().Add(24 * time.Hour).UnixMilli(); after != want || !v.audited("standing_shortened", "table=lin_requests") {
			t.Fatalf("a 720 h Linear rule: ends %d, want %d", after, want)
		}
		_, err = db.Exec(`UPDATE lin_requests SET standing_until=? WHERE id=?`, before, req.ID)
		requireNoError(t, err)
	}

	// Check again asks Linear (the grant holds the bucket open); no tap.
	var rc api.LinRecheck
	mustStatus(t, "recheck", v.web("POST", "/api/ui/linear/recheck", map[string]any{"set_id": id}, &rc), 200)
	if !rc.OK || rc.Status != "ok" || len(rc.Teams) != 2 || len(rc.Problems) != 0 {
		t.Fatalf("recheck %+v", rc)
	}
	if st := v.web("POST", "/api/ui/linear/recheck", map[string]any{"set_id": id}, nil); st != 429 {
		t.Fatalf("a second check at once: %d", st)
	}

	// No grant, another host's grant: refused.
	read := `{"query":"query Me { viewer { id name } }","operationName":"Me"}`
	if resp, _ := v.linCall(v.agent, "nope", read); resp.StatusCode != 403 || resp.Header.Get(api.HeaderLinError) != "no_grant" {
		t.Fatalf("no grant: %d", resp.StatusCode)
	}
	if resp, _ := v.linCall(v.other, grant, read); resp.StatusCode != 403 {
		t.Fatalf("another host used the grant: %d", resp.StatusCode)
	}
	resp, body := v.linCall(v.agent, grant, read)
	if resp.StatusCode != 200 || !strings.Contains(body, `"ok":true`) || resp.Header.Get("X-Ratelimit-Requests-Remaining") != "2499" || resp.Header.Get("X-Complexity") != "12" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("read: %d %s %v", resp.StatusCode, body, resp.Header)
	}
	sent, auth := up.last()
	if auth != linKeySentinel || strings.Contains(sent, "placeholder") || !strings.Contains(sent, `"operationName":"Me"`) {
		t.Fatalf("upstream got %q with %q", sent, auth)
	}
	// A comment is within comment; an issue edit needs write.
	comment := `{"query":"mutation { commentCreate(input:{issueId:\"ENG-1\", body:\"on it\"}) { success } }"}`
	if resp, body := v.linCall(v.agent, grant, comment); resp.StatusCode != 200 || !v.audited("linear_call", "commentCreate") {
		t.Fatalf("comment: %d %s", resp.StatusCode, body)
	}
	update := `{"query":"mutation { issueUpdate(id:\"ENG-1\", input:{priority:1}) { success } }"}`
	n := up.count()
	resp, body = v.linCall(v.agent, grant, update)
	if resp.StatusCode != 403 || resp.Header.Get(api.HeaderLinNeeds) != "--access write" || !strings.Contains(body, `"errors"`) || up.count() != n {
		t.Fatalf("an update under comment: %d %q %s", resp.StatusCode, resp.Header.Get(api.HeaderLinNeeds), body)
	}
	if !v.audited("linear_call_refused", "issueUpdate") {
		t.Fatal("a refused write was not audited")
	}
	// Never proxied, whatever the grant; malformed bodies; other methods.
	for name, b := range map[string]string{
		"webhook":       `{"query":"mutation { webhookCreate(input:{url:\"https://x\", teamId:\"t\"}) { success } }"}`,
		"introspection": `{"query":"{ __schema { types { name } } }"}`,
		"nested":        `{"query":"{ organization { integrations { nodes { id } } } }"}`,
		"invite hash":   `{"query":"{ viewer { inviteHash } }"}`,
	} {
		if resp, _ := v.linCall(v.agent, grant, b); resp.StatusCode != 403 || resp.Header.Get(api.HeaderLinError) != "refused" {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
	}
	if resp, _ := v.linCall(v.agent, grant, `{"query":"{ viewer { id } }","query":"{ viewer { name } }"}`); resp.StatusCode != 400 {
		t.Fatalf("a duplicate key: %d", resp.StatusCode)
	}
	{
		req, _ := http.NewRequest("GET", v.env.agent.URL+"/linear/graphql?query=%7Bviewer%7Bid%7D%7D", nil)
		req.Header.Set(api.HeaderLinGrant, grant)
		resp, err := v.agent.Do(req)
		requireNoError(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET: %d", resp.StatusCode)
		}
		req, _ = http.NewRequest("POST", v.env.agent.URL+"/linear/graphql", strings.NewReader(read))
		req.Header.Set(api.HeaderLinGrant, grant)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err = v.agent.Do(req)
		requireNoError(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("a form body: %d", resp.StatusCode)
		}
	}
	if strings.Contains(v.seen.String(), linKeySentinel) {
		t.Fatal("the key was in a response")
	}

	// "Don't ask again": the same host asking for no more is approved without a card.
	again, st := ask("read", nil, 600)
	mustStatus(t, "request under the rule", st, 200)
	mustStatus(t, "status under the rule", v.host(v.agent, "GET", "/v2/linear/requests/"+again.ID, nil, &got), 200)
	if got.Status != "approved" || got.Grant == nil || !got.Grant.Standing || !v.audited("linear_auto_approve", "rule="+req.ID) {
		t.Fatalf("under the rule: %+v", got)
	}
	// More than the rule allows is a card.
	more, st := ask("write", nil, 600)
	mustStatus(t, "request beyond the rule", st, 200)
	mustStatus(t, "status beyond the rule", v.host(v.agent, "GET", "/v2/linear/requests/"+more.ID, nil, &got), 200)
	if got.Status != "pending" {
		t.Fatalf("beyond the rule: %+v", got)
	}
	// It counts in the push and phone count as the Approvals page lists it.
	snap, err := v.s.store.Q().PendingSnapshot(t.Context(), v.clock.Now(), "", time.Hour, time.Hour)
	requireNoError(t, err)
	if l := v.s.asListed(snap); len(l) != 1 || l[0].ID != more.ID || l[0].Kind != pkLinear {
		t.Fatalf("listed: %+v", l)
	}
	// A denial with the owner's reason.
	mustStatus(t, "deny", v.linDecide("linear-deny", more.ID, nil, "Comment only for now."), 200)
	mustStatus(t, "status after deny", v.host(v.agent, "GET", "/v2/linear/requests/"+more.ID, nil, &got), 200)
	if got.Status != "denied" || got.OwnerNote != "Comment only for now." {
		t.Fatalf("denied: %+v", got)
	}
	// Ending the rule ends the grants it approved; revoking ends the grant at once.
	mustStatus(t, "standing revoke", v.linDecide("linear-standing-revoke", req.ID, nil, ""), 200)
	var grants api.LinGrantList
	mustStatus(t, "grants", v.host(v.agent, "GET", "/v2/linear/grants?path="+path, nil, &grants), 200)
	if len(grants.Grants) != 1 || grants.Grants[0].ID != req.ID {
		t.Fatalf("grants after the rule ended: %+v", grants)
	}
	mustStatus(t, "revoke", v.linDecide("linear-revoke", req.ID, nil, ""), 200)
	if resp, _ := v.linCall(v.agent, grant, read); resp.StatusCode != 403 {
		t.Fatalf("after revoke: %d", resp.StatusCode)
	}
	if where := v.leaked([]byte(linKeySentinel)); where != "" {
		t.Fatalf("the key is in %s", where)
	}
}

func (v *vaultEnv) linDecide(action, id string, choice map[string]any, note string) int {
	v.t.Helper()
	var r vaultReviewResp
	if st := v.web("POST", "/api/ui/seal/vault/challenge", with(choice, "action", action, "id", id), &r); st != 200 {
		return st
	}
	if note == "" {
		return v.tap(r, nil)
	}
	as, pkt := v.fix.tapWith(v.t, v.s, v.auth, r.tap())
	return v.web("POST", "/api/ui/seal/vault/finish", map[string]any{"challenge_id": r.ChallengeID, "assertion": as, "open": pkt, "note": note}, nil)
}

func TestLinearReplaceBoundsAndDelete(t *testing.T) {
	v := newVault(t)
	up := newLinear(t, v)
	const id = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	path := "client-a/paas/linear"
	v.linCreate(id, "linear", linaccess.DefaultBounds())
	b := v.linBinding(v.agent, path)

	// A grant, then the teams change in Linear: Check again says so and changes nothing.
	var req api.LinRequest
	mustStatus(t, "request", v.host(v.agent, "POST", "/v2/linear/requests", api.LinRequestIn{Binding: b, Reason: "read the backlog", Level: "read"}, &req), 200)
	mustStatus(t, "approve", v.linDecide("linear-approve", req.ID, map[string]any{"level": "read", "caps": []string{}, "ttl_seconds": 600}, ""), 200)
	up.mu.Lock()
	up.teams = `[{"id":"t-eng","key":"ENG","name":"Engineering"}]`
	up.mu.Unlock()
	var rc api.LinRecheck
	mustStatus(t, "recheck", v.web("POST", "/api/ui/linear/recheck", map[string]any{"set_id": id}, &rc), 200)
	if !rc.OK || len(rc.Problems) != 1 || !strings.Contains(rc.Problems[0], "no longer OPS") {
		t.Fatalf("recheck %+v", rc)
	}

	// Replace with another user's key is refused; with a key of the same user it records the
	// teams Linear reports now and ends the grants (a new revision).
	chk, attempt, st := v.linCheck(id, linOtherUserKey)
	mustStatus(t, "check other", st, 200)
	if !chk.Admin || len(chk.Warnings) == 0 {
		t.Fatalf("an admin's key: %+v", chk)
	}
	if st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "linear-key", "id": id, "attempt_id": attempt}, nil); st != 400 {
		t.Fatalf("another user's key: %d", st)
	}
	chk, attempt, st = v.linCheck(id, linKeySentinel2)
	mustStatus(t, "check new", st, 200)
	var r vaultReviewResp
	mustStatus(t, "linear-key challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "linear-key", "id": id, "attempt_id": attempt}, &r), 200)
	if !strings.Contains(r.Canonical, chk.Digest) || !strings.Contains(r.Canonical, linDigest(linKeySentinel)) {
		t.Fatalf("canonical %s", r.Canonical)
	}
	mustStatus(t, "linear-key finish", v.tap(r, nil), 200)
	nb := v.linBinding(v.agent, path)
	if nb.Revision != b.Revision+1 || len(nb.Teams) != 1 || nb.Teams[0].Key != "ENG" {
		t.Fatalf("after replace %+v", nb)
	}
	var got api.LinRequest
	if st := v.host(v.agent, "GET", "/v2/linear/requests/"+req.ID, nil, &got); st != 404 && got.Status != "revoked" {
		t.Fatalf("the grant outlived the replace: %d %+v", st, got)
	}

	// Bounds: read only, no capabilities.
	nbounds := linaccess.DefaultBounds()
	nbounds.Levels, nbounds.Caps = []string{"read"}, []string{}
	mustStatus(t, "bounds", v.linDecide("linear-bounds", id, map[string]any{"linear_bounds": nbounds}, ""), 200)
	nb = v.linBinding(v.agent, path)
	if st := v.host(v.agent, "POST", "/v2/linear/requests", api.LinRequestIn{Binding: nb, Reason: "comment on a bug", Level: "comment"}, nil); st != 403 {
		t.Fatalf("a level the bounds do not offer: %d", st)
	}
	bad := nbounds
	bad.Levels = []string{"comment"}
	if st := v.linDecide("linear-bounds", id, map[string]any{"linear_bounds": bad}, ""); st != 400 {
		t.Fatalf("invalid bounds: %d", st)
	}

	// The catalogue names it for hosts.
	var cat api.HostCatalogue
	if st := v.host(v.agent, "GET", "/v2/catalogue", nil, &cat); st == 200 {
		for _, c := range cat.Credentials {
			if c.Path == path && (c.Kind != "linear" || c.Login != "Owner Example" || c.LinearBounds == nil || strings.Join(c.LinearTeams, ",") != "ENG") {
				t.Fatalf("catalogue entry %+v", c)
			}
		}
	}

	// Delete: the item answers not_found; the keys never left the bastion in the clear.
	mustStatus(t, "delete", v.linDecide("delete", id, map[string]any{"revision": nb.Revision}, ""), 200)
	if st := v.host(v.agent, "GET", "/v2/linear/item?path="+path, nil, nil); st != 404 {
		t.Fatalf("a deleted item: %d", st)
	}
	for _, k := range []string{linKeySentinel, linKeySentinel2} {
		if where := v.leaked([]byte(k)); where != "" {
			t.Fatalf("a key is in %s", where)
		}
	}
}

// TestLinearNeverFollowsRedirects: whatever client the broker is given, a redirect from
// Linear's endpoint is never followed with the key; the caller sees Linear's status.
func TestLinearNeverFollowsRedirects(t *testing.T) {
	var mu sync.Mutex
	hit := ""
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hit = r.Header.Get("Authorization") + " " + r.URL.Path
		mu.Unlock()
	}))
	defer other.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer up.Close()
	s := &Server{}
	s.setupLinear(Options{LinearEndpoint: up.URL + "/graphql", LinearClient: up.Client()})
	err := s.linGraphQL(t.Context(), linKeySentinel, "query { viewer { id } }", nil)
	le, ok := err.(*linError)
	if !ok || le.Status != http.StatusTemporaryRedirect || strings.Contains(le.Error(), linKeySentinel) {
		t.Fatalf("a redirect: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hit != "" {
		t.Fatalf("the redirect was followed: %q", hit)
	}
}

// TestLinearHostHourlyCap: one host's calls are capped in a rolling hour across all its grants
// (a "don't ask again" rule approves a new grant without a tap, and a new grant has a budget
// of its own); past the cap a call is refused with 429, a JSON reason and when to retry, the
// refusal is audited at most once a minute, and the owner and the host see the count.
func TestLinearHostHourlyCap(t *testing.T) {
	v := newVault(t)
	up := newLinear(t, v)
	const id = "efefefefefefefefefefefefefefefef"
	path := "client-a/paas/linear"
	bounds := linaccess.DefaultBounds()
	bounds.MaxTTL, bounds.StandingCap = 7200, 86400
	v.linCreate(id, "linear", bounds)
	b := v.linBinding(v.agent, path)
	v.s.cfg.Linear.HostCallsPerHour = 3
	ask := func() api.LinRequest {
		t.Helper()
		var out api.LinRequest
		mustStatus(t, "request", v.host(v.agent, "POST", "/v2/linear/requests", api.LinRequestIn{Binding: b, Reason: "triage the open bugs", Level: "read", TTLSeconds: 7200}, &out), 200)
		return out
	}
	grantOf := func(id string) string {
		t.Helper()
		var got api.LinRequest
		mustStatus(t, "status", v.host(v.agent, "GET", "/v2/linear/requests/"+id, nil, &got), 200)
		if got.Status != "approved" || got.Grant == nil {
			t.Fatalf("not approved: %+v", got)
		}
		return got.Grant.ID
	}
	first := ask()
	mustStatus(t, "approve with a rule", v.linDecide("linear-approve", first.ID, map[string]any{"level": "read", "caps": []string{}, "ttl_seconds": 7200, "standing_seconds": 86400}, ""), 200)
	g1 := grantOf(first.ID)
	start := v.clock.Now()
	read := `{"query":"query Me { viewer { id name } }","operationName":"Me"}`
	for i := range 2 {
		if resp, body := v.linCall(v.agent, g1, read); resp.StatusCode != 200 {
			t.Fatalf("call %d: %d %s", i, resp.StatusCode, body)
		}
	}
	// The rule approves a second grant without a tap; its own budget is fresh, the host's is not.
	g2 := grantOf(ask().ID)
	if g2 == g1 {
		t.Fatal("the second ask reused the first grant")
	}
	v.clock.Advance(90 * time.Second)
	if resp, body := v.linCall(v.agent, g2, read); resp.StatusCode != 200 {
		t.Fatalf("third call: %d %s", resp.StatusCode, body)
	}
	n := up.count()
	resp, body := v.linCall(v.agent, g2, read)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get(api.HeaderLinError) != "rate_limited" || up.count() != n {
		t.Fatalf("past the cap: %d %s", resp.StatusCode, body)
	}
	var e struct {
		Errors []struct {
			Message    string `json:"message"`
			Extensions struct {
				Code       string `json:"code"`
				Limit      string `json:"limit"`
				RetryAfter int    `json:"retry_after_seconds"`
				RetryAt    string `json:"retry_at"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	requireNoError(t, json.Unmarshal([]byte(body), &e))
	wantAt := start.Truncate(time.Minute).Add(time.Hour)
	wantWait := int(wantAt.Sub(v.clock.Now()) / time.Second)
	if len(e.Errors) != 1 {
		t.Fatalf("refusal %s", body)
	}
	x := e.Errors[0]
	if x.Extensions.Code != "AQMAS_RATE_LIMITED" || x.Extensions.Limit != "host_calls_per_hour" || x.Extensions.RetryAt != wantAt.UTC().Format(time.RFC3339) ||
		x.Extensions.RetryAfter < wantWait || x.Extensions.RetryAfter > wantWait+1 || resp.Header.Get("Retry-After") != fmt.Sprint(x.Extensions.RetryAfter) ||
		!strings.Contains(x.Message, "3 Linear calls in the last hour, its cap of 3") || !strings.Contains(x.Message, "a new grant does not reset it") || !strings.Contains(x.Message, wantAt.UTC().Format("15:04")+" UTC") {
		t.Fatalf("refusal %s (Retry-After %s; want %s, %d s)", body, resp.Header.Get("Retry-After"), wantAt.UTC().Format(time.RFC3339), wantWait)
	}
	// Every grant of the host is refused; the refusals are audited once a minute.
	if resp, _ := v.linCall(v.agent, g1, read); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the first grant past the cap: %d", resp.StatusCode)
	}
	capAudits := func() int {
		var c int
		requireNoError(t, v.s.store.DB().QueryRow(`SELECT count(*) FROM audit WHERE action='linear_call_refused' AND instr(detail,'host_calls_per_hour:')>0`).Scan(&c))
		return c
	}
	if c := capAudits(); c != 1 {
		t.Fatalf("%d audits of the cap", c)
	}
	v.clock.Advance(time.Minute)
	if resp, _ := v.linCall(v.agent, g1, read); resp.StatusCode != http.StatusTooManyRequests || capAudits() != 2 || !v.audited("linear_call_refused", "suppressed=1") {
		t.Fatalf("the next minute: %d, %d audits", resp.StatusCode, capAudits())
	}
	// The owner sees the count on the grant cards, the host with aqmas linear show.
	var state struct {
		Linear []api.LinOwnerRequest `json:"linear"`
	}
	mustStatus(t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &state), 200)
	if len(state.Linear) != 2 {
		t.Fatalf("owner list %+v", state.Linear)
	}
	for _, o := range state.Linear {
		if u := o.HostUsage; u.Calls != 3 || u.CallsCap != 3 || u.Points <= 0 || u.PointsCap != linaccess.DefaultHostPointsPerHour {
			t.Fatalf("owner's usage %+v", u)
		}
	}
	var grants api.LinGrantList
	mustStatus(t, "grants", v.host(v.agent, "GET", "/v2/linear/grants?path="+path, nil, &grants), 200)
	if grants.HostUsage == nil || grants.HostUsage.Calls != 3 || grants.HostUsage.CallsCap != 3 {
		t.Fatalf("host's usage %+v", grants.HostUsage)
	}
	// An hour after the first minute its two calls leave the window, the third (a minute later)
	// stays: two calls pass again, not three.
	v.clock.Advance(wantAt.Sub(v.clock.Now()))
	for i := range 2 {
		if resp, body := v.linCall(v.agent, g2, read); resp.StatusCode != 200 {
			t.Fatalf("an hour later, call %d: %d %s", i, resp.StatusCode, body)
		}
	}
	if resp, _ := v.linCall(v.agent, g2, read); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the window rolls by the minute: %d", resp.StatusCode)
	}

	// The points cap: a call that would pass it is refused, a smaller one still fits.
	v.s.cfg.Linear.HostCallsPerHour, v.s.cfg.Linear.HostPointsPerHour = 100, linaccess.MaxComplexity
	v.clock.Advance(2 * time.Hour)
	g3 := grantOf(ask().ID)
	big := `{"query":"{ issues(first: 250) { nodes { id labels(first: 20) { nodes { id name } } } } }"}`
	need, err := linscope.Classify([]byte(big))
	requireNoError(t, err)
	if need.Points*2 <= linaccess.MaxComplexity || need.Points > linaccess.MaxComplexity {
		t.Fatalf("the big query is %d points", need.Points)
	}
	if resp, body := v.linCall(v.agent, g3, big); resp.StatusCode != 200 {
		t.Fatalf("a big call: %d %s", resp.StatusCode, body)
	}
	resp, body = v.linCall(v.agent, g3, big)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, `"limit":"host_points_per_hour"`) || !strings.Contains(body, "smaller ones may pass sooner") {
		t.Fatalf("a second big call: %d %s", resp.StatusCode, body)
	}
	if resp, body := v.linCall(v.agent, g3, read); resp.StatusCode != 200 {
		t.Fatalf("a small call under the points cap: %d %s", resp.StatusCode, body)
	}
}

// TestLinearHourRetry: the rolling hour's arithmetic.
func TestLinearHourRetry(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 30, 0, time.UTC)
	var h linHour
	h.add(t0, 100)
	h.add(t0.Add(20*time.Second), 100)         // the same minute
	h.add(t0.Add(10*time.Minute), 5000)        // 10:10
	h.add(t0.Add(30*time.Minute), 100)         // 10:30
	h.add(t0.Add(30*time.Minute-time.Hour), 1) // a clock that went back: counted in the last step
	if c, p := h.sum(); c != 5 || p != 5301 || len(h.steps) != 3 {
		t.Fatalf("sum %d %d, %d steps", c, p, len(h.steps))
	}
	now := t0.Add(40 * time.Minute)
	// Calls: 5 with a cap of 4 must lose the 10:00 minute (2 calls): 11:00.
	if got := h.retryAt(now, 4, 1_000_000, 10); !got.Equal(time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("calls: %v", got)
	}
	// Points: 5301 + 1000 under 1500 needs the 10:10 minute gone too: 11:10.
	if got := h.retryAt(now, 100, 1500, 1000); !got.Equal(time.Date(2026, 12, 17, 11, 10, 0, 0, time.UTC)) {
		t.Fatalf("points: %v", got)
	}
	h.prune(time.Date(2026, 12, 17, 11, 10, 0, 0, time.UTC))
	if c, p := h.sum(); c != 2 || p != 101 {
		t.Fatalf("after prune %d %d", c, p)
	}
}

// TestLinearHourByHostName: the hour is counted by host name, so an enrolment that replaces a
// host (a new hosts row with the same name) does not start it again; hosts that have gone
// quiet for an hour are dropped from memory when another host starts counting.
func TestLinearHourByHostName(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	s := &Server{cfg: &config.Config{Linear: config.Linear{HostCallsPerHour: 2}}, now: clk.Now}
	s.lin.rate, s.lin.budget, s.lin.hour, s.lin.capAudit = map[int64]*ghRate{}, map[string]*linBudget{}, map[string]*linHour{}, map[string]*linAuditWindow{}
	need := linaccess.Need{Points: 10}
	for i := range 2 {
		if e := s.linGrantRate(1, "build-1", "g1", need); e != nil {
			t.Fatalf("call %d: %s", i, e.msg)
		}
	}
	// The replacement enrolment: another hosts row, the same name, a new grant.
	if e := s.linGrantRate(2, "build-1", "g2", need); e == nil || e.limit != "host_calls_per_hour" {
		t.Fatalf("a replacement enrolment started the hour again: %+v", e)
	}
	if e := s.linGrantRate(3, "build-2", "g3", need); e != nil {
		t.Fatalf("another host: %s", e.msg)
	}
	if u := s.linHostUsage("build-1"); u.Calls != 2 || u.Points != 20 || u.CallsCap != 2 {
		t.Fatalf("usage %+v", u)
	}
	s.lin.capAudit["build-1"] = &linAuditWindow{start: clk.Now(), audited: true}
	clk.Advance(2 * time.Hour)
	if e := s.linGrantRate(4, "build-3", "g4", need); e != nil {
		t.Fatalf("a third host: %s", e.msg)
	}
	if len(s.lin.hour) != 1 || s.lin.hour["build-3"] == nil || len(s.lin.capAudit) != 0 {
		t.Fatalf("quiet hosts kept: %d hours, %d audit windows", len(s.lin.hour), len(s.lin.capAudit))
	}
}

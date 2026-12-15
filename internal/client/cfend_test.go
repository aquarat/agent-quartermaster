package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// handleCFEnd plays POST /v1/cf/grants/{id}/end: the host's own grant, on the named item
// when one is named, and still active.
func (f *fakeServer) handleCFEnd(w http.ResponseWriter, r *http.Request) {
	host, ok := f.host(w, r)
	if !ok {
		return
	}
	if f.cf.noEnd {
		http.NotFound(w, r)
		return
	}
	if f.cf.endFail != "" && r.PathValue("id") == f.cf.endFail {
		apiErr(w, 500, "internal", "internal error")
		return
	}
	item := r.URL.Query().Get("item")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, fr := range f.requests {
		g := fr.granted
		if g == nil || g.ID != r.PathValue("id") || g.Cloudflare == nil || fr.host != host || item != "" && g.Cloudflare.Item != item {
			continue
		}
		if fr.revoked || !time.Now().Before(g.NotAfter) {
			apiErr(w, 409, "conflict", "grant no longer active")
			return
		}
		fr.revoked = true
		out := api.CFGrantEnded{ID: g.ID, Item: g.Cloudflare.Item, Scope: g.Cloudflare.Scope, ScopeParams: g.Cloudflare.ScopeParams, Mode: g.Cloudflare.Mode}
		if out.Mode == api.CFModeToken {
			out.Token = api.CFEndTokenDeleted
		}
		writeJSON(w, 200, out)
		return
	}
	apiErr(w, 404, "not_found", "not found")
}

func cfActiveIDs(t *testing.T, e *testEnv) map[string]bool {
	t.Helper()
	_, c, err := e.authedClient()
	if err != nil {
		t.Fatal(err)
	}
	gl, err := c.ActiveGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, g := range gl.Grants {
		out[g.ID] = true
	}
	return out
}

func TestCFEndAllOnItem(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	a1 := f.approveCFItem("agenthost", itemA, api.CFScopeAdmin, nil)
	a2 := f.approveCFItem("agenthost", itemA, api.CFScopeDNSEdit, map[string]string{"zone": "example.com"})
	b1 := f.approveCFItem("agenthost", itemB, api.CFScopeRead, nil)
	other := f.approveCFItem("otherhost", itemA, api.CFScopeRead, nil)

	if err := e.CFEnd(ctx, itemA, nil, false); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
	out := e.stdout.String()
	for _, want := range []string{"ended    " + a1 + " cf.admin on " + itemA, "ended    " + a2 + " cf.dns.edit zone=example.com on " + itemA} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(e.stderr.String(), "ended 2 Cloudflare grant(s) on "+itemA) {
		t.Errorf("stderr %s", e.stderr)
	}
	// aqmas list no longer shows them; the other item's grant and the other host's stay.
	act := cfActiveIDs(t, e)
	if act[a1] || act[a2] || !act[b1] {
		t.Fatalf("active after end: %v", act)
	}
	if f.requests[strings.TrimPrefix(other, "G")].revoked {
		t.Fatal("another host's grant was ended")
	}
	// A call with an ended grant is refused.
	reset(e)
	err := e.CFAPI(ctx, CFAPIOptions{Method: "GET", Path: "/zones", Grants: []string{a1}, Item: itemA})
	if ExitCode(err) != ExitDenied {
		t.Fatalf("ended grant used: %v", err)
	}

	// Nothing left on the item: nothing to end, no error.
	reset(e)
	if err := e.CFEnd(ctx, itemA, nil, true); err != nil {
		t.Fatal(err)
	}
	var res CFEndResult
	if err := json.Unmarshal(e.stdout.Bytes(), &res); err != nil || len(res.Ended) != 0 || len(res.NotEnded) != 0 || res.Item != itemA {
		t.Fatalf("json %v %s", err, e.stdout)
	}
}

func TestCFEndNamedGrants(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	a1 := f.approveCFItem("agenthost", itemA, api.CFScopeAdmin, nil)
	a2 := f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	b1 := f.approveCFItem("agenthost", itemB, api.CFScopeRead, nil)
	other := f.approveCFItem("otherhost", itemA, api.CFScopeRead, nil)
	expired := f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	f.requests[strings.TrimPrefix(expired, "G")].granted.NotAfter = time.Now().Add(-time.Minute)

	// One grant: only that one ends.
	if err := e.CFEnd(ctx, itemA, []string{a1}, false); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
	if act := cfActiveIDs(t, e); act[a1] || !act[a2] || !act[b1] {
		t.Fatalf("active after ending one: %v", act)
	}

	// Already expired: skipped, not an error.
	reset(e)
	if err := e.CFEnd(ctx, itemA, []string{expired}, true); err != nil {
		t.Fatal(err)
	}
	var res CFEndResult
	if err := json.Unmarshal(e.stdout.Bytes(), &res); err != nil || len(res.Ended) != 0 || len(res.NotEnded) != 1 || res.NotEnded[0] != (CFNotEnded{ID: expired, Reason: "not_active"}) {
		t.Fatalf("expired: %v %s", err, e.stdout)
	}

	// Another host's grant, and this host's grant on another item: not found (exit 1); the
	// grant named with them is still ended.
	reset(e)
	err := e.CFEnd(ctx, itemA, []string{other, b1, a2}, false)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != "not_found" || ExitCode(err) != ExitError || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), b1) {
		t.Fatalf("foreign grants: %v", err)
	}
	if !strings.Contains(e.stdout.String(), "skipped  "+other+": not found (not this host's grant, or not on "+itemA+")") {
		t.Errorf("stdout %s", e.stdout)
	}
	if act := cfActiveIDs(t, e); act[a2] || !act[b1] {
		t.Fatalf("active after the mixed call: %v", act)
	}
	if f.requests[strings.TrimPrefix(other, "G")].revoked {
		t.Fatal("another host's grant was ended")
	}

	if err := e.CFEnd(ctx, itemA, []string{"not an id"}, false); ExitCode(err) != ExitUsage {
		t.Fatalf("bad id: %v", err)
	}
}

func TestCFEndNoItem(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	a1 := f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	b1 := f.approveCFItem("agenthost", itemB, api.CFScopeRead, nil)
	// Grants on two items and no path: name the item.
	err := e.CFEnd(ctx, "", nil, false)
	if ExitCode(err) != ExitUsage || !strings.Contains(err.Error(), "name the item") {
		t.Fatalf("two items, no path: %v", err)
	}
	if act := cfActiveIDs(t, e); !act[a1] || !act[b1] {
		t.Fatal("ended without a path")
	}
	// One item: its grants end without a path.
	if err := e.CFEnd(ctx, itemB, nil, false); err != nil {
		t.Fatal(err)
	}
	reset(e)
	if err := e.CFEnd(ctx, "", nil, false); err != nil {
		t.Fatal(err)
	}
	if act := cfActiveIDs(t, e); act[a1] {
		t.Fatal("the only item's grant was not ended")
	}
	if !strings.Contains(e.stderr.String(), "ended 1 Cloudflare grant(s) on "+itemA) {
		t.Errorf("stderr %s", e.stderr)
	}
}

func TestCFEndTokenGrantDropsCache(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	spec, _ := ParseCFSpec("cf.dns.edit", []string{"zone=example.com"})
	spec.Item = itemA
	if _, err := e.CFToken(ctx, CFTokenOptions{Spec: spec, Why: "deploy", Print: true}, nil); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
	gid := f.requests["REQ0001"].granted.ID
	cached := filepath.Join(e.Paths.CacheDir, cfTokenDirName, gid+".json")
	if _, err := os.Stat(cached); err != nil {
		t.Fatalf("token not cached: %v", err)
	}
	reset(e)
	if err := e.CFEnd(ctx, itemA, nil, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.stdout.String(), "ended    "+gid+" cf.dns.edit zone=example.com (token) on "+itemA+"; child token deleted at Cloudflare") {
		t.Errorf("stdout %s", e.stdout)
	}
	if _, err := os.Stat(cached); !os.IsNotExist(err) {
		t.Fatalf("cached token kept: %v", err)
	}
}

func TestCFEndOlderBroker(t *testing.T) {
	f, e := cfEnv(t)
	f.cf.noEnd = true
	f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	err := e.CFEnd(context.Background(), itemA, nil, false)
	if err == nil || !strings.Contains(err.Error(), "older") || !strings.Contains(err.Error(), "revoke") {
		t.Fatalf("older broker: %v", err)
	}
}

func TestCFRequestPrintsEnd(t *testing.T) {
	_, e := cfEnv(t)
	spec, _ := ParseCFSpec("cf.admin", nil)
	spec.Item = itemA
	if err := e.CFRequestCmd(context.Background(), spec, 0, "fix the tunnel", false); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
	if !strings.Contains(e.stdout.String(), "end      aqmas cf end "+itemA+" --grant GREQ0001") {
		t.Errorf("stdout %s", e.stdout)
	}
	if !strings.Contains(e.stderr.String(), "cf.admin is the widest scope there is: end it with `aqmas cf end "+itemA+" --grant GREQ0001`") {
		t.Errorf("stderr %s", e.stderr)
	}
}

// An error part-way through still reports the grants already ended (and still drops them).
func TestCFEndReportsEndedBeforeAnError(t *testing.T) {
	f, e := cfEnv(t)
	a1 := f.approveCFItem("agenthost", itemA, api.CFScopeAdmin, nil)
	a2 := f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	f.cf.endFail = a2
	err := e.CFEnd(context.Background(), itemA, []string{a1, a2}, false)
	if err == nil || ExitCode(err) == ExitOK {
		t.Fatalf("error lost: %v", err)
	}
	if !strings.Contains(e.stdout.String(), "ended    "+a1+" cf.admin on "+itemA) {
		t.Errorf("ended grant not reported: %s", e.stdout)
	}
	if !strings.Contains(e.stderr.String(), "ended 1 Cloudflare grant(s) on "+itemA+" before the error") {
		t.Errorf("stderr %s", e.stderr)
	}
	// Nothing ended before the error: nothing printed but the error.
	reset(e)
	if err := e.CFEnd(context.Background(), itemA, []string{a2}, true); err == nil {
		t.Fatal("error lost")
	}
	if e.stdout.Len() != 0 {
		t.Errorf("stdout %s", e.stdout)
	}
}

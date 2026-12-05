package client

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Cloudflare items (decision 261205-093808-01 items 6 and 9): the item's path in every
// request, its echo, one item's grants per call.

const (
	itemA = "acme/cloudflare/main"
	itemB = "client-b/dns/prod"
)

func TestIsCFItemPath(t *testing.T) {
	for _, p := range []string{itemA, itemB, "personal/dns-cdn/proxy", "a/b/c"} {
		if !IsCFItemPath(p) {
			t.Errorf("%q is a path", p)
		}
	}
	for _, p := range []string{"cf.read", "cf.dns.edit", "GET", "/zones", "/zones/x/y", "zones/x/y/z", "a/b", "Acme/x/y", "a//c", "a/b/c/", "-a/b/c",
		"https://api.cloudflare.com/client/v4/zones", "zone=example.com", "a/b/c d", ""} {
		if IsCFItemPath(p) {
			t.Errorf("%q is not a path", p)
		}
	}
}

func TestCFRequestItemEcho(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	cfg, c, err := e.authedClient()
	if err != nil {
		t.Fatal(err)
	}

	// A broker that predates items answers without the item: refused, the pending request
	// withdrawn, nothing waited for.
	f.cf.noEcho = true
	_, err = e.RequestCF(ctx, c, cfg, []CFRequestSpec{{Scope: "cf.dns.edit", Params: map[string]string{"zone": "example.com"}, Item: itemA}}, 0, "add a record")
	if err == nil || !strings.Contains(err.Error(), "older") || !strings.Contains(err.Error(), itemA) {
		t.Fatalf("no echo accepted: %v", err)
	}
	if fr := f.requests["REQ0001"]; fr == nil || !fr.cancelled || fr.req.Cloudflare.Item != itemA {
		t.Fatalf("request not sent with the item, or not withdrawn: %+v", fr)
	}

	// The broker echoes it: the grant names the item.
	f.cf.noEcho = false
	reset(e)
	sts, err := e.RequestCF(ctx, c, cfg, []CFRequestSpec{{Scope: api.CFScopeRead, Item: itemA}}, 0, "list zones")
	if err != nil {
		t.Fatal(err)
	}
	if sts[0].Grant.Cloudflare.Item != itemA || !strings.Contains(e.stderr.String(), "on "+itemA) {
		t.Errorf("grant %+v stderr %s", sts[0].Grant.Cloudflare, e.stderr)
	}

	// Without a path nothing is sent and no echo is needed (an older broker works as before).
	f.cf.noEcho = true
	if _, err := e.RequestCF(ctx, c, cfg, []CFRequestSpec{{Scope: api.CFScopeRead}}, 0, "list zones"); err != nil {
		t.Fatal(err)
	}
	if f.requests["REQ0003"].req.Cloudflare.Item != "" {
		t.Error("an item was sent without a path")
	}

	// The catalogue of a named item must name it back.
	if err := e.CFScopes(ctx, itemA, false); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("catalogue without echo: %v", err)
	}
	f.cf.noEcho = false
	reset(e)
	if err := e.CFScopes(ctx, itemA, false); err != nil || !strings.Contains(e.stdout.String(), "item     "+itemA) ||
		!strings.Contains(e.stdout.String(), "aqmas cf request "+itemA+" SCOPE") {
		t.Fatalf("%v %s", err, e.stdout)
	}
}

func TestCFAPIOneItemPerCall(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	ga := f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	gb := f.approveCFItem("agenthost", itemB, api.CFScopeRead, nil)

	// Without a path, grants on two items: refused here, nothing sent.
	err := e.CFAPI(ctx, CFAPIOptions{Method: "GET", Path: "/zones"})
	if ExitCode(err) != ExitUsage || !strings.Contains(err.Error(), "name the item") || !strings.Contains(err.Error(), itemA) || !strings.Contains(err.Error(), itemB) {
		t.Fatalf("two items without a path: %v", err)
	}
	if len(f.cf.itemHeaders) != 0 {
		t.Fatal("a call went out")
	}

	// With a path: only that item's grant, and X-Aqmas-Item.
	reset(e)
	if err := e.CFAPI(ctx, CFAPIOptions{Method: "GET", Path: "/zones", Item: itemB}); err != nil {
		t.Fatalf("%v %s", err, e.stderr)
	}
	if !strings.Contains(e.stderr.String(), "grant used: "+gb) || f.cf.itemHeaders[0] != itemB {
		t.Errorf("stderr %s headers %q", e.stderr, f.cf.itemHeaders)
	}
	_, c, _ := e.authedClient()
	gs, err := c.ActiveCFProxyGrants(ctx, itemA)
	if err != nil || len(gs) != 1 || gs[0].ID != ga {
		t.Fatalf("item filter: %v %+v", err, gs)
	}

	// The shim serves one item: only its grants, its header.
	s := startShim(t, f, e, ShimOptions{Item: itemA})
	if g := s.Grants(); len(g) != 1 || g[0] != ga {
		t.Fatalf("shim grants %q", g)
	}
	resp, _ := shimDo(t, s, "GET", "/zones", s.Bearer(), nil, nil)
	if resp.StatusCode != 200 || f.cf.itemHeaders[len(f.cf.itemHeaders)-1] != itemA {
		t.Errorf("shim call %d headers %q", resp.StatusCode, f.cf.itemHeaders)
	}
	// A shim without an item cannot start on two items' grants.
	_, c2, _ := e.authedClient()
	if _, err := e.StartShim(ctx, c2, ShimOptions{}); ExitCode(err) != ExitUsage {
		t.Errorf("shim on two items: %v", err)
	}

	// A broker that ignores X-Aqmas-Item: refused, not served by its own item.
	f.cf.noEcho = true
	reset(e)
	if err := e.CFAPI(ctx, CFAPIOptions{Method: "GET", Path: "/zones", Item: itemA}); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("no echo: %v", err)
	}
	if e.stdout.Len() != 0 {
		t.Errorf("body printed from a broker that served another item: %s", e.stdout)
	}

	// Refusal codes of items stop like other refusals.
	for _, code := range []string{api.CFErrMixedItems, api.ErrHeld} {
		if !(CFInfo{Error: code}).IsRefusal() {
			t.Errorf("%s is not a refusal", code)
		}
	}
	if ExitCode(&APIError{Code: api.ErrHeld, HTTPStatus: 409}) != ExitDenied {
		t.Error("held is not exit 3")
	}
}

func TestCFTokenCacheKeyedByItem(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	spec, _ := ParseCFSpec("cf.dns.edit", []string{"zone=example.com"})
	if _, err := e.CFToken(ctx, CFTokenOptions{Spec: spec, Why: "terraform"}, nil); err != nil {
		t.Fatal(err)
	}
	// The same scope on a named item never reuses the token cached without one.
	spec.Item = itemA
	if _, err := e.CFToken(ctx, CFTokenOptions{Spec: spec, Why: "terraform"}, nil); err != nil {
		t.Fatal(err)
	}
	if f.created != 2 || f.requests["REQ0002"].req.Cloudflare.Item != itemA {
		t.Fatalf("created %d", f.created)
	}
	var cached cachedCFToken
	data, _ := os.ReadFile(filepath.Join(e.Paths.CacheDir, cfTokenDirName, "GREQ0002.json"))
	if json.Unmarshal(data, &cached) != nil || cached.Item != itemA {
		t.Fatalf("cache %+v", cached)
	}
	// Now reused for that item.
	if _, err := e.CFToken(ctx, CFTokenOptions{Spec: spec, Why: "terraform"}, nil); err != nil || f.created != 2 {
		t.Fatalf("not reused: %v created %d", err, f.created)
	}
}

func TestCFItemsAndSnapshotsOfAnItem(t *testing.T) {
	f, e := cfEnv(t)
	ctx := context.Background()
	if err := e.CFItems(ctx, false); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("404: %v", err)
	}
	f.cf.items = []api.CFItemInfo{{Path: itemA, Title: "Acme \x1b[2J", AccountID: testAccount, AccountName: "Acme", Zones: []string{"acme.example"}, Tunnels: []string{}, D1Databases: []string{}},
		{Path: itemB, Title: "Client B", AccountID: testAccount, Zones: []string{"acme.example"}, Held: "its token reaches another account"}}
	reset(e)
	if err := e.CFItems(ctx, false); err != nil {
		t.Fatal(err)
	}
	out := e.stdout.String()
	if !strings.Contains(out, itemA) || !strings.Contains(out, "(Acme)") || !strings.Contains(out, "HELD: its token") || strings.Contains(out, "\x1b") {
		t.Errorf("items:\n%s", out)
	}
	reset(e)
	if err := e.CFItems(ctx, true); err != nil || !strings.Contains(e.stdout.String(), `"path": "`+itemB+`"`) {
		t.Fatalf("json: %v %s", err, e.stdout)
	}

	f.approveCFItem("agenthost", itemA, api.CFScopeRead, nil)
	if err := e.CFSnapshotList(ctx, itemA, "", "", "", false); err != nil {
		t.Fatal(err)
	}
	if err := e.CFSnapshotList(ctx, "", "", "", "", false); err != nil {
		t.Fatal(err)
	}
	if len(f.cf.snapItems) != 2 || f.cf.snapItems[0] != itemA || f.cf.snapItems[1] != "" {
		t.Errorf("snapshot item queries %q", f.cf.snapItems)
	}
}

func TestLsShowsCloudflareFacts(t *testing.T) {
	c := api.HostCredential{Kind: "cloudflare-proxy", Cloudflare: &api.CFItemInfo{AccountID: testAccount, AccountName: "Acme", Zones: []string{"a.example", "b.example"}}}
	if got := holds(c); got != "by scope; account "+testAccount+" (Acme); zones a.example,b.example" {
		t.Errorf("holds %q", got)
	}
	if holds(api.HostCredential{Kind: "cloudflare-proxy"}) != "by scope" {
		t.Error("an older broker's item")
	}
	if got := NeedsScopeCommandFor(itemA, "cf.dns.edit zone=example.com"); got != `aqmas cf request `+itemA+` cf.dns.edit zone=example.com --why "..."` {
		t.Errorf("hint %q", got)
	}
}

package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
)

// pageAcceptsDescriptor applies the checks parseDescriptor (web/src/buckets.ts) makes of a
// bucket-open descriptor's bucket list, and its canonical-form check: the page refuses a card
// whose descriptor fails any of them (issue #10: "Invalid bucket entry").
func pageAcceptsDescriptor(t *testing.T, text string) []descriptorBucket {
	t.Helper()
	if len(text) > 65536 {
		t.Fatalf("descriptor of %d bytes", len(text))
	}
	var generic map[string]any
	if err := json.Unmarshal([]byte(text), &generic); err != nil {
		t.Fatal(err)
	}
	if again, err := reviewJSON(generic); err != nil || again != text {
		t.Fatalf("descriptor is not canonical: %s", text)
	}
	var d struct {
		Buckets []descriptorBucket `json:"buckets"`
	}
	if err := json.Unmarshal([]byte(text), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Buckets) == 0 || len(d.Buckets) > 512 {
		t.Fatalf("%d buckets", len(d.Buckets))
	}
	for _, b := range d.Buckets {
		if b.Kind == "" || len(b.Kind) > 256 || len(b.Label) > 1024 || !utf8.ValidString(b.Label) {
			t.Fatalf("bucket kind or label refused: %+v", b)
		}
		if b.Hold == "" || len(b.Hold) > maxHoldText || !utf8.ValidString(b.Hold) {
			t.Fatalf("bucket hold refused by the page (%d bytes): %q", len(b.Hold), b.Hold)
		}
	}
	return d.Buckets
}

func TestHoldsText(t *testing.T) {
	rule := func(n int) bucketHold {
		h := ghStandingHold(fmt.Sprintf("01J0000000000000000000R%03d", n), time.Unix(1e9, 0))
		h.Reason, h.Many = "re-arms GitHub don't-ask-again rule "+ref(h.Ref), "re-arms %d GitHub don't-ask-again rules"
		return h
	}
	// One of a kind keeps its own reason.
	if got, cut := holdsText([]bucketHold{instantHold(), ghGrantHold("a", time.Time{}), rule(1)}); cut || got != "instant (this approval only); GitHub grant; re-arms GitHub don't-ask-again rule "+ref(rule(1).Ref) {
		t.Fatalf("one rule: %q", got)
	}
	// Several are counted once, where the first was; other holds keep their place.
	holds := []bucketHold{instantHold(), ghGrantHold("a", time.Time{}), ghStandingHold("new", time.Time{})}
	for i := range 7 {
		holds = append(holds, rule(i))
	}
	if got, cut := holdsText(holds); cut || got != "instant (this approval only); GitHub grant; GitHub don't-ask-again rule; re-arms 7 GitHub don't-ask-again rules" {
		t.Fatalf("seven rules: %q", got)
	}
	// Every hold kind that repeats is counted (Reopen lists a bucket's live users).
	live := []bucketHold{ghGrantHold("a", time.Time{}), ghGrantHold("b", time.Time{}), ghStandingHold("a", time.Time{}), ghStandingHold("b", time.Time{}), fjGrantHold("c", time.Time{})}
	if got, _ := holdsText(live); got != "2 GitHub grants; 2 GitHub don't-ask-again rules; Forgejo grant" {
		t.Fatalf("live users: %q", got)
	}
	// Distinct reasons that still run long are cut at a UTF-8 boundary, with an ellipsis.
	var long []bucketHold
	for i := range 40 {
		long = append(long, bucketHold{Kind: "standing", Ref: fmt.Sprint(i), Reason: fmt.Sprintf("rule für Ünïcödé %d", i)})
	}
	got, cut := holdsText(long)
	if !cut || len(got) > maxHoldText || !utf8.ValidString(got) || !strings.HasSuffix(got, "…") || strings.HasSuffix(got, "; …") {
		t.Fatalf("cut: %d bytes, %q", len(got), got)
	}
	for _, s := range []string{strings.Repeat("é", 200), strings.Repeat("x", 255) + "é", strings.Repeat("😀", 100), strings.Repeat("\xff", 300)} {
		c, _ := clipText(s, maxHoldText)
		if len(c) > maxHoldText || !utf8.ValidString(c) {
			t.Fatalf("clip of %q: %d bytes, valid %v", s[:8], len(c), utf8.ValidString(c))
		}
		// What encoding/json writes decodes to the same bytes: the page counts those.
		b, _ := json.Marshal(c)
		var back string
		if err := json.Unmarshal(b, &back); err != nil || back != c {
			t.Fatalf("json changed the clipped text: %q", back)
		}
	}
	if c, cut := clipText(strings.Repeat("x", maxHoldText), maxHoldText); cut || len(c) != maxHoldText {
		t.Fatal("a text at the limit was cut")
	}
}

// addLiveRules adds n live don't-ask-again rules on the item of request id, approved for the
// "other" host (rules of every host are re-armed), by copying the pending request's row.
func addLiveRules(t *testing.T, v *vaultEnv, table, id string, n int) []string {
	t.Helper()
	now := v.s.now()
	var out []string
	for range n {
		rid := ids.New()
		_, err := v.s.store.DB().Exec(`INSERT INTO `+table+`(id,host,set_id,binding,peer,reason,access,ttl,created,deadline,status,grant_id,granted,gttl,until_ms,standing_until)
			SELECT ?,(SELECT id FROM hosts WHERE name='other'),set_id,binding,peer,reason,access,ttl,created,deadline,'approved',?,access,ttl,?,? FROM `+table+` WHERE id=?`,
			rid, ids.New(), now.Add(time.Hour).UnixMilli(), now.Add(24*time.Hour).UnixMilli(), id)
		requireNoError(t, err)
		out = append(out, rid)
	}
	return out
}

// heldRefs counts the pool's holds whose ref starts with prefix and names one of ids.
func heldRefs(v *vaultEnv, prefix string, ids []string) int {
	n := 0
	for _, hs := range v.s.seal.pool.allHolds() {
		for _, h := range hs {
			for _, id := range ids {
				if h.Ref == prefix+id {
					n++
				}
			}
		}
	}
	return n
}

// Issue #10: with 12 live don't-ask-again rules on the item, an approval's card still fits the
// page (the hold names the rules once, with their number), and the tap re-arms every rule.
func TestGitHubManyRulesFitTheCard(t *testing.T) {
	v := newVault(t)
	srv := httptest.NewServer(&ghUpstream{})
	t.Cleanup(srv.Close)
	v.s.gh.base = srv.URL
	const id = "dddddddddddddddddddddddddddddddd"
	path := "client-a/paas/gh"
	v.ghCreate(id, "gh", ghMainToken, "")
	req, st := v.ghAsk(v.agent, path, []string{"acme/web"}, "read", nil, 600)
	mustStatus(t, "request", st, 200)
	rules := addLiveRules(t, v, "gh_requests", req.ID, 12)
	v.lock() // a closed bucket: the tap must re-arm the rules

	var r vaultReviewResp
	mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "github-approve", "id": req.ID, "repositories": []string{"acme/web"}, "level": "read", "ttl_seconds": 600}, &r), 200)
	if r.Open == nil {
		t.Fatal("no open descriptor")
	}
	bs := pageAcceptsDescriptor(t, r.Open.Descriptor)
	if want := "instant (this approval only); GitHub grant; re-arms 12 GitHub don't-ask-again rules"; bs[0].Hold != want {
		t.Fatalf("hold %q, want %q", bs[0].Hold, want)
	}
	mustStatus(t, "approve", v.tap(r, nil), 200)
	if n := heldRefs(v, "ghstanding:", rules); n != 12 {
		t.Fatalf("%d of 12 rules re-armed", n)
	}
}

func TestForgejoManyRulesFitTheCard(t *testing.T) {
	v := newVault(t)
	_, base := newForgejo(t, v)
	const id = "ffffffffffffffffffffffffffffffff"
	path := "client-a/paas/fj"
	v.fjCreate(id, "fj", base, fjaccess.DefaultBounds())
	b := v.fjBinding(v.agent, path)
	var req api.FJRequest
	mustStatus(t, "request", v.host(v.agent, "POST", "/v2/forgejo/requests", api.FJRequestIn{Binding: b, Reason: "test forgejo", Repositories: []string{"aquarat/web"}, Level: "read", TTLSeconds: 600}, &req), 200)
	rules := addLiveRules(t, v, "fj_requests", req.ID, 12)
	v.lock()

	var r vaultReviewResp
	mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "forgejo-approve", "id": req.ID, "repositories": []string{"aquarat/web"}, "level": "read", "ttl_seconds": 600}, &r), 200)
	if r.Open == nil {
		t.Fatal("no open descriptor")
	}
	bs := pageAcceptsDescriptor(t, r.Open.Descriptor)
	if want := "instant (this approval only); Forgejo grant; re-arms 12 Forgejo don't-ask-again rules"; bs[0].Hold != want {
		t.Fatalf("hold %q, want %q", bs[0].Hold, want)
	}
	mustStatus(t, "approve", v.tap(r, nil), 200)
	if n := heldRefs(v, "fjstanding:", rules); n != 12 {
		t.Fatalf("%d of 12 rules re-armed", n)
	}
}

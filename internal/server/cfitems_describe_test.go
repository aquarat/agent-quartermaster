//go:build linux

package server

import (
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
)

// Descriptions of Cloudflare items: their kind is cloudflare-proxy (the owner's text, the
// host's proposal and --show), --show follows what the catalogue lists (listing on, served),
// and a removed item's descriptions and pending proposals go with it.
func TestCFItemsDescriptions(t *testing.T) {
	c := threeItems(t)
	ctx := t.Context()
	for _, set := range []string{cfItemA, cfItemB, cfItemC} {
		dt, err := c.s.store.Q().DescribeTarget(ctx, set)
		requireNoError(t, err)
		if dt.Kind != "cloudflare-proxy" {
			t.Fatalf("%s described as %s", set, dt.Kind)
		}
	}
	// The owner describes A (the signed text says cloudflare-proxy: describeOwner checks the
	// target fields it signs, with the kind DescribeTarget gives).
	if st, fin := c.describeOwner(cfItemA, describe.Description{Text: "Acme DNS.", Facts: []describe.Fact{{Label: "Cloudflare login", Value: "ops@example.com"}}}); st != 200 || fin != 200 {
		t.Fatalf("owner's description: %d %d", st, fin)
	}
	// A host proposes one for C.
	p, st, body := c.proposeDescription(c.agent, describe.ProposalRequest{Path: pathC, Text: str("Acme's second zone.")})
	if st != 200 || p.Kind != "cloudflare-proxy" {
		t.Fatalf("proposal: %d %s", st, body)
	}
	// --show: listing on and served.
	var show describe.Show
	mustStatus(t, "show A", c.host(c.agent, "GET", "/v2/describe?path="+pathA, nil, &show), 200)
	if show.Kind != "cloudflare-proxy" || show.Description == nil || show.Description.Text != "Acme DNS." {
		t.Fatalf("show A: %+v", show)
	}
	// Held: not listed.
	c.s.cfItemHoldToken(ctx, c.s.cfItems().bySet[cfItemA], "its token reaches account "+cfAcct2+", not the item's")
	if st := c.host(c.agent, "GET", "/v2/describe?path="+pathA, nil, nil); st != 404 {
		t.Fatalf("show a held item: %d", st)
	}
	// Listing off: not listed.
	if st := c.host(c.other, "GET", "/v2/describe?path="+pathB, nil, nil); st != 200 {
		t.Fatalf("show B, listing on: %d", st)
	}
	_, err := c.s.store.DB().Exec(`UPDATE org_flags SET discovery=0 WHERE org_id=?`, cfOrgB)
	requireNoError(t, err)
	if st := c.host(c.other, "GET", "/v2/describe?path="+pathB, nil, nil); st != 404 {
		t.Fatalf("show B, listing off: %d", st)
	}
	// Removing C forgets what was written about it: its description and the pending proposal.
	if st, fin := c.describeOwner(cfItemC, describe.Description{Text: "To go."}); st != 200 || fin != 200 {
		t.Fatalf("owner's description of C: %d %d", st, fin)
	}
	p2, st, _ := c.proposeDescription(c.agent, describe.ProposalRequest{Path: pathC, Text: str("Another.")})
	mustStatus(t, "proposal for C", st, 200)
	x := c.s.cfItems().bySet[cfItemC]
	_, _, st = c.change(api.CFItemChange{Action: "remove", SetID: cfItemC, ChainSHA: x.SHA})
	mustStatus(t, "remove C", st, 200)
	if n := c.count(`SELECT count(*) FROM item_descriptions WHERE set_id=?`, cfItemC); n != 0 {
		t.Fatalf("%d descriptions of a removed item", n)
	}
	if n := c.count(`SELECT count(*) FROM describe_proposals WHERE set_id=? AND status='pending'`, cfItemC); n != 0 {
		t.Fatal("a proposal for a removed item still waits")
	}
	if got := c.describeProposal(c.agent, p2.ID); got.Status != "expired" || got.EndNote != describe.EndRemoved {
		t.Fatalf("the proposal after removal: %+v", got)
	}
	if !c.audited("describe_proposal_expire", pathC+" host=workload note="+describe.EndRemoved) {
		t.Fatal("the proposal's end is not audited")
	}
	// A's description stays.
	if _, d := c.itemDescription(cfItemA); d == nil || d.Text != "Acme DNS." {
		t.Fatalf("A's description: %+v", d)
	}
}

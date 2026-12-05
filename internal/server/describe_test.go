//go:build linux

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/envset"
)

const secretSet = "dddddddddddddddddddddddddddddd11"

type describeState struct {
	Descriptions []struct {
		SetID       string         `json:"set_id"`
		Path        string         `json:"path"`
		Kind        string         `json:"kind"`
		Revision    int            `json:"revision"`
		Description *describe.Item `json:"description"`
	} `json:"descriptions"`
	Proposals []describeOwnerProposal `json:"describe_proposals"`
}

func (v *vaultEnv) describeState() describeState {
	v.t.Helper()
	var s describeState
	mustStatus(v.t, "vault state", v.web("GET", "/api/ui/seal/vault/state", nil, &s), 200)
	if s.Descriptions == nil || s.Proposals == nil {
		v.t.Fatal("vault state has no descriptions or proposals list")
	}
	return s
}

func (v *vaultEnv) itemDescription(set string) (string, *describe.Item) {
	v.t.Helper()
	for _, d := range v.describeState().Descriptions {
		if d.SetID == set {
			return d.Kind, d.Description
		}
	}
	v.t.Fatalf("no item %s", set)
	return "", nil
}

// describeOwner runs the owner's own edit, checking the canonical as the page does.
func (v *vaultEnv) describeOwner(set string, d describe.Description) (int, int) {
	v.t.Helper()
	cur := 0
	var old describe.Description
	var target map[string]any
	var path string
	for _, x := range v.describeState().Descriptions {
		if x.SetID == set {
			if x.Description != nil {
				cur, old = x.Description.Revision, x.Description.Description
			}
			path = x.Path
		}
	}
	t, err := v.s.store.Q().DescribeTarget(v.t.Context(), set)
	requireNoError(v.t, err)
	target = targetFields(t.VaultTarget)
	var r vaultReviewResp
	st := v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": set, "description_revision": cur, "text": d.Text, "url": d.URL, "facts": d.Normal().Facts}, &r)
	if st != 200 {
		return st, 0
	}
	v.expect(r, "describe", set, with(target, "path", path, "old", descMap(old.Normal()), "old_revision", cur, "new", descMap(d.Normal()), "result_revision", cur+1))
	return st, v.tap(r, nil)
}

func (v *vaultEnv) proposeDescription(c *http.Client, in describe.ProposalRequest) (describe.Proposal, int, string) {
	v.t.Helper()
	if in.Reason == "" {
		in.Reason = "record what this item is for"
	}
	raw, _ := json.Marshal(in)
	resp, err := c.Post(v.env.agent.URL+"/v2/describe/proposals", "application/json", strings.NewReader(string(raw)))
	requireNoError(v.t, err)
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	var p describe.Proposal
	if resp.StatusCode == 200 {
		requireNoError(v.t, json.Unmarshal([]byte(b.String()), &p))
	}
	return p, resp.StatusCode, b.String()
}

func (v *vaultEnv) describeProposal(c *http.Client, id string) describe.Proposal {
	v.t.Helper()
	var p describe.Proposal
	mustStatus(v.t, "proposal poll", v.host(c, "GET", "/v2/describe/proposals/"+id, nil, &p), 200)
	return p
}

// decideDescribe runs describe-accept (with what is accepted) or describe-discard.
func (v *vaultEnv) decideDescribe(id, action string, accepted *describe.Description) (string, int, int) {
	v.t.Helper()
	body := map[string]any{"action": action, "id": id}
	if accepted != nil {
		body["text"], body["url"], body["facts"] = accepted.Text, accepted.URL, accepted.Normal().Facts
	}
	var r vaultReviewResp
	if st := v.web("POST", "/api/ui/seal/vault/challenge", body, &r); st != 200 {
		return "", st, 0
	}
	return r.Canonical, 200, v.tap(r, nil)
}

func str(s string) *string { return &s }

// The owner's own edit: one tap over old and new, a new revision, nothing else ends; stale
// and unchanged edits are refused; a secret's note and link are its description and stay
// written for an earlier binary.
func TestDescribeOwner(t *testing.T) {
	v := newVault(t)
	if kind, d := v.itemDescription(vSet); kind != "env-set" || d != nil {
		t.Fatalf("fresh item: %s %+v", kind, d)
	}
	d1 := describe.Description{Text: "Staging values for the PaaS.\nRotated monthly.", URL: "https://wiki.example.com/paas", Facts: []describe.Fact{{Label: "Environment", Value: "staging"}}}
	st, fin := v.describeOwner(vSet, d1)
	if st != 200 || fin != 200 {
		t.Fatalf("describe: %d %d", st, fin)
	}
	_, d := v.itemDescription(vSet)
	if d == nil || d.Revision != 1 || d.Host != "" || d.Edited || !describe.Equal(d.Description, d1.Normal()) || d.AcceptedAt == 0 {
		t.Fatalf("after describe: %+v", d)
	}
	if !v.audited("vault_describe", "client-a/paas/staging kind=env-set revision=1") {
		t.Fatal("not audited")
	}
	if v.revision() != 0 {
		t.Fatal("a description changed the set's revision")
	}
	// The same again, a stale revision, an invalid text.
	var r vaultReviewResp
	mustStatus(t, "unchanged", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": vSet, "description_revision": 1, "text": d1.Text, "url": d1.URL, "facts": d1.Facts}, &r), 400)
	mustStatus(t, "stale", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": vSet, "description_revision": 0, "text": "x"}, &r), 409)
	mustStatus(t, "bidi", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": vSet, "description_revision": 1, "text": "a‮b"}, &r), 400)
	mustStatus(t, "no revision", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": vSet, "text": "x"}, &r), 400)
	mustStatus(t, "unknown item", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": strings.Repeat("9", 32), "description_revision": 0, "text": "x"}, &r), 404)
	// A change between challenge and finish is refused at finish.
	mustStatus(t, "challenge", v.web("POST", "/api/ui/seal/vault/challenge", map[string]any{"action": "describe", "id": vSet, "description_revision": 1, "text": "Second."}, &r), 200)
	if st, fin := v.describeOwner(vSet, describe.Description{Text: "Meanwhile."}); st != 200 || fin != 200 {
		t.Fatalf("meanwhile: %d %d", st, fin)
	}
	mustStatus(t, "stale finish", v.tap(r, nil), 409)
	// Clearing is a description too.
	if st, fin := v.describeOwner(vSet, describe.Description{}); st != 200 || fin != 200 {
		t.Fatalf("clear: %d %d", st, fin)
	}
	if _, d := v.itemDescription(vSet); d == nil || d.Revision != 3 || !d.Empty() {
		t.Fatalf("cleared: %+v", d)
	}

	// A secret: its note and link are revision 1; a new description writes them too.
	v.createSecret(secretSet, "api-key", "API key", "API_KEY", "sentinel-secret-value-1", "The billing API key", "https://billing.example.com/keys")
	_, sd := v.itemDescription(secretSet)
	if sd == nil || sd.Revision != 1 || sd.Text != "The billing API key" || sd.URL != "https://billing.example.com/keys" {
		t.Fatalf("secret's description: %+v", sd)
	}
	if st, fin := v.describeOwner(secretSet, describe.Description{Text: "The billing API key.\nRead-only scope.", Facts: []describe.Fact{{Label: "Owner", Value: "billing team"}}}); st != 200 || fin != 200 {
		t.Fatalf("secret describe: %d %d", st, fin)
	}
	var note, link string
	requireNoError(t, v.s.store.DB().QueryRow(`SELECT note,url FROM secret_sets WHERE set_id=?`, secretSet).Scan(&note, &link))
	if note != "The billing API key." || link != "" {
		t.Fatalf("secret note columns: %q %q", note, link)
	}
	// The host catalogue keeps note and url (listing on), and carries the description.
	mustStatus(t, "listing on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	cat, _ := v.hostCatalogue(v.agent)
	found := false
	for _, c := range cat.Credentials {
		if c.Path == "client-a/paas/api-key" {
			found = true
			if c.Note != "The billing API key." || c.Description == nil || !c.Description.Untrusted || c.Description.Revision != 2 || len(c.Description.Facts) != 1 {
				t.Fatalf("catalogue entry: %+v %+v", c, c.Description)
			}
		}
	}
	if !found {
		t.Fatal("secret not listed")
	}
}

// The startup migration gives a secret written by an earlier binary (note, no description)
// its revision 1, once.
func TestDescribeSecretMigration(t *testing.T) {
	v := newVault(t)
	v.createSecret(secretSet, "api-key", "API key", "API_KEY", "v", "", "")
	_, err := v.s.store.DB().Exec(`UPDATE secret_sets SET note='Old note',url='https://example.com/' WHERE set_id=?`, secretSet)
	requireNoError(t, err)
	requireNoError(t, v.s.store.InitDescriptions(t.Context()))
	requireNoError(t, v.s.store.InitDescriptions(t.Context()))
	if _, d := v.itemDescription(secretSet); d == nil || d.Revision != 1 || d.Text != "Old note" || d.URL != "https://example.com/" {
		t.Fatalf("migrated: %+v", d)
	}
	if n := v.count(`SELECT count(*) FROM item_descriptions WHERE set_id=?`, secretSet); n != 1 {
		t.Fatalf("%d revisions", n)
	}
}

// Hosts read descriptions only where listing is on, marked untrusted; everything else is the
// uniform not_found (not_admitted for a host admitted nowhere).
func TestDescribeHostShow(t *testing.T) {
	v := newVault(t)
	// The catalogue lists only a set with something stored; --show follows it.
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "v"}}}, nil)
	if st, fin := v.describeOwner(vSet, describe.Description{Text: "Staging values."}); st != 200 || fin != 200 {
		t.Fatal("describe")
	}
	show := "/v2/describe?path=client-a/paas/staging"
	st, off := v.rawGet(v.agent, show)
	st2, none := v.rawGet(v.agent, "/v2/describe?path=client-a/paas/nothing")
	st3, other := v.rawGet(v.agent, "/v2/describe?path=other-org/paas/staging")
	if st != 404 || st2 != 404 || st3 != 404 || off != none || none != other || !strings.Contains(off, `"not_found"`) {
		t.Fatalf("listing off: %d %s / %d %s / %d %s", st, off, st2, none, st3, other)
	}
	mustStatus(t, "listing on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	var s describe.Show
	mustStatus(t, "show", v.host(v.agent, "GET", show, nil, &s), 200)
	if s.Path != "client-a/paas/staging" || s.Kind != "env-set" || s.Description == nil || !s.Description.Untrusted || s.Description.Text != "Staging values." || s.Description.Revision != 1 {
		t.Fatalf("show: %+v %+v", s, s.Description)
	}
	if st, body := v.rawGet(v.agent, show); st != 200 || strings.Contains(body, `"host"`) || strings.Contains(body, "accepted_at") {
		t.Fatalf("show says who wrote it: %s", body)
	}
	// A host admitted nowhere.
	_, err := v.s.store.DB().Exec(`UPDATE org_hosts SET active=0,generation=generation+1 WHERE host_id=(SELECT id FROM hosts WHERE name='other' AND revoked_at IS NULL)`)
	requireNoError(t, err)
	if st, body := v.rawGet(v.other, show); st != 404 || !strings.Contains(body, api.ErrNotAdmitted) {
		t.Fatalf("not admitted: %d %s", st, body)
	}
	p, st4, body := v.proposeDescription(v.other, describe.ProposalRequest{Path: "client-a/paas/staging", Text: str("x")})
	if st4 != 404 || !strings.Contains(body, api.ErrNotAdmitted) || p.ID != "" {
		t.Fatalf("propose not admitted: %d %s", st4, body)
	}
}

// A host proposes; its newer proposal replaces its own; another host's waits beside it;
// accepting one (edited) writes it and ends the other; discard and cancel end one each.
func TestDescribeProposals(t *testing.T) {
	v := newVault(t)
	path := "client-a/paas/staging"
	// Listing is off: a host admitted to the organisation may still propose.
	p1, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("First try.")})
	mustStatus(t, "propose: "+body, st, 200)
	if p1.Status != "pending" || p1.Host != "workload" || p1.Ref != ref(p1.ID) || p1.Kind != "env-set" || p1.BaseRevision != 0 || p1.Sent.Text == nil || *p1.Sent.Text != "First try." || p1.Sent.URL != nil || p1.Sent.Facts != nil || p1.Expires-p1.Created != describeTTL.Milliseconds() {
		t.Fatalf("proposal: %+v", p1)
	}
	if strings.Contains(body, `"old"`) {
		t.Fatalf("the host's view carries the current description: %s", body)
	}
	if !v.audited("describe_proposed", path+" base_revision=0") {
		t.Fatal("not audited")
	}
	p2, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("Second try."), Facts: &[]describe.Fact{{Label: "Environment", Value: "staging"}}})
	mustStatus(t, "propose again", st, 200)
	if got := v.describeProposal(v.agent, p1.ID); got.Status != "expired" || got.EndNote != describe.EndReplaced {
		t.Fatalf("replaced: %+v", got)
	}
	p3, st, _ := v.proposeDescription(v.other, describe.ProposalRequest{Path: path, URL: str("https://wiki.example.com/staging")})
	mustStatus(t, "other host", st, 200)
	s := v.describeState()
	if len(s.Proposals) != 2 || s.Proposals[0].ID != p3.ID || s.Proposals[1].ID != p2.ID || s.Proposals[0].SetID != vSet || s.Proposals[0].Reason == "" || s.Proposals[0].OldRevision != 0 {
		t.Fatalf("owner's list (newest first): %+v", s.Proposals)
	}
	// The other host cannot read or cancel this host's proposal.
	mustStatus(t, "other reads", v.host(v.other, "GET", "/v2/describe/proposals/"+p2.ID, nil, nil), 404)
	mustStatus(t, "other cancels", v.host(v.other, "POST", "/v2/describe/proposals/"+p2.ID+"/cancel", map[string]any{}, nil), 404)

	// Accept p2 edited by the owner.
	accepted := describe.Description{Text: "Second try, edited.", Facts: []describe.Fact{{Label: "Environment", Value: "staging"}}}
	canonical, st, fin := v.decideDescribe(p2.ID, "describe-accept", &accepted)
	if st != 200 || fin != 200 {
		t.Fatalf("accept: %d %d", st, fin)
	}
	var c struct{ Metadata string }
	requireNoError(t, json.Unmarshal([]byte(canonical), &c))
	if !strings.Contains(c.Metadata, `"edited":true`) || !strings.Contains(c.Metadata, `"host":"workload"`) || strings.Contains(c.Metadata, "record what") {
		t.Fatalf("signed: %s", c.Metadata)
	}
	got := v.describeProposal(v.agent, p2.ID)
	if got.Status != "accepted" || !got.Edited || got.Result != 1 || got.Sent.Text == nil || *got.Sent.Text != "Second try." {
		t.Fatalf("accepted: %+v", got)
	}
	// What the owner accepted instead is not in the host's answer (listing is off).
	if st, body := v.rawGet(v.agent, "/v2/describe/proposals/"+p2.ID); st != 200 || strings.Contains(body, "edited.") {
		t.Fatalf("the host reads the owner's edit: %s", body)
	}
	if _, d := v.itemDescription(vSet); d == nil || d.Host != "workload" || !d.Edited || d.Text != accepted.Text {
		t.Fatalf("written: %+v", d)
	}
	// Listing is off: the other host learns that its proposal ended, not that the
	// description changed, nor any revision.
	if got := v.describeProposal(v.other, p3.ID); got.Status != "expired" || got.EndNote != describeEndedWords || got.BaseRevision != 0 {
		t.Fatalf("the other: %+v", got)
	}
	if st, body := v.rawGet(v.other, "/v2/describe/proposals/"+p3.ID); st != 200 || strings.Contains(body, "base_revision") || strings.Contains(body, describe.EndChanged) {
		t.Fatalf("the other's raw answer: %s", body)
	}
	if !v.audited("vault_describe", "host=workload proposal="+p2.ID+" edited=true") {
		t.Fatal("accept not audited")
	}
	// Ended proposals cannot be decided.
	if _, st, _ := v.decideDescribe(p3.ID, "describe-discard", nil); st != 409 {
		t.Fatalf("discard an ended one: %d", st)
	}

	// Discard.
	p4, st, body4 := v.proposeDescription(v.other, describe.ProposalRequest{Path: path, URL: str("https://wiki.example.com/staging")})
	mustStatus(t, "p4", st, 200)
	// The host's answer holds only what it sent, never the current text nor its revision
	// (listing is off); the owner's view keeps the revision.
	if p4.BaseRevision != 0 || strings.Contains(body4, "base_revision") || p4.Sent.URL == nil || p4.Sent.Text != nil || strings.Contains(body4, "Second try") {
		t.Fatalf("the host's view of its proposal: %s", body4)
	}
	if st, body := v.rawGet(v.other, "/v2/describe/proposals/"+p4.ID+"?wait=0"); st != 200 || strings.Contains(body, "Second try") {
		t.Fatalf("the poll reads the current description: %s", body)
	}
	// The owner's view has the complete description it asks for.
	if s := v.describeState(); len(s.Proposals) != 1 || s.Proposals[0].Proposed.Text != accepted.Text || s.Proposals[0].Proposed.URL != "https://wiki.example.com/staging" || s.Proposals[0].Problem != "" {
		t.Fatalf("owner's view: %+v", s.Proposals)
	}
	if _, st, fin := v.decideDescribe(p4.ID, "describe-discard", nil); st != 200 || fin != 200 {
		t.Fatalf("discard: %d %d", st, fin)
	}
	if got := v.describeProposal(v.other, p4.ID); got.Status != "discarded" {
		t.Fatalf("discarded: %+v", got)
	}
	if !v.audited("describe_discarded", path+" host=other") {
		t.Fatal("discard not audited")
	}
	// Accepting the current description is a discard, not an accept.
	p5, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("Fifth.")})
	mustStatus(t, "p5", st, 200)
	cur := describe.Description{Text: accepted.Text, Facts: accepted.Facts}
	if _, st, _ := v.decideDescribe(p5.ID, "describe-accept", &cur); st != 400 {
		t.Fatalf("accept the current one: %d", st)
	}
	// Cancel.
	var cancelled describe.Proposal
	mustStatus(t, "cancel", v.host(v.agent, "POST", "/v2/describe/proposals/"+p5.ID+"/cancel", map[string]any{}, &cancelled), 200)
	if cancelled.Status != "cancelled" {
		t.Fatalf("cancelled: %+v", cancelled)
	}
	mustStatus(t, "cancel twice", v.host(v.agent, "POST", "/v2/describe/proposals/"+p5.ID+"/cancel", map[string]any{}, nil), 409)
	// An owner's edit ends pending proposals too.
	p6, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("Sixth.")})
	mustStatus(t, "p6", st, 200)
	if st, fin := v.describeOwner(vSet, describe.Description{Text: "Owner's."}); st != 200 || fin != 200 {
		t.Fatal("owner's edit")
	}
	if got := v.describeProposal(v.agent, p6.ID); got.Status != "expired" || got.EndNote != describeEndedWords {
		t.Fatalf("after the owner's edit: %+v", got)
	}
	// The host's admission ends: its proposal ends.
	p7, st, _ := v.proposeDescription(v.other, describe.ProposalRequest{Path: path, Text: str("Seventh.")})
	mustStatus(t, "p7", st, 200)
	_, err := v.s.store.DB().Exec(`UPDATE org_hosts SET active=0,generation=generation+1 WHERE host_id=(SELECT id FROM hosts WHERE name='other' AND revoked_at IS NULL)`)
	requireNoError(t, err)
	if _, st, _ := v.decideDescribe(p7.ID, "describe-accept", &describe.Description{Text: "Seventh."}); st != 409 {
		t.Fatalf("accept after the admission ended: %d", st)
	}
	if s := v.describeState(); len(s.Proposals) != 0 {
		t.Fatalf("still listed: %+v", s.Proposals)
	}
	if got := v.describeProposal(v.other, p7.ID); got.Status != "expired" || got.EndNote != describe.EndAdmission {
		t.Fatalf("after the admission: %+v", got)
	}
}

// What a proposal may hold and how often a host may propose.
func TestDescribeProposalLimits(t *testing.T) {
	v := newVault(t)
	path := "client-a/paas/staging"
	for name, in := range map[string]describe.ProposalRequest{
		"no part":       {Path: path},
		"no reason":     {Path: path, Text: str("x"), Reason: " "},
		"control":       {Path: path, Text: str("a\x00b")},
		"long":          {Path: path, Text: str(strings.Repeat("a", 1001))},
		"link":          {Path: path, URL: str("javascript:alert(1)")},
		"label":         {Path: path, Facts: &[]describe.Fact{{Label: "a=b", Value: "c"}}},
		"too many":      {Path: path, Facts: &[]describe.Fact{fact("1", "a"), fact("2", "a"), fact("3", "a"), fact("4", "a"), fact("5", "a"), fact("6", "a"), fact("7", "a"), fact("8", "a"), fact("9", "a"), fact("10", "a"), fact("11", "a"), fact("12", "a"), fact("13", "a")}},
		"newline label": {Path: path, Facts: &[]describe.Fact{{Label: "a\nb", Value: "c"}}},
	} {
		if in.Reason == " " {
			in.Reason = "\t"
		}
		if _, st, body := v.proposeDescription(v.agent, in); st != 400 {
			t.Fatalf("%s: %d %s", name, st, body)
		}
	}
	if _, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: "client-a/paas/nothing", Text: str("x")}); st != 404 {
		t.Fatalf("missing item: %d", st)
	}
	// Ten an hour (each replaces the one before, so only one is pending).
	for i := range describePerHour {
		_, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str(fmt.Sprintf("Try %d.", i))})
		mustStatus(t, "try: "+body, st, 200)
	}
	if _, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("Eleventh.")}); st != 429 || !strings.Contains(body, "rate_limited") {
		t.Fatalf("eleventh: %d %s", st, body)
	}
	// Five pending things in all (proposals for five items), then 429.
	for i := range 6 {
		set := fmt.Sprintf("%031d%d", 0, i+1)
		_, err := v.s.store.DB().Exec(`INSERT INTO credential_sets(id,service_id,provider,slug,title,kind,revision) VALUES(?,?,'application',?,?,'env-set',0)`, set, vService, fmt.Sprintf("item-%d", i), "Item")
		requireNoError(t, err)
		_, st, body := v.proposeDescription(v.other, describe.ProposalRequest{Path: fmt.Sprintf("client-a/paas/item-%d", i), Text: str("x")})
		want := 200
		if i == 5 {
			want = 429
		}
		mustStatus(t, "pending "+body, st, want)
	}
}

// A proposal accepted as proposed may be one item of a Batch, beside an env release of the
// same organisation; each item is the text its own card would sign.
func TestDescribeBatch(t *testing.T) {
	v := newVault(t)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "v"}}}, nil)
	rel, st := v.ask(v.agent, "client-a/paas/staging", "process")
	mustStatus(t, "env request", st, 200)
	p, st, _ := v.proposeDescription(v.other, describe.ProposalRequest{Path: "client-a/paas/staging", Text: str("Batched."), Facts: &[]describe.Fact{{Label: "Environment", Value: "staging"}}})
	mustStatus(t, "propose", st, 200)
	// Only accept, and only as proposed.
	if _, st, _ := v.batch(map[string]any{"describe": []ordinaryChoice{{p.ID, "describe-discard", 0}}}); st != 400 {
		t.Fatalf("discard in a batch: %d", st)
	}
	// Two proposals for one item: refused up front (accepting one ends the other).
	twin, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: "client-a/paas/staging", Text: str("Twin.")})
	mustStatus(t, "twin", st, 200)
	if _, st, _ := v.batch(map[string]any{"describe": []ordinaryChoice{{p.ID, "describe-accept", 0}, {twin.ID, "describe-accept", 0}}}); st != 400 {
		t.Fatalf("two proposals for one item: %d", st)
	}
	canonical, cst, fst := v.batch(map[string]any{"env": []ordinaryChoice{{rel.ID, "approve", 600}}, "describe": []ordinaryChoice{{p.ID, "describe-accept", 0}}})
	if cst != 200 || fst != 200 {
		t.Fatalf("batch: %d %d", cst, fst)
	}
	var outer struct{ Items string }
	requireNoError(t, json.Unmarshal([]byte(canonical), &outer))
	var items []string
	requireNoError(t, json.Unmarshal([]byte(outer.Items), &items))
	if len(items) != 2 || !isDescribeItem(items[0]) && !isDescribeItem(items[1]) {
		t.Fatalf("items: %v", items)
	}
	if got := v.describeProposal(v.other, p.ID); got.Status != "accepted" || got.Edited || got.Result != 1 {
		t.Fatalf("accepted in a batch: %+v", got)
	}
	if _, d := v.itemDescription(vSet); d == nil || d.Text != "Batched." || d.Host != "other" {
		t.Fatalf("written: %+v", d)
	}
	if !v.audited("vault_describe", "host=other proposal="+p.ID+" edited=false") || !v.audited("batch_decide", "") {
		t.Fatal("batch not audited")
	}
}

// Descriptions are never given to an LLM vetter: neither the owner's nor a host's
// proposal reaches any vetting input, and a proposal is not vetted at all.
func TestDescribeNotVetted(t *testing.T) {
	v := newVault(t)
	requireNoError(t, v.s.store.InitVetting(t.Context()))
	f := &fakeVet{}
	v.s.vet = newVetFeed(v.s, filepath.Join(v.cfg.DataDir, "vet.sock"))
	v.s.vet.client, v.s.vet.api = f, nil
	const owner, host = "sentinel-owner-description-91c2", "sentinel-host-description-4b7d"
	if st, fin := v.describeOwner(vSet, describe.Description{Text: owner, Facts: []describe.Fact{{Label: "Owner", Value: owner + "-fact"}}}); st != 200 || fin != 200 {
		t.Fatal("describe")
	}
	_, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: "client-a/paas/staging", Text: str(host), Reason: "reason " + host})
	mustStatus(t, "propose", st, 200)
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "v"}}}, nil)
	_, st = v.ask(v.other, "client-a/paas/staging", "process")
	mustStatus(t, "env request", st, 200)
	v.propose(v.other, "client-a/paas/staging", "put", []envset.Entry{{Name: "NEW_KEY", Value: "x"}}, false)
	drain(v.env)
	f.mu.Lock()
	all, _ := json.Marshal(f.inputs)
	n := len(f.inputs)
	f.mu.Unlock()
	if n < 2 {
		t.Fatalf("%d vetting inputs: the release and the env proposal should be vetted", n)
	}
	for _, leak := range []string{owner, host, "sentinel-"} {
		if strings.Contains(string(all), leak) {
			t.Fatalf("%q reached a vetting input", leak)
		}
	}
}

// With listing off no answer depends on the current description: a proposal that changes
// nothing waits like any other (and counts), and a stored part that fails today's rules does
// not make a proposal fail; with listing on, a no-op is refused (the host can read it anyway).
func TestDescribeNoOracle(t *testing.T) {
	v := newVault(t)
	path := "client-a/paas/staging"
	// A legacy stored link (written before today's rules).
	_, err := v.s.store.DB().Exec(`INSERT INTO item_descriptions(set_id,revision,text,url,facts,written_by,accepted_at) VALUES(?,1,'Old text.','https://example.com/café','[]','{}',1)`, vSet)
	requireNoError(t, err)
	p, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Text: str("Old text.")})
	if st != 200 || p.Status != "pending" {
		t.Fatalf("no-op with listing off: %d %s", st, body)
	}
	p2, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, Facts: &[]describe.Fact{fact("Owner", "ops")}})
	if st != 200 || p2.Status != "pending" {
		t.Fatalf("a proposal over a legacy part: %d %s", st, body)
	}
	s := v.describeState()
	if len(s.Proposals) != 1 || s.Proposals[0].Problem == "" || s.Proposals[0].Proposed.URL != "https://example.com/café" {
		t.Fatalf("owner's view of a legacy part: %+v", s.Proposals)
	}
	// Accepting it as proposed is refused until the owner fixes the stored part.
	if _, st, _ := v.decideDescribe(p2.ID, "describe-accept", &s.Proposals[0].Proposed); st != 400 {
		t.Fatalf("accept with a legacy part: %d", st)
	}
	fixed := describe.Description{Text: "Old text.", URL: "https://example.com/caf%C3%A9", Facts: []describe.Fact{fact("Owner", "ops")}}
	if _, st, fin := v.decideDescribe(p2.ID, "describe-accept", &fixed); st != 200 || fin != 200 {
		t.Fatalf("accept fixed: %d %d", st, fin)
	}
	// No-ops count towards the hourly limit (two made above).
	for i := range describePerHour - 2 {
		_, st, body := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, URL: str(fixed.URL)})
		mustStatus(t, fmt.Sprintf("no-op %d: %s", i, body), st, 200)
	}
	if _, st, _ := v.proposeDescription(v.agent, describe.ProposalRequest{Path: path, URL: str(fixed.URL)}); st != 429 {
		t.Fatalf("eleventh no-op: %d", st)
	}
	// Listing on: a no-op is refused.
	mustStatus(t, "listing on", v.setPolicy("client-a", func(p *api.DurationPolicy) { p.Discovery = true }), 200)
	if _, st, body := v.proposeDescription(v.other, describe.ProposalRequest{Path: path, Text: str("Old text.")}); st != 400 || !strings.Contains(body, "changes nothing") {
		t.Fatalf("no-op with listing on: %d %s", st, body)
	}
	// --show answers only for what the catalogue lists: the set has nothing stored yet.
	if st, _ := v.rawGet(v.other, "/v2/describe?path="+path); st != 404 {
		t.Fatalf("show for an item the catalogue hides: %d", st)
	}
	v.commit(envset.Edit{Op: "merge", Entries: []envset.Entry{{Name: "APP_TOKEN", Value: "v"}}}, nil)
	if st, _ := v.rawGet(v.other, "/v2/describe?path="+path); st != 200 {
		t.Fatalf("show once listed: %d", st)
	}
}

// A downgraded broker converted an env set with a description into a secret: at the next
// start its newer note becomes the description's next revision.
func TestDescribeReconcileConvert(t *testing.T) {
	v := newVault(t)
	if st, fin := v.describeOwner(vSet, describe.Description{Text: "Env text.\nMore.", Facts: []describe.Fact{fact("Owner", "ops")}}); st != 200 || fin != 200 {
		t.Fatal("describe")
	}
	_, err := v.s.store.DB().Exec(`INSERT INTO secret_sets(set_id,note,url,created) VALUES(?,'Converted note','https://example.com/x',?)`, vSet, v.s.now().Add(time.Hour).UnixMilli())
	requireNoError(t, err)
	requireNoError(t, v.s.store.InitDescriptions(t.Context()))
	requireNoError(t, v.s.store.InitDescriptions(t.Context()))
	cur, err := v.s.store.Q().CurrentDescription(t.Context(), vSet)
	requireNoError(t, err)
	if cur.Revision != 2 || cur.Text != "Converted note" || cur.URL != "https://example.com/x" || len(cur.Facts) != 1 {
		t.Fatalf("reconciled: %+v", cur)
	}
}

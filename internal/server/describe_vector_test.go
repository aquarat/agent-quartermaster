package server

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/describe"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The shared description vectors (test/vectors/describe.json): which descriptions the broker
// accepts and why it refuses the others, a secret's note, and the exact metadata of the three
// describe Vault actions. web/test/describe.test.ts checks the page's own checks and builders
// against the same file. AQMAS_UPDATE_VECTORS=1 rewrites it.

type describeInvalid struct {
	Description describe.Description `json:"description"`
	Problem     string               `json:"problem"`
}
type describeNote struct {
	Text string `json:"text"`
	Note string `json:"note"`
}
type describeMetaCase struct {
	Name        string                `json:"name"`
	Action      string                `json:"action"`
	Target      map[string]any        `json:"target"`
	Path        string                `json:"path"`
	Old         describe.Description  `json:"old"`
	OldRevision int                   `json:"old_revision"`
	New         *describe.Description `json:"new,omitempty"`
	Proposed    *describe.Description `json:"proposed,omitempty"`
	Host        string                `json:"host,omitempty"`
	Enrollment  string                `json:"enrollment,omitempty"`
	Address     string                `json:"address,omitempty"`
	Metadata    string                `json:"metadata"`
}
type describeVectors struct {
	About    string                 `json:"about"`
	Valid    []describe.Description `json:"valid"`
	Invalid  []describeInvalid      `json:"invalid"`
	Notes    []describeNote         `json:"notes"`
	Metadata []describeMetaCase     `json:"metadata"`
}

func fact(l, v string) describe.Fact { return describe.Fact{Label: l, Value: v} }

func describeVectorCases() describeVectors {
	long := func(n int, r string) string { return strings.Repeat(r, n) }
	facts := func(n int) []describe.Fact {
		out := []describe.Fact{}
		for i := range n {
			out = append(out, fact("Label "+string(rune('a'+i)), "value"))
		}
		return out
	}
	valid := []describe.Description{
		{},
		{Text: "Production DNS and the Pages site for Acme."},
		{Text: "Two lines:\nthe second one.\n\nAnd a paragraph.", URL: "https://dash.example.com/acme?x=1#y", Facts: []describe.Fact{fact("Cloudflare login", "ops@example.com"), fact("Used for", "acme.example, acme.dev")}},
		{Text: long(1000, "é")},
		{Text: long(500, "😀") + long(500, "a")},
		{URL: "http://192.0.2.10:8080/path"},
		{URL: "https://example.com/" + long(280, "a")},
		{Facts: facts(12)},
		{Facts: []describe.Fact{fact(long(40, "L"), long(200, "v"))}},
		{Facts: []describe.Fact{fact("Where the public key is installed", "git.example.com deploy keys = read-only")}},
		{Text: "tab-free text with a   narrow space and é accents and an emoji 🐙"},
		{URL: "https://example.com:65535/"},
		{URL: "https://example.com:1"},
		{URL: "https://example.com:080/x"},
		{URL: "https://example.com/%41%2a%Fa"},
		{URL: "https://[2001:db8::1]:8443/x?y=1#z"},
		{URL: "https://a-b.example.com/a?b=c&d=e;f#g/h?i"},
		{URL: "http://192.0.2.10/~user/(x)!$'*+,;=:@"},
		{URL: "https://EXAMPLE.com/Path_With-Dots.ext"},
		{URL: "https://example.com?q"},
		{URL: "https://example.com#f"},
	}
	invalid := []describe.Description{
		{Text: " leading space"},
		{Text: "trailing newline\n"},
		{Text: "\nleading newline"},
		{Text: "a tab\there"},
		{Text: "carriage\r\nreturn"},
		{Text: "bidi ‮ override"},
		{Text: "isolate ⁦x⁩"},
		{Text: "line separator"},
		{Text: "C1 \u0085 control"},
		{Text: "del \u007f"},
		{Text: long(1001, "a")},
		{URL: "ftp://example.com/"},
		{URL: "https://"},
		{URL: "https://user:pass@example.com/"},
		{URL: "https://example.com/a b"},
		{URL: "https://example.com/<x>"},
		{URL: "example.com"},
		{URL: "https://example.com/" + long(281, "a")},
		{URL: "https://example.com:99999/"},
		{URL: "https://example.com:0/"},
		{URL: "https://example.com:123456/"},
		{URL: "https://example.com:/"},
		{URL: "https://example.com/%zz"},
		{URL: "https://example.com/%4"},
		{URL: "https://ex%41mple.com/"},
		{URL: "https://example.com/#%"},
		{URL: "https://example.com/?%g0"},
		{URL: "HTTPS://example.com/"},
		{URL: "https://example.com/café"},
		{URL: "https://exämple.com/"},
		{URL: "https://example.com./"},
		{URL: "https://-a.example.com/"},
		{URL: "https://a-.example.com/"},
		{URL: "https://example.com/{x}"},
		{URL: "https://example.com/a|b"},
		{URL: "https://example.com/a^b"},
		{URL: "https://example.com/a[b]"},
		{URL: "https://example.com/a#b#c"},
		{URL: "https://@example.com/"},
		{URL: "https://user@example.com/"},
		{URL: "http:///x"},
		{URL: "https:example.com"},
		{URL: "https://[fe80::1%25eth0]/"},
		{URL: "https://exa_mple.com/"},
		{URL: "https://example.com\\x"},
		{URL: "https://example.com/\nx"},
		{Facts: facts(13)},
		{Facts: []describe.Fact{fact("", "v")}},
		{Facts: []describe.Fact{fact("l", "")}},
		{Facts: []describe.Fact{fact("a=b", "v")}},
		{Facts: []describe.Fact{fact(long(41, "L"), "v")}},
		{Facts: []describe.Fact{fact("l", long(201, "v"))}},
		{Facts: []describe.Fact{fact(" l", "v")}},
		{Facts: []describe.Fact{fact("l", "v ")}},
		{Facts: []describe.Fact{fact("l", "two\nlines")}},
		{Facts: []describe.Fact{fact("Same", "1"), fact("Same", "2")}},
	}
	v := describeVectors{About: "Descriptions on Vault items (docs/API.md \"Descriptions on Vault items\"). valid: accepted by internal/describe Problem; invalid: refused with exactly that problem; notes: describe.Note (a secret's one-line note); metadata: the signed metadata of the describe Vault actions (describeReview.metadata, reviewJSON). Checked by internal/server/describe_vector_test.go and web/test/describe.test.ts.", Valid: valid, Notes: []describeNote{}}
	for _, d := range invalid {
		v.Invalid = append(v.Invalid, describeInvalid{d.Normal(), d.Problem()})
	}
	for i := range v.Valid {
		v.Valid[i] = v.Valid[i].Normal()
	}
	for _, text := range []string{"", "one line", "first\nsecond", long(150, "é"), " x", long(199, "a") + "é"} {
		v.Notes = append(v.Notes, describeNote{text, describe.Note(text)})
	}
	target := store.VaultTarget{OrgID: "5b0e0000000000000000000000000001", OrgSlug: "acme", OrgTitle: "Acme <Ltd> & Co", ServiceID: "8d2a0000000000000000000000000002", ServiceSlug: "cloudflare", ServiceTitle: "Cloudflare", SetID: "c41e0000000000000000000000000003", SetSlug: "main", SetTitle: "Main token", Kind: "cloudflare-proxy", Revision: 2}
	old := describe.Description{Text: "Old text.", URL: "https://example.com/old"}.Normal()
	nw := describe.Description{Text: "New text\nwith \"quotes\" and </script>", Facts: []describe.Fact{fact("Cloudflare login", "ops@example.com"), fact("Used for", "acme.example")}}.Normal()
	proposed := describe.Description{Text: "Proposed text.", URL: "https://example.com/new", Facts: []describe.Fact{fact("Used for", "acme.example")}}.Normal()
	ssh := store.VaultTarget{OrgID: "11111111111111111111111111111111", OrgSlug: "personal", OrgTitle: "Personal", ServiceID: "22222222222222222222222222222222", ServiceSlug: "fleet", ServiceTitle: "Fleet", SetID: "33333333333333333333333333333333", SetSlug: "web-1", SetTitle: "web-1", Kind: "ssh-target", Revision: 1}
	cases := []struct {
		name, action string
		r            describeReview
	}{
		{"owner's first description", "describe", describeReview{Target: ssh, Path: "personal/fleet/web-1", Old: describe.Description{}.Normal(), OldRevision: 0, New: nw}},
		{"owner's edit", "describe", describeReview{Target: target, Path: "acme/cloudflare/main", Old: old, OldRevision: 3, New: describe.Description{}.Normal()}},
		{"accept as proposed", "describe-accept", describeReview{Target: target, Path: "acme/cloudflare/main", Old: old, OldRevision: 3, Host: "build-1", Enrollment: "01JC0000000000000000000000", Address: "192.0.2.31", Proposed: proposed, New: proposed}},
		{"accept edited", "describe-accept", describeReview{Target: target, Path: "acme/cloudflare/main", Old: old, OldRevision: 3, Host: "build-1", Enrollment: "01JC0000000000000000000000", Address: "2001:db8::1", Proposed: proposed, New: nw}},
		{"discard", "describe-discard", describeReview{Target: target, Path: "acme/cloudflare/main", Old: old, OldRevision: 3, Host: "build-1", Enrollment: "01JC0000000000000000000000", Address: "192.0.2.31", Proposed: proposed}},
	}
	for _, c := range cases {
		meta, err := c.r.metadata(c.action)
		if err != nil {
			panic(err)
		}
		mc := describeMetaCase{Name: c.name, Action: c.action, Target: targetFields(c.r.Target), Path: c.r.Path, Old: c.r.Old, OldRevision: c.r.OldRevision, Metadata: meta}
		if c.action != "describe-discard" {
			n := c.r.New
			mc.New = &n
		}
		if c.action != "describe" {
			p := c.r.Proposed
			mc.Proposed, mc.Host, mc.Enrollment, mc.Address = &p, c.r.Host, c.r.Enrollment, c.r.Address
		}
		v.Metadata = append(v.Metadata, mc)
	}
	return v
}

func TestDescribeVectors(t *testing.T) {
	const path = "../../test/vectors/describe.json"
	want := describeVectorCases()
	for _, d := range want.Valid {
		if p := d.Problem(); p != "" {
			t.Errorf("valid %q refused: %s", d.Text, p)
		}
	}
	for _, c := range want.Invalid {
		if c.Problem == "" {
			t.Errorf("invalid %+v accepted", c.Description)
		}
	}
	if os.Getenv("AQMAS_UPDATE_VECTORS") != "" {
		out, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	var got describeVectors
	if err != nil || json.Unmarshal(raw, &got) != nil {
		t.Fatal("test/vectors/describe.json is missing: run with AQMAS_UPDATE_VECTORS=1", err)
	}
	// Through JSON both ways, so that numbers in targets compare alike.
	w, _ := json.Marshal(want)
	var wantRound describeVectors
	_ = json.Unmarshal(w, &wantRound)
	if !reflect.DeepEqual(got, wantRound) {
		t.Fatal("test/vectors/describe.json is stale: run with AQMAS_UPDATE_VECTORS=1")
	}
}

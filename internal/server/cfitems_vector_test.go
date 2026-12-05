//go:build linux

package server

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The Cloudflare item texts, Go and the page alike: web/test/fixtures/cf-item-vectors.json
// holds a change, the preview the broker answered, the pasted token's check and the old token
// facts, and the exact text aqmasd signs; web/src/cfitems.ts expectedItemText must give the
// same bytes (web/test/cfitems.test.ts). AQMAS_WRITE_VECTORS=1 rewrites the file.
type cfItemVector struct {
	Why          string             `json:"why"`
	Installation string             `json:"installation"`
	Epoch        string             `json:"epoch"`
	IssuedAt     string             `json:"issued_at"`
	Nonce        string             `json:"nonce"`
	Change       api.CFItemChange   `json:"change"`
	Preview      api.CFItemPreview  `json:"preview"`
	Pasted       *cfItemVectorPaste `json:"pasted,omitempty"`
	Old          map[string]string  `json:"old"`
	Text         string             `json:"text"`
}

type cfItemVectorPaste struct {
	AttemptID string           `json:"attempt_id"`
	Recipient string           `json:"recipient"`
	Check     api.CFTokenCheck `json:"check"`
}

const cfItemVectorFile = "../../web/test/fixtures/cf-item-vectors.json"

func cfItemVectorText(t *testing.T, v cfItemVector) string {
	t.Helper()
	tx := cfItemText{P: v.Preview, AttemptID: v.Change.AttemptID, Acknowledged: v.Change.Acknowledged, OldToken: v.Old, AccountID: v.Change.AccountID}
	if v.Pasted != nil {
		f := v.Pasted.Check.CFTokenFacts
		tx.Token, tx.Recipient = &f, v.Pasted.Recipient
		for _, a := range v.Pasted.Check.Accounts {
			if a.ID == v.Change.AccountID {
				tx.Account = a
			}
		}
	}
	id, fields := cfItemTextFields(tx)
	m := map[string]any{"v": 3, "object": cfItemObject, "action": v.Change.Action, "id": id, "installation": v.Installation, "epoch": v.Epoch, "issued_at": v.IssuedAt, "nonce": v.Nonce}
	for k, x := range fields {
		m[k] = x
	}
	text, err := reviewJSON(m)
	requireNoError(t, err)
	return text
}

func cfItemVectorCases() []cfItemVector {
	conf := api.CFWebConfig{AccountID: cfAcct1, Zones: []api.CFNamed{{Name: "example.com", ID: cfZone1}}, Tunnels: []api.CFNamed{}, D1Databases: []api.CFNamed{}, WorkerBindings: []api.CFWebBindings{},
		ProtectedAccessHostnames: []string{}, ProtectedDNSNames: []string{"id.example.com"}, TraefikPlainOrigins: []string{}, EmailForwardAllow: []string{}, Scopes: map[string]api.CFWebScope{}}
	conf2 := conf
	conf2.ProtectedDNSNames = []string{"id.example.com", "mail.example.com"}
	paste := &cfItemVectorPaste{AttemptID: "aWQtb2YtdGhlLWF0dGVtcHQtMDEyMzQ1Njc4OWFiY2RlZg", Recipient: "BHJlY2lwaWVudC1wdWJsaWMta2V5",
		Check: api.CFTokenCheck{CFTokenFacts: api.CFTokenFacts{Kind: "account", TokenID: "tok-a", Digest: "0011223344556677", Status: "active", NotBefore: "", ExpiresOn: "2027-06-01T00:00:00Z"},
			Accounts: []api.CFNamed{{Name: "Acme <Ops>", ID: cfAcct1}}, Dangerous: []string{"memberships"}, Warnings: []string{}}}
	base := cfItemVector{Installation: "VThSY1IryLEVj37MP0muI0EGv-yZvptGwG_SLAjKDVs", Epoch: "0jVnQcpd3-gK6cvN3qO3vzRLS9DVRVOsRAWun8jtpc4", IssuedAt: "2026-12-05T10:00:00Z", Nonce: "eF7Z5L1MoLqoPME89_ZWb0B7oxVojEHlFqUgjiNAtzY",
		Old: map[string]string{"token_id": "tok-old", "digest": "8899aabbccddeeff"}}
	pv := func(action string) api.CFItemPreview {
		return api.CFItemPreview{Action: action, SetID: cfItemA, Path: pathA, OrgID: vOrg, ServiceID: vService, Title: "Acme main", ChainN: 1, ChainSHA: cfSHA("one"),
			Shared: []api.CFItemRef{}, SharedWith: []string{}, Auto: []string{}, Hosts: []string{}, Items: []api.CFItemRef{}, Warnings: []string{}}
	}
	setup := pv("setup")
	setup.ChainN, setup.ChainSHA, setup.NewService, setup.ServiceTitle, setup.TokenRevision = 0, "", true, "Cloudflare", 1
	setup.New, setup.ConfigSHA, setup.SharedWith, setup.Auto, setup.Hosts, setup.Ends = &conf, cfSHA(cfJSON(conf)), []string{pathC}, []string{"cf.cache.purge", "cf.read"}, []string{"build-1", "web-2"}, cfItemEndsNew
	configure := pv("configure")
	configure.Old, configure.New, configure.ConfigSHA, configure.Ends = &conf, &conf2, cfSHA(cfJSON(conf2)), cfItemEndsAccount
	configure.Shared = []api.CFItemRef{{SetID: cfItemC, Path: pathC, ChainN: 3, ChainSHA: cfSHA("three"), ConfigSHA: cfSHA("c4")}}
	configure.SharedWith = []string{pathC}
	replace := pv("token-replace")
	replace.TokenRevision, replace.Ends = 3, cfEndsNoChange
	remove := pv("remove")
	remove.Old, remove.Ends = &conf, cfItemEndsItem
	lookup := pv("lookup")
	lookup.TokenRevision = 2
	confirm := api.CFItemPreview{Action: "confirm", Shared: []api.CFItemRef{}, SharedWith: []string{}, Auto: []string{}, Hosts: []string{}, Warnings: []string{}, Ends: cfItemEndsConfirm,
		Items: []api.CFItemRef{{SetID: cfItemA, Path: pathA, ChainN: 1, ChainSHA: cfSHA("one"), Reason: "the database holds 1 configurations of this item, the broker had applied 2"},
			{SetID: cfItemC, Path: pathC, ChainN: 2, ChainSHA: cfSHA("two"), ConfigSHA: cfSHA("c3"), Reason: "its guard rails are not those of the personal item"}}}
	var out []cfItemVector
	for _, c := range []struct {
		why    string
		ch     api.CFItemChange
		p      api.CFItemPreview
		pasted bool
	}{
		{"setup in a new service, two scopes without a tap", api.CFItemChange{Action: "setup", SetID: cfItemA, AttemptID: paste.AttemptID, AccountID: cfAcct1, Acknowledged: []string{"memberships"}, Config: &conf, OrgID: vOrg, Service: "cloudflare", ServiceTitle: "Cloudflare", Name: "main", Title: "Acme main", Auto: []string{"cf.read", "cf.cache.purge"}}, setup, true},
		{"configure the account's guard rails (C's chain too)", api.CFItemChange{Action: "configure", SetID: cfItemA, ChainSHA: cfSHA("one"), Config: &conf2}, configure, false},
		{"replace the token", api.CFItemChange{Action: "token-replace", SetID: cfItemA, TokenRevision: 2, AttemptID: paste.AttemptID, AccountID: cfAcct1, Acknowledged: []string{"memberships"}}, replace, true},
		{"remove", api.CFItemChange{Action: "remove", SetID: cfItemA, ChainSHA: cfSHA("one")}, remove, false},
		{"look up", api.CFItemChange{Action: "lookup", SetID: cfItemA, TokenRevision: 2, AccountID: cfAcct1}, lookup, false},
		{"confirm two held items", api.CFItemChange{Action: "confirm", SetIDs: []string{cfItemA, cfItemC}}, confirm, false},
	} {
		v := base
		v.Why, v.Change, v.Preview = c.why, c.ch, c.p
		if c.pasted {
			v.Pasted = paste
		}
		out = append(out, v)
	}
	return out
}

func TestCFItemVectors(t *testing.T) {
	if os.Getenv("AQMAS_WRITE_VECTORS") == "1" {
		cases := cfItemVectorCases()
		for i := range cases {
			cases[i].Text = cfItemVectorText(t, cases[i])
		}
		raw, err := json.MarshalIndent(cases, "", "  ")
		requireNoError(t, err)
		requireNoError(t, os.WriteFile(cfItemVectorFile, append(raw, '\n'), 0o644))
	}
	raw, err := os.ReadFile(cfItemVectorFile)
	requireNoError(t, err)
	var vs []cfItemVector
	requireNoError(t, json.Unmarshal(raw, &vs))
	if len(vs) < 6 {
		t.Fatal("too few vectors")
	}
	for _, v := range vs {
		if got := cfItemVectorText(t, v); got != v.Text {
			t.Errorf("%s:\n got %s\nwant %s", v.Why, got, v.Text)
		}
	}
}

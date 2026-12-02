package server

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// The env-group canonical, Go and the page alike: web/test/fixtures/env-group-vectors.json
// holds groups as the broker sends them and the exact text aqmasd signs for a choice; the
// page's groupMetadata and checkReviewText must give the same bytes (web/test/envgroups.test.ts).
// AQMAS_WRITE_VECTORS=1 rewrites the file from the cases below.
type groupVector struct {
	Why          string         `json:"why"`
	Group        envset.Group   `json:"group"`
	Choice       map[string]any `json:"choice"`
	Installation string         `json:"installation"`
	Epoch        string         `json:"epoch"`
	IssuedAt     string         `json:"issued_at"`
	Nonce        string         `json:"nonce"`
	Text         string         `json:"text"`
}

const groupVectorFile = "../../web/test/fixtures/env-group-vectors.json"

func groupVectorText(t *testing.T, v groupVector) string {
	t.Helper()
	g := v.Group
	g.Reason, g.Releases = "", []envset.Release{}
	meta, err := reviewJSON(g)
	requireNoError(t, err)
	var in groupChoice
	raw, _ := json.Marshal(v.Choice)
	requireNoError(t, json.Unmarshal(raw, &in))
	in.ID = g.ID
	m := map[string]any{"v": 3, "object": "env-group", "action": in.Action, "id": g.ID, "installation": v.Installation, "epoch": v.Epoch, "issued_at": v.IssuedAt, "nonce": v.Nonce}
	text, err := groupCanonical(m, in, meta)
	requireNoError(t, err)
	return text
}

func groupVectorCases() []groupVector {
	b := func(path, set, title string, names ...string) envset.Binding {
		return envset.Binding{Path: path, Title: title, Org: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Service: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Set: set, Revision: 3, ServiceRevision: 1, PolicyRevision: 2, Generation: 1, Enrollment: "01M8T0Z4B0VZNN65S3KT3CGE96", Host: "build-1", Class: "agent", Names: names, Default: 3600, Soft: 86400, Forever: true}
	}
	g := envset.Group{ID: "01M8T0Z4G7JK34KGVVWEVN4S81", Ref: "VN4S81", Org: "acme", Host: "build-1", Enrollment: "01M8T0Z4B0VZNN65S3KT3CGE96", Peer: "192.0.2.14",
		Selectors: envset.Selectors{Paths: []string{}, Globs: []string{"acme/stack/*-credentials"}, Regex: ""}, Mode: "process", Reason: "start the <stack> & run", TTL: 600,
		Members: []envset.Binding{
			b("acme/stack/admin-credentials", "11111111111111111111111111111111", "Acme / stack / admin <b>&amp;</b>", "ADMIN_TOKEN"),
			b("acme/stack/web-credentials", "22222222222222222222222222222222", "Acme / stack / web \u2028 line", "WEB_TOKEN", "WEB_URL"),
		},
		Over: false, Clash: []string{}, Undeliverable: []string{}, Listed: false, Status: "pending", Created: 1796170000000, Deadline: 1796170365000, Releases: []envset.Release{}}
	none := g
	none.ID, none.Ref, none.Members, none.Selectors = "01M8T0Z4G7JK34KGVVWEVN4S82", "VN4S82", []envset.Binding{}, envset.Selectors{Paths: []string{"acme/no/such"}, Globs: []string{}, Regex: "^acme/x/(a|b)$"}
	base := groupVector{Installation: "VThSY1IryLEVj37MP0muI0EGv-yZvptGwG_SLAjKDVs", Epoch: "0jVnQcpd3-gK6cvN3qO3vzRLS9DVRVOsRAWun8jtpc4", IssuedAt: "2026-12-02T10:00:00Z", Nonce: "eF7Z5L1MoLqoPME89_ZWb0B7oxVojEHlFqUgjiNAtzY"}
	out := []groupVector{}
	for _, c := range []struct {
		why    string
		g      envset.Group
		choice map[string]any
	}{
		{"approve both, with don't ask again", g, map[string]any{"action": "approve", "sets": []string{"11111111111111111111111111111111", "22222222222222222222222222222222"}, "ttl_seconds": 600, "standing_seconds": 3600}},
		{"approve one (the other unticked)", g, map[string]any{"action": "approve", "sets": []string{"22222222222222222222222222222222"}, "ttl_seconds": 300}},
		{"deny a request that matched nothing", none, map[string]any{"action": "deny", "sets": []string{}, "ttl_seconds": 0}},
	} {
		v := base
		v.Why, v.Group, v.Choice = c.why, c.g, c.choice
		out = append(out, v)
	}
	return out
}

func TestEnvGroupVectors(t *testing.T) {
	if os.Getenv("AQMAS_WRITE_VECTORS") == "1" {
		cases := groupVectorCases()
		for i := range cases {
			cases[i].Text = groupVectorText(t, cases[i])
		}
		raw, err := json.MarshalIndent(cases, "", "  ")
		requireNoError(t, err)
		requireNoError(t, os.WriteFile(groupVectorFile, append(raw, '\n'), 0o644))
	}
	raw, err := os.ReadFile(groupVectorFile)
	requireNoError(t, err)
	var vs []groupVector
	requireNoError(t, json.Unmarshal(raw, &vs))
	if len(vs) < 3 {
		t.Fatal("too few vectors")
	}
	for _, v := range vs {
		if got := groupVectorText(t, v); got != v.Text {
			t.Errorf("%s:\n got %s\nwant %s", v.Why, got, v.Text)
		}
	}
}

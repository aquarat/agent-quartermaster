package envset

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// reviewCase is one shared Resolve vector (test/vectors/envreview.json): the page's
// resolveReview must give the same outcome, or refuse the same cases.
type reviewCase struct {
	Name    string      `json:"name"`
	Op      string      `json:"op"`
	Sent    []string    `json:"sent"`
	Old     []string    `json:"old"`
	Drop    []string    `json:"drop"`
	Rename  [][2]string `json:"rename"`
	Outcome *Outcome    `json:"outcome,omitempty"`
}

func reviewCases() []reviewCase {
	sent := []string{"APP_TOKEN", "NODE_OPTIONS", "PORT", "RAILS_ENV"}
	old := []string{"APP_TOKEN", "LD_PRELOAD", "OLD_KEY"}
	pairs := func(p ...string) [][2]string {
		out := [][2]string{}
		for i := 0; i < len(p); i += 2 {
			out = append(out, [2]string{p[i], p[i+1]})
		}
		return out
	}
	return []reviewCase{
		{Name: "blocked name kept", Op: "import", Sent: sent, Old: old},
		{Name: "drop and rename", Op: "import", Sent: sent, Old: old, Drop: []string{"PORT"}, Rename: pairs("NODE_OPTIONS", "APP_NODE_SETTINGS")},
		{Name: "put renamed onto a held name", Op: "put", Sent: []string{"PORT"}, Old: old, Rename: pairs("PORT", "OLD_KEY")},
		{Name: "swap", Op: "import", Sent: []string{"A_KEY", "B_KEY"}, Old: []string{"A_KEY", "B_KEY"}, Rename: pairs("A_KEY", "B_KEY", "B_KEY", "A_KEY")},
		{Name: "cycle", Op: "import", Sent: []string{"A_KEY", "B_KEY", "C_KEY"}, Old: nil, Rename: pairs("A_KEY", "B_KEY", "B_KEY", "C_KEY", "C_KEY", "A_KEY")},
		{Name: "rename onto a dropped name", Op: "import", Sent: []string{"A_KEY", "B_KEY"}, Old: []string{"B_KEY"}, Drop: []string{"B_KEY"}, Rename: pairs("A_KEY", "B_KEY")},
		{Name: "put onto a set with a withheld name", Op: "put", Sent: []string{"X_TOKEN"}, Old: old},
		{Name: "unset of a blocked name", Op: "unset", Sent: []string{"LD_PRELOAD"}, Old: old},
		{Name: "rename into a blocked name", Op: "import", Sent: sent, Old: old, Rename: pairs("NODE_OPTIONS", "VAULT_ADDR")},
		{Name: "rename into another kept name", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS"}, Rename: pairs("PORT", "RAILS_ENV")},
		{Name: "two renames into one name", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS"}, Rename: pairs("PORT", "X_KEY", "RAILS_ENV", "X_KEY")},
		{Name: "rename to itself", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS"}, Rename: pairs("PORT", "PORT")},
		{Name: "rename to a lower-case name", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS"}, Rename: pairs("PORT", "port")},
		{Name: "rename a dropped name", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS", "PORT"}, Rename: pairs("PORT", "X_KEY")},
		{Name: "rename a name not sent", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS"}, Rename: pairs("OLD_KEY", "X_KEY")},
		{Name: "drop a name not sent", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS", "OLD_KEY"}},
		{Name: "drop unsorted", Op: "import", Sent: sent, Old: old, Drop: []string{"PORT", "NODE_OPTIONS"}},
		{Name: "drop everything", Op: "import", Sent: sent, Old: old, Drop: sent},
		{Name: "renames unsorted", Op: "import", Sent: sent, Old: old, Drop: []string{"NODE_OPTIONS"}, Rename: pairs("RAILS_ENV", "A_KEY", "PORT", "B_KEY")},
		{Name: "review on an unset", Op: "unset", Sent: []string{"LD_PRELOAD"}, Old: old, Drop: []string{"LD_PRELOAD"}},
	}
}

func (c reviewCase) review() Review {
	rv := Review{Drop: c.Drop, Rename: []Rename{}}
	for _, p := range c.Rename {
		rv.Rename = append(rv.Rename, Rename{From: p[0], To: p[1]})
	}
	return rv
}

// TestReviewVectors keeps test/vectors/envreview.json in step with Resolve.
// AQMAS_UPDATE_VECTORS=1 rewrites it.
func TestReviewVectors(t *testing.T) {
	const path = "../../test/vectors/envreview.json"
	want := reviewCases()
	for i := range want {
		if want[i].Drop == nil {
			want[i].Drop = []string{}
		}
		if want[i].Rename == nil {
			want[i].Rename = [][2]string{}
		}
		if want[i].Old == nil {
			want[i].Old = []string{}
		}
		if out, err := Resolve(want[i].Op, want[i].Sent, want[i].Old, want[i].review()); err == nil {
			want[i].Outcome = &out
		}
	}
	for _, c := range want[:8] {
		if c.Outcome == nil {
			if c.Name != "blocked name kept" {
				t.Errorf("%s refused", c.Name)
			}
		}
	}
	for _, c := range want[8:] {
		if c.Outcome != nil {
			t.Errorf("%s accepted: %+v", c.Name, c.Outcome)
		}
	}
	if os.Getenv("AQMAS_UPDATE_VECTORS") != "" {
		out, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	var got []reviewCase
	if err != nil || json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("test/vectors/envreview.json is missing or stale: run with AQMAS_UPDATE_VECTORS=1", err)
	}
}

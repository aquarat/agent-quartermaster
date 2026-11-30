package ghaccess

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The vectors are shared with web/src/ghaccess.ts (web/test/github.test.ts).
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../test/vectors/github.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Capabilities []Capability `json:"capabilities"`
		Names        struct{ Valid, Invalid []string }
		Patterns     struct{ Valid, Invalid []string }
		Normalise    [][2]string
		Match        [][3]any
		Covers       [][3]any
		Within       []struct {
			A, B   Access
			Result bool
		}
		Access []struct {
			Access    Access
			Wildcards bool
			OK        bool
		}
		DefaultBounds struct {
			Workflows   Bounds `json:"workflows"`
			NoWorkflows Bounds `json:"no_workflows"`
		} `json:"default_bounds"`
		Bounds []struct {
			Bounds    Bounds
			Workflows bool
			OK        bool
		}
		Admits []struct {
			Bounds Bounds
			Access Access
			OK     bool
		}
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v.Capabilities, Capabilities) {
		t.Fatalf("capability catalogue differs from the vectors")
	}
	for _, n := range v.Names.Valid {
		if !ValidName(n) {
			t.Errorf("valid name refused: %q", n)
		}
	}
	for _, n := range v.Names.Invalid {
		if ValidName(n) {
			t.Errorf("invalid name accepted: %q", n)
		}
	}
	for _, p := range v.Patterns.Valid {
		if !ValidPattern(p) {
			t.Errorf("valid pattern refused: %q", p)
		}
	}
	for _, p := range v.Patterns.Invalid {
		if ValidPattern(p) {
			t.Errorf("invalid pattern accepted: %q", p)
		}
	}
	for _, c := range v.Normalise {
		if got := Normalise(c[0]); got != c[1] {
			t.Errorf("Normalise(%q) = %q", c[0], got)
		}
	}
	for _, c := range v.Match {
		if Match(c[0].(string), c[1].(string)) != c[2].(bool) {
			t.Errorf("Match%v", c)
		}
	}
	for _, c := range v.Covers {
		if PatternCovers(c[0].(string), c[1].(string)) != c[2].(bool) {
			t.Errorf("PatternCovers%v", c)
		}
	}
	for _, c := range v.Within {
		if c.A.Within(c.B) != c.Result {
			t.Errorf("Within %+v %+v", c.A, c.B)
		}
	}
	for _, c := range v.Access {
		if (c.Access.Validate(c.Wildcards) == nil) != c.OK {
			t.Errorf("Validate %+v wildcards=%t", c.Access, c.Wildcards)
		}
	}
	if !reflect.DeepEqual(DefaultBounds(true), v.DefaultBounds.Workflows) || !reflect.DeepEqual(DefaultBounds(false), v.DefaultBounds.NoWorkflows) {
		t.Errorf("DefaultBounds differs from the vectors")
	}
	for _, c := range v.Bounds {
		if (c.Bounds.Validate(c.Workflows) == nil) != c.OK {
			t.Errorf("Bounds.Validate %+v workflows=%t: %v", c.Bounds, c.Workflows, c.Bounds.Validate(c.Workflows))
		}
	}
	for _, c := range v.Admits {
		if (c.Bounds.Admits(c.Access) == nil) != c.OK {
			t.Errorf("Admits %+v %+v: %v", c.Bounds, c.Access, c.Bounds.Admits(c.Access))
		}
	}
}

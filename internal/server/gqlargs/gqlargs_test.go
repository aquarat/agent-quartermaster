package gqlargs

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/validator"
)

const testSchema = `
scalar JSON
input Item { id: ID, tags: [String!], children: [Item!], grid: [[Item!]], extra: JSON }
input Batch { items: [Item!]!, note: String }
type Query {
  q(ids: [ID!], item: Item, batch: Batch, n: Int, j: JSON, js: [JSON!]): Boolean
  d(def: [String!] = "one"): Boolean
}
`

func schema(t *testing.T) *ast.Schema {
	t.Helper()
	sch, err := gqlparser.LoadSchema(&ast.Source{Name: "test", Input: testSchema})
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

// field is the one root field of a query, with its variables coerced as the classifiers do.
func field(t *testing.T, sch *ast.Schema, query string, vars map[string]any) (*ast.Field, map[string]any) {
	t.Helper()
	doc, errs := gqlparser.LoadQuery(sch, query)
	if len(errs) > 0 {
		t.Fatalf("%s: %v", query, errs)
	}
	if vars == nil {
		vars = map[string]any{}
	}
	coerced, err := validator.VariableValues(sch, doc.Operations[0], vars)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return doc.Operations[0].SelectionSet[0].(*ast.Field), coerced
}

// onlyPlain reports whether v holds no container but map[string]any and []any.
func onlyPlain(v any) bool {
	switch x := v.(type) {
	case nil, string, bool, int64, float64:
		return true
	case map[string]any:
		for _, e := range x {
			if !onlyPlain(e) {
				return false
			}
		}
		return true
	case []any:
		for _, e := range x {
			if !onlyPlain(e) {
				return false
			}
		}
		return true
	}
	return false
}

// One value where the schema has a list is the list of that value: written as a literal, held
// by a variable, given as a default, at any depth. Every form of one call reads the same.
func TestOf(t *testing.T) {
	sch := schema(t)
	obj := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name, query string
		vars        map[string]any
		want        string
	}{
		{"a list, literal", `{ q(batch: {items: [{id: "a"}]}) }`, nil, `{"batch":{"items":[{"id":"a"}]}}`},
		{"one object, literal", `{ q(batch: {items: {id: "a"}}) }`, nil, `{"batch":{"items":[{"id":"a"}]}}`},
		{"a list in the input's variable", `query($b: Batch) { q(batch: $b) }`, obj("b", obj("items", []any{obj("id", "a")})), `{"batch":{"items":[{"id":"a"}]}}`},
		{"one object in the input's variable", `query($b: Batch) { q(batch: $b) }`, obj("b", obj("items", obj("id", "a"))), `{"batch":{"items":[{"id":"a"}]}}`},
		{"one object as the list's variable", `query($i: [Item!]!) { q(batch: {items: $i}) }`, obj("i", obj("id", "a")), `{"batch":{"items":[{"id":"a"}]}}`},
		{"a variable inside one literal object", `query($id: ID) { q(batch: {items: {id: $id}}) }`, obj("id", "a"), `{"batch":{"items":[{"id":"a"}]}}`},
		{"one object in a variable's default", `query($b: Batch = {items: {id: "a"}}) { q(batch: $b) }`, nil, `{"batch":{"items":[{"id":"a"}]}}`},
		{"one value in an argument's default", `{ d }`, nil, `{"def":["one"]}`},
		{"at depth, literal", `{ q(batch: {items: {children: {children: {tags: "x"}}}}) }`, nil, `{"batch":{"items":[{"children":[{"children":[{"tags":["x"]}]}]}]}}`},
		{"at depth, variable", `query($b: Batch) { q(batch: $b) }`, obj("b", obj("items", obj("children", obj("children", obj("tags", "x"))))), `{"batch":{"items":[{"children":[{"children":[{"tags":["x"]}]}]}]}}`},
		{"a list of lists from one object, literal", `{ q(item: {grid: {id: "a"}}) }`, nil, `{"item":{"grid":[[{"id":"a"}]]}}`},
		{"a list of lists from one object, variable", `query($i: Item) { q(item: $i) }`, obj("i", obj("grid", obj("id", "a"))), `{"item":{"grid":[[{"id":"a"}]]}}`},
		{"a list of lists from a list, variable", `query($i: Item) { q(item: $i) }`, obj("i", obj("grid", []any{obj("id", "a"), obj("id", "b")})), `{"item":{"grid":[[{"id":"a"}],[{"id":"b"}]]}}`},
		{"one scalar, literal", `{ q(ids: "a") }`, nil, `{"ids":["a"]}`},
		{"one scalar, variable", `query($ids: [ID!]) { q(ids: $ids) }`, obj("ids", "a"), `{"ids":["a"]}`},
		{"null stays null, an empty list a list", `{ q(ids: null, batch: {items: []}) }`, nil, `{"batch":{"items":[]},"ids":null}`},
		{"null in a variable", `query($ids: [ID!], $b: Batch) { q(ids: $ids, batch: $b) }`, obj("ids", nil, "b", obj("items", []any{}, "note", nil)), `{"batch":{"items":[],"note":null},"ids":null}`},
		{"a scalar that carries JSON", `query($j: JSON) { q(j: $j, n: 3) }`, obj("j", obj("a", []any{obj("b", int64(1))})), `{"j":{"a":[{"b":1}]},"n":3}`},
		{"JSON inside an input", `query($i: Item) { q(item: $i) }`, obj("i", obj("extra", obj("tags", "not a list here"))), `{"item":{"extra":{"tags":"not a list here"}}}`},
	} {
		f, vars := field(t, sch, c.query, c.vars)
		got, err := Of(sch, f, vars)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		b, _ := json.Marshal(got)
		if string(b) != c.want {
			t.Errorf("%s: got %s, want %s", c.name, b, c.want)
		}
		if !onlyPlain(map[string]any(got)) {
			t.Errorf("%s: %#v holds a container that is neither map[string]any nor []any", c.name, got)
		}
	}
}

// Of builds its answer: the variables it was given keep their values.
func TestOfLeavesVariables(t *testing.T) {
	sch := schema(t)
	one := map[string]any{"id": "a"}
	f, vars := field(t, sch, `query($i: [Item!]!) { q(batch: {items: $i}) }`, map[string]any{"i": []any{one}})
	if _, err := Of(sch, f, vars); err != nil {
		t.Fatal(err)
	}
	if l, ok := vars["i"].([]any); !ok || len(l) != 1 || len(one) != 1 || one["id"] != "a" {
		t.Fatalf("variables changed: %#v", vars)
	}
}

// Values in Go types of their own (as variable coercion makes them, or any other) come back
// as plain lists and objects; what cannot be shaped is an error, never left as it is.
func TestOfShapes(t *testing.T) {
	sch := schema(t)
	f, _ := field(t, sch, `query($b: Batch, $j: JSON) { q(batch: $b, j: $j) }`, nil)
	got, err := Of(sch, f, map[string]any{
		"b": map[string]any{"items": []map[string]any{{"tags": []string{"x"}, "extra": map[string][]string{"k": {"v"}}}}},
		"j": []map[string]any{{"a": [1]string{"b"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	if want := `{"batch":{"items":[{"extra":{"k":["v"]},"tags":["x"]}]},"j":[{"a":["b"]}]}`; string(b) != want || !onlyPlain(map[string]any(got)) {
		t.Fatalf("got %s (%#v), want %s", b, got, want)
	}

	deep := any("x")
	for i := 0; i < MaxDepth+2; i++ {
		deep = []any{deep}
	}
	for _, c := range []struct {
		name string
		vars map[string]any
		say  string
	}{
		{"a list where an object is expected", map[string]any{"b": []any{map[string]any{"items": []any{}}}}, "must be an object"},
		{"a string where an object is expected", map[string]any{"b": map[string]any{"items": "x"}}, "must be an object"},
		{"a value of no JSON kind", map[string]any{"j": map[string]any{"a": struct{}{}}}, "cannot be checked"},
		{"a map without string keys", map[string]any{"j": map[int]any{1: "a"}}, "cannot be checked"},
		{"a pointer", map[string]any{"b": &map[string]any{}}, "must be an object"},
		{"nested too deeply", map[string]any{"j": deep}, "too deeply"},
	} {
		if got, err := Of(sch, f, c.vars); err == nil || !strings.Contains(err.Error(), c.say) {
			t.Errorf("%s: got %#v, %v; want an error saying %q", c.name, got, err, c.say)
		}
	}
	if _, err := Of(sch, &ast.Field{Name: "q"}, nil); err == nil {
		t.Error("a field without its definition was read")
	}
}

// Validation skips literals at custom-scalar positions, so an Int or Float literal overflowing
// 64 bits reaches Of; it must return an error rather than panicking inside ArgumentMap.
func TestOutOfRangeLiterals(t *testing.T) {
	sch := schema(t)
	for name, q := range map[string]string{
		"int64 overflow at custom scalar":         `{ q(j: 99999999999999999999999999999) }`,
		"negative int64 overflow":                 `{ q(j: -99999999999999999999999999999) }`,
		"float64 overflow at custom scalar":       `{ q(j: 1e500) }`,
		"int64 overflow inside custom-scalar obj": `{ q(j: {a: {b: [1, 99999999999999999999999999999]}}) }`,
		"float64 overflow inside custom-scalar":   `{ q(j: {a: [1e500]}) }`,
		"int64 overflow at single-for-list":       `{ q(js: 99999999999999999999999999999) }`,
		"int64 overflow in custom-scalar list":    `{ q(js: [1, {a: 99999999999999999999999999999}]) }`,
	} {
		f, vars := field(t, sch, q, nil)
		if got, err := Of(sch, f, vars); err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Errorf("%s: got %#v, %v; want out-of-range error", name, got, err)
		}
	}
	f, _ := field(t, sch, `query($j: JSON) { q(j: $j) }`, nil)
	for name, v := range map[string]any{
		"+Inf float64":       math.Inf(1),
		"-Inf float64":       math.Inf(-1),
		"NaN float64":        math.NaN(),
		"+Inf float32":       float32(math.Inf(1)),
		"nested +Inf in map": map[string]any{"a": []any{math.Inf(1)}},
	} {
		if got, err := Of(sch, f, map[string]any{"j": v}); err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Errorf("%s: got %#v, %v; want out-of-range error", name, got, err)
		}
	}
}

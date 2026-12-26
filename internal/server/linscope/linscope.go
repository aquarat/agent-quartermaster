// Package linscope decides what one call through the Linear proxy needs (docs/LINEAR.md §3.1):
// a level (read, comment or write) and capabilities. Team scoping lives in Linear (each item
// is one key restricted there to a set of teams), so nothing here resolves IDs: the decision
// is made from the GraphQL document alone, against Linear's public schema embedded in the
// release, and denies by default:
//
//   - The body is decoded strictly (exactly the members query, variables and operationName;
//     no duplicate keys; valid UTF-8), the document is bounded (size, depth, selections after
//     expanding fragments, fields sharing a response name), validated against the schema
//     (anything it does not know is refused), and only the named operation with the
//     fragments it uses and its declared variables is forwarded, re-serialised (Need.Body).
//   - Every root field must be in queryRules or mutationRules (rules.go); refusedRoots says
//     why the others are refused. Subscriptions and introspection beyond __typename are
//     refused.
//   - Every selected field at any depth is checked by the type it returns (neverType,
//     typeCaps) and by name (neverFields): a never-proxied object cannot be reached through
//     a side door, and initiatives or the identity's account need their capability however
//     they are reached.
//   - Aqmas estimates the call's complexity as Linear describes it (an object 1 point, a
//     scalar 0.1, a connection or list multiplies its selection by its page size, 50 when not
//     given) and refuses a call over linaccess.MaxComplexity.
//
// No I/O.
package linscope

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/linaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/gqlargs"
	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
)

// Refusal is a call the proxy will not forward. Status is the HTTP status (400 for a malformed
// call, 403 for one aqmas does not allow, 413); Code is the X-Aqmas-Error code (bad_request,
// refused); Needs, for a call a grant could allow, is empty (the proxy compares with the grant).
type Refusal struct {
	Status  int
	Code    string
	Message string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

func badReq(msg string) *Refusal {
	return &Refusal{Status: http.StatusBadRequest, Code: "bad_request", Message: msg}
}
func refused(msg string) *Refusal {
	return &Refusal{Status: http.StatusForbidden, Code: "refused", Message: msg}
}

// Need is linaccess.Need.
type Need = linaccess.Need

const (
	maxDepth    = 20
	maxVisits   = 2000
	maxSameName = 12
	defaultPage = 50
)

// Classify decides what a call needs from its body (the JSON POSTed to /graphql).
func Classify(body []byte) (Need, error) {
	if len(body) > linaccess.MaxBodyBytes {
		return Need{}, &Refusal{Status: http.StatusRequestEntityTooLarge, Code: "bad_request", Message: "body too large"}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return Need{}, badReq("a GraphQL request body is required")
	}
	v, err := decodeStrict(body)
	if err != nil {
		return Need{}, badReq(err.Error())
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Need{}, badReq("the body must be a JSON object")
	}
	for k := range m {
		if k != "query" && k != "variables" && k != "operationName" {
			return Need{}, badReq("GraphQL request: unknown member " + quoteKey(k) + " (only query, variables, operationName)")
		}
	}
	query, ok := m["query"].(string)
	if !ok || strings.TrimSpace(query) == "" {
		return Need{}, badReq("GraphQL query required (persisted queries are not supported)")
	}
	if len(query) > linaccess.MaxQueryBytes {
		return Need{}, refused("GraphQL document larger than aqmas forwards")
	}
	opName := ""
	switch x := m["operationName"].(type) {
	case nil:
	case string:
		opName = x
	default:
		return Need{}, badReq("GraphQL operationName must be a string")
	}
	vars := map[string]any{}
	switch x := m["variables"].(type) {
	case nil:
	case map[string]any:
		vars = x
	default:
		return Need{}, badReq("GraphQL variables must be an object")
	}
	sch, err := Schema()
	if err != nil {
		return Need{}, refused("Linear's schema is unavailable")
	}

	// Parse, bound, and keep only the named operation and what it uses.
	doc, perr := parser.ParseQuery(&ast.Source{Name: "request", Input: query})
	if perr != nil {
		return Need{}, badReq("GraphQL: " + perr.Error())
	}
	if rf := complexity(doc); rf != nil {
		return Need{}, rf
	}
	var op *ast.OperationDefinition
	switch {
	case opName != "":
		op = doc.Operations.ForName(opName)
	case len(doc.Operations) == 1:
		op = doc.Operations[0]
	}
	if op == nil {
		return Need{}, badReq("GraphQL: name the operation to run (operationName)")
	}
	if op.Operation == ast.Subscription {
		return Need{}, refused("GraphQL subscriptions are not supported")
	}
	if rf := refusedFirst(doc, op); rf != nil {
		return Need{}, rf
	}
	text, err := reduce(doc, op)
	if err != nil {
		return Need{}, badReq("GraphQL: " + err.Error())
	}
	vdoc, errs := gqlparser.LoadQuery(sch, text)
	if len(errs) > 0 {
		return Need{}, badReq("GraphQL: " + errs[0].Message)
	}
	if len(vdoc.Operations) != 1 {
		return Need{}, badReq("GraphQL: one operation expected")
	}
	vop := vdoc.Operations[0]
	declared := map[string]any{}
	for _, d := range vop.VariableDefinitions {
		if x, ok := vars[d.Variable]; ok {
			declared[d.Variable] = x
		}
	}
	coerced, verr := validator.VariableValues(sch, vop, plain(declared).(map[string]any))
	if verr != nil {
		return Need{}, badReq("GraphQL variables: " + verr.Error())
	}

	w := &walk{sch: sch, vars: coerced, caps: map[string]bool{}}
	need := Need{Level: linaccess.LevelRead}
	var roots []string
	switch vop.Operation {
	case ast.Query:
		w.root(vop.SelectionSet, "Q", queryRules, &roots)
	case ast.Mutation:
		need.Write = true
		need.Level = linaccess.LevelComment
		w.root(vop.SelectionSet, "M", mutationRules, &roots)
		need.Mutations = len(roots)
		if need.Mutations > linaccess.MaxMutationFields {
			return Need{}, refused("at most 10 mutations in one call")
		}
	default:
		return Need{}, refused("GraphQL subscriptions are not supported")
	}
	if w.err != nil {
		return Need{}, w.err
	}
	if w.points > linaccess.MaxComplexity {
		return Need{}, refused("this query's estimated complexity is over what aqmas forwards in one call; ask for fewer items a page or fewer nested lists")
	}
	if linaccess.LevelRank(w.level) > linaccess.LevelRank(need.Level) {
		need.Level = w.level
	}
	for c := range w.caps {
		need.Caps = append(need.Caps, c)
	}
	need.Caps = linaccess.SortedSet(need.Caps)
	need.Points = int(math.Ceil(w.points))
	name := vop.Name
	if name == "" {
		name = "(anonymous)"
	}
	need.Operation = string(vop.Operation) + " " + name + ": " + strings.Join(roots, ",")

	out := map[string]any{"query": text}
	if len(declared) > 0 {
		out["variables"] = declared
	}
	if vop.Name != "" {
		out["operationName"] = vop.Name
	}
	b, err := encodeJSON(out)
	if err != nil {
		return Need{}, badReq("invalid JSON body")
	}
	need.Body = b
	return need, nil
}

// refusedFirst refuses a root field of refusedRoots (or introspection) before the document is
// validated, so a never-proxied call is told why rather than what its arguments lack.
func refusedFirst(doc *ast.QueryDocument, op *ast.OperationDefinition) *Refusal {
	kind := "Q"
	if op.Operation == ast.Mutation {
		kind = "M"
	}
	seen := map[string]bool{}
	var visit func(sel ast.SelectionSet) *Refusal
	visit = func(sel ast.SelectionSet) *Refusal {
		for _, s := range sel {
			switch x := s.(type) {
			case *ast.Field:
				if why, ok := refusedRoots[kind+"."+x.Name]; ok {
					return refused(x.Name + ": " + why)
				}
				if strings.HasPrefix(x.Name, "__") && x.Name != "__typename" {
					return refused(whyIntrospect)
				}
			case *ast.InlineFragment:
				if rf := visit(x.SelectionSet); rf != nil {
					return rf
				}
			case *ast.FragmentSpread:
				if f := doc.Fragments.ForName(x.Name); f != nil && !seen[x.Name] {
					seen[x.Name] = true
					if rf := visit(f.SelectionSet); rf != nil {
						return rf
					}
				}
			}
		}
		return nil
	}
	return visit(op.SelectionSet)
}

// reduce formats the operation with the fragments it uses (transitively), in document order.
func reduce(doc *ast.QueryDocument, op *ast.OperationDefinition) (string, error) {
	frags := map[string]*ast.FragmentDefinition{}
	for _, f := range doc.Fragments {
		if frags[f.Name] != nil {
			return "", errors.New("fragment " + f.Name + " is defined twice")
		}
		frags[f.Name] = f
	}
	used := map[string]bool{}
	var visit func(sel ast.SelectionSet)
	visit = func(sel ast.SelectionSet) {
		for _, s := range sel {
			switch x := s.(type) {
			case *ast.Field:
				visit(x.SelectionSet)
			case *ast.InlineFragment:
				visit(x.SelectionSet)
			case *ast.FragmentSpread:
				if !used[x.Name] {
					used[x.Name] = true
					if f := frags[x.Name]; f != nil {
						visit(f.SelectionSet)
					}
				}
			}
		}
	}
	visit(op.SelectionSet)
	out := &ast.QueryDocument{Operations: ast.OperationList{op}}
	for _, f := range doc.Fragments {
		if used[f.Name] {
			out.Fragments = append(out.Fragments, f)
		}
	}
	var buf bytes.Buffer
	formatter.NewFormatter(&buf, formatter.WithIndent(" ")).FormatQueryDocument(out)
	return buf.String(), nil
}

// complexity bounds a parsed document before validation: selections after expanding
// fragments, depth, fragment cycles, and fields sharing a response name. Fragment sizes are
// memoised, so a fragment bomb costs time linear in the document.
func complexity(doc *ast.QueryDocument) *Refusal {
	frags := map[string]*ast.FragmentDefinition{}
	for _, f := range doc.Fragments {
		frags[f.Name] = f
	}
	type cost struct{ size, depth int }
	memo := map[string]cost{}
	visiting := map[string]bool{}
	var walk func(sel ast.SelectionSet) (cost, bool)
	walk = func(sel ast.SelectionSet) (cost, bool) {
		var c cost
		for _, s := range sel {
			var sub cost
			var ok bool
			switch x := s.(type) {
			case *ast.Field:
				sub, ok = walk(x.SelectionSet)
				sub.size++
				sub.depth++
			case *ast.InlineFragment:
				sub, ok = walk(x.SelectionSet)
			case *ast.FragmentSpread:
				if m, seen := memo[x.Name]; seen {
					sub, ok = m, true
					break
				}
				f := frags[x.Name]
				if f == nil || visiting[x.Name] {
					return c, false
				}
				visiting[x.Name] = true
				sub, ok = walk(f.SelectionSet)
				visiting[x.Name] = false
				memo[x.Name] = sub
			}
			if !ok {
				return c, false
			}
			c.size = min(c.size+sub.size, 1<<40)
			c.depth = max(c.depth, sub.depth)
		}
		return c, true
	}
	total := 0
	for _, op := range doc.Operations {
		c, ok := walk(op.SelectionSet)
		if !ok {
			return badReq("GraphQL: unknown or cyclic fragment")
		}
		total = min(total+c.size, 1<<40)
		if c.depth > maxDepth {
			return refused("GraphQL query too deep")
		}
	}
	if total > maxVisits {
		return refused("GraphQL query too large after expanding fragments")
	}
	nameMemo := map[string]map[string]int{}
	var names func(sel ast.SelectionSet, depth int) map[string]int
	names = func(sel ast.SelectionSet, depth int) map[string]int {
		out := map[string]int{}
		if depth > maxDepth {
			return out
		}
		add := func(m map[string]int) {
			for k, v := range m {
				out[k] = min(out[k]+v, 1<<20)
			}
		}
		for _, s := range sel {
			switch x := s.(type) {
			case *ast.Field:
				key := x.Alias
				if key == "" {
					key = x.Name
				}
				out[key]++
			case *ast.InlineFragment:
				add(names(x.SelectionSet, depth+1))
			case *ast.FragmentSpread:
				m, seen := nameMemo[x.Name]
				if !seen {
					nameMemo[x.Name] = map[string]int{} // cycles were refused above
					if f := frags[x.Name]; f != nil {
						m = names(f.SelectionSet, depth+1)
					}
					nameMemo[x.Name] = m
				}
				add(m)
			}
		}
		return out
	}
	var check func(sel ast.SelectionSet) *Refusal
	check = func(sel ast.SelectionSet) *Refusal {
		for _, n := range names(sel, 0) {
			if n > maxSameName {
				return refused("GraphQL query repeats one response name too often in a selection")
			}
		}
		for _, s := range sel {
			var sub ast.SelectionSet
			switch x := s.(type) {
			case *ast.Field:
				sub = x.SelectionSet
			case *ast.InlineFragment:
				sub = x.SelectionSet
			}
			if len(sub) > 0 {
				if rf := check(sub); rf != nil {
					return rf
				}
			}
		}
		return nil
	}
	for _, op := range doc.Operations {
		if rf := check(op.SelectionSet); rf != nil {
			return rf
		}
	}
	for _, f := range doc.Fragments {
		if rf := check(f.SelectionSet); rf != nil {
			return rf
		}
	}
	return nil
}

// ---- the walk ----

type walk struct {
	sch    *ast.Schema
	vars   map[string]any
	level  string
	caps   map[string]bool
	points float64
	err    error
}

func (w *walk) fail(rf *Refusal) {
	if w.err == nil {
		w.err = rf
	}
}

func (w *walk) need(level string, caps ...string) {
	if linaccess.LevelRank(level) > linaccess.LevelRank(w.level) {
		w.level = level
	}
	for _, c := range caps {
		w.caps[c] = true
	}
}

// fields flattens a selection (fragments included; the document is validated, so every
// spread has its definition).
func fields(sel ast.SelectionSet) []*ast.Field {
	var out []*ast.Field
	for _, s := range sel {
		switch x := s.(type) {
		case *ast.Field:
			out = append(out, x)
		case *ast.InlineFragment:
			out = append(out, fields(x.SelectionSet)...)
		case *ast.FragmentSpread:
			if x.Definition != nil {
				out = append(out, fields(x.Definition.SelectionSet)...)
			}
		}
	}
	return out
}

func (w *walk) root(sel ast.SelectionSet, kind string, rules map[string]rule, names *[]string) {
	for _, f := range fields(sel) {
		if w.err != nil {
			return
		}
		if f.Name == "__typename" {
			continue
		}
		if !slices.Contains(*names, f.Name) {
			*names = append(*names, f.Name)
		} else if kind == "M" {
			*names = append(*names, f.Name) // each mutation field counts
		}
		if why, ok := refusedRoots[kind+"."+f.Name]; ok {
			w.fail(refused(f.Name + ": " + why))
			return
		}
		if strings.HasPrefix(f.Name, "__") {
			w.fail(refused(whyIntrospect))
			return
		}
		x, ok := rules[f.Name]
		if !ok {
			w.fail(refused(f.Name + ": aqmas does not know this field (it is newer than the schema this release checks against)"))
			return
		}
		w.need(x.level, x.caps...)
		// The arguments as Linear reads them (gqlargs): one value given where the schema has a
		// list is the list of one that GraphQL's input coercion makes of it, as a literal or
		// through a variable, so the checks below see every field Linear will.
		var args map[string]any
		if kind == "M" || x.check != nil {
			var err error
			if args, err = gqlargs.Of(w.sch, f, w.vars); err != nil {
				w.fail(refused(f.Name + ": " + err.Error()))
				return
			}
		}
		if kind == "M" {
			caps := map[string]bool{}
			if why := scanArgs(args, 0, caps); why != "" {
				w.fail(refused(f.Name + ": " + why))
				return
			}
			for c := range caps {
				w.need(x.level, c)
			}
		}
		if x.check != nil {
			caps, why := x.check(args)
			if why != "" {
				w.fail(refused(f.Name + ": " + why))
				return
			}
			w.need(x.level, caps...)
		}
		w.points += w.field(f, 1)
	}
}

// field checks one selected field and what it selects, and returns its estimated points.
func (w *walk) field(f *ast.Field, depth int) float64 {
	if w.err != nil {
		return 0
	}
	if f.Name == "__typename" {
		return 0
	}
	if strings.HasPrefix(f.Name, "__") {
		w.fail(refused(whyIntrospect))
		return 0
	}
	if f.Definition == nil || f.ObjectDefinition == nil {
		w.fail(badReq("GraphQL field unknown to the schema: " + f.Name))
		return 0
	}
	if why, ok := neverFields[f.ObjectDefinition.Name+"."+f.Name]; ok {
		w.fail(refused(f.ObjectDefinition.Name + "." + f.Name + ": " + why))
		return 0
	}
	t := f.Definition.Type
	named := t.Name()
	def := w.sch.Types[named]
	if def == nil {
		w.fail(badReq("GraphQL type unknown to the schema: " + named))
		return 0
	}
	if def.Kind != ast.Object && def.Kind != ast.Interface && def.Kind != ast.Union {
		return 0.1
	}
	if why := neverType(named); why != "" {
		w.fail(refused(f.ObjectDefinition.Name + "." + f.Name + " (" + named + "): " + why))
		return 0
	}
	w.need(linaccess.LevelRead, typeCaps(baseName(named))...)
	// Possible types of an interface or union: each one a fragment may select is checked
	// when its fields are walked (their ObjectDefinition is the fragment's type).
	if depth > maxDepth {
		w.fail(refused("GraphQL query too deep"))
		return 0
	}
	var inner float64
	for _, s := range fields(f.SelectionSet) {
		if s.ObjectDefinition != nil && s.ObjectDefinition.Name != named {
			if why := neverType(s.ObjectDefinition.Name); why != "" {
				w.fail(refused(s.ObjectDefinition.Name + ": " + why))
				return 0
			}
			w.need(linaccess.LevelRead, typeCaps(baseName(s.ObjectDefinition.Name))...)
		}
		inner += w.field(s, depth+1)
	}
	mult := 1.0
	if strings.HasSuffix(named, "Connection") || t.Elem != nil && !strings.HasSuffix(f.ObjectDefinition.Name, "Connection") {
		mult = defaultPage
		args, err := gqlargs.Of(w.sch, f, w.vars)
		if err != nil {
			w.fail(refused(f.Name + ": " + err.Error()))
			return 0
		}
		given := false
		for _, k := range []string{"first", "last"} {
			if n, ok := pageSize(args[k]); ok && (!given || n > mult) {
				mult, given = n, true
			}
		}
	}
	return 1 + mult*inner
}

// pageSize reads a first or last argument as Linear will: a variable may hold an Int as a
// whole JSON number written as a float (250.0, 2.5e2), which coercion keeps as a float64, so
// every numeric form counts. Both given: the larger.
func pageSize(v any) (float64, bool) {
	var n float64
	switch x := v.(type) {
	case int64:
		n = float64(x)
	case int:
		n = float64(x)
	case float64:
		n = x
	case string:
		i, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return 0, false
		}
		n = float64(i)
	default:
		return 0, false
	}
	if n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, false
	}
	return math.Ceil(n), true
}

// ---- strict JSON (as ghscope's: exact keys, no duplicates, numbers as written) ----

const maxJSONDepth = 64

var errStrict = errors.New("invalid JSON body")

func decodeStrict(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("JSON body is not valid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := strictValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON body")
	}
	return v, nil
}

func strictValue(d *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON body nested too deeply")
	}
	t, err := d.Token()
	if err != nil {
		return nil, errStrict
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			m := map[string]any{}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, errStrict
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errStrict
				}
				if _, dup := m[k]; dup {
					return nil, errors.New("duplicate key " + quoteKey(k) + " in the JSON body")
				}
				v, err := strictValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			if t, err := d.Token(); err != nil || t != json.Delim('}') {
				return nil, errStrict
			}
			return m, nil
		case '[':
			l := []any{}
			for d.More() {
				v, err := strictValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			if t, err := d.Token(); err != nil || t != json.Delim(']') {
				return nil, errStrict
			}
			return l, nil
		}
		return nil, errStrict
	default:
		return x, nil
	}
}

func quoteKey(k string) string {
	if len(k) > 40 {
		k = k[:40] + "…"
	}
	b, _ := json.Marshal(k)
	return string(b)
}

func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// plain converts decodeStrict values to what gqlparser's coercion expects.
func plain(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = plain(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plain(e)
		}
		return out
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	}
	return v
}

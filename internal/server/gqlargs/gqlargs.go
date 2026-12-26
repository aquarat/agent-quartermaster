// Package gqlargs reads the arguments of a GraphQL field as the server will read them, for the
// classifiers that decide what a call needs (ghscope, linscope).
//
// GraphQL coerces an input value to the type the schema gives its position (the
// specification's input coercion): where the type is a list, a value that is not a list is the
// list of that one value, at any depth, for a literal in the document and for a variable
// alike. The parser's argument map keeps what was written (a literal object stays an object),
// and its variable coercion keeps a list it made in a Go type of its own ([]map[string]any,
// []string). A classifier that reads either by its Go type does not see what the server reads.
//
// Of returns the arguments in one shape whatever was written: at a list-typed position a []any
// (or nil for null), at an input-object position a map[string]any (or nil), and inside a value
// the schema does not describe (a custom scalar that carries JSON) only map[string]any, []any
// and scalars. A value that fits no such shape is an error: the caller refuses the call, it
// does not skip the value.
//
// No I/O.
package gqlargs

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"

	"github.com/vektah/gqlparser/v2/ast"
)

// MaxDepth bounds the nesting of one argument's value; a deeper one is an error.
const MaxDepth = 64

var (
	errDeep  = errors.New("arguments are nested too deeply to check")
	errKind  = errors.New("an argument has a form that cannot be checked")
	errRange = errors.New("a number in the arguments is out of range")
)

// Of returns the arguments of f, a field of a document validated against sch, with variables
// substituted (vars as validator.VariableValues returns them) and argument defaults applied,
// every value in the shape its type gives it (see the package comment). Nothing of vars is
// changed.
func Of(sch *ast.Schema, f *ast.Field, vars map[string]any) (map[string]any, error) {
	if sch == nil || f == nil || f.Definition == nil {
		return nil, errors.New("a field is unknown to the schema")
	}
	args, err := rawArgs(f, vars)
	if err != nil {
		return nil, err
	}
	for _, def := range f.Definition.Arguments {
		v, ok := args[def.Name]
		if !ok {
			continue
		}
		c, err := coerce(sch, def.Type, v, def.Name, 0)
		if err != nil {
			return nil, err
		}
		args[def.Name] = c
	}
	return args, nil
}

// rawArgs substitutes variables and applies argument defaults as ast.Field.ArgumentMap does,
// returning an error instead of panicking when a literal number overflows 64 bits (validation
// skips literals at custom-scalar positions, so an out-of-range Int or Float reaches here).
func rawArgs(f *ast.Field, vars map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(f.Definition.Arguments))
	for _, def := range f.Definition.Arguments {
		var val any
		var has bool
		if a := f.Arguments.ForName(def.Name); a != nil && a.Value != nil {
			if a.Value.Kind == ast.Variable {
				val, has = vars[a.Value.Raw]
			} else {
				var err error
				val, err = a.Value.Value(vars)
				if err != nil {
					return nil, errRange
				}
				has = true
			}
		}
		if !has && def.DefaultValue != nil {
			var err error
			val, err = def.DefaultValue.Value(vars)
			if err != nil {
				return nil, errRange
			}
			has = true
		}
		if has {
			out[def.Name] = val
		}
	}
	return out, nil
}

// coerce shapes v for a position of type t (nil: a position the schema does not describe).
func coerce(sch *ast.Schema, t *ast.Type, v any, name string, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errDeep
	}
	if v == nil {
		return nil, nil
	}
	if t == nil {
		return plain(v, depth)
	}
	if t.Elem != nil {
		// A list: one that was written, or the list of the one value that was.
		list, ok := asList(v)
		if !ok {
			list = []any{v}
		}
		out := make([]any, len(list))
		for i, e := range list {
			c, err := coerce(sch, t.Elem, e, name, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	}
	def := sch.Types[t.NamedType]
	if def == nil || def.Kind != ast.InputObject {
		// A scalar or an enum. A custom scalar may carry any JSON.
		return plain(v, depth)
	}
	m, ok := asMap(v)
	if !ok {
		return nil, errors.New("input " + name + " must be an object")
	}
	out := make(map[string]any, len(m))
	for k, e := range m {
		var ft *ast.Type
		if fd := def.Fields.ForName(k); fd != nil {
			ft = fd.Type
		}
		c, err := coerce(sch, ft, e, k, depth+1)
		if err != nil {
			return nil, err
		}
		out[k] = c
	}
	return out, nil
}

// plain shapes a value the schema does not describe: objects as map[string]any, lists as
// []any, scalars as they are.
func plain(v any, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errDeep
	}
	switch x := v.(type) {
	case nil, string, bool, int, int64, json.Number:
		return v, nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, errRange
		}
		return v, nil
	}
	if m, ok := asMap(v); ok {
		out := make(map[string]any, len(m))
		for k, e := range m {
			c, err := plain(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	}
	if list, ok := asList(v); ok {
		out := make([]any, len(list))
		for i, e := range list {
			c, err := plain(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Bool, reflect.String,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return v, nil
	case reflect.Float32, reflect.Float64:
		if f := rv.Float(); math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errRange
		}
		return v, nil
	}
	return nil, errKind
}

// asList reads a list of any Go slice or array type.
func asList(v any) ([]any, bool) {
	if l, ok := v.([]any); ok {
		return l, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

// asMap reads an object of any Go map type with string keys.
func asMap(v any) (map[string]any, bool) {
	if m, ok := v.(map[string]any); ok {
		return m, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Map || rv.Type().Key().Kind() != reflect.String {
		return nil, false
	}
	out := make(map[string]any, rv.Len())
	for it := rv.MapRange(); it.Next(); {
		out[it.Key().String()] = it.Value().Interface()
	}
	return out, true
}

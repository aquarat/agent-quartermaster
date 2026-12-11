package fjscope

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Strict JSON (docs/FORGEJO.md §3.1). Forgejo is written in Go, whose JSON decoding matches a
// key to a field ignoring case and lets the last of two matching keys win. So a body the proxy
// decides on is decoded token by token into plain values (objects as map[string]any, numbers
// as json.Number), refusing invalid UTF-8, two keys of one object that are equal or equal
// ignoring case, trailing data and deep nesting; fields are looked up ignoring case. The
// decision is made on that value, and the proxy forwards the value re-serialised (Need.Body),
// never the bytes it was sent.

const maxJSONDepth = 64

var errStrict = errors.New("invalid JSON body")

// decodeStrict parses b into a plain value.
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
			folded := map[string]bool{}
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
				f1, f2 := "u:"+foldKey(k), "l:"+strings.ToLower(k)
				if folded[f1] || folded[f2] {
					return nil, errors.New("keys that differ only in case (" + quoteKey(k) + ") in the JSON body")
				}
				folded[f1], folded[f2] = true, true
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
		return x, nil // string, json.Number, bool, nil
	}
}

// foldKey folds a key the way encoding/json matches keys to fields: ASCII upper case, and
// other runes through unicode.ToUpper(unicode.ToLower(r)) (so "ſ" is "S" and the Kelvin sign
// is "K").
func foldKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		b.WriteRune(unicode.ToUpper(unicode.ToLower(r)))
	}
	return b.String()
}

func quoteKey(k string) string {
	if len(k) > 40 {
		k = k[:40] + "…"
	}
	b, _ := json.Marshal(k)
	return string(b)
}

// encodeJSON re-serialises a value from decodeStrict (keys sorted, numbers as written, no HTML
// escaping).
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// object decodes the call's body as a JSON object. An empty body is an empty object when
// allowEmpty, else refused.
func (c *call) object(allowEmpty bool) (map[string]any, error) {
	if len(bytes.TrimSpace(c.r.Body)) == 0 {
		if allowEmpty {
			return map[string]any{}, nil
		}
		return nil, badReq("JSON body required")
	}
	v, err := decodeStrict(c.r.Body)
	if err != nil {
		return nil, badReq(err.Error())
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, badReq("JSON body must be an object")
	}
	return m, nil
}

// withBody sets the re-serialised body the decision was made on.
func withBody(n Need, m map[string]any) (Need, error) {
	b, err := encodeJSON(m)
	if err != nil {
		return Need{}, badReq("invalid JSON body")
	}
	n.Body = b
	return n, nil
}

// field looks up a member the way Forgejo's decoder finds it: ignoring case. name is lower-case
// ASCII. A null member is absent.
func field(m map[string]any, name string) (any, bool) {
	want := foldKey(name)
	for k, v := range m {
		if foldKey(k) == want || strings.ToLower(k) == name {
			if v == nil {
				return nil, false
			}
			return v, true
		}
	}
	return nil, false
}

// str is a string member: "" and present false when absent or null; an error when it has
// another type.
func str(m map[string]any, name string) (string, bool, error) {
	v, ok := field(m, name)
	if !ok {
		return "", false, nil
	}
	s, isStr := v.(string)
	if !isStr {
		return "", false, badReq(name + " must be a string")
	}
	return s, true, nil
}

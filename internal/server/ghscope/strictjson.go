package ghscope

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"unicode/utf8"
)

// Strict JSON (docs/GITHUB.md §3.3). Go's encoding/json matches keys case-insensitively and
// lets the last of two equal keys win; GitHub reads keys exactly. So a body the proxy decides
// on is decoded token by token into plain values (objects as map[string]any with exact keys,
// numbers as json.Number), refusing invalid UTF-8, a duplicate key at any depth, trailing data
// and deep nesting; the decision is made on that value, and the proxy forwards the value
// re-serialised (Need.Body), never the bytes it was sent.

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
		return x, nil // string, json.Number, bool, nil
	}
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

// strictObject decodes the call's peeked body, which must be complete, as a JSON object. An
// empty body is (nil, nil) when allowEmpty.
func (c *call) strictObject(allowEmpty bool) (map[string]any, error) {
	if !c.r.Complete {
		return nil, refuse(http.StatusRequestEntityTooLarge, "bad_request", "body too large for the proxy to check")
	}
	if len(bytes.TrimSpace(c.r.Body)) == 0 {
		if allowEmpty {
			return nil, nil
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
	if m == nil {
		return n, nil
	}
	b, err := encodeJSON(m)
	if err != nil {
		return Need{}, badReq("invalid JSON body")
	}
	n.Body = b
	return n, nil
}

// str is an exact-key string member; ok is false when the key is present with another type.
func str(m map[string]any, k string) (string, bool) {
	v, present := m[k]
	if !present || v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

// plain converts a decodeStrict value to what gqlparser's variable coercion expects (numbers as
// int64 or float64).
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

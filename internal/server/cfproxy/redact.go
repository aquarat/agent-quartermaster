package cfproxy

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
)

// RedactedMarker replaces secret values in responses (docs/CLOUDFLARE.md 3.3). A write whose
// body contains it is refused: writing a redacted object back would destroy the secret.
const RedactedMarker = "[redacted by aqmas]"

// maxRedactBytes caps JSON responses aqmasd rewrites (larger JSON answers 502).
const maxRedactBytes = 32 << 20

var secretKeys = map[string]bool{
	"secret": true, "client_secret": true, "tunnel_secret": true, "token": true,
	"private_key": true, "password": true, "credentials_file": true,
	"custom_key": true, // a custom hostname's own certificate key (ssl.custom_key; answers carry the field)
}

// decodeJSON parses JSON keeping numbers exact.
func decodeJSON(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errTrailing
	}
	return v, nil
}

type constErr string

func (e constErr) Error() string { return string(e) }

const errTrailing = constErr("trailing data after JSON value")

func encodeJSON(v any) []byte {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// redactValue rewrites secrets in place and returns how many values it replaced.
func redactValue(v any) int {
	n := 0
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			if secretKeys[lk] {
				if s, ok := val.(string); ok && s != "" && s != RedactedMarker {
					x[k] = RedactedMarker
					n++
					continue
				}
			}
			if lk == "env_vars" {
				n += redactEnvVars(val)
			}
			n += redactValue(x[k])
		}
	case []any:
		for _, e := range x {
			n += redactValue(e)
		}
	}
	return n
}

// redactEnvVars: Pages env_vars {"NAME": {"type": "secret_text", "value": "..."}} (an
// object or an array of such objects): every value whose type is not plain_text.
func redactEnvVars(v any) int {
	n := 0
	one := func(e any) {
		o, ok := e.(map[string]any)
		if !ok {
			return
		}
		if t, _ := o["type"].(string); t == "plain_text" {
			return
		}
		if val, ok := o["value"]; ok && val != nil && val != RedactedMarker {
			if s, isStr := val.(string); isStr && s == "" {
				return
			}
			o["value"] = RedactedMarker
			n++
		}
	}
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			one(e)
		}
	case []any:
		for _, e := range x {
			one(e)
		}
	}
	return n
}

// dcvValueKeys: domain-validation values (cfscope.RedactDCV), replaced at any depth of the
// answer. Cloudflare puts them in validation_records and dcv_delegation_records (certificate
// packs, a custom hostname's ssl), in ownership_verification_http and, in older answers,
// directly on a custom hostname's ssl object; matching the names anywhere covers all of these
// (they mean nothing else in these answers). They are challenge tokens for a certificate
// authority or for Cloudflare's hostname check, not credentials, but an auto-approved read
// has no use for them.
var dcvValueKeys = map[string]bool{"txt_value": true, "http_body": true, "http_url": true}

// dcvOwnership: the object (or array of objects) whose "value" is the hostname ownership token.
const dcvOwnership = "ownership_verification"

// redactDCVValue replaces o[k] unless it is null, empty or already the marker. A value of any
// other type is replaced too: an unexpected shape is not passed on. (Also used for the
// Turnstile secret.)
func redactDCVValue(o map[string]any, k string) int {
	switch x := o[k].(type) {
	case nil:
		return 0
	case string:
		if x == "" || x == RedactedMarker {
			return 0
		}
	}
	o[k] = RedactedMarker
	return 1
}

// redactDCV rewrites domain-validation values in place and returns how many it replaced. Key
// names match case-insensitively, as JSON decoders match struct fields.
func redactDCV(v any) int {
	n := 0
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			if dcvValueKeys[lk] {
				n += redactDCVValue(x, k)
				continue
			}
			if lk == dcvOwnership {
				objs := []any{val}
				if arr, ok := val.([]any); ok {
					objs = arr
				}
				for _, e := range objs {
					if o, ok := e.(map[string]any); ok {
						for k2 := range o {
							if strings.ToLower(k2) == "value" {
								n += redactDCVValue(o, k2)
							}
						}
					}
				}
			}
			n += redactDCV(val)
		}
	case []any:
		for _, e := range x {
			n += redactDCV(e)
		}
	}
	return n
}

// redactTurnstile replaces a Turnstile widget's secret key (cfscope.RedactTurnstile): every
// "secret" key at any depth, case-insensitive, whatever its value's type (null and "" stay).
// The global set has already replaced a non-empty string; this catches any other shape.
func redactTurnstile(v any) int {
	n := 0
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if strings.EqualFold(k, "secret") {
				n += redactDCVValue(x, k)
				continue
			}
			n += redactTurnstile(val)
		}
	case []any:
		for _, e := range x {
			n += redactTurnstile(e)
		}
	}
	return n
}

// pagesListKeys: what cf.read's Pages project list keeps of each project
// (cfscope.RedactPagesProjects): what names it and where it is served. Everything else a
// project object carries (deployment_configs with its environment variables and bindings,
// build_config, source, latest_deployment, canonical_deployment, and any field added later)
// is the single project's, under cf.read.private.
var pagesListKeys = map[string]bool{
	"id": true, "name": true, "subdomain": true, "domains": true, "production_branch": true, "created_on": true,
}

// pagesEnvelopeKeys: the keys of Cloudflare's answer envelope beside "result".
var pagesEnvelopeKeys = map[string]bool{"success": true, "errors": true, "messages": true, "result_info": true}

// plainJSON reports whether v is a string, number, boolean or null, or a list of those.
func plainJSON(v any) bool {
	scalar := func(e any) bool {
		switch e.(type) {
		case nil, string, bool, json.Number, float64:
			return true
		}
		return false
	}
	if l, ok := v.([]any); ok {
		for _, e := range l {
			if !scalar(e) {
				return false
			}
		}
		return true
	}
	return scalar(v)
}

// redactPagesProjects reduces a Pages project list in place (cfscope.RedactPagesProjects) and
// returns how many fields it dropped. Of each project only pagesListKeys stay, spelled exactly
// so, and only with a plain value. What this does not know is not passed on: an entry of
// "result" that is no object is replaced by the marker, and a top-level key outside
// Cloudflare's envelope is dropped. (The global set has already run: a string it replaced is
// the marker and counts as plain.)
func redactPagesProjects(v any) int {
	project := func(o map[string]any) int {
		n := 0
		for k, val := range o {
			if pagesListKeys[k] && plainJSON(val) {
				continue
			}
			delete(o, k)
			n++
		}
		return n
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return 0
	}
	n := 0
	for k, val := range doc {
		lk := strings.ToLower(k)
		if pagesEnvelopeKeys[lk] {
			continue
		}
		if lk != "result" {
			delete(doc, k)
			n++
			continue
		}
		switch x := val.(type) {
		case nil:
		case []any:
			for i, e := range x {
				if o, ok := e.(map[string]any); ok {
					n += project(o)
				} else if e != nil && e != RedactedMarker {
					x[i] = RedactedMarker
					n++
				}
			}
		case map[string]any:
			n += project(x)
		default:
			if val != RedactedMarker {
				doc[k] = RedactedMarker
				n++
			}
		}
	}
	return n
}

// redactRoute applies a route's own redactions (cfscope.Route.Redact). An unknown name is an
// error, so the answer is not passed on unchecked.
func redactRoute(v any, names []string) (int, error) {
	n := 0
	for _, name := range names {
		switch name {
		case cfscope.RedactDCV:
			n += redactDCV(v)
		case cfscope.RedactTurnstile:
			n += redactTurnstile(v)
		case cfscope.RedactPagesProjects:
			n += redactPagesProjects(v)
		default:
			return 0, constErr("unknown route redaction " + name)
		}
	}
	return n, nil
}

// redactJSON redacts a JSON document (the global set, then the route's own redactions); it
// returns the original bytes when nothing changed and the route has no redactions of its own.
func redactJSON(b []byte, route []string) ([]byte, int, error) {
	v, err := decodeJSON(b)
	if err != nil {
		return nil, 0, err
	}
	n := redactValue(v)
	m, err := redactRoute(v, route)
	if err != nil {
		return nil, 0, err
	}
	n += m
	if n == 0 && len(route) == 0 {
		return b, 0, nil
	}
	// A route redaction always sends the checked form: the original bytes could differ from
	// it where a client reads them otherwise (a key given twice keeps its last value here).
	return encodeJSON(v), n, nil
}

// containsMarker reports whether a write body carries the redaction marker, also when it
// is hidden in a JSON string escape.
func containsMarker(body []byte, parsed any) bool {
	if bytes.Contains(body, []byte(RedactedMarker)) {
		return true
	}
	if parsed == nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case string:
			return strings.Contains(x, RedactedMarker)
		case map[string]any:
			for k, e := range x {
				if strings.Contains(k, RedactedMarker) || walk(e) {
					return true
				}
			}
		case []any:
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		}
		return false
	}
	return walk(parsed)
}

// markerScanner wraps a streamed upload body: it fails the read as soon as the marker
// appears (the upstream request is then aborted before it completes) and caps the size.
type markerScanner struct {
	r        interface{ Read([]byte) (int, error) }
	limit    int64
	n        int64
	tail     []byte
	found    bool
	ignore   bool // the redacted-write guard rail is passed: never refuse for the marker
	passed   bool // ignore, and the marker was there: the guard rail was passed (audited)
	tooLarge bool
}

const (
	errMarker   = constErr("upload contains the redaction marker")
	errTooLarge = constErr("upload too large")
)

func (m *markerScanner) Read(p []byte) (int, error) {
	if m.found {
		return 0, errMarker
	}
	if m.tooLarge {
		return 0, errTooLarge
	}
	n, err := m.r.Read(p)
	if n > 0 {
		m.n += int64(n)
		if m.n > m.limit {
			m.tooLarge = true
			return 0, errTooLarge
		}
		buf := append(m.tail, p[:n]...)
		if bytes.Contains(buf, []byte(RedactedMarker)) {
			if !m.ignore {
				m.found = true
				return 0, errMarker
			}
			m.passed = true
		}
		keep := len(RedactedMarker) - 1
		if len(buf) > keep {
			buf = buf[len(buf)-keep:]
		}
		m.tail = append(m.tail[:0], buf...)
	}
	return n, err
}

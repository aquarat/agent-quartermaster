package fjscope

import (
	"fmt"
	"net/http"
	"strings"
)

// Route matching. A template is a path of segments: a literal ("issues"), a parameter ("{n}",
// one segment), a dotted parameter ("{n}.{diffType}", one segment with a dot) or, last only, a
// rest parameter ("{path...}", one or more segments, joined by "/"). Literals match exactly,
// as Forgejo's router does. Of the templates that match a whole path for the method, the most
// specific wins, compared segment by segment (literal, then dotted, then parameter, then rest):
// what Forgejo's router (chi) picks, as it tries static segments first and backtracks. HEAD
// uses the GET templates.

type segKind int

const (
	segRest segKind = iota
	segParam
	segDotted
	segLit
)

type seg struct {
	kind        segKind
	lit         string // segLit
	name, name2 string // parameter names (name2: after the dot)
}

// route is one operation of the catalogue.
type route struct {
	method string
	name   string // the template as the audit shows it ("/repos/{o}/{r}/contents/{path}")
	segs   []seg
	body   bool // the decision reads the body (NeedsBody)
	rule   rule
}

// rule decides what a matched call needs.
type rule func(c *call) (Need, error)

// byMethod indexes the catalogue.
var byMethod = func() map[string][]*route {
	out := map[string][]*route{}
	seen := map[string]bool{}
	for _, e := range catalogue {
		rt := &route{method: e.method, body: e.body, rule: e.rule}
		rt.segs, rt.name = parseTemplate(e.path)
		key := e.method + " " + shape(rt.segs)
		if seen[key] {
			panic("fjscope: two catalogue entries for " + key)
		}
		seen[key] = true
		out[e.method] = append(out[e.method], rt)
	}
	return out
}()

// parseTemplate reads a catalogue template; a malformed one is a programming error.
func parseTemplate(t string) ([]seg, string) {
	if !strings.HasPrefix(t, "/") || t == "/" {
		panic("fjscope: bad template " + t)
	}
	parts := strings.Split(t[1:], "/")
	segs := make([]seg, len(parts))
	names := make([]string, len(parts))
	for i, p := range parts {
		switch {
		case p == "":
			panic("fjscope: empty segment in " + t)
		case strings.HasPrefix(p, "{") && strings.HasSuffix(p, "...}"):
			if i != len(parts)-1 {
				panic("fjscope: rest parameter not last in " + t)
			}
			n := p[1 : len(p)-4]
			segs[i] = seg{kind: segRest, name: n}
			names[i] = "{" + n + "}"
		case strings.HasPrefix(p, "{") && strings.Contains(p, "}.{") && strings.HasSuffix(p, "}"):
			a, b, _ := strings.Cut(p[1:len(p)-1], "}.{")
			segs[i] = seg{kind: segDotted, name: a, name2: b}
			names[i] = p
		case strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}"):
			if strings.ContainsAny(p[1:len(p)-1], "{}.") {
				panic("fjscope: bad parameter in " + t)
			}
			segs[i] = seg{kind: segParam, name: p[1 : len(p)-1]}
			names[i] = p
		default:
			if strings.ContainsAny(p, "{}") {
				panic("fjscope: bad literal in " + t)
			}
			segs[i] = seg{kind: segLit, lit: p}
			names[i] = p
		}
	}
	return segs, "/" + strings.Join(names, "/")
}

// shape is a template with every parameter written "{}" (and a dotted one "{}.{}").
func shape(segs []seg) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteByte('/')
		switch s.kind {
		case segLit:
			b.WriteString(s.lit)
		case segDotted:
			b.WriteString("{}.{}")
		default:
			b.WriteString("{}")
		}
	}
	return b.String()
}

// match reports whether rt matches the decoded segments, with the parameters.
func (rt *route) match(segs []string) (map[string]string, bool) {
	n := len(rt.segs)
	if n == 0 {
		return nil, false
	}
	last := rt.segs[n-1]
	if last.kind == segRest {
		if len(segs) < n {
			return nil, false
		}
	} else if len(segs) != n {
		return nil, false
	}
	p := map[string]string{}
	for i, s := range rt.segs {
		v := segs[i]
		switch s.kind {
		case segLit:
			if v != s.lit {
				return nil, false
			}
		case segParam:
			p[s.name] = v
		case segDotted:
			j := strings.IndexByte(v, '.')
			if j <= 0 || j == len(v)-1 {
				return nil, false
			}
			p[s.name], p[s.name2] = v[:j], v[j+1:]
		case segRest:
			p[s.name] = strings.Join(segs[i:], "/")
		}
	}
	return p, true
}

// moreSpecific reports whether a beats b for the same path; tie is true when neither does.
func moreSpecific(a, b *route) (better, tie bool) {
	for i := 0; i < len(a.segs) && i < len(b.segs); i++ {
		if a.segs[i].kind != b.segs[i].kind {
			return a.segs[i].kind > b.segs[i].kind, false
		}
	}
	return false, len(a.segs) == len(b.segs)
}

// lookup finds the catalogue operation a call is, with its parameters; nil when none matches
// (or, which the catalogue test rules out, two match equally).
func lookup(method string, segs []string) (*route, map[string]string) {
	m := method
	if m == http.MethodHead {
		m = http.MethodGet
	}
	var best *route
	var bestP map[string]string
	ambiguous := false
	for _, rt := range byMethod[m] {
		p, ok := rt.match(segs)
		if !ok {
			continue
		}
		if best == nil {
			best, bestP = rt, p
			continue
		}
		better, tie := moreSpecific(rt, best)
		switch {
		case tie:
			ambiguous = true
		case better:
			best, bestP, ambiguous = rt, p, false
		}
	}
	if best == nil || ambiguous {
		return nil, nil
	}
	return best, bestP
}

// String is for test failures.
func (rt *route) String() string { return fmt.Sprintf("%s %s", rt.method, rt.name) }

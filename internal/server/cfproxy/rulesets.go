package cfproxy

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
)

// Ruleset rules can redirect, rewrite, block or re-route a protected hostname as surely as a
// Workers route can. Guards (docs/CLOUDFLARE.md 4):
//   - GRulesetProtected (never overridable): a new or changed rule may not newly cover a
//     protected hostname, and a rule that covers one stays as it is (protectedRuleChange) and
//     where it is among the other rules that cover it (guardRulesetOrder).
//   - GRulesetProtectedRemoval (overridable by cf.admin): in http_request_late_transform and
//     http_request_firewall_custom, a rule covering a protected hostname is usually protective
//     (removing a spoofable header, blocking): it may not stop covering it or be deleted.
//
// "Covers" is decided conservatively from the expression: only a top-level conjunction with
// an `http.host eq "x"` / `http.host == "x"` / `http.host in {"x" "y"}` conjunct restricts the
// hosts; the rule then covers the protected names those strings touch (in every such
// conjunct). Any other expression ("true", a path test, an `or`, ends_with/contains on the
// host, ...) covers every protected hostname.
const (
	GRulesetProtected        = "ruleset-protected-hostname"
	GRulesetProtectedRemoval = "ruleset-protected-removal"
)

// rulesetUncheckedPhases neither route, rewrite nor block requests (logging, managed rule
// deployments).
var rulesetUncheckedPhases = map[string]bool{
	"http_log_custom_fields": true, "http_request_firewall_managed": true,
	"http_response_firewall_managed": true, "ddos_l7": true, "http_request_sbfm": true,
}

// protectivePhases: removing a protected hostname from a rule here weakens it.
var protectivePhases = map[string]bool{"http_request_late_transform": true, "http_request_firewall_custom": true}

type exprTok struct {
	s   string
	str bool // a string literal (s is its value)
}

// exprOps are the operator tokens exprTokens accepts from "=!<>&|^~". Unary "!" is kept
// separate from a preceding binary operator ("||!ssl" -> "||", "!", "ssl") so "||!" and
// "^^!" are never hidden from conjuncts; any unrecognised run (such as "|||" or "|") makes
// the expression unjudgeable (ok=false).
var exprOps = map[string]bool{
	"==": true, "===": true, "!=": true, "!==": true, "!~": true,
	"<": true, "<=": true, ">": true, ">=": true,
	"&&": true, "||": true, "^^": true, "&": true, "~": true,
}

// exprTokens tokenises a Cloudflare rules expression (wirefilter): strings ("..." with only
// \" and \\ escapes), punctuation and operators, words. ok=false (unjudgeable: the rule
// counts as covering every protected hostname) for an unterminated string, any other escape,
// an unrecognised operator run, or a raw string.
func exprTokens(e string) ([]exprTok, bool) {
	var out []exprTok
	for i := 0; i < len(e); {
		c := e[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"':
			var b strings.Builder
			j := i + 1
			for ; j < len(e) && e[j] != '"'; j++ {
				if e[j] == '\\' {
					// Only \" and \\ can be judged; any other escape (\x69 = "i", ...)
					// makes the whole expression unjudgeable.
					if j+1 >= len(e) || (e[j+1] != '"' && e[j+1] != '\\') {
						return nil, false
					}
					j++
				}
				b.WriteByte(e[j])
			}
			if j >= len(e) {
				return nil, false
			}
			out = append(out, exprTok{s: b.String(), str: true})
			i = j + 1
		case c == 'r' && i+1 < len(e) && (e[i+1] == '"' || e[i+1] == '#') && (i == 0 || strings.IndexByte(" \t\n\r(){}[],=!<>&|^~", e[i-1]) >= 0):
			return nil, false // raw strings (r"…", r#"…"#): judged conservatively as unjudgeable
		case strings.IndexByte("(){}[],", c) >= 0:
			out = append(out, exprTok{s: string(c)})
			i++
		case c == '!':
			switch {
			case strings.HasPrefix(e[i:], "!=="):
				out = append(out, exprTok{s: "!=="})
				i += 3
			case strings.HasPrefix(e[i:], "!="), strings.HasPrefix(e[i:], "!~"):
				out = append(out, exprTok{s: e[i : i+2]})
				i += 2
			case i+1 < len(e) && strings.IndexByte("=<>&|^~", e[i+1]) >= 0:
				return nil, false
			default:
				out = append(out, exprTok{s: "!"})
				i++
			}
		case strings.IndexByte("=<>&|^~", c) >= 0:
			j := i + 1
			for j < len(e) && strings.IndexByte("=<>&|^~", e[j]) >= 0 {
				j++
			}
			op := e[i:j]
			if !exprOps[op] {
				return nil, false
			}
			out = append(out, exprTok{s: op})
			i = j
		default:
			goto word
		}
		continue
	word:
		j := i
		for j < len(e) && strings.IndexByte(" \t\n\r\"(){}[],=!<>&|^~", e[j]) < 0 {
			j++
		}
		if j == i {
			j = i + 1
		}
		out = append(out, exprTok{s: e[i:j]})
		i = j
	}
	return out, true
}

// conjuncts splits tokens at top-level "and"/"&&"; ok=false when brackets are unbalanced or
// the top level has any other boolean operator (or, xor, ||, ^^).
func conjuncts(toks []exprTok) ([][]exprTok, bool) {
	var out [][]exprTok
	depth, start := 0, 0
	for i, t := range toks {
		if t.str {
			continue
		}
		switch t.s {
		case "(", "{", "[":
			depth++
		case ")", "}", "]":
			depth--
			if depth < 0 {
				return nil, false
			}
		}
		if depth != 0 {
			continue
		}
		switch strings.ToLower(t.s) {
		case "and", "&&":
			out = append(out, toks[start:i])
			start = i + 1
		case "or", "||", "xor", "^^":
			return nil, false
		}
	}
	return append(out, toks[start:]), depth == 0
}

// isWrapped reports whether c is enclosed in a matching outer "(" ... ")" pair (and not,
// say, "(A) == (B)" or "(A) or (B)", where the opening "(" closes before len(c)-1).
func isWrapped(c []exprTok) bool {
	if len(c) < 2 || c[0].str || c[0].s != "(" || c[len(c)-1].str || c[len(c)-1].s != ")" {
		return false
	}
	depth := 0
	for i, t := range c {
		if t.str {
			continue
		}
		switch t.s {
		case "(", "{", "[":
			depth++
		case ")", "}", "]":
			depth--
			if depth <= 0 && i < len(c)-1 {
				return false
			}
		}
	}
	return depth == 0
}

// hostRestriction: the names of an `http.host eq|== "x"` or `http.host in {...}` conjunct
// (ok=false for anything else). A conjunct wrapped in matching parentheses is a nested
// conjunction.
func hostRestrictions(c []exprTok) [][]string {
	if isWrapped(c) {
		inner, ok := conjuncts(c[1 : len(c)-1])
		if !ok {
			return nil
		}
		var out [][]string
		for _, ic := range inner {
			out = append(out, hostRestrictions(ic)...)
		}
		return out
	}
	if len(c) < 3 || c[0].str || c[0].s != "http.host" {
		return nil
	}
	switch op := c[1]; {
	case !op.str && (op.s == "eq" || op.s == "=="):
		if len(c) == 3 && c[2].str {
			return [][]string{{c[2].s}}
		}
	case !op.str && op.s == "in":
		if len(c) < 4 || c[2].str || c[2].s != "{" || c[len(c)-1].str || c[len(c)-1].s != "}" {
			return nil
		}
		var names []string
		for _, t := range c[3 : len(c)-1] {
			switch {
			case t.str:
				names = append(names, t.s)
			case t.s == ",":
			default:
				return nil
			}
		}
		if len(names) > 0 {
			return [][]string{names}
		}
	}
	return nil
}

// exprCovers returns the protected hostnames an expression may match.
func exprCovers(expr string, protected []string) map[string]bool {
	all := map[string]bool{}
	for _, p := range protected {
		all[p] = true
	}
	toks, ok := exprTokens(expr)
	if !ok {
		return all
	}
	cs, ok := conjuncts(toks)
	if !ok {
		return all
	}
	var restr [][]string
	for _, c := range cs {
		restr = append(restr, hostRestrictions(c)...)
	}
	if len(restr) == 0 {
		return all
	}
	out := map[string]bool{}
	for _, p := range protected {
		inAll := true
		for _, names := range restr {
			hit := false
			for _, n := range names {
				if q, h := protectedHit(n, []string{p}); h && q == p {
					hit = true
					break
				}
			}
			if !hit {
				inAll = false
				break
			}
		}
		if inAll {
			out[p] = true
		}
	}
	return out
}

func ruleEnabled(r map[string]any) bool {
	e, ok := r["enabled"].(bool)
	return !ok || e
}

func sameRule(a, b map[string]any) bool {
	return str(a["expression"]) == str(b["expression"]) && str(a["action"]) == str(b["action"]) &&
		reflect.DeepEqual(a["action_parameters"], b["action_parameters"]) && ruleEnabled(a) == ruleEnabled(b)
}

// ruleFreeKeys are the fields of a rule that say nothing about which requests it matches or
// what it does to them: what pairs it with its earlier version (id, ref), what Cloudflare
// sets itself (version, last_updated) and its description.
var ruleFreeKeys = map[string]bool{"id": true, "ref": true, "version": true, "last_updated": true, "description": true}

// protectedRuleChange names what a rule that matches a protected hostname changes beyond
// what such a rule may change ("" = nothing). It may change its description, be disabled, and
// change the names in its http.host conditions (which names: the caller's check). Every other
// field must be as it was, whether aqmasd knows the field or not (ratelimit, logging,
// position, ...): a field left out is a change, as Cloudflare resets it.
func protectedRuleChange(r, old map[string]any) string {
	keys := make([]string, 0, len(r)+len(old))
	for k := range r {
		keys = append(keys, k)
	}
	for k := range old {
		if _, both := r[k]; !both {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch {
		case ruleFreeKeys[k]:
		case k == "enabled":
			if v, ok := r["enabled"]; ok {
				if _, isBool := v.(bool); !isBool {
					return "enabled"
				}
			}
			if ruleEnabled(r) && !ruleEnabled(old) {
				return "enabled state (it may not become enabled)"
			}
		case reflect.DeepEqual(r[k], old[k]):
		case k == "expression":
			if !sameExprBesideHosts(str(r[k]), str(old[k])) {
				return "expression (beyond the names in its http.host conditions)"
			}
		default:
			return asciiOnly(k)
		}
	}
	return ""
}

// hostNames stands for the names of one http.host condition in an expression's shape. The
// tokeniser never yields it: '<' and '>' are operator characters.
var hostNames = exprTok{s: "<host names>"}

// exprShape is an expression's tokens with every http.host condition that hostRestrictions
// reads (a conjunct `http.host eq|== "x"` or `http.host in {...}`, also inside a
// parenthesised conjunction) replaced by hostNames, and the conjuncts joined by "and".
// Anything else stays token for token.
func exprShape(toks []exprTok) []exprTok {
	cs, ok := conjuncts(toks)
	if !ok {
		return toks
	}
	var out []exprTok
	for i, c := range cs {
		if i > 0 {
			out = append(out, exprTok{s: "and"})
		}
		switch {
		case isWrapped(c):
			out = append(out, c[0])
			out = append(out, exprShape(c[1:len(c)-1])...)
			out = append(out, c[len(c)-1])
		case hostRestrictions(c) != nil:
			out = append(out, hostNames)
		default:
			out = append(out, c...)
		}
	}
	return out
}

// sameExprBesideHosts: two expressions differ at most in the names of their http.host
// conditions. Expressions that cannot be tokenised are the same only when equal.
func sameExprBesideHosts(a, b string) bool {
	if a == b {
		return true
	}
	ta, okA := exprTokens(a)
	tb, okB := exprTokens(b)
	return okA && okB && slices.Equal(exprShape(ta), exprShape(tb))
}

func sortedKeys(m map[string]bool) string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return strings.Join(k, ", ")
}

// ---- pairing a written rule with its earlier version (decision 261217-112314-01) ----

// ruleRef is a rule's ref; a rule created without one has its id as its ref (Cloudflare's
// default).
func ruleRef(r map[string]any) string {
	if s := str(r["ref"]); s != "" {
		return s
	}
	return str(r["id"])
}

// pairRules pairs each rule of a whole-ruleset body (entrypoint PUT, ruleset PUT by id) with
// the rule of the before-snapshot it continues: by id when the body rule has one, else by ref
// (OpenTofu sends refs, never rule ids; Cloudflare keeps the id of the rule whose ref is
// repeated). It is strict wherever Cloudflare's choice is not certain, so that no rule is
// judged as a change of a rule it does not continue:
//   - a body rule with an id and a ref pairs only when both name the same earlier rule;
//   - an id or ref no earlier rule has, or one two earlier rules share, pairs with nothing;
//   - an earlier rule that two or more body rules name (two equal refs, or a ref and the
//     same rule's id) pairs with none of them: which of them Cloudflare would apply to it is
//     not certain, so every claimant is new and the earlier rule is removed.
//
// olds[i] is the earlier version of rules[i] (nil: a new rule); removed are the earlier
// rules no body rule pairs with, in their order.
func pairRules(rules, before []map[string]any) (olds, removed []map[string]any) {
	byID, byRef := map[string]int{}, map[string]int{}
	index := func(m map[string]int, k string, i int) {
		if k == "" {
			return
		}
		if _, dup := m[k]; dup {
			m[k] = -1
			return
		}
		m[k] = i
	}
	for i, b := range before {
		index(byID, str(b["id"]), i)
		index(byRef, ruleRef(b), i)
	}
	claims := make([]int, len(before)) // how many body rules name each earlier rule
	pick := make([]int, len(rules))    // the earlier rule each body rule names, or -1
	for i, r := range rules {
		pick[i] = -1
		id, ref := str(r["id"]), str(r["ref"])
		j, ok := -1, false
		switch {
		case id != "":
			j, ok = byID[id]
			if ok && j >= 0 && ref != "" && ruleRef(before[j]) != ref {
				ok = false
			}
		case ref != "":
			j, ok = byRef[ref]
		}
		if ok && j >= 0 {
			pick[i] = j
			claims[j]++
		}
	}
	olds = make([]map[string]any, len(rules))
	for i, j := range pick {
		if j >= 0 && claims[j] == 1 {
			olds[i] = before[j]
		}
	}
	for j, b := range before {
		if claims[j] != 1 {
			removed = append(removed, b)
		}
	}
	return olds, removed
}

// ruleName names a rule in a refusal: its id (or its earlier version's), else its ref, else
// its place in the body.
func ruleName(r, old map[string]any, i int) string {
	for _, m := range []map[string]any{r, old} {
		if s := str(m["id"]); s != "" {
			return asciiOnly(s)
		}
	}
	if s := str(r["ref"]); s != "" {
		return "ref " + asciiOnly(s)
	}
	return fmt.Sprintf("#%d", i+1)
}

// guardRulesetProtected checks the rules written (new or changed; olds[i] is the earlier
// version of written[i], paired by pairRules, nil for a new rule) and the rules removed, in
// phase.
func guardRulesetProtected(phase string, written, olds, removed []map[string]any, protected []string) []*finding {
	if len(protected) == 0 || rulesetUncheckedPhases[phase] {
		return nil
	}
	var fs []*finding
	for i, r := range written {
		old := olds[i]
		if old != nil && sameRule(r, old) && protectedRuleChange(r, old) == "" {
			continue // unchanged: not re-checked
		}
		nc := exprCovers(str(r["expression"]), protected)
		if old == nil {
			if len(nc) > 0 && !(phase == "http_request_firewall_custom" && str(r["action"]) == "log") {
				fs = append(fs, refuseG(GRulesetProtected, "a new rule could match the protected hostname %s: restrict it with http.host eq \"...\" or http.host in {...} (joined with and) to other names", sortedKeys(nc)))
			}
			continue
		}
		name := ruleName(r, old, i)
		pc := exprCovers(str(old["expression"]), protected)
		newly, kept, dropped := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for p := range nc {
			if pc[p] {
				kept[p] = true
			} else {
				newly[p] = true
			}
		}
		for p := range pc {
			if !nc[p] {
				dropped[p] = true
			}
		}
		switch {
		case len(newly) > 0:
			fs = append(fs, refuseG(GRulesetProtected, "the changed rule %s would newly match the protected hostname %s", name, sortedKeys(newly)))
		case len(kept) > 0:
			if what := protectedRuleChange(r, old); what != "" {
				fs = append(fs, refuseG(GRulesetProtected, "rule %s matches the protected hostname %s: its %s may not change (such a rule may change its description and the names in its http.host conditions, and be disabled; nothing else)", name, sortedKeys(kept), what))
			}
		}
		if protectivePhases[phase] && len(pc) > 0 && ruleEnabled(old) && !ruleEnabled(r) {
			fs = append(fs, refuseG(GRulesetProtectedRemoval, "disabling rule %s drops coverage of the protected hostname %s (it likely protects it)", name, sortedKeys(pc)))
		}
		if len(dropped) > 0 && protectivePhases[phase] {
			fs = append(fs, refuseG(GRulesetProtectedRemoval, "rule %s would stop covering the protected hostname %s (it likely protects it)", name, sortedKeys(dropped)))
		}
	}
	if protectivePhases[phase] {
		for _, r := range removed {
			if c := exprCovers(str(r["expression"]), protected); len(c) > 0 {
				fs = append(fs, refuseG(GRulesetProtectedRemoval, "removing rule %s drops coverage of the protected hostname %s (it likely protects it)", asciiOnly(str(r["id"])), sortedKeys(c)))
			}
		}
	}
	return fs
}

// guardRulesetOrder: the rules that match a protected hostname keep their order among
// themselves (a block moved in front of the skip that exempts the hostname changes what the
// hostname gets, though neither rule changed). before is the ruleset as it is; written and
// olds as for guardRulesetProtected. Rules that never match the hostname may move freely.
func guardRulesetOrder(phase string, written, olds []map[string]any, before any, protected []string) *finding {
	if len(protected) == 0 || rulesetUncheckedPhases[phase] {
		return nil
	}
	at := map[uintptr]int{} // an earlier rule (by identity) -> its place in the ruleset
	for i, r := range arr(obj(before)["rules"]) {
		if m := obj(r); m != nil {
			at[reflect.ValueOf(m).Pointer()] = i
		}
	}
	last := map[string]int{} // protected hostname -> the place of the last rule seen that matches it
	for i, r := range written {
		old := olds[i]
		if old == nil {
			continue
		}
		place, ok := at[reflect.ValueOf(old).Pointer()]
		if !ok {
			continue
		}
		nc, pc := exprCovers(str(r["expression"]), protected), exprCovers(str(old["expression"]), protected)
		for _, p := range protected {
			if !nc[p] || !pc[p] {
				continue
			}
			if prev, seen := last[p]; seen && place < prev {
				return refuseG(GRulesetProtected, "the rules that match the protected hostname %s may not change their order (rule %s would come after a rule it came before)", asciiOnly(p), ruleName(r, old, i))
			}
			last[p] = place
		}
	}
	return nil
}

// rulePatchAsWhole is a rule PATCH's body read as the whole rule, and the rule it replaces
// (nil when the body cannot be a rule: no expression or no action; or when there is no such
// rule). aqmasd judges a rule PATCH as a merge over the stored rule (rulesetWrite). Cloudflare
// may instead take the body for the rule, every field it leaves out back at its default (an
// omitted enabled is true), so that reading is judged as well.
func rulePatchAsWhole(vars map[string]string, body, before any) (rule, old map[string]any) {
	b, id := obj(body), vars["id2"]
	if id == "" || b["expression"] == nil || b["action"] == nil {
		return nil, nil
	}
	for _, r := range arr(obj(before)["rules"]) {
		if m := obj(r); m != nil && str(m["id"]) == id {
			old = m
		}
	}
	if old == nil {
		return nil, nil
	}
	rule = map[string]any{}
	for k, v := range b {
		rule[k] = v
	}
	rule["id"] = id
	return rule, old
}

// rulesetWrite collects, for one ruleset write, the phase, the rules written with their
// earlier versions (olds, parallel to written; nil for a new rule) and the rules removed.
func rulesetWrite(method, snapshot string, vars map[string]string, body, before any) (phase string, written, olds, removed []map[string]any) {
	b := obj(before)
	phase = str(b["phase"])
	if vars["phase"] != "" {
		phase = vars["phase"]
	}
	var prior []map[string]any
	byID := map[string]map[string]any{}
	for _, r := range arr(b["rules"]) {
		if m := obj(r); m != nil {
			prior = append(prior, m)
			if id := str(m["id"]); id != "" {
				byID[id] = m
			}
		}
	}
	ruleID := vars["id2"] // .../rulesets/{id}/rules/{id}
	switch {
	case method == "PUT", method == "POST" && snapshot == cfscope.SnapRulesetEntrypoint: // entrypoint, whole ruleset, or a phase's first ruleset
		for _, r := range arr(obj(body)["rules"]) {
			m := obj(r)
			if m == nil {
				m = map[string]any{}
			}
			written = append(written, m)
		}
		olds, removed = pairRules(written, prior)
	case method == "POST":
		m := map[string]any{}
		for k, v := range obj(body) {
			m[k] = v
		}
		delete(m, "id") // a new rule; an id in the body names nothing existing
		written, olds = append(written, m), append(olds, nil)
	case method == "PATCH" && ruleID != "":
		m := map[string]any{}
		for k, v := range byID[ruleID] {
			m[k] = v
		}
		for k, v := range obj(body) {
			m[k] = v
		}
		m["id"] = ruleID
		written, olds = append(written, m), append(olds, byID[ruleID])
	case method == "DELETE" && ruleID != "":
		if r := byID[ruleID]; r != nil {
			removed = append(removed, r)
		}
	}
	return
}

// ---- where a rule's action sends requests (decision 261217-112314-01) ----

// actionField reads a string at path in a rule's action_parameters. present: a key on the
// way spells the step, in any case. judged=false when the value can't be read as Cloudflare
// may read it (a key spelled in another case, which Cloudflare may still accept; no object on
// the way; no string at the end): such a value counts as naming every protected hostname.
func actionField(m map[string]any, path ...string) (v string, present, judged bool) {
	var cur any = m
	for i, step := range path {
		o, isObj := cur.(map[string]any)
		if !isObj {
			return "", cur != nil, false
		}
		found := false
		for k, val := range o {
			if k == step {
				cur, found = val, true
				continue
			}
			if foldKey(k) == foldKey(step) {
				return "", true, false
			}
		}
		if !found {
			return "", false, true
		}
		if i == len(path)-1 {
			s, isStr := cur.(string)
			return s, true, isStr
		}
	}
	return "", false, true
}

// urlHost is the host a redirect target URL sends visitors to: "" when it keeps the request's
// host (a path). complete=false: the URL is the start of a longer string (concat's first
// argument), so its host counts only when a '/', '?' or '#' ends it. ok=false when aqmasd
// can't tell (no scheme, a '\', control characters, "${...}" in the host, ...).
func urlHost(s string, complete bool) (string, bool) {
	s = strings.TrimSpace(s)
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == '\\' {
			return "", false
		}
	}
	var rest string
	switch {
	case strings.HasPrefix(s, "//"):
		rest = s[2:]
	case strings.Contains(s, "://"):
		scheme, r, _ := strings.Cut(s, "://")
		if scheme == "" {
			return "", false
		}
		for i := 0; i < len(scheme); i++ {
			if c := scheme[i] | 0x20; c < 'a' || c > 'z' {
				return "", false
			}
		}
		rest = r
	case strings.HasPrefix(s, "/") && (complete || len(s) > 1):
		return "", true // a path on the request's own host
	default:
		return "", false
	}
	i := strings.IndexAny(rest, "/?#")
	if i < 0 {
		if !complete {
			return "", false
		}
		i = len(rest)
	}
	h := rest[:i]
	if h == "" || strings.Contains(h, "${") {
		return "", false
	}
	return h, true
}

// splitArgs splits a function's argument tokens at top-level commas.
func splitArgs(toks []exprTok) ([][]exprTok, bool) {
	var out [][]exprTok
	depth, start := 0, 0
	for i, t := range toks {
		if t.str {
			continue
		}
		switch t.s {
		case "(", "{", "[":
			depth++
		case ")", "}", "]":
			depth--
		case ",":
			if depth == 0 {
				out = append(out, toks[start:i])
				start = i + 1
			}
		}
		if depth < 0 {
			return nil, false
		}
	}
	if depth != 0 {
		return nil, false
	}
	return append(out, toks[start:]), true
}

// exprHost is the host a redirect target expression sends visitors to ("" for the request's
// own host). Only these forms are judged; anything else is ok=false:
//   - a string literal URL;
//   - concat("<scheme>://<host>/...", ...): the leading string arguments fix the host (they
//     may be split: concat("https://", "<host>", "/...", ...));
//   - concat("<scheme>://<host>", http.request.uri.path or http.request.uri, ...): the path
//     ends the host (Cloudflare's own example of a redirect to another host);
//   - concat("https://", http.host[, "/..." ...]) and concat("/<path>", ...): the request's host;
//   - wildcard_replace(http.request.full_uri, "<pattern>", "<URL>"[, flags]): the URL's host
//     (without a match it returns the request's own URL);
//   - lower(...) or upper(...) of one of these.
func exprHost(e string) (string, bool) {
	toks, ok := exprTokens(e)
	if !ok {
		return "", false
	}
	return tokHost(toks)
}

func tokHost(t []exprTok) (string, bool) {
	if len(t) == 1 && t[0].str {
		return urlHost(t[0].s, true)
	}
	if len(t) < 3 || t[0].str || t[1].str || t[1].s != "(" || t[len(t)-1].str || t[len(t)-1].s != ")" {
		return "", false
	}
	args, ok := splitArgs(t[2 : len(t)-1])
	if !ok {
		return "", false
	}
	lit := func(a []exprTok) (string, bool) {
		if len(a) == 1 && a[0].str {
			return a[0].s, true
		}
		return "", false
	}
	word := func(a []exprTok, w string) bool { return len(a) == 1 && !a[0].str && a[0].s == w }
	switch t[0].s {
	case "lower", "upper":
		if len(args) != 1 {
			return "", false
		}
		h, ok := tokHost(args[0])
		return strings.ToLower(h), ok
	case "concat":
		// The leading string literals, joined, are the start of the URL.
		n, first := 0, ""
		for ; n < len(args); n++ {
			s, isLit := lit(args[n])
			if !isLit {
				break
			}
			first += s
		}
		if n == 0 {
			return "", false
		}
		if n == len(args) {
			return urlHost(first, true)
		}
		if h, ok := urlHost(first, false); ok {
			return h, true
		}
		// concat("https://www.example.com", http.request.uri.path), Cloudflare's own example:
		// the path (or path and query) begins with '/', which ends the host. A host must be
		// there: "/" followed by a path starting "/" would make "//host".
		if word(args[n], "http.request.uri.path") || word(args[n], "http.request.uri") {
			if h, ok := urlHost(first, true); ok && h != "" {
				return h, true
			}
			return "", false
		}
		if n == 1 && (first == "https://" || first == "http://") && word(args[1], "http.host") {
			if len(args) == 2 {
				return "", true
			}
			if next, ok := lit(args[2]); ok && next != "" && strings.IndexByte("/?#", next[0]) >= 0 {
				return "", true
			}
		}
	case "wildcard_replace":
		if (len(args) != 3 && len(args) != 4) || !word(args[0], "http.request.full_uri") {
			return "", false
		}
		if repl, ok := lit(args[2]); ok {
			return urlHost(repl, true)
		}
	}
	return "", false
}

// guardRulesetTargets refuses a new or changed rule (olds as for guardRulesetProtected) whose
// action sends a zone's requests or visitors to a protected hostname, compared as the
// hostname guard compares (exact, or a wildcard on either side; a value aqmasd can't judge
// counts as a match):
//   - route (origin rules, http_request_origin): host_header, origin.host and sni.value;
//   - redirect (http_request_dynamic_redirect): from_value.target_url.value and .expression
//     (exprHost); from_list (Bulk Redirects' lists) can't be judged.
//
// Every protected hostname counts, in every zone: a target can name any host.
func guardRulesetTargets(written, olds []map[string]any, protected []string) []*finding {
	if len(protected) == 0 {
		return nil
	}
	var fs []*finding
	for i, r := range written {
		if olds[i] != nil && sameRule(r, olds[i]) {
			continue // unchanged: not re-checked
		}
		name := ruleName(r, olds[i], i)
		ap := obj(r["action_parameters"])
		switch strings.ToLower(str(r["action"])) {
		case "route":
			if r["action_parameters"] != nil && ap == nil {
				fs = append(fs, refuseG(GRulesetProtected, "rule %s: aqmas cannot judge its action_parameters (not an object)", name))
				continue
			}
			for _, f := range [][]string{{"host_header"}, {"origin", "host"}, {"sni", "value"}} {
				v, present, judged := actionField(ap, f...)
				what := strings.Join(f, ".")
				switch {
				case !present:
				case !judged:
					fs = append(fs, refuseG(GRulesetProtected, "rule %s: aqmas cannot judge its %s (it must be a plain hostname under exactly that key)", name, what))
				default:
					if p, hit := protectedHit(v, protected); hit {
						fs = append(fs, refuseG(GRulesetProtected, "rule %s would send requests to the protected hostname %s (its %s)", name, asciiOnly(p), what))
					}
				}
			}
		case "redirect":
			if r["action_parameters"] != nil && ap == nil {
				fs = append(fs, refuseG(GRulesetProtected, "rule %s: aqmas cannot judge its action_parameters (not an object)", name))
				continue
			}
			if _, present, _ := actionField(ap, "from_list"); present {
				fs = append(fs, refuseG(GRulesetProtected, "rule %s: aqmas cannot tell where a redirect from a list (from_list) sends visitors; use from_value", name))
				continue
			}
			for _, k := range []string{"value", "expression"} {
				v, present, judged := actionField(ap, "from_value", "target_url", k)
				if !present {
					continue
				}
				h, ok := "", judged
				switch {
				case ok && k == "value":
					h, ok = urlHost(v, true)
				case ok:
					h, ok = exprHost(v)
				}
				if !ok {
					fs = append(fs, refuseG(GRulesetProtected, "rule %s: aqmas cannot tell where its redirect target (target_url.%s) sends visitors; it judges a URL with a fixed host, concat(\"https://<host>/...\", ...), concat(\"https://<host>\", http.request.uri.path), concat(\"https://\", http.host, \"/...\") and wildcard_replace(http.request.full_uri, \"...\", \"https://<host>/...\")", name, k))
					continue
				}
				if h == "" {
					continue // the request's own host: the rule's expression decides which hosts
				}
				if p, hit := protectedHit(h, protected); hit {
					fs = append(fs, refuseG(GRulesetProtected, "rule %s would redirect visitors to the protected hostname %s", name, asciiOnly(p)))
				}
			}
		}
	}
	return fs
}

// ---- creating a phase's first zone ruleset (docs/CLOUDFLARE.md 2.1) ----

var phaseNameRE = regexp.MustCompile(`^[a-z_]{1,64}$`)

// isRulesetCreate: POST /zones/{zone}/rulesets (the route carries the entrypoint snapshot).
func isRulesetCreate(rt cfscope.Route, call cfscope.Call) bool {
	return call.Method == http.MethodPost && rt.Snapshot == cfscope.SnapRulesetEntrypoint
}

// Guard rails of a ruleset creation (the owner's answer on #25: requestable like every other).
const (
	GRulesetCreateKind  = "ruleset-create-kind"
	GRulesetCreateFirst = "ruleset-create-first"
)

// rulesetCreateKind is the body's kind, and the guard's finding when it is not "zone".
func rulesetCreateKind(body any) (string, *finding) {
	kind, _ := obj(body)["kind"].(string)
	if kind == "zone" {
		return kind, nil
	}
	return kind, refuseG(GRulesetCreateKind, "%s", `only a zone's entrypoint ruleset (kind "zone") can be created through aqmas`)
}

// rulesetCreatePhase checks a ruleset creation body and returns its phase (the kind is the
// guard rail ruleset-create-kind: rulesetCreateKind). Without cf.admin or cf.call the phase
// must be one cf.rulesets may change, and the grant's phase when it names one (as the {phase}
// of the entrypoint PUT).
func rulesetCreatePhase(body any, admin bool, res *cfscope.Resolved, zoneName string) (string, *refusal) {
	b := obj(body)
	ph, _ := b["phase"].(string)
	if !phaseNameRE.MatchString(ph) {
		return "", refuse(http.StatusBadRequest, api.CFErrBadRequest, "the ruleset needs a phase")
	}
	if !admin {
		if err := enforceRulesetPhase(map[string]any{"phase": ph}, res.Params[api.CFParamPhase]); err != nil {
			rf := refuse(http.StatusForbidden, api.CFErrNoGrant, err.Error())
			rf.needs = api.CFScopeAdmin
			if slices.Contains(cfscope.AllowedPhases, ph) {
				zone := res.Params[api.CFParamZone]
				if zone == "" {
					zone = zoneName // a cf.read dry run: the configured zone's name
				}
				rf.needs = api.CFScopeRulesets + " " + cfscope.CanonicalParams(map[string]string{api.CFParamZone: zone, api.CFParamPhase: ph})
			}
			return "", rf
		}
	}
	return ph, nil
}

// rulesetExists is the guard rail ruleset-create-first: a creation in a phase that already has
// a ruleset (the before GET of its entrypoint answered it) would not be the entrypoint PUT's
// equivalent.
func rulesetExists(phase string, current any) *finding {
	id := asciiOnly(str(obj(current)["id"]))
	if id == "" {
		id = "?"
	}
	return refuseG(GRulesetCreateFirst, "%s", fmt.Sprintf("the %s phase already has a ruleset (%s), and only a phase's first ruleset can be created: change that one (PUT its entrypoint or id, or add rules; OpenTofu/Terraform: import it)", phase, id))
}

// ---- which protected hostnames a zone's rules can reach (decision 261215-141500-01) ----

// rulesetProtectedNames returns the protected hostnames a zone's ruleset in phase is compared
// with. A zone's rules run for requests to hostnames at or below the zone's name, and, through
// Cloudflare for SaaS, for the zone's custom hostnames, which may lie in any domain. So the
// list is narrowed to the names at or below the zone's name only in the phases cf.rulesets
// may change (in others, such as http_request_origin, an action can send the zone's requests
// to a host in another zone), and only when Cloudflare confirms the zone's name and that the
// zone has no custom hostnames. Otherwise every protected name counts, and note says why
// (refusals carry it).
func (p *Proxy) rulesetProtectedNames(ctx context.Context, zoneID, phase string, protected []string) ([]string, string) {
	const every = ", so every protected hostname counts"
	if zoneID == "" {
		return protected, ""
	}
	if !slices.Contains(cfscope.AllowedPhases, phase) {
		return protected, "rules in the " + phase + " phase are compared with every protected hostname"
	}
	name, err := p.cfZoneName(ctx, zoneID)
	if err != nil || !plainHostname(name) {
		return protected, "aqmas could not confirm the zone's name" + every
	}
	var near []string
	for _, h := range protected {
		if protectedNearZone(h, name) {
			near = append(near, h)
		}
	}
	if len(near) == len(protected) {
		return protected, ""
	}
	ar, err := p.get(ctx, "/zones/"+zoneID+"/custom_hostnames?per_page=5")
	if err != nil || !ar.ok() || ar.doc["success"] != true {
		return protected, "aqmas could not confirm that the zone has no custom hostnames" + every
	}
	list, isList := ar.result.([]any)
	if total := num(obj(ar.doc["result_info"])["total_count"]); !isList || len(list) > 0 || total > 0 {
		return protected, "the zone has custom hostnames (Cloudflare for SaaS), whose requests its rules also see" + every
	}
	for _, h := range protected {
		if !slices.Contains(near, h) {
			if why := p.servedByOwnZone(ctx, h, zoneID); why != "" {
				return protected, why + every
			}
		}
	}
	return near, ""
}

// servedByOwnZone confirms that requests for the protected hostname h are handled by its own
// zone, so another zone's rules never see them. That needs a proxied record for h in that
// zone: when h's record is DNS only (a CNAME to a proxied hostname in another zone of the
// account, say), Cloudflare applies the settings of the zone where the chain reaches a proxied
// record, with the Host header still h ("Proxy status", "Certificate and hostname priority").
// So h must be an exact name (no wildcard) in a configured zone other than zoneID, and every
// A, AAAA and CNAME record of that name there must be proxied (at least one). Anything else,
// an error included, returns why it could not be confirmed.
func (p *Proxy) servedByOwnZone(ctx context.Context, h, zoneID string) string {
	why := "aqmas could not confirm that the protected hostname " + asciiOnly(h) + " is served by a proxied record in its own zone"
	if !plainHostname(h) {
		return why
	}
	z, ok := zoneFor(p.cfg, h)
	if !ok || z.ID == "" || z.ID == zoneID {
		return why
	}
	ar, err := p.get(ctx, "/zones/"+z.ID+"/dns_records?per_page=100&name="+url.QueryEscape(h))
	if err != nil || !ar.ok() || ar.doc["success"] != true {
		return why
	}
	list, isList := ar.result.([]any)
	if !isList || num(obj(ar.doc["result_info"])["total_count"]) > int64(len(list)) {
		return why
	}
	n := 0
	for _, r := range list {
		m := obj(r)
		if !strings.EqualFold(strings.TrimSuffix(str(m["name"]), "."), h) {
			return why
		}
		switch str(m["type"]) {
		case "A", "AAAA", "CNAME":
			if m["proxied"] != true {
				return "the protected hostname " + asciiOnly(h) + " has a DNS-only record, whose requests another zone's rules may see"
			}
			n++
		}
	}
	if n == 0 {
		return why
	}
	return ""
}

// cfZoneName is the zone's name as Cloudflare reports it (not the configured name, which
// the owner typed). A zone id never changes its name, so the answer is remembered.
func (p *Proxy) cfZoneName(ctx context.Context, id string) (string, error) {
	p.zmu.Lock()
	n, ok := p.zoneNames[id]
	p.zmu.Unlock()
	if ok {
		return n, nil
	}
	ar, err := p.get(ctx, "/zones/"+id)
	if err != nil {
		return "", err
	}
	res := obj(ar.result)
	n = strings.ToLower(str(res["name"]))
	if !ar.ok() || n == "" || str(res["id"]) != id {
		return "", fmt.Errorf("zone lookup answered %d", ar.status)
	}
	p.zmu.Lock()
	p.zoneNames[id] = n
	p.zmu.Unlock()
	return n, nil
}

// plainHostname: lower-case ASCII letters, digits, '-' and '.', no empty label.
func plainHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// protectedNearZone: the protected name (or "*." wildcard) could name a host at or below
// zone. A name aqmasd cannot judge (another wildcard form, non-ASCII, ...) counts as near.
func protectedNearZone(h, zone string) bool {
	if r, ok := strings.CutPrefix(h, "*."); ok {
		return !plainHostname(r) || inZone(r, zone) || inZone(zone, r)
	}
	return !plainHostname(h) || inZone(h, zone)
}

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
//     protected hostname, and a rule that covers one may not change its action,
//     action_parameters or become enabled.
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

// exprTokens tokenises a Cloudflare rules expression (wirefilter): strings ("..." with only
// \" and \\ escapes), punctuation and operators, words. ok=false (unjudgeable: the rule
// counts as covering every protected hostname) for an unterminated string, any other escape,
// or a raw string.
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
		case strings.IndexByte("=!<>&|^~", c) >= 0:
			j := i + 1
			for j < len(e) && strings.IndexByte("=!<>&|^~", e[j]) >= 0 {
				j++
			}
			out = append(out, exprTok{s: e[i:j]})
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

// conjuncts splits tokens at top-level "and"/"&&"; ok=false when the top level has any other
// boolean operator (or, xor, ||, ^^).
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

// hostRestriction: the names of an `http.host eq|== "x"` or `http.host in {...}` conjunct
// (ok=false for anything else). A conjunct wrapped in parentheses is a nested conjunction.
func hostRestrictions(c []exprTok) [][]string {
	if len(c) >= 2 && !c[0].str && c[0].s == "(" && !c[len(c)-1].str && c[len(c)-1].s == ")" {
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

func sortedKeys(m map[string]bool) string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return strings.Join(k, ", ")
}

// guardRulesetProtected checks rules written (new or changed; for a changed rule prior holds
// its before-snapshot version by id) and rules removed, in phase.
func guardRulesetProtected(phase string, written []map[string]any, prior map[string]map[string]any, removed []map[string]any, protected []string) []*finding {
	if len(protected) == 0 || rulesetUncheckedPhases[phase] {
		return nil
	}
	var fs []*finding
	for _, r := range written {
		old := prior[str(r["id"])]
		if old != nil && sameRule(r, old) {
			continue // unchanged: not re-checked
		}
		nc := exprCovers(str(r["expression"]), protected)
		if old == nil {
			if len(nc) > 0 && !(phase == "http_request_firewall_custom" && str(r["action"]) == "log") {
				fs = append(fs, refuseG(GRulesetProtected, "a new rule could match the protected hostname %s: restrict it with http.host eq \"...\" or http.host in {...} (joined with and) to other names", sortedKeys(nc)))
			}
			continue
		}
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
			fs = append(fs, refuseG(GRulesetProtected, "the changed rule %s would newly match the protected hostname %s", asciiOnly(str(r["id"])), sortedKeys(newly)))
		case len(kept) > 0 && (str(r["action"]) != str(old["action"]) || !reflect.DeepEqual(r["action_parameters"], old["action_parameters"]) || (ruleEnabled(r) && !ruleEnabled(old))):
			fs = append(fs, refuseG(GRulesetProtected, "rule %s matches the protected hostname %s: its action, action_parameters and enabled state may not change", asciiOnly(str(r["id"])), sortedKeys(kept)))
		}
		if protectivePhases[phase] && len(pc) > 0 && ruleEnabled(old) && !ruleEnabled(r) {
			fs = append(fs, refuseG(GRulesetProtectedRemoval, "disabling rule %s drops coverage of the protected hostname %s (it likely protects it)", asciiOnly(str(r["id"])), sortedKeys(pc)))
		}
		if len(dropped) > 0 && protectivePhases[phase] {
			fs = append(fs, refuseG(GRulesetProtectedRemoval, "rule %s would stop covering the protected hostname %s (it likely protects it)", asciiOnly(str(r["id"])), sortedKeys(dropped)))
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

// rulesetWrite collects, for one ruleset write, the phase, the rules written, the prior
// versions by id and the rules removed.
func rulesetWrite(method, snapshot string, vars map[string]string, body, before any) (phase string, written []map[string]any, prior map[string]map[string]any, removed []map[string]any) {
	b := obj(before)
	phase = str(b["phase"])
	if vars["phase"] != "" {
		phase = vars["phase"]
	}
	prior = map[string]map[string]any{}
	for _, r := range arr(b["rules"]) {
		if m := obj(r); m != nil && str(m["id"]) != "" {
			prior[str(m["id"])] = m
		}
	}
	ruleID := vars["id2"] // .../rulesets/{id}/rules/{id}
	switch {
	case method == "PUT", method == "POST" && snapshot == cfscope.SnapRulesetEntrypoint: // entrypoint, whole ruleset, or a phase's first ruleset
		seen := map[string]bool{}
		for _, r := range arr(obj(body)["rules"]) {
			m := obj(r)
			if m == nil {
				m = map[string]any{}
			}
			seen[str(m["id"])] = true
			written = append(written, m)
		}
		for id, r := range prior {
			if !seen[id] {
				removed = append(removed, r)
			}
		}
	case method == "POST":
		m := map[string]any{}
		for k, v := range obj(body) {
			m[k] = v
		}
		delete(m, "id") // a new rule; an id in the body names nothing existing
		written = append(written, m)
	case method == "PATCH" && ruleID != "":
		m := map[string]any{}
		for k, v := range prior[ruleID] {
			m[k] = v
		}
		for k, v := range obj(body) {
			m[k] = v
		}
		m["id"] = ruleID
		written = append(written, m)
	case method == "DELETE" && ruleID != "":
		if r := prior[ruleID]; r != nil {
			removed = append(removed, r)
		}
	}
	return
}

// ---- creating a phase's first zone ruleset (docs/CLOUDFLARE.md 2.1) ----

var phaseNameRE = regexp.MustCompile(`^[a-z_]{1,64}$`)

// isRulesetCreate: POST /zones/{zone}/rulesets (the route carries the entrypoint snapshot).
func isRulesetCreate(rt cfscope.Route, call cfscope.Call) bool {
	return call.Method == http.MethodPost && rt.Snapshot == cfscope.SnapRulesetEntrypoint
}

// rulesetCreatePhase checks a ruleset creation body and returns its phase. Any kind but
// "zone" is refused as the deny-list refused every creation before, also for cf.admin. Without
// cf.admin the phase must be one cf.rulesets may change, and the grant's phase when it names
// one (as the {phase} of the entrypoint PUT).
func rulesetCreatePhase(body any, admin bool, res *cfscope.Resolved) (string, *refusal) {
	b := obj(body)
	if kind, _ := b["kind"].(string); kind != "zone" {
		return "", refuse(http.StatusForbidden, api.CFErrDenied, `only a zone's entrypoint ruleset (kind "zone") can be created through aqmas`)
	}
	ph, _ := b["phase"].(string)
	if !phaseNameRE.MatchString(ph) {
		return "", refuse(http.StatusBadRequest, api.CFErrBadRequest, "the ruleset needs a phase")
	}
	if !admin {
		if err := enforceRulesetPhase(map[string]any{"phase": ph}, res.Params[api.CFParamPhase]); err != nil {
			rf := refuse(http.StatusForbidden, api.CFErrNoGrant, err.Error())
			rf.needs = api.CFScopeAdmin
			if slices.Contains(cfscope.AllowedPhases, ph) {
				rf.needs = api.CFScopeRulesets + " " + cfscope.CanonicalParams(map[string]string{api.CFParamZone: res.Params[api.CFParamZone], api.CFParamPhase: ph})
			}
			return "", rf
		}
	}
	return ph, nil
}

// rulesetExists refuses a creation in a phase that already has a ruleset (the before GET of
// its entrypoint answered it): creating would not be the entrypoint PUT's equivalent.
func rulesetExists(phase string, current any) *refusal {
	id := asciiOnly(str(obj(current)["id"]))
	if id == "" {
		id = "?"
	}
	return refuse(http.StatusForbidden, api.CFErrDenied, fmt.Sprintf("the %s phase already has a ruleset (%s), and only a phase's first ruleset can be created: change that one (PUT its entrypoint or id, or add rules; OpenTofu/Terraform: import it)", phase, id))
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

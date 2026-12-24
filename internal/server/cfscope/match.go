package cfscope

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

type phKind int

const (
	phAcct phKind = iota
	phZone
	phTunnel
	phDB
	phScript
	phProject
	phBucket
	phPhase
	phID
	phName
	phKey
	phDBName
)

var phKinds = map[string]phKind{
	"acct": phAcct, "zone": phZone, "tunnel": phTunnel, "db": phDB, "script": phScript,
	"project": phProject, "bucket": phBucket, "phase": phPhase, "id": phID, "name": phName,
	"key": phKey, "dbname": phDBName,
}

// paramOf maps a placeholder to the scope parameter it binds to ("" = never bound).
var paramOf = map[string]string{
	"zone": api.CFParamZone, "tunnel": api.CFParamTunnel, "db": api.CFParamDB,
	"script": api.CFParamScript, "project": api.CFParamProject, "bucket": api.CFParamBucket,
	"phase": api.CFParamPhase, "dbname": api.CFParamDB,
}

var (
	hex32RE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	uuidRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	idRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	anyPhase  = regexp.MustCompile(`^[a-z_]{1,64}$`)
	keySegRE  = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()*+,=:@%-]+$`)
	objNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`) // R2 bucket (as bucketRE)
)

type mmode int

const (
	// mGrant: the grant's scope, its parameters bind placeholders, zone/tunnel/db configured.
	mGrant mmode = iota
	// mHint: configured objects, nothing bound (NeedsScope derives the parameters).
	mHint
	// mAdmin: well-formed only, literals and ids case-insensitive (annotation lookup for
	// cf.admin, which may reach unconfigured objects).
	mAdmin
)

func scopeHasParam(scope, key string) bool {
	b := builtinFor(scope)
	if b == nil {
		return false
	}
	for _, p := range b.params {
		if p.key == key {
			return true
		}
	}
	return false
}

// matchVar checks one placeholder segment.
func (c *Catalogue) matchVar(s tseg, seg string, mode mmode, scope string, r *Resolved) (string, bool) {
	if strings.Contains(seg, "%") {
		return "", false // percent-encoded segments match only {key...}
	}
	v := seg
	kind := phKinds[s.ph]
	if mode == mAdmin && (kind == phZone || kind == phTunnel || kind == phDB) {
		v = strings.ToLower(v)
	}
	bound := mode == mGrant && !s.never && paramOf[s.ph] != "" && scopeHasParam(scope, paramOf[s.ph])
	switch kind {
	case phAcct:
		return v, v == c.cfg.AccountID
	case phZone, phTunnel, phDB:
		re := uuidRE
		if kind == phZone {
			re = hex32RE
		}
		if !re.MatchString(v) {
			return "", false
		}
		if mode == mAdmin {
			return v, true
		}
		if !c.configuredID(kind, v) {
			return "", false
		}
		if bound && r.IDs[paramOf[s.ph]] != v {
			return "", false
		}
		return v, true
	case phScript, phProject, phBucket:
		re := scriptRE
		switch kind {
		case phProject:
			re = projectRE
		case phBucket:
			re = objNameRE
		}
		if mode == mAdmin {
			v = strings.ToLower(v)
		}
		if !re.MatchString(v) {
			return "", false
		}
		if bound && r.Params[paramOf[s.ph]] != v {
			return "", false
		}
		return v, true
	case phPhase:
		if s.never || mode == mAdmin {
			return v, anyPhase.MatchString(v)
		}
		if !slices.Contains(AllowedPhases, v) {
			return "", false
		}
		if bound && r.Params[api.CFParamPhase] != "" && r.Params[api.CFParamPhase] != v {
			return "", false
		}
		return v, true
	case phDBName:
		// A configured D1 database's NAME (wrangler's lookup by name); the value reported is
		// the database id.
		if mode == mAdmin {
			return v, nameRE.MatchString(v)
		}
		o, ok := c.cfg.D1(v)
		if !ok || (bound && r.Params[api.CFParamDB] != v) {
			return "", false
		}
		return o.ID, true
	case phID:
		return v, idRE.MatchString(v)
	case phName:
		return v, nameRE.MatchString(v)
	}
	return "", false
}

func (c *Catalogue) configuredID(kind phKind, id string) bool {
	var objs = c.cfg.Zones
	switch kind {
	case phTunnel:
		objs = c.cfg.Tunnels
	case phDB:
		objs = c.cfg.D1Databases
	}
	for _, o := range objs {
		if o.ID == id {
			return true
		}
	}
	return false
}

func litMatch(lits []string, seg string, fold bool) bool {
	for _, l := range lits {
		if l == seg || (fold && strings.EqualFold(l, seg)) {
			return true
		}
	}
	return false
}

// matchRoute matches one route; vars maps placeholder names to values (a repeated
// placeholder gets a "2" suffix: {id}/.../{id} -> "id", "id2").
func (c *Catalogue) matchRoute(rd *rdef, call Call, mode mmode, scope string, r *Resolved) (map[string]string, bool) {
	if !slices.Contains(rd.methods, call.Method) {
		return nil, false
	}
	if rd.dry && call.Query != api.CFDryRunQuery {
		return nil, false
	}
	if mode == mGrant && rd.whenKey != "" && r.Params[rd.whenKey] != rd.whenVal {
		return nil, false
	}
	segs := call.Segments
	vars := map[string]string{}
	put := func(k, v string) {
		if _, dup := vars[k]; dup {
			k += "2"
		}
		vars[k] = v
	}
	for i, s := range rd.segs {
		if s.rest {
			if i >= len(segs) {
				return nil, false
			}
			for _, x := range segs[i:] {
				if !keySegRE.MatchString(x) {
					return nil, false
				}
			}
			put(s.ph, strings.Join(segs[i:], "/"))
			return vars, true
		}
		if i >= len(segs) {
			return nil, false
		}
		if s.lits != nil {
			if !litMatch(s.lits, segs[i], mode == mAdmin) {
				return nil, false
			}
			continue
		}
		v, ok := c.matchVar(s, segs[i], mode, scope, r)
		if !ok {
			return nil, false
		}
		put(s.ph, v)
	}
	if len(segs) != len(rd.segs) {
		return nil, false
	}
	return vars, true
}

func (rd *rdef) route(scope string, call Call, vars map[string]string) Route {
	return Route{Scope: scope, Template: call.Method + " " + rd.tmpl, Vars: vars, Write: IsWrite(call.Method),
		Snapshot: rd.snapshot, Guard: rd.guard, Upload: rd.upload, JWTPassthrough: rd.jwt, Redact: rd.redact, DryRunOnly: rd.dry}
}

// annotate finds the first route of any other scope matching the call's method and template
// (well-formed placeholders, nothing bound): the snapshot type and guard rails cf.admin calls
// inherit.
func (c *Catalogue) annotate(call Call) (*rdef, map[string]string, bool) {
	for i := range builtins {
		name := builtins[i].scope.Name
		if name == api.CFScopeAdmin {
			continue
		}
		rs := scopeRoutes[name]
		for j := range rs {
			if vars, ok := c.matchRoute(&rs[j], call, mAdmin, name, nil); ok {
				return &rs[j], vars, true
			}
		}
	}
	return nil, nil, false
}

// DryRun reports whether aqmasd reports the call as a dry run: its query asks Cloudflare for
// one (api.CFDryRun) and its method and path are a zone ruleset write (Route.RulesetWrite),
// whatever grant serves or refuses it. A dry_run parameter on any other call is one Cloudflare
// may ignore, so such a call is never marked.
func (c *Catalogue) DryRun(call Call) bool {
	if !IsWrite(call.Method) || !api.CFDryRun(call.Query) {
		return false
	}
	rd, _, ok := c.annotate(call)
	return ok && rulesetSnapshot(rd.snapshot)
}

// Match returns the first route of the grant's scope (with its resolved parameters) that
// allows the call, or ok=false. Calls the owner's deny-list or the scope's extra_deny refuses
// never match; a call on the exact-call-only list matches only a cf.call grant for it; a named
// scope never matches a call of the preset, on or off (the named scopes keep the reach their
// descriptions give them). The exception is a route marked overPreset (Forgejo #27): a named
// scope's GET that the preset entries or built-in exact-call-only entries the route names
// list (and no other entry), whose answer the route makes safe for that scope (members under
// cf.read.private, a Turnstile widget with its secret redacted under cf.read). The preset when
// it is on (CheckDeny) and the owner's own exact_call_only entries still refuse it, and
// cf.admin still cannot make a built-in exact-call-only call.
func (c *Catalogue) Match(r *Resolved, call Call) (Route, bool) {
	if r == nil || r.Scope == nil {
		return Route{}, false
	}
	scope := r.Scope.Name
	if _, ok := c.scopes[scope]; !ok {
		return Route{}, false
	}
	if c.CheckDeny(call).Denied || isSynthetic(call.Method, call.Path) {
		return Route{}, false
	}
	if _, ok := c.GrantExtraDenied(scope, call); ok {
		return Route{}, false
	}
	if scope == api.CFScopeCall {
		return c.matchCall(r, call)
	}
	x, exactOnly := c.ExactCallOnly(call)
	if exactOnly && (scope == api.CFScopeAdmin || x.Kind == ExactOwner) {
		return Route{}, false
	}
	if scope == api.CFScopeAdmin {
		if rd, vars, ok := c.annotate(call); ok {
			rt := rd.route(api.CFScopeAdmin, call, vars)
			rt.Redact = nil // route redactions are for the scope that names them (cf.read's DCV values)
			rt.DryRunOnly = false
			return rt, true
		}
		for _, s := range call.Segments {
			if strings.Contains(s, "%") {
				return Route{}, false // percent-encoding only where a {key...} route allows it
			}
		}
		return Route{Scope: api.CFScopeAdmin, Template: call.Method + " " + call.Path, Vars: map[string]string{}, Write: IsWrite(call.Method)}, true
	}
	var listed []string // the preset and built-in exact-call-only entries that list the call
	if exactOnly || inPreset(call) {
		listed = listedBy(call)
	}
	rs := scopeRoutes[scope]
	for i := range rs {
		if len(listed) > 0 && !coversAll(rs[i].overPreset, listed) {
			continue
		}
		if vars, ok := c.matchRoute(&rs[i], call, mGrant, scope, r); ok {
			return rs[i].route(scope, call, vars), true
		}
	}
	return Route{}, false
}

// listedBy returns the text of every preset and built-in exact-call-only entry that covers the
// call (whether or not the preset is on or the built-in list is left out: a named scope keeps
// off them either way, except where an overPreset route names them).
func listedBy(call Call) []string {
	segs := decodedLower(call.Segments)
	var out []string
	for _, e := range presetList {
		if e.matches(call.Method, segs) {
			out = append(out, e.text())
		}
	}
	for _, e := range builtinEntries() {
		if e.matches(call.Method, segs) {
			out = append(out, e.text())
		}
	}
	return out
}

// coversAll reports whether a route's overPreset entries include every entry listing a call.
func coversAll(over, listed []string) bool {
	if len(over) == 0 {
		return false
	}
	for _, e := range listed {
		if !slices.Contains(over, e) {
			return false
		}
	}
	return true
}

var riskOrder = map[string]int{api.CFRiskLow: 0, api.CFRiskMedium: 1, api.CFRiskHigh: 2, api.CFRiskAdmin: 3}

// NeedsScope returns the narrowest scope (and canonical params) that would allow the call,
// for the X-Aqmas-Needs-Scope hint: "" when the owner's deny-list refuses it (or nothing can
// name it), "cf.admin" when only that does, and the call itself (cf.call with its method and
// path) for a call on the exact-call-only list (unless a named scope's overPreset route
// covers it) or one cf.admin cannot make.
func (c *Catalogue) NeedsScope(call Call) string { return c.NeedsScopeFor(call, nil) }

// NeedsScopeFor is NeedsScope taking the caller's offered grants into account: a parameter
// the path does not name (e.g. the Worker script on /zones/{zone}/workers/routes) is taken
// from a held grant of the same scope.
func (c *Catalogue) NeedsScopeFor(call Call, held []*Resolved) string {
	if c.CheckDeny(call).Denied || isSynthetic(call.Method, call.Path) {
		return ""
	}
	// An exact-call-only call goes through the named scopes too: Match refuses it there
	// unless an overPreset route covers it, and cf.admin never makes it (cf.call below).
	scopes := c.Scopes()
	slices.SortStableFunc(scopes, func(a, b *Scope) int { return riskOrder[a.Risk] - riskOrder[b.Risk] })
	for _, sc := range scopes {
		if sc.Name == api.CFScopeAdmin {
			continue
		}
		rs := scopeRoutes[sc.Name]
		for i := range rs {
			vars, ok := c.matchRoute(&rs[i], call, mHint, sc.Name, nil)
			if !ok {
				continue
			}
			if res := c.hintParams(sc.Name, &rs[i], call, vars, held); res != nil {
				if m, ok := c.Match(res, call); ok && m.Scope == sc.Name {
					if res.ScopeParams == "" {
						return sc.Name
					}
					return sc.Name + " " + res.ScopeParams
				}
			}
		}
	}
	if a, ok := c.scopes[api.CFScopeAdmin]; ok {
		if _, ok := c.Match(&Resolved{Scope: a, Mode: api.CFModeProxy}, call); ok {
			return api.CFScopeAdmin
		}
	}
	return c.callHint(call)
}

// hintParams derives a scope's parameters from the path variables (and held grants).
func (c *Catalogue) hintParams(scope string, rd *rdef, call Call, vars map[string]string, held []*Resolved) *Resolved {
	b := builtinFor(scope)
	p := map[string]string{}
	for _, ps := range b.params {
		switch ps.key {
		case api.CFParamZone, api.CFParamTunnel, api.CFParamDB:
			ph := map[string]string{api.CFParamZone: "zone", api.CFParamTunnel: "tunnel", api.CFParamDB: "db"}[ps.key]
			id := vars[ph]
			if id == "" && ps.key == api.CFParamDB {
				id = vars["dbname"]
			}
			if id != "" {
				p[ps.key] = c.nameOf(ps.key, id)
			}
		case api.CFParamScript, api.CFParamProject, api.CFParamBucket, api.CFParamPhase:
			if v := vars[ps.key]; v != "" && !isNever(rd, ps.key) {
				p[ps.key] = v
			}
		case api.CFParamAccess:
			switch {
			case rd.whenKey == api.CFParamAccess:
				p[ps.key] = rd.whenVal
			default:
				p[ps.key] = "read"
			}
		}
	}
	for _, ps := range b.params {
		if p[ps.key] != "" || !ps.required {
			continue
		}
		for _, h := range held {
			if h != nil && h.Scope != nil && h.Scope.Name == scope && h.Params[ps.key] != "" {
				p[ps.key] = h.Params[ps.key]
				break
			}
		}
	}
	res, err := c.Resolve(api.CloudflareRequest{Scope: scope, Params: p, Mode: api.CFModeProxy})
	if err != nil {
		return nil
	}
	return res
}

func isNever(rd *rdef, ph string) bool {
	for _, s := range rd.segs {
		if s.ph == ph {
			return s.never
		}
	}
	return false
}

func (c *Catalogue) nameOf(key, id string) string {
	objs := c.cfg.Zones
	switch key {
	case api.CFParamTunnel:
		objs = c.cfg.Tunnels
	case api.CFParamDB:
		objs = c.cfg.D1Databases
	}
	for _, o := range objs {
		if o.ID == id {
			return o.Name
		}
	}
	return ""
}

// ZoneName returns the configured name of a zone id ("" if not configured).
func (c *Catalogue) ZoneName(id string) string { return c.nameOf(api.CFParamZone, id) }

// TunnelName returns the configured name of a tunnel id ("" if not configured).
func (c *Catalogue) TunnelName(id string) string { return c.nameOf(api.CFParamTunnel, id) }

// SplitPath splits a normalised path into segments (without the empty first element).
func SplitPath(p string) []string {
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

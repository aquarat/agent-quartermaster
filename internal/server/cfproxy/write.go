package cfproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
)

// ---- upstream answers ----

type upResp struct {
	resp     *http.Response
	isJSON   bool
	raw      []byte         // original JSON (for result.id); nil when streamed
	out      []byte         // redacted JSON
	doc      map[string]any // parsed original (JSON objects only)
	redacted int
}

func isJSONType(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.Contains(strings.ToLower(ct), "json")
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// objectData: routes whose answer is the caller's own stored data (R2 object bodies), passed
// through without JSON redaction (a JSON file in a bucket is not a Cloudflare object).
func objectData(rt cfscope.Route) bool {
	return rt.Vars["key"] != "" && strings.Contains(rt.Template, "/r2/buckets/{bucket}/objects/{key...}") && !rt.Write
}

// readUpstream checks the status and reads (and redacts) JSON answers; other answers are
// streamed by write.
func readUpstream(resp *http.Response, rt cfscope.Route) (*upResp, *refusal) {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, refuse(http.StatusBadGateway, api.CFErrUpstream, fmt.Sprintf("Cloudflare answered a redirect (%d); aqmasd never follows redirects", resp.StatusCode))
	}
	u := &upResp{resp: resp, isJSON: isJSONType(resp.Header.Get("Content-Type")) && !(objectData(rt) && resp.StatusCode/100 == 2)}
	if !u.isJSON {
		if len(rt.Redact) > 0 {
			// The route's redaction works on JSON only: an answer it cannot check is not
			// passed on (cf.admin, which has none, still gets it).
			return nil, refuse(http.StatusBadGateway, api.CFErrUpstream, "Cloudflare's answer is not JSON, so it could not be redacted (not passed on unchecked)")
		}
		return u, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRedactBytes+1))
	if err != nil {
		return nil, refuse(http.StatusBadGateway, api.CFErrUpstream, "reading Cloudflare's answer failed")
	}
	if len(b) > maxRedactBytes {
		return nil, refuse(http.StatusBadGateway, api.CFErrUpstream, "Cloudflare's JSON answer is too large to check for secrets")
	}
	u.raw = b
	if len(bytes.TrimSpace(b)) == 0 {
		u.out = b
		return u, nil
	}
	v, err := decodeJSON(b)
	if err != nil {
		return nil, refuse(http.StatusBadGateway, api.CFErrUpstream, "Cloudflare's JSON answer did not parse (not passed on unchecked)")
	}
	u.doc, _ = v.(map[string]any)
	out, n, err := redactJSON(b, rt.Redact)
	if err != nil {
		return nil, refuse(http.StatusBadGateway, api.CFErrUpstream, "Cloudflare's JSON answer could not be checked for secrets")
	}
	u.out, u.redacted = out, n
	return u, nil
}

// write sends status, allow-listed headers, X-Aqmas-* headers already set on w, and body.
func (u *upResp) write(w http.ResponseWriter, warnings []string) {
	h := w.Header()
	for _, k := range forwardResponseHeaders {
		if v := u.resp.Header.Values(k); len(v) > 0 {
			h[k] = append([]string(nil), v...)
		}
	}
	if u.redacted > 0 {
		warnings = append(warnings, fmt.Sprintf("redacted %d fields", u.redacted))
	}
	for _, wn := range warnings {
		h.Add(api.CFWarningHeader, asciiOnly(wn))
	}
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(u.resp.StatusCode)
	if u.isJSON {
		_, _ = w.Write(u.out)
		return
	}
	_, _ = io.Copy(w, u.resp.Body)
}

// ---- writes (docs/CLOUDFLARE.md 4.1) ----

type guardCtx struct {
	call     cfscope.Call
	route    cfscope.Route
	host     Caller
	admin    bool
	res      *cfscope.Resolved
	body     any                       // parsed request body (nil if none / not JSON)
	parts    map[string]map[string]any // multipart JSON parts (Workers uploads)
	before   any                       // before-snapshot result (nil when missing or none)
	zoneName string
}

func (p *Proxy) serveWrite(w http.ResponseWriter, r *http.Request, c Caller, call cfscope.Call, cd *candidate, route cfscope.Route, overrides map[string]bool) {
	ctx := r.Context()
	gid := cd.g.ID
	admin := cd.res.Scope.Name == api.CFScopeAdmin
	// unscoped: the grant names no scope limits to enforce (cf.admin, or cf.call for exactly
	// this call); only cf.admin may override a guard rail.
	unscoped := admin || cd.res.Scope.Name == api.CFScopeCall
	refuseW := func(rf *refusal, audit bool) { p.refused(ctx, w, c, call, gid, rf, audit, false) }
	// The guard rails a write passes (the owner's answers on #25, comment 441): every one under
	// cf.admin unless the configuration keeps them (admin_guard_rails), those a cf.call grant's
	// card named, and with cf.admin's X-Aqmas-Override the overridable ones. Each one passed is
	// audited and pushed as an override.
	railsOff := admin && !p.cat.AdminGuardRails()
	granted := cfscope.CallOverrides(cd.res)
	pass := func(guard string) bool {
		return railsOff || granted[guard] || admin && overrides[guard] && !neverOverridable[guard]
	}
	var applied []string
	// guardRefusal refuses a finding, with the request that would pass it for this call.
	guardRefusal := func(f *finding) *refusal {
		st := f.status
		if st == 0 {
			st = http.StatusForbidden
		}
		rf := refuse(st, api.CFErrGuardRail, f.msg)
		rf.guard = f.guard
		rf.needs = p.cat.OverrideHint(call, f.guard, granted)
		return rf
	}
	// check refuses (false) unless the guard is passed.
	check := func(f *finding) bool {
		if f == nil {
			return true
		}
		if pass(f.guard) {
			applied = append(applied, f.guard)
			return true
		}
		refuseW(guardRefusal(f), true)
		return false
	}
	// A dry run (?dry_run=true: Cloudflare validates and writes nothing) is still a write here:
	// the same scope checks, guard rails, snapshots and audit, so it gets the real write's
	// answer. It is marked in the audit row, the push and the log, on zone ruleset writes only:
	// Cloudflare documents dry_run there and the snapshots are compared below. On any other
	// route Cloudflare may ignore the parameter, so the call is reported as the write it is.
	dry := api.CFDryRun(call.Query) && route.RulesetWrite()
	if route.DryRunOnly && call.Query != api.CFDryRunQuery {
		refuseW(refuse(http.StatusForbidden, api.CFErrNoGrant, "this grant allows the call only as a dry run (?"+api.CFDryRunQuery+")"), true)
		return
	}

	// The upload JWT (J routes) replaces the parent token.
	auth := "" // empty selects the parent only in do(), at dispatch
	if route.JWTPassthrough {
		a := r.Header.Get("Authorization")
		if !strings.HasPrefix(a, "Bearer ") || len(a) < 8 || strings.ContainsAny(a, "\r\n") {
			refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, "this upload call needs the upload JWT as Authorization: Bearer"), false)
			return
		}
		auth = a
	}

	// 2. Body (bounded), parsed for guard rails.
	var (
		body    io.Reader
		clen    int64
		raw     []byte
		parsed  any
		parts   map[string]map[string]any
		scanner *markerScanner
		fwdHdr  = r.Header
	)
	bindingsCheck := !unscoped && (route.Guard == cfscope.GuardWorkersBindings || route.Guard == cfscope.GuardPagesBindings || route.Guard == cfscope.GuardPagesDeploy)
	// Routes whose JSON body a guard rail or scope check reads: strict JSON (jsoncheck.go).
	strict := (route.Guard != "" && route.Guard != cfscope.GuardWorkersBindings && route.Guard != cfscope.GuardPagesDeploy) || route.Snapshot == cfscope.SnapDNSName || bindingsCheck
	if route.Upload && !bindingsCheck {
		if r.ContentLength > p.uploadMax {
			refuseW(refuse(http.StatusRequestEntityTooLarge, api.CFErrBadRequest, "upload too large"), false)
			return
		}
		scanner = &markerScanner{r: r.Body, limit: p.uploadMax, ignore: pass(GRedactedWrite)}
		body, clen = scanner, r.ContentLength
	} else {
		limit := p.maxBody
		if route.Upload {
			limit = p.uploadMax // buffered: the metadata part is checked before anything is sent
		}
		if r.ContentLength > limit {
			refuseW(refuse(http.StatusRequestEntityTooLarge, api.CFErrBadRequest, "body too large"), false)
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, "reading the body failed"), false)
			return
		}
		if int64(len(b)) > limit {
			refuseW(refuse(http.StatusRequestEntityTooLarge, api.CFErrBadRequest, "body too large"), false)
			return
		}
		raw = b
		ct := r.Header.Get("Content-Type")
		isMultipart := strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "multipart/")
		switch {
		case bindingsCheck && route.Guard == cfscope.GuardWorkersBindings && (route.Upload || isMultipart):
			names := []string{"metadata"}
			if !route.Upload {
				names = []string{"settings", "metadata"}
			}
			mps, err := parseMultipartStrict(ct, raw)
			var ps map[string]map[string]any
			if err == nil {
				ps, err = jsonParts(mps, names...)
			}
			if err == nil && len(ps) != 1 {
				err = fmt.Errorf("the upload needs exactly one %s part", strings.Join(names, " or "))
			}
			if err != nil {
				refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, err.Error()), true)
				return
			}
			parts = ps
			// Upstream gets exactly the parts aqmasd checked.
			raw, ct = encodeMultipart(mps)
			fwdHdr = r.Header.Clone()
			fwdHdr.Set("Content-Type", ct)
		case bindingsCheck && route.Guard == cfscope.GuardPagesDeploy:
			mps, err := parseMultipartStrict(ct, raw)
			if err != nil {
				refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, err.Error()), true)
				return
			}
			if mps, err = checkPagesDeployment(mps, cd.res.Params[api.CFParamProject], p.cfg); err != nil {
				refuseW(refuse(http.StatusForbidden, api.CFErrNoGrant, err.Error()), true)
				return
			}
			raw, ct = encodeMultipart(mps)
			fwdHdr = r.Header.Clone()
			fwdHdr.Set("Content-Type", ct)
		case strict && len(bytes.TrimSpace(b)) > 0:
			if !requestIsJSON(ct) {
				refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, "the body must be application/json on this route"), false)
				return
			}
			if err := checkJSONKeys(b); err != nil {
				refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, err.Error()), true)
				return
			}
			v, err := decodeJSON(b)
			if err != nil {
				refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, "the body must be JSON on this route"), false)
				return
			}
			parsed = v
			fwdHdr = r.Header.Clone()
			fwdHdr.Set("Content-Type", "application/json")
		case len(bytes.TrimSpace(b)) > 0:
			if v, err := decodeJSON(b); err == nil {
				parsed = v
			}
		}
		if containsMarker(raw, parsed) && !check(guardRedactedWrite()) {
			return
		}
		body, clen = bytes.NewReader(raw), int64(len(raw))
	}

	// Creating a zone ruleset is the entrypoint PUT in another shape: its phase comes from the
	// body (checked here, before anything is read upstream) and it must be the phase's first.
	create := isRulesetCreate(route, call)
	zoneKind := false
	if create {
		kind, f := rulesetCreateKind(parsed)
		if !check(f) {
			return
		}
		zoneKind = kind == "zone"
		ph, rf := rulesetCreatePhase(parsed, unscoped, cd.res, p.cat.ZoneName(route.Vars["zone"]))
		if rf != nil {
			refuseW(rf, true)
			return
		}
		vars := make(map[string]string, len(route.Vars)+1)
		for k, v := range route.Vars {
			vars[k] = v
		}
		vars["phase"] = ph
		route.Vars = vars
	}

	zoneName, err := p.zoneName(ctx, route.Vars["zone"])
	if err == nil && (route.Guard == cfscope.GuardDNS || route.Snapshot == cfscope.SnapDNSName || route.Guard == cfscope.GuardPurge && !unscoped) {
		// These checks compare DNS names with the zone's: Cloudflare's name for it, not the
		// configured one (dnsZoneName). Without it nothing is written.
		zoneName, err = p.dnsZoneName(ctx, route.Vars["zone"])
	}
	if err != nil {
		p.log.Warn("cf proxy: zone lookup", "error", err)
		refuseW(refuse(http.StatusBadGateway, api.CFErrUpstream, "zone lookup failed; nothing written"), false)
		return
	}

	// 3. Before-snapshot (fetched now, stored once the guards pass).
	spec, err := snapshotSpec(route, call, parsed, zoneName)
	if err != nil {
		refuseW(refuse(http.StatusBadRequest, api.CFErrBadRequest, err.Error()), false)
		return
	}
	if create && !zoneKind && spec != nil {
		// A ruleset of another kind does not replace the phase's entrypoint: the guard rails
		// must not read the entrypoint's rules as ones it drops.
		spec = otherKindRulesetSpec(route.Vars["zone"])
	}
	var before *apiResult
	beforeMissing := spec != nil && spec.create
	if spec != nil && !spec.create {
		ar, err := p.get(ctx, spec.get)
		switch {
		case err != nil:
			p.log.Warn("cf proxy: before-snapshot", "error", err, "path", call.Path)
			refuseW(refuse(http.StatusBadGateway, api.CFErrUpstream, "before-snapshot failed; nothing written"), false)
			return
		case ar.ok():
			before = ar
		case ar.status == http.StatusNotFound && spec.missingOK:
			beforeMissing = true
		default:
			refuseW(refuse(http.StatusBadGateway, api.CFErrUpstream, fmt.Sprintf("before-snapshot GET answered %d; nothing written", ar.status)), false)
			return
		}
	}
	// A phase's first ruleset (a ruleset of another kind, passed above, is no entrypoint).
	if create && zoneKind && before != nil && !check(rulesetExists(route.Vars["phase"], before.result)) {
		return
	}
	g := &guardCtx{call: call, route: route, host: c, admin: unscoped, res: cd.res, body: parsed, parts: parts, zoneName: zoneName}
	if before != nil {
		g.before = before.result
	}

	// 4. Scope enforcement (not for cf.admin or cf.call), then guard rails.
	readOnlyD1 := false
	if !unscoped {
		if hint, err := p.enforce(g); err != nil {
			rf := refuse(http.StatusForbidden, api.CFErrNoGrant, err.Error())
			rf.needs = hint
			refuseW(rf, true)
			return
		}
		readOnlyD1 = route.Guard == cfscope.GuardD1 && cd.res.Params[api.CFParamAccess] == "read"
	}
	var findings []*finding
	var warnings []string
	if railsOff {
		// cf.admin without guard rails: none is run (no lookups either); the audit row and the
		// push say so.
		applied = append(applied, "all-guard-rails")
	} else {
		findings, warnings, err = p.guards(ctx, g)
		if err != nil {
			p.log.Warn("cf proxy: guard lookup", "error", err, "path", call.Path)
			refuseW(refuse(http.StatusBadGateway, api.CFErrUpstream, "a guard-rail lookup failed; nothing written"), false)
			return
		}
	}
	for _, f := range findings {
		if !check(f) {
			return
		}
	}
	applied = uniq(applied)

	// Store the before-snapshot.
	var beforeID, afterID string
	snapMeta := func(phase, key string) api.CFSnapshot {
		return api.CFSnapshot{ServiceID: p.o.ServiceID, HostID: c.HostID, CreatedAt: p.now().UTC(), Phase: phase, ObjectType: spec.typ, ObjectKey: key, Method: call.Method, Path: call.Path, GrantID: gid, Host: c.HostName}
	}
	beforeMeta := api.CFSnapshot{}
	if spec != nil {
		beforeID, afterID = ids.New(), ids.New()
		key := spec.key
		if spec.create {
			key = "" // filled once the id is known (after)
		}
		beforeMeta = snapMeta("before", key)
		beforeMeta.ID, beforeMeta.PairID = beforeID, afterID
		content := []byte("null")
		if before != nil {
			content = redactedResult(before.result)
		}
		beforeMeta.Missing = beforeMissing
		if spec.create {
			// Stored after the write, when the object key is known.
		} else if err := p.snaps.put(beforeMeta, content); err != nil {
			p.log.Error("cf proxy: storing before-snapshot", "error", err)
			refuseW(refuse(http.StatusBadGateway, api.CFErrUpstream, "storing the before-snapshot failed; nothing written"), false)
			return
		}
	}

	// 5. Forward.
	resp, err := p.do(ctx, call.Method, call.Path, call.Query, body, clen, fwdHdr, auth)
	if err != nil {
		switch {
		case scanner != nil && scanner.found:
			refuseW(guardRefusal(guardRedactedWrite()), true)
		case scanner != nil && scanner.tooLarge:
			refuseW(refuse(http.StatusRequestEntityTooLarge, api.CFErrBadRequest, "upload too large"), false)
		default:
			p.log.Warn("cf proxy: upstream write", "error", err, "path", call.Path)
			refuseW(refuse(http.StatusBadGateway, api.CFErrUpstream, "Cloudflare unreachable (the write may or may not have happened)"), true)
		}
		return
	}
	defer resp.Body.Close()
	up, rf := readUpstream(resp, route)
	if rf != nil {
		refuseW(rf, true)
		return
	}
	ok2xx := resp.StatusCode/100 == 2
	// A streamed body carried the redaction marker past the passed guard rail: audited and
	// pushed as an override, as for a buffered body (cf.admin without guard rails says so
	// already).
	if scanner != nil && scanner.passed && !railsOff {
		applied = uniq(append(applied, GRedactedWrite))
	}

	// After-snapshot.
	var after *apiResult // the after GET's answer (nil when there was none)
	if spec != nil && ok2xx {
		getPath, key := spec.get, spec.key
		if spec.afterGet != nil {
			id := str(obj(up.doc["result"])["id"])
			if id == "" {
				getPath = ""
			} else {
				getPath = spec.afterGet(id)
				key = spec.afterKey(id)
			}
		}
		if spec.create {
			beforeMeta.ObjectKey = key
			if key == "" {
				beforeMeta.ObjectKey = spec.typ + ":?"
			}
			if err := p.snaps.put(beforeMeta, []byte("null")); err != nil {
				p.log.Error("cf proxy: storing before-snapshot", "error", err)
				beforeID = ""
			}
		}
		stored := false
		if getPath != "" {
			ar, err := p.get(ctx, getPath)
			if err == nil && (ar.ok() || ar.status == http.StatusNotFound) {
				after = ar
				m := snapMeta("after", key)
				m.ID, m.PairID = afterID, beforeID
				content := []byte("null")
				if ar.ok() {
					content = redactedResult(ar.result)
				} else {
					m.Missing = true
				}
				if err := p.snaps.put(m, content); err == nil {
					stored = true
				}
				if route.Snapshot == cfscope.SnapTunnelConfig && ar.ok() {
					if v := num(obj(ar.result)["version"]); v >= 0 {
						p.setVersion(c.HostID, route.Vars["tunnel"], v)
					}
				}
			}
		}
		if !stored {
			warnings = append(warnings, "after-snapshot failed")
			afterID = ""
			if beforeID != "" {
				_ = p.snaps.setPair(beforeID, beforeMeta.CreatedAt, "")
			}
		}
	} else if spec != nil {
		afterID = "" // the write failed: no after
		if beforeID != "" && !spec.create {
			_ = p.snaps.setPair(beforeID, beforeMeta.CreatedAt, "")
		}
		if spec.create {
			beforeID = ""
		}
	}

	// A dry run of a ruleset write must leave the ruleset as it was: if the snapshots differ,
	// Cloudflare did not honour dry_run (or another client changed the ruleset meanwhile).
	// Without an after-snapshot it can't be told: the owner hears so too (audit, push).
	dryChanged, dryUnconfirmed := false, false
	if dry && ok2xx && (route.Snapshot == cfscope.SnapRuleset || route.Snapshot == cfscope.SnapRulesetEntrypoint) {
		switch changed, known := dryRunChanged(before, beforeMissing, after); {
		case !known:
			dryUnconfirmed = true
			warnings = append(warnings, "dry run: aqmas could not confirm that the ruleset is unchanged")
		case changed:
			dryChanged = true
			warnings = append(warnings, "dry run: the ruleset changed (Cloudflare did not honour dry_run, or another client changed it meanwhile): compare the snapshots")
		}
	}

	// Warnings computed after the write (best effort).
	var hostDiff string
	if route.Snapshot == cfscope.SnapTunnelConfig && route.Guard == cfscope.GuardTunnel {
		add, chg, del := tunnelHostDiff(obj(parsed)["config"], obj(g.before)["config"])
		hostDiff = diffText(add, chg, del)
		if ok2xx {
			warnings = append(warnings, p.tunnelAddWarnings(ctx, add)...)
		}
	}

	// 6. Audit + push (writes that changed something), log.
	objName := call.Path
	if spec != nil && spec.key != "" {
		objName = spec.key
	}
	detail := fmt.Sprintf("%s %s status=%d before=%s after=%s warnings=%d", call.Method, callTarget(call, dry), resp.StatusCode, dash(beforeID), dash(afterID), len(warnings))
	switch {
	case dryChanged:
		detail += " dry_run_changed"
	case dryUnconfirmed:
		detail += " dry_run_unconfirmed"
	}
	if len(applied) > 0 {
		detail += " overrides=" + strings.Join(applied, ",")
	}
	if hostDiff != "" {
		detail += " hosts=" + hostDiff
	}
	if err := p.o.Grants.Audit(ctx, "host:"+c.HostName, "cf_write", "grant:"+gid, auditLine(detail, 2000)); err != nil {
		p.log.Error("cf proxy: audit", "error", err)
	}
	if p.o.OnWrite != nil {
		sum, size := bodyDigest(raw)
		if raw == nil && clen > 0 {
			size = int(clen) // a streamed upload: its size only
		}
		p.onWrite(WriteEvent{HostID: c.HostID, HostName: c.HostName, PeerAddress: c.PeerAddress, GrantID: gid, Scope: cd.res.Scope.Name, Route: route.Template,
			Method: call.Method, Path: call.Path, Query: call.Query, Fields: vetFields(route.Template, raw), BodySHA256: sum, BodySize: size, Status: resp.StatusCode})
	}
	quiet := route.JWTPassthrough || readOnlyD1
	if ok2xx && (!quiet || len(applied) > 0 || dryChanged) {
		text := fmt.Sprintf("aqmas: %s %s %s", c.HostName, call.Method, objName)
		switch {
		case dryChanged:
			text += " DRY RUN CHANGED IT"
		case dryUnconfirmed:
			text += " (dry run, unconfirmed: compare the snapshots)"
		case dry:
			text += " (dry run)"
		}
		if hostDiff != "" {
			text += " (" + hostDiff + ")"
		}
		if len(applied) > 0 {
			text += " OVERRIDE " + strings.Join(applied, ",")
		}
		if cd.g.Ref != "" {
			text += " [ref " + cd.g.Ref + "]"
		}
		p.notify("aqmas: "+c.HostName, clip(text, 300))
	}
	p.log.Info("cf proxy write", "method", call.Method, "path", call.Path, "query", call.Query, "dry_run", dry, "status", resp.StatusCode, "grant", gid, "host", c.HostName, "before", beforeID, "after", afterID, "overrides", strings.Join(applied, ","))

	// 7. Response.
	h := w.Header()
	h.Set(api.CFGrantUsedHeader, gid)
	if dry {
		h.Set(api.CFDryRunHeader, "true")
	}
	if beforeID != "" {
		h.Set(api.CFSnapshotBeforeHeader, beforeID)
	}
	if afterID != "" {
		h.Set(api.CFSnapshotAfterHeader, afterID)
	}
	for _, a := range applied {
		warnings = append(warnings, "guard "+a+" overridden")
	}
	up.write(w, warnings)
}

// callTarget is the path and query of a call as audit rows show it, marked when it is a dry
// run: "PUT /zones/{zone}/rulesets/{id}?dry_run=true (dry run)". dry is the proxy's own
// verdict (a zone ruleset write whose query asks for a dry run), never the query alone: any
// other call keeps its query and gets no mark.
func callTarget(call cfscope.Call, dry bool) string {
	t := call.Path
	if call.Query != "" {
		t += "?" + call.Query
	}
	if dry {
		t += " (dry run)"
	}
	return t
}

// dryRunChanged compares a ruleset's before- and after-snapshot answers of a dry run.
// known=false when there is no after answer to compare.
func dryRunChanged(before *apiResult, beforeMissing bool, after *apiResult) (changed, known bool) {
	if after == nil || (before == nil && !beforeMissing) {
		return false, false
	}
	if afterMissing := !after.ok(); beforeMissing || afterMissing {
		return beforeMissing != afterMissing, true
	}
	b, a := obj(before.result), obj(after.result)
	if bv, av := b["version"], a["version"]; bv != nil && av != nil {
		return fmt.Sprint(bv) != fmt.Sprint(av), true
	}
	return !reflect.DeepEqual(b["rules"], a["rules"]), true
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func diffText(add, chg, del []string) string {
	var parts []string
	for _, h := range add {
		parts = append(parts, "+"+hostWord(h))
	}
	for _, h := range chg {
		parts = append(parts, "~"+hostWord(h))
	}
	for _, h := range del {
		parts = append(parts, "-"+hostWord(h))
	}
	return strings.Join(parts, " ")
}

// redactedResult serialises a GET's result with the response redaction applied.
func redactedResult(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("null")
	}
	cp, err := decodeJSON(b)
	if err != nil {
		return []byte("null")
	}
	redactValue(cp)
	return encodeJSON(cp)
}

// enforce applies the non-admin scope limits; it returns an error and an optional
// X-Aqmas-Needs-Scope hint.
func (p *Proxy) enforce(g *guardCtx) (string, error) {
	rt, res := g.route, g.res
	switch rt.Guard {
	case cfscope.GuardDNS:
		glob := dnsNameGlob(res.Params[api.CFParamName], res.Params[api.CFParamZone], g.zoneName)
		if err := enforceDNSName(glob, g.zoneName, g.call.Method, obj(g.body), obj(g.before)); err != nil {
			return api.CFScopeDNSEdit + " zone=" + res.Params[api.CFParamZone], err
		}
	case cfscope.GuardPurge:
		if err := enforcePurge(g.body, g.zoneName); err != nil {
			return api.CFScopeAdmin, err
		}
	case cfscope.GuardD1:
		stmts, err := d1Statements(g.body)
		if err == nil && res.Params[api.CFParamAccess] == "read" {
			for _, s := range stmts {
				if err = readOnlySQL(s); err != nil {
					break
				}
			}
		}
		if err != nil {
			if res.Params[api.CFParamAccess] == "read" {
				return api.CFScopeD1 + " " + cfscope.CanonicalParams(map[string]string{api.CFParamDB: res.Params[api.CFParamDB], api.CFParamAccess: "migrate"}), err
			}
			return "", err
		}
	case cfscope.GuardWorkersDomain:
		if g.call.Method != http.MethodDelete {
			if err := enforceWorkersDomain(g.body, res.Params[api.CFParamScript], res.Params[api.CFParamZone], res.IDs[api.CFParamZone]); err != nil {
				return "", err
			}
		}
	case cfscope.GuardWorkersRoute:
		if err := enforceWorkersRoute(rt, g.body, res.Params[api.CFParamScript], res.Params[api.CFParamZone], res.IDs[api.CFParamZone]); err != nil {
			return "", err
		}
		if id := rt.Vars["id"]; id != "" { // PUT/DELETE of an existing zone route: it must be this script's
			cur := findByID(g.before, id)
			if cur == nil {
				return "", fmt.Errorf("route %s not found in the zone", id)
			}
			if str(cur["script"]) != res.Params[api.CFParamScript] {
				return "", fmt.Errorf("route %s belongs to another script", id)
			}
		}
	case cfscope.GuardWorkersBindings:
		script := res.Params[api.CFParamScript]
		if g.parts != nil {
			for _, part := range g.parts {
				if err := checkWorkerSettings(part, script, p.cfg); err != nil {
					return "", err
				}
			}
		} else if err := checkWorkerSettings(obj(g.body), script, p.cfg); err != nil {
			return "", err
		}
	case cfscope.GuardPagesBindings:
		if err := checkPagesProject(g.body, res.Params[api.CFParamProject], p.cfg); err != nil {
			return "", err
		}
	case cfscope.GuardR2Domain:
		if err := p.enforceR2Domain(g); err != nil {
			return "", err
		}
	case cfscope.GuardRuleset:
		if rt.Snapshot == cfscope.SnapRuleset {
			if err := enforceRulesetPhase(g.before, res.Params[api.CFParamPhase]); err != nil {
				return "", err
			}
		}
	}
	return "", nil
}

// guards runs the route's guard rails. An error means a lookup a guard needs failed.
func (p *Proxy) guards(ctx context.Context, g *guardCtx) ([]*finding, []string, error) {
	var fs []*finding
	var warns []string
	add := func(f *finding) {
		if f != nil {
			fs = append(fs, f)
		}
	}
	m := g.call.Method
	switch g.route.Guard {
	case cfscope.GuardTunnel:
		add(guardTunnelWholeConfig(g.body))
		after := obj(g.body)["config"]
		beforeCfg := obj(g.before)["config"]
		rules := ingressOf(after)
		add(guardTunnelCatchAll(rules))
		f, w := guardTunnelTraefikSNI(rules, p.cfg.TraefikOrigin)
		add(f)
		warns = append(warns, w...)
		add(guardTunnelPlainOrigin(rules, p.cfg.TraefikPlainOrigins))
		add(guardTunnelNoTLSVerify(after, beforeCfg))
		add(guardTunnelAccessAud(after, beforeCfg))
		add(guardTunnelProtected(after, beforeCfg, p.cfg.ProtectedHostnames()))
		last, read := p.lastVersion(g.host.HostID, g.route.Vars["tunnel"])
		add(guardTunnelVersion(num(obj(g.before)["version"]), last, read))
	case cfscope.GuardAccessApp:
		add(guardAccessProtected(g.body, p.cfg.ProtectedHostnames()))
		add(guardAccessAppChange(g.before, p.cfg.ProtectedHostnames()))
		warns = append(warns, accessAppWarnings(g.body)...)
	case cfscope.GuardAccessPatch:
		add(guardAccessPatch())
	case cfscope.GuardAccessAppDelWn:
		add(guardAccessAppChange(g.before, p.cfg.ProtectedHostnames()))
		warns = append(warns, p.appInTunnelWarnings(ctx, g.before)...)
	case cfscope.GuardAccessAppPol:
		add(guardAccessAppChange(g.before, p.cfg.ProtectedHostnames()))
		if m != http.MethodDelete {
			warns = append(warns, policyWarnings(g.body)...)
		}
	case cfscope.GuardAccessPolicy:
		if m != http.MethodDelete {
			warns = append(warns, policyWarnings(g.body)...)
		}
		if id := g.route.Vars["id"]; id != "" && (m == http.MethodPut || m == http.MethodDelete) {
			apps, err := p.getAll(ctx, "/accounts/"+g.route.Vars["acct"]+"/access/apps", 100, 20)
			if err != nil {
				return nil, nil, err
			}
			group := g.route.Snapshot == cfscope.SnapAccessGroup
			what := "policy"
			if group {
				what = "group"
			}
			add(guardAccessPolicyShared(countReferences(apps, id, group), what))
			add(guardAccessPolicyProtected(apps, id, group, what, p.cfg.ProtectedHostnames()))
		}
	case cfscope.GuardIdP:
		if m == http.MethodDelete {
			add(guardIdPDelete())
		}
	case cfscope.GuardDNS:
		before := obj(g.before)
		if g.route.Snapshot == cfscope.SnapDNSName {
			before = nil // POST: the before is the list of same-name records
		}
		add(guardDNSProtected(m, obj(g.body), before, g.zoneName, p.cfg.ProtectedDNSNames))
		var names []string
		switch m {
		case http.MethodPost, http.MethodPut:
			names = append(names, fqdn(str(obj(g.body)["name"]), g.zoneName))
		case http.MethodPatch:
			names = append(names, fqdn(str(mergeRecord(before, obj(g.body))["name"]), g.zoneName))
		}
		if before != nil {
			names = append(names, fqdn(str(before["name"]), g.zoneName))
		}
		add(guardProtectedHosts(nonEmpty(names), p.cfg.ProtectedHostnames(), "DNS record"))
		switch m {
		case http.MethodPost, http.MethodPut:
			warns = append(warns, dnsWarnings(obj(g.body))...)
		case http.MethodPatch:
			warns = append(warns, dnsWarnings(mergeRecord(before, obj(g.body)))...)
		}
	case cfscope.GuardRuleset:
		// One pairing of written rules with their earlier versions (by id, else by ref) for
		// every guard below (decision 261217-112314-01).
		phase, written, olds, removed := rulesetWrite(m, g.route.Snapshot, g.route.Vars, g.body, g.before)
		if g.route.Snapshot == cfscope.SnapRulesetEntrypoint || (g.route.Snapshot == cfscope.SnapRuleset && m == http.MethodPut) {
			add(guardRulesetKeepRules(removed))
		}
		if m == http.MethodDelete {
			warns = append(warns, "a ruleset rule is being deleted")
		}
		all := p.cfg.ProtectedHostnames()
		protected, note := all, ""
		if len(protected) > 0 && !rulesetUncheckedPhases[phase] && len(written)+len(removed) > 0 {
			protected, note = p.rulesetProtectedNames(ctx, g.route.Vars["zone"], phase, protected)
		}
		pfs := guardRulesetProtected(phase, written, olds, removed, protected)
		if f := guardRulesetOrder(phase, written, olds, g.before, protected); f != nil {
			pfs = append(pfs, f)
		}
		for _, f := range pfs {
			if note != "" {
				f.msg += " (" + note + ")"
			}
			add(f)
		}
		// Where an action sends requests (origin overrides, redirect targets): every
		// protected hostname, wherever this zone is.
		for _, f := range guardRulesetTargets(written, olds, all) {
			add(f)
		}
		// A rule PATCH read as the whole rule (rulePatchAsWhole): judged as the merge is.
		if whole, old := rulePatchAsWhole(g.route.Vars, g.body, g.before); m == http.MethodPatch && whole != nil {
			ws, was := []map[string]any{whole}, []map[string]any{old}
			for _, f := range append(guardRulesetProtected(phase, ws, was, nil, protected), guardRulesetTargets(ws, was, all)...) {
				f.msg += " (the PATCH body read as the whole rule, as Cloudflare may read it: repeat every field of the rule)"
				add(f)
			}
		}
	case cfscope.GuardZoneSettings:
		add(guardZoneSettingsPolicy(zoneSettingItems(g.route.Vars["name"], g.body)))
	case cfscope.GuardWorkersDomRm:
		add(guardWorkersDomainRemove())
		if cur := findByID(g.before, g.route.Vars["id"]); cur != nil {
			add(guardProtectedHosts(nonEmpty([]string{str(cur["hostname"])}), p.cfg.ProtectedHostnames(), "custom domain"))
		}
	case cfscope.GuardWorkersDomain:
		k := map[string][]string{"hostname": nil}
		collect(g.body, k)
		add(guardProtectedHosts(k["hostname"], p.cfg.ProtectedHostnames(), "custom domain"))
	case cfscope.GuardWorkersRoute:
		var pats []string
		if a := arr(g.body); a != nil {
			for _, r := range a {
				if s := str(r); s != "" {
					pats = append(pats, s)
				} else {
					pats = append(pats, str(obj(r)["pattern"]))
				}
			}
		} else if g.body != nil {
			pats = append(pats, str(obj(g.body)["pattern"]))
		}
		if id := g.route.Vars["id"]; id != "" {
			if cur := findByID(g.before, id); cur != nil {
				pats = append(pats, str(cur["pattern"]))
			}
		}
		add(guardProtectedHosts(nonEmpty(pats), p.cfg.ProtectedHostnames(), "Workers route"))
	case cfscope.GuardPagesDomain:
		add(guardProtectedHosts(nonEmpty([]string{str(obj(g.body)["name"]), g.route.Vars["name"]}), p.cfg.ProtectedHostnames(), "Pages domain"))
	case cfscope.GuardR2Domain:
		add(guardProtectedHosts(nonEmpty([]string{str(obj(g.body)["domain"]), g.route.Vars["name"]}), p.cfg.ProtectedHostnames(), "R2 custom domain"))
	case cfscope.GuardEmailRules:
		if m != http.MethodDelete {
			add(guardEmailActions(g.body, p.cfg.EmailForwardAllow))
		}
	case cfscope.GuardEmailAddress:
		add(guardEmailAddress(g.body, p.cfg.EmailForwardAllow))
	}
	return fs, warns, nil
}

// tunnelAddWarnings: newly added hostnames without a proxied DNS record in a configured zone
// or without an Access app (best effort).
func (p *Proxy) tunnelAddWarnings(ctx context.Context, added []string) []string {
	var warns []string
	if len(added) > 10 {
		added = added[:10]
	}
	var apps []any
	appsLoaded := false
	for _, h := range added {
		z, ok := zoneFor(p.cfg, h)
		proxied := false
		if ok {
			if ar, err := p.get(ctx, "/zones/"+z.ID+"/dns_records?name="+h); err == nil && ar.ok() {
				for _, rec := range arr(ar.result) {
					if truthy(obj(rec)["proxied"]) {
						proxied = true
					}
				}
			} else {
				continue // lookup failed: no claim either way
			}
		}
		if !proxied {
			warns = append(warns, "tunnel hostname "+h+" has no proxied DNS record in a configured zone")
		}
		if !appsLoaded {
			apps, _ = p.getAll(ctx, "/accounts/"+p.cfg.AccountID+"/access/apps", 100, 20)
			appsLoaded = true
		}
		if apps != nil && !appCovers(apps, h) {
			warns = append(warns, "tunnel hostname "+h+" has no Access app")
		}
	}
	return warns
}

func appCovers(apps []any, host string) bool {
	for _, a := range apps {
		for _, d := range accessHosts(a) {
			if hp, ok := hostOf(d); ok && coversHost(hp, host) {
				return true
			}
		}
	}
	return false
}

// appInTunnelWarnings: deleting an Access app whose hostname a configured tunnel still routes.
func (p *Proxy) appInTunnelWarnings(ctx context.Context, before any) []string {
	hosts := map[string]bool{}
	for _, d := range accessHosts(before) {
		if h, ok := hostOf(d); ok {
			hosts[h] = true
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	var warns []string
	for _, t := range p.cfg.Tunnels {
		ar, err := p.get(ctx, "/accounts/"+p.cfg.AccountID+"/cfd_tunnel/"+t.ID+"/configurations")
		if err != nil || !ar.ok() {
			continue
		}
		for _, r := range ingressOf(obj(obj(ar.result)["config"])) {
			if hosts[r.hostname] {
				warns = append(warns, "deleting the Access app of "+r.hostname+", which tunnel "+t.Name+" still routes")
			}
		}
	}
	sort.Strings(warns)
	return warns
}

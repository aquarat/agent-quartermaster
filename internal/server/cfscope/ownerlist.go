package cfscope

import (
	"fmt"
	"strings"
)

// PresetEntry is one entry of the preset, as the page and the docs show it.
type PresetEntry struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Preset lists the preset's entries in order.
func Preset() []PresetEntry {
	out := make([]PresetEntry, 0, len(presetList))
	for _, e := range presetList {
		out = append(out, PresetEntry{e.text(), e.reason})
	}
	return out
}

// inPreset reports whether a preset entry covers the call (whether or not the preset is on).
func inPreset(call Call) bool {
	segs := decodedLower(call.Segments)
	for _, e := range presetList {
		if e.matches(call.Method, segs) {
			return true
		}
	}
	return false
}

// SetLegacyPreset says what a configuration that does not set deny_preset gets: the preset
// (true: the broker was upgraded from a release that had it built in) or nothing (false, the
// default). Call it once, before the catalogue is shared.
func (c *Catalogue) SetLegacyPreset(on bool) {
	if c.cfg.DenyPreset == "" {
		c.preset = on
	}
}

// PresetOn reports whether the preset applies to this item.
func (c *Catalogue) PresetOn() bool { return c.preset }

// CheckDeny applies the item's account boundary and the owner's deny-list: the
// configuration's deny entries, then the preset when it is on (not extra_deny, which is per
// scope: ExtraDenied).
func (c *Catalogue) CheckDeny(call Call) Deny {
	if isSynthetic(call.Method, call.Path) {
		return Deny{}
	}
	segs := decodedLower(call.Segments)
	if len(segs) >= 2 && segs[0] == "accounts" && call.Segments[1] != c.cfg.AccountID {
		return Deny{Denied: true, Reason: "an account other than the configured one", Source: DenyAccount}
	}
	for i, e := range c.deny {
		if e.matches(call.Method, segs) {
			return Deny{Denied: true, Reason: "an entry of the owner's deny-list", Entry: c.cfg.Deny[i], Source: DenyOwner}
		}
	}
	if c.preset {
		for _, e := range presetList {
			if e.matches(call.Method, segs) {
				return Deny{true, e.reason, e.push, e.text(), DenyPreset}
			}
		}
	}
	return Deny{}
}

// Denied reports whether the owner's deny-list (or the account boundary) refuses the call,
// under every grant, cf.admin included. The reason is safe to show.
func (c *Catalogue) Denied(call Call) (bool, string) {
	d := c.CheckDeny(call)
	return d.Denied, d.Reason
}

// ownerEntry is an entry the configuration lists (deny, extra_deny, exact_call_only).
type ownerEntry struct {
	method string // "*" = any
	pat    []string
}

func (e ownerEntry) matches(method string, segs []string) bool {
	return (e.method == "*" || e.method == method) && patMatch(e.pat, segs, true)
}

// parseEntry parses an owner's entry "METHOD /path/template" ("*" = any method or segment,
// "{x}" = any segment). An entry matches its path and everything below it. what names the
// configuration key in errors.
func parseEntry(what, s string) (ownerEntry, error) {
	m, p, ok := strings.Cut(strings.TrimSpace(s), " ")
	p = strings.TrimSpace(p)
	if !ok || m == "" || !strings.HasPrefix(p, "/") || len(p) < 2 {
		return ownerEntry{}, fmt.Errorf("%s entry %q: want \"METHOD /path\"", what, s)
	}
	m = strings.ToUpper(m)
	switch m {
	case "*", "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return ownerEntry{}, fmt.Errorf("%s entry %q: bad method", what, s)
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, x := range parts {
		if x == "" {
			return ownerEntry{}, fmt.Errorf("%s entry %q: empty segment", what, s)
		}
		if strings.HasPrefix(x, "{") && strings.HasSuffix(x, "}") {
			x = "*"
		}
		parts[i] = strings.ToLower(x)
	}
	return ownerEntry{method: m, pat: parts}, nil
}

func parseEntries(what string, list []string) ([]ownerEntry, error) {
	out := make([]ownerEntry, 0, len(list))
	for _, s := range list {
		e, err := parseEntry(what, s)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// ValidateExtraDeny checks every owner's entry of the configuration (deny, exact_call_only and
// each scope's extra_deny; a start-up error otherwise) and keeps the item-wide ones parsed.
func (c *Catalogue) ValidateExtraDeny() error {
	for name, o := range c.cfg.Scopes {
		if _, err := parseEntries("extra_deny", o.ExtraDeny); err != nil {
			return fmt.Errorf("config: cloudflare.scopes.%q: %v", name, err)
		}
	}
	var err error
	if c.deny, err = parseEntries("deny", c.cfg.Deny); err != nil {
		return fmt.Errorf("config: cloudflare.%v", err)
	}
	if c.exactOnly, err = parseEntries("exact_call_only", c.cfg.ExactCallOnly); err != nil {
		return fmt.Errorf("config: cloudflare.%v", err)
	}
	return nil
}

// ExtraDenied returns the entry of the scope's extra_deny that refuses the call, if any.
func (c *Catalogue) ExtraDenied(scope string, call Call) (string, bool) {
	o, ok := c.cfg.Scopes[scope]
	if !ok || len(o.ExtraDeny) == 0 {
		return "", false
	}
	segs := decodedLower(call.Segments)
	for _, s := range o.ExtraDeny {
		e, err := parseEntry("extra_deny", s)
		if err != nil {
			return s, true // fail closed (NewCatalogue rejects these at start)
		}
		if e.matches(call.Method, segs) {
			return s, true
		}
	}
	return "", false
}

// ExtraDenyMessage is the refusal's text for an entry of a scope's extra_deny.
func ExtraDenyMessage(scope, entry string) string {
	return fmt.Sprintf("the owner's deny-list for scope %s has this: entry %q; a grant of %s cannot make this call", scope, entry, scope)
}

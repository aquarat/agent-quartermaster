package server

// Everything the token reaches, offered by default (issue 21, decision 261215-140000-01).
// Discovery lists every zone, tunnel and D1 database the token reaches in the account and
// compares them with the configuration the page edits: what Cloudflare lists that the
// configuration does not name is New (each under a name aqmas proposes), what it names that
// Cloudflare no longer lists is Gone. At a setup the page ticks every New object; after a Look
// up it shows them unticked until the owner adds them with Configure (one tap). The
// configuration itself stays an explicit list, signed whole, so a zone the token gains later
// is never reached without a tap.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// cfObjNameRE is the configuration's rule for object names (config's cfNameRE).
var cfObjNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)

func cfNoObjects() api.CFObjects {
	return api.CFObjects{Zones: []api.CFNamed{}, Tunnels: []api.CFNamed{}, D1Databases: []api.CFNamed{}}
}

// cfListFull pages through a list until Cloudflare says it is complete. full is false when it
// is not known to be: a page refused or unreadable (the items of the pages before it are
// returned with that page's status), more than limit items, more than 20 pages, a list whose
// count says more than its pages gave, or a full page from a list whose answer counts neither
// pages nor items. When Cloudflare counts, the count decides, not the page size: it may serve
// fewer items per page than asked for, and a short page then is not the last.
func (s *Server) cfListFull(ctx context.Context, base, tok, path string, perPage, limit int) (int, []map[string]any, bool) {
	var out []map[string]any
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page <= 20; page++ {
		st, env := s.cfGet(ctx, base, tok, fmt.Sprintf("%s%spage=%d&per_page=%d", path, sep, page, perPage))
		if st != http.StatusOK || env == nil || !env.Success {
			if st == http.StatusOK {
				st = 0 // an answer aqmas cannot read is no answer
			}
			return st, out, false
		}
		var items []map[string]any
		if json.Unmarshal(env.Result, &items) != nil {
			return 0, out, false
		}
		out = append(out, items...)
		ri := env.ResultInfo
		switch {
		case len(out) > limit:
			return http.StatusOK, out, false
		case ri.TotalCount > 0:
			if len(out) >= ri.TotalCount {
				return http.StatusOK, out, true
			}
		case ri.TotalPages > 0:
			if page >= ri.TotalPages {
				return http.StatusOK, out, true
			}
		case len(items) < perPage:
			return http.StatusOK, out, true
		default:
			return http.StatusOK, out, false // a full page and no count: aqmas cannot tell
		}
		if len(items) == 0 {
			return http.StatusOK, out, false // counted more than it gave
		}
	}
	return http.StatusOK, out, false
}

// cfObjName is the configuration name aqmas proposes for an object Cloudflare names n: lower
// case, every run of other characters one "-", starting with a letter or digit, at most 253
// characters ("" when nothing is left). web/src/cfweb.ts configName is the same rule.
func cfObjName(n string) string {
	var b strings.Builder
	run := false
	for _, r := range strings.ToLower(n) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			b.WriteRune(r)
			run = false
		} else if !run {
			b.WriteByte('-')
			run = true
		}
	}
	out := strings.TrimLeftFunc(b.String(), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
	out = strings.TrimRight(out, "-")
	if len(out) > 253 {
		out = out[:253]
	}
	return out
}

// cfProposeNames names every listed object the configuration does not name (by ID): its
// cfObjName, else kind and the start of its ID; a name already taken gets the start of the ID
// appended, then the whole ID. An object no name can be found for is left out (the owner can
// still add it by ID).
func cfProposeNames(kind string, listed, named []api.CFNamed) []api.CFNamed {
	out := []api.CFNamed{}
	taken, have := map[string]bool{}, map[string]bool{}
	for _, o := range named {
		taken[o.Name], have[o.ID] = true, true
	}
	cut := func(base, suffix string) string {
		if len(base)+len(suffix) > 253 {
			base = strings.TrimRight(base[:253-len(suffix)], "-")
		}
		return base + suffix
	}
	for _, o := range listed {
		if have[o.ID] {
			continue
		}
		have[o.ID] = true
		short := o.ID
		if len(short) > 8 {
			short = short[:8]
		}
		base := cfObjName(o.Name)
		if base == "" {
			base = kind + "-" + short
		}
		for _, n := range []string{base, cut(base, "-"+short), cut(base, "-"+o.ID)} {
			if !taken[n] && cfObjNameRE.MatchString(n) {
				taken[n] = true
				out = append(out, api.CFNamed{Name: n, ID: o.ID})
				break
			}
		}
	}
	return out
}

// cfPersonalWeb is the personal item's configuration in its web form (nil while Cloudflare is
// off), for a comparison.
func (s *Server) cfPersonalWeb() *api.CFWebConfig {
	if c := s.cfr().conf; c.Enabled {
		return cfWebFrom(c)
	}
	return nil
}

// cfMissing is what named lists that listed does not (by ID).
func cfMissing(named, listed []api.CFNamed) []api.CFNamed {
	out := []api.CFNamed{}
	seen := map[string]bool{}
	for _, o := range listed {
		seen[o.ID] = true
	}
	for _, o := range named {
		if !seen[o.ID] {
			out = append(out, o)
		}
	}
	return out
}

// cfCompare fills d.New and d.Gone against conf (nil, or a configuration of another account:
// nothing is named, so everything listed is New and nothing is Gone).
func cfCompare(d *api.CFDiscovery, conf *api.CFWebConfig) {
	var c api.CFWebConfig
	if conf != nil && conf.AccountID == d.AccountID {
		c = *conf
	}
	d.New = api.CFObjects{Zones: cfProposeNames("zone", d.Zones, c.Zones), Tunnels: cfProposeNames("tunnel", d.Tunnels, c.Tunnels), D1Databases: cfProposeNames("db", d.D1Databases, c.D1Databases)}
	d.Gone = cfNoObjects()
	if !slices.Contains(d.Partial, "zones") {
		d.Gone.Zones = cfMissing(c.Zones, d.Zones)
	}
	if !slices.Contains(d.Partial, "tunnels") {
		d.Gone.Tunnels = cfMissing(c.Tunnels, d.Tunnels)
	}
	if !slices.Contains(d.Partial, "d1_databases") {
		d.Gone.D1Databases = cfMissing(c.D1Databases, d.D1Databases)
	}
}

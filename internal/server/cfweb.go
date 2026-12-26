package server

// Cloudflare set up and configured on the approval page (decision 261203-141315-01,
// docs/CLOUDFLARE.md §8.1, docs/API.md "Cloudflare from the web").
//
// Sealed brokers only. The item is the personal organisation's personal/dns-cdn/proxy, its
// proxy parent the record of that set's cf-proxy bucket. A configuration the owner makes
// here is a [cloudflare] section with Source "web" that lives in the configuration pin: every
// change is a re-pin (organisations.Diff and Repin, the SSH CA signs the history row), so a
// database writer cannot change it, and the file's own [cloudflare] wins whenever it is
// enabled. Changes apply without a restart: the Cloudflare runtime is rebuilt and swapped.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/cfscope"
	"github.com/aquarat/agent-quartermaster/internal/server/config"
	"github.com/aquarat/agent-quartermaster/internal/server/organisations"
	"github.com/aquarat/agent-quartermaster/internal/server/pki"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

const (
	// cfProductionBase is the API a web-managed configuration uses; tests pass
	// Options.CloudflareBase, interop binaries AQMASD_CLOUDFLARE_TEST_BASE.
	cfProductionBase = "https://api.cloudflare.com/client/v4"
	cfProxyPath      = "personal/dns-cdn/proxy"
	cfServicePath    = "personal/dns-cdn"
	// cfLookupEvery spaces Look ups (each is a dozen Cloudflare calls).
	cfLookupEvery = 10 * time.Second
	// cfWebMaxBytes bounds the web configuration's JSON form (it is signed whole).
	cfWebMaxBytes = 64 << 10
	cfMaxObjects  = 200
	// cfLookDeadline bounds a whole check, discovery or Look up (each call has its own
	// cfUpstreamTimeout as well).
	cfLookDeadline = 90 * time.Second
)

// cfTestBase is set by the interop build (cfweb_interop.go) from AQMASD_CLOUDFLARE_TEST_BASE.
var cfTestBase func() string

// The words the signed texts use for what a change ends (owner, answer 2).
const (
	cfEndsAll      = "every Cloudflare grant, every \"approve similar\" rule for Cloudflare, every pending Cloudflare request and every open approval window that includes Cloudflare end"
	cfEndsNothing  = "nothing: Cloudflare was not set up"
	cfEndsNoChange = "nothing: grants continue, and the broker's calls use the new token"
)

// cfDangerous are the permissions a proxy parent should not have, as probe keys.
var cfDangerous = map[string]string{
	"api-tokens":  "the token can read API tokens (API Tokens permission): leave API Tokens out of the proxy parent",
	"memberships": "the token can read account memberships (Memberships permission): leave Memberships out",
}

func (s *Server) cfWebBase() string {
	if s.cfBaseOpt != "" {
		return s.cfBaseOpt
	}
	if cfTestBase != nil {
		if b := cfTestBase(); b != "" {
			return strings.TrimRight(b, "/")
		}
	}
	return cfProductionBase
}

// cfWebOverlay uses the pinned web configuration when the file has no enabled [cloudflare]
// (decision 261203-141315-01 item 3). Only a verified pin, a valid section and this binary's
// API base are used; anything else is left to the configuration review.
func (s *Server) cfWebOverlay(p *organisations.Pinned) {
	if s.cfg.Cloudflare.Enabled || p == nil || !p.Verified || p.Config == nil || p.Config.Cloudflare == nil || p.Config.Cloudflare.Source != config.SourceWeb {
		return
	}
	c, err := cloneCF(p.Config.Cloudflare)
	if err == nil && c.APIBase != s.cfWebBase() {
		err = fmt.Errorf("pinned for %s, this broker uses %s", c.APIBase, s.cfWebBase())
	}
	if err == nil {
		err = c.Validate()
	}
	if err != nil {
		s.log.Warn("cloudflare: the configuration set on the approval page cannot be used", "error", err)
		return
	}
	cfg := *s.cfg
	cfg.Cloudflare = *c
	s.cfg = &cfg
}

// cloneCF is a deep copy (through the JSON form the pin uses).
func cloneCF(c *config.Cloudflare) (*config.Cloudflare, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var out config.Cloudflare
	return &out, json.Unmarshal(b, &out)
}

// cfMode is "web", "file" or "off".
func (s *Server) cfMode() string {
	rt := s.cfr()
	c := rt.conf
	switch {
	case !c.Enabled:
		return "off"
	case c.Source == config.SourceWeb:
		return "web"
	}
	return "file"
}

func (s *Server) cfSetID() string { return organisations.PersonalObjectID(s.ownerID, cfProxyPath) }
func (s *Server) cfServiceID() string {
	return organisations.PersonalObjectID(s.ownerID, cfServicePath)
}

// cfStoredRow is the cf-proxy bucket of the personal proxy set, when it holds a record.
func (s *Server) cfStoredRow(ctx context.Context, q *store.Q) (store.BucketRow, bool) {
	row, err := q.BucketByRef(ctx, seal.RoleCFProxy, s.cfSetID())
	return row, err == nil && len(row.Payload) > 0
}

// ---- the web configuration's canonical form ----

var (
	cfHex32RE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cfUUIDRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func cfSortedSet(in []string, lower bool) []string {
	out := []string{}
	for _, x := range in {
		x = strings.TrimSpace(x)
		if lower {
			x = strings.TrimSuffix(strings.ToLower(x), ".")
		}
		if x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

func cfSortedObjects(in []api.CFNamed) []api.CFNamed {
	out := []api.CFNamed{}
	for _, o := range in {
		out = append(out, api.CFNamed{Name: strings.TrimSpace(o.Name), ID: strings.TrimSpace(o.ID)})
	}
	slices.SortFunc(out, func(a, b api.CFNamed) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// normalCFWeb is the one canonical form of a web configuration (web/src/cfweb.ts
// normalConfig mirrors it): what the preview returns and the challenge requires.
func normalCFWeb(in api.CFWebConfig) api.CFWebConfig {
	out := api.CFWebConfig{
		AccountID:                strings.TrimSpace(in.AccountID),
		Zones:                    cfSortedObjects(in.Zones),
		Tunnels:                  cfSortedObjects(in.Tunnels),
		D1Databases:              cfSortedObjects(in.D1Databases),
		WorkerBindings:           []api.CFWebBindings{},
		ProtectedAccessHostnames: cfSortedSet(in.ProtectedAccessHostnames, true),
		ProtectedDNSNames:        cfSortedSet(in.ProtectedDNSNames, true),
		TraefikOrigin:            strings.TrimSpace(in.TraefikOrigin),
		TraefikPlainOrigins:      cfSortedSet(in.TraefikPlainOrigins, false),
		EmailForwardAllow:        cfSortedSet(in.EmailForwardAllow, true),
		Scopes:                   map[string]api.CFWebScope{},
		Deny:                     cfSortedSet(in.Deny, false),
		DenyPreset:               strings.TrimSpace(in.DenyPreset),
		ExactCallOnly:            cfSortedSet(in.ExactCallOnly, false),
		NoBuiltinExactCallOnly:   in.NoBuiltinExactCallOnly,
		AdminGuardRails:          in.AdminGuardRails,
		ExactCallOnlyShapes:      in.ExactCallOnlyShapes,
		GuardsNotRequestable:     cfSortedSet(in.GuardsNotRequestable, true),
	}
	for _, b := range in.WorkerBindings {
		out.WorkerBindings = append(out.WorkerBindings, api.CFWebBindings{Script: strings.TrimSpace(b.Script), PagesProject: strings.TrimSpace(b.PagesProject), Allow: cfSortedSet(b.Allow, false)})
	}
	slices.SortFunc(out.WorkerBindings, func(a, b api.CFWebBindings) int {
		if c := strings.Compare(a.Script, b.Script); c != 0 {
			return c
		}
		return strings.Compare(a.PagesProject, b.PagesProject)
	})
	for name, o := range in.Scopes {
		o.ExtraDeny = cfSortedSet(o.ExtraDeny, false)
		if !o.Disabled && o.MaxTTLSeconds == 0 && o.DefaultTTLSeconds == 0 && !o.NoAutoApprove && !o.NoStanding && len(o.ExtraDeny) == 0 {
			continue
		}
		out.Scopes[strings.TrimSpace(name)] = o
	}
	return out
}

func cfWebEqual(a, b api.CFWebConfig) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// cfWebFrom is the web form of a [cloudflare] section (what the page shows, also for the file).
func cfWebFrom(c *config.Cloudflare) *api.CFWebConfig {
	w := api.CFWebConfig{AccountID: c.AccountID, ProtectedAccessHostnames: c.ProtectedAccessHostnames, ProtectedDNSNames: c.ProtectedDNSNames,
		TraefikOrigin: c.TraefikOrigin, TraefikPlainOrigins: c.TraefikPlainOrigins, EmailForwardAllow: c.EmailForwardAllow, Scopes: map[string]api.CFWebScope{},
		Deny: c.Deny, DenyPreset: c.DenyPreset, ExactCallOnly: c.ExactCallOnly, NoBuiltinExactCallOnly: c.NoBuiltinExactCallOnly,
		AdminGuardRails: c.AdminGuardRails, ExactCallOnlyShapes: c.ExactCallOnlyShapes, GuardsNotRequestable: c.GuardsNotRequestable}
	for _, o := range c.Zones {
		w.Zones = append(w.Zones, api.CFNamed{Name: o.Name, ID: o.ID})
	}
	for _, o := range c.Tunnels {
		w.Tunnels = append(w.Tunnels, api.CFNamed{Name: o.Name, ID: o.ID})
	}
	for _, o := range c.D1Databases {
		w.D1Databases = append(w.D1Databases, api.CFNamed{Name: o.Name, ID: o.ID})
	}
	for _, b := range c.WorkerBindings {
		w.WorkerBindings = append(w.WorkerBindings, api.CFWebBindings{Script: b.Script, PagesProject: b.PagesProject, Allow: b.Allow})
	}
	for n, o := range c.Scopes {
		w.Scopes[n] = api.CFWebScope{Disabled: o.Disabled, MaxTTLSeconds: o.MaxTTLSeconds, DefaultTTLSeconds: o.DefaultTTL, NoAutoApprove: o.NoAutoApprove, NoStanding: o.NoStanding, ExtraDeny: o.ExtraDeny}
	}
	n := normalCFWeb(w)
	return &n
}

func cfCheckOrigin(what, v string) error {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errBad(what + " " + strconv.Quote(v) + " is not an http(s) origin such as https://192.0.2.10:443")
	}
	return nil
}

// cfConfFromWeb checks a normalised web configuration with the file's own rules and the
// catalogue, and returns the [cloudflare] section it stands for.
func (s *Server) cfConfFromWeb(w api.CFWebConfig) (*config.Cloudflare, error) {
	if b, _ := json.Marshal(w); len(b) > cfWebMaxBytes {
		return nil, errBad("the Cloudflare configuration is too large")
	}
	if !cfHex32RE.MatchString(w.AccountID) {
		return nil, errBad("the account is 32 lowercase hex characters")
	}
	if len(w.Zones) > cfMaxObjects || len(w.Tunnels) > cfMaxObjects || len(w.D1Databases) > cfMaxObjects || len(w.WorkerBindings) > 100 ||
		len(w.ProtectedAccessHostnames) > 100 || len(w.ProtectedDNSNames) > 100 || len(w.TraefikPlainOrigins) > 20 || len(w.EmailForwardAllow) > 50 {
		return nil, errBad("too many entries in the Cloudflare configuration")
	}
	if w.TraefikOrigin != "" {
		if err := cfCheckOrigin("the reverse-proxy origin", w.TraefikOrigin); err != nil {
			return nil, err
		}
	}
	for _, o := range w.TraefikPlainOrigins {
		if err := cfCheckOrigin("the plain origin", o); err != nil {
			return nil, err
		}
	}
	base := s.cfWebBase()
	c := &config.Cloudflare{Enabled: true, Source: config.SourceWeb, APIBase: base, AllowInsecureAPIBase: strings.HasPrefix(base, "http://"), AccountID: w.AccountID,
		TraefikOrigin: w.TraefikOrigin}
	nonEmpty := func(x []string) []string {
		if len(x) == 0 {
			return nil
		}
		return slices.Clone(x)
	}
	c.ProtectedAccessHostnames, c.ProtectedDNSNames = nonEmpty(w.ProtectedAccessHostnames), nonEmpty(w.ProtectedDNSNames)
	c.TraefikPlainOrigins, c.EmailForwardAllow = nonEmpty(w.TraefikPlainOrigins), nonEmpty(w.EmailForwardAllow)
	if len(w.Deny) > 100 || len(w.ExactCallOnly) > 100 {
		return nil, errBad("too many deny-list or exact-call-only entries")
	}
	c.Deny, c.ExactCallOnly = nonEmpty(w.Deny), nonEmpty(w.ExactCallOnly)
	c.DenyPreset, c.NoBuiltinExactCallOnly = w.DenyPreset, w.NoBuiltinExactCallOnly
	if len(w.GuardsNotRequestable) > 50 {
		return nil, errBad("too many guard rails listed as not requestable")
	}
	c.AdminGuardRails, c.ExactCallOnlyShapes, c.GuardsNotRequestable = w.AdminGuardRails, w.ExactCallOnlyShapes, nonEmpty(w.GuardsNotRequestable)
	for _, o := range w.Zones {
		c.Zones = append(c.Zones, config.CFObject{Name: o.Name, ID: o.ID})
	}
	for _, o := range w.Tunnels {
		c.Tunnels = append(c.Tunnels, config.CFObject{Name: o.Name, ID: o.ID})
	}
	for _, o := range w.D1Databases {
		c.D1Databases = append(c.D1Databases, config.CFObject{Name: o.Name, ID: o.ID})
	}
	for _, b := range w.WorkerBindings {
		if len(b.Allow) > 50 {
			return nil, errBad("too many allowed bindings for one Worker or Pages project")
		}
		c.WorkerBindings = append(c.WorkerBindings, config.CFBindings{Script: b.Script, PagesProject: b.PagesProject, Allow: nonEmpty(b.Allow)})
	}
	for n, o := range w.Scopes {
		if c.Scopes == nil {
			c.Scopes = map[string]config.CFScopeOverride{}
		}
		if len(o.ExtraDeny) > 50 {
			return nil, errBad("too many deny entries for " + n)
		}
		c.Scopes[n] = config.CFScopeOverride{Disabled: o.Disabled, MaxTTLSeconds: o.MaxTTLSeconds, DefaultTTL: o.DefaultTTLSeconds, NoAutoApprove: o.NoAutoApprove, NoStanding: o.NoStanding, ExtraDeny: nonEmpty(o.ExtraDeny)}
	}
	if err := c.Validate(); err != nil {
		return nil, errBad(strings.TrimPrefix(err.Error(), "config: "))
	}
	if _, err := cfscope.NewCatalogue(c); err != nil {
		return nil, errBad(strings.TrimPrefix(err.Error(), "config: "))
	}
	return c, nil
}

// ---- talking to Cloudflare (check, discovery, look up) ----

func (s *Server) cfHTTP() *http.Client {
	if c := s.cf.opts.HTTPClient; c != nil {
		return c
	}
	return &http.Client{Timeout: cfUpstreamTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type cfEnvelope struct {
	Success    bool            `json:"success"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
		TotalCount int `json:"total_count"`
	} `json:"result_info"`
}

// cfGet is one GET with the token. status 0: no answer. The token never appears in an error.
func (s *Server) cfGet(ctx context.Context, base, tok, path string) (int, *cfEnvelope) {
	ctx, cancel := context.WithTimeout(ctx, cfUpstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aqmasd")
	resp, err := s.cfHTTP().Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	var env cfEnvelope
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env) != nil {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, &env
}

// cfList pages through a list (at most 20 pages) and returns the items.
func (s *Server) cfList(ctx context.Context, base, tok, path string, perPage int) (int, []map[string]any) {
	var out []map[string]any
	for page := 1; page <= 20; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		st, env := s.cfGet(ctx, base, tok, fmt.Sprintf("%s%spage=%d&per_page=%d", path, sep, page, perPage))
		if st != http.StatusOK || env == nil || !env.Success {
			return st, nil
		}
		var items []map[string]any
		if json.Unmarshal(env.Result, &items) != nil {
			return st, nil
		}
		out = append(out, items...)
		if env.ResultInfo.TotalPages <= page || len(items) < perPage {
			break
		}
	}
	return http.StatusOK, out
}

func cfStr(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// cfCleanName keeps a display name the page may show: printable, at most 253 characters.
func cfCleanName(n string) (string, bool) {
	if n == "" || len(n) > 253 {
		return "", false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return n, true
}

// cfVerify asks Cloudflare about a token: a user token through /user/tokens/verify, an
// account-owned one through /accounts/{id}/tokens/verify for the accounts it lists.
func (s *Server) cfVerify(ctx context.Context, base, tok string) (api.CFTokenFacts, []api.CFNamed, error) {
	var f api.CFTokenFacts
	f.Digest = ghDigest(tok)
	accounts := func() []api.CFNamed {
		out := []api.CFNamed{}
		st, items := s.cfList(ctx, base, tok, "/accounts", 50)
		if st != http.StatusOK {
			return out
		}
		for _, a := range items {
			id, name := cfStr(a, "id"), cfStr(a, "name")
			if n, ok := cfCleanName(name); ok && cfHex32RE.MatchString(id) {
				out = append(out, api.CFNamed{Name: n, ID: id})
			}
		}
		slices.SortFunc(out, func(a, b api.CFNamed) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
		return out
	}
	read := func(env *cfEnvelope) bool {
		var r struct {
			ID        string `json:"id"`
			Status    string `json:"status"`
			NotBefore string `json:"not_before"`
			ExpiresOn string `json:"expires_on"`
		}
		if env == nil || !env.Success || json.Unmarshal(env.Result, &r) != nil {
			return false
		}
		f.TokenID, f.Status, f.NotBefore, f.ExpiresOn = cleanLine(r.ID, 64), cleanLine(r.Status, 32), cleanLine(r.NotBefore, 40), cleanLine(r.ExpiresOn, 40)
		return true
	}
	st, env := s.cfGet(ctx, base, tok, "/user/tokens/verify")
	var accts []api.CFNamed
	switch {
	case st == http.StatusOK && read(env):
		f.Kind = "user"
		accts = accounts()
	case st == 0:
		return f, nil, errUpstream("Cloudflare did not answer; try again")
	default:
		for _, a := range accounts() {
			if st, env := s.cfGet(ctx, base, tok, "/accounts/"+a.ID+"/tokens/verify"); st == http.StatusOK && read(env) {
				f.Kind = "account"
				accts = []api.CFNamed{a}
				break
			}
		}
		if f.Kind == "" {
			return f, nil, errBad("Cloudflare does not accept this token (it is not a valid user or account API token)")
		}
	}
	now := s.now()
	switch {
	case f.Status != "active":
		return f, accts, errBad("Cloudflare says the token is " + strconv.Quote(f.Status) + ", not active")
	case f.ExpiresOn != "" && cfTimeBefore(f.ExpiresOn, now):
		return f, accts, errBad("the token expired on " + f.ExpiresOn)
	case f.NotBefore != "" && !cfTimeBefore(f.NotBefore, now.Add(time.Minute)):
		return f, accts, errBad("the token is not valid before " + f.NotBefore)
	}
	return f, accts, nil
}

func cfTimeBefore(ts string, t time.Time) bool {
	at, err := time.Parse(time.RFC3339, ts)
	return err == nil && at.Before(t)
}

func errUpstream(msg string) *apiErr { return &apiErr{http.StatusBadGateway, api.CFErrUpstream, msg} }

// cfDangerousFor probes what the token should not reach.
func (s *Server) cfDangerousFor(ctx context.Context, base, tok string) []string {
	out := []string{}
	if st, _ := s.cfGet(ctx, base, tok, "/user/tokens?per_page=5"); st == http.StatusOK {
		out = append(out, "api-tokens")
	}
	if st, _ := s.cfGet(ctx, base, tok, "/memberships?per_page=5"); st == http.StatusOK {
		out = append(out, "memberships")
	}
	return out
}

// cfDiscover lists what the token sees in one account, names and IDs only, and probes the
// reads the scopes need.
func (s *Server) cfDiscover(ctx context.Context, base, tok, acct string) *api.CFDiscovery {
	d := &api.CFDiscovery{AccountID: acct, Zones: []api.CFNamed{}, Tunnels: []api.CFNamed{}, D1Databases: []api.CFNamed{}, Scripts: []string{}, PagesProjects: []string{}, R2Buckets: []string{}, KVNamespaces: []api.CFNamed{}, Probes: []api.CFProbe{}, Notes: []string{},
		New: cfNoObjects(), Gone: cfNoObjects(), Partial: []string{}}
	dropped := 0
	named := func(items []map[string]any, idKey, nameKey string, idRE *regexp.Regexp) []api.CFNamed {
		out := []api.CFNamed{}
		for _, it := range items {
			id, name := cfStr(it, idKey), cfStr(it, nameKey)
			n, ok := cfCleanName(name)
			if !ok || idRE != nil && !idRE.MatchString(id) || idRE == nil && (id == "" || len(id) > 64) {
				dropped++
				continue
			}
			out = append(out, api.CFNamed{Name: n, ID: id})
		}
		slices.SortFunc(out, func(a, b api.CFNamed) int { return strings.Compare(a.Name, b.Name) })
		return out
	}
	names := func(items []map[string]any, key string) []string {
		out := []string{}
		for _, it := range items {
			if n, ok := cfCleanName(cfStr(it, key)); ok {
				out = append(out, n)
			} else {
				dropped++
			}
		}
		slices.Sort(out)
		return out
	}
	probe := func(key, title string, st int, scopes ...string) {
		d.Probes = append(d.Probes, api.CFProbe{Key: key, Title: title, OK: st == http.StatusOK, Status: st, Scopes: scopes})
	}
	// The lists a configuration names objects from: every page, at most what an item may
	// name; one Cloudflare did not answer in full is Partial (nothing in it counts as gone).
	listed := func(key, path, idKey string, idRE *regexp.Regexp) (int, []api.CFNamed) {
		st, items, full := s.cfListFull(ctx, base, tok, path, 50, cfMaxObjects)
		before := dropped
		out := named(items, idKey, "name", idRE)
		if st != http.StatusOK || !full || dropped != before || len(out) > cfMaxObjects {
			d.Partial = append(d.Partial, key)
		}
		what := strings.ReplaceAll(key, "_", " ")
		switch {
		case len(items) > cfMaxObjects:
			d.Notes = append(d.Notes, fmt.Sprintf("Cloudflare lists more %s than an item may name (%d): only %d are offered", what, cfMaxObjects, min(len(out), cfMaxObjects)))
		case st == http.StatusOK && !full:
			d.Notes = append(d.Notes, fmt.Sprintf("Cloudflare's answer did not show whether its list of %s was complete: %d are offered", what, len(out)))
		}
		if len(out) > cfMaxObjects {
			out = out[:cfMaxObjects]
		}
		return st, out
	}
	a := "/accounts/" + acct
	st, zones := listed("zones", "/zones?account.id="+acct, "id", cfHex32RE)
	probe("zones", "Zone: Zone Read", st, "cf.read", "cf.dns.edit", "cf.rulesets", "cf.zone-settings", "cf.cache.purge", "cf.email")
	d.Zones = zones
	if len(d.Zones) > 0 {
		z := "/zones/" + d.Zones[0].ID
		st, _ := s.cfGet(ctx, base, tok, z+"/dns_records?per_page=1")
		probe("dns", "Zone: DNS", st, "cf.dns.edit")
		st, _ = s.cfGet(ctx, base, tok, z+"/settings")
		probe("zone-settings", "Zone: Zone Settings", st, "cf.zone-settings")
		st, _ = s.cfGet(ctx, base, tok, z+"/rulesets")
		probe("rulesets", "Zone: WAF, Transform and Cache rules", st, "cf.rulesets")
		st, _ = s.cfGet(ctx, base, tok, z+"/email/routing")
		probe("email", "Zone: Email Routing Rules", st, "cf.email")
	} else {
		for _, p := range [][2]string{{"dns", "Zone: DNS"}, {"zone-settings", "Zone: Zone Settings"}, {"rulesets", "Zone: WAF, Transform and Cache rules"}, {"email", "Zone: Email Routing Rules"}} {
			probe(p[0], p[1], 0)
		}
		d.Notes = append(d.Notes, "no zone to try the zone permissions with")
	}
	st, d.Tunnels = listed("tunnels", a+"/cfd_tunnel?is_deleted=false", "id", cfUUIDRE)
	probe("tunnels", "Account: Cloudflare Tunnel", st, "cf.tunnel.config")
	st, _ = s.cfGet(ctx, base, tok, a+"/access/apps")
	probe("access", "Account: Access: Apps and Policies", st, "cf.access.apps", "cf.access.policies")
	st, items := s.cfList(ctx, base, tok, a+"/workers/scripts", 100)
	probe("workers", "Account: Workers Scripts", st, "cf.workers.deploy")
	d.Scripts = names(items, "id")
	st, items = s.cfList(ctx, base, tok, a+"/pages/projects", 10)
	probe("pages", "Account: Cloudflare Pages", st, "cf.pages")
	d.PagesProjects = names(items, "name")
	st, d.D1Databases = listed("d1_databases", a+"/d1/database", "uuid", cfUUIDRE)
	probe("d1", "Account: D1", st, "cf.d1")
	if st, env := s.cfGet(ctx, base, tok, a+"/r2/buckets"); st == http.StatusOK && env != nil {
		var r struct {
			Buckets []map[string]any `json:"buckets"`
		}
		_ = json.Unmarshal(env.Result, &r)
		d.R2Buckets = names(r.Buckets, "name")
		probe("r2", "Account: Workers R2 Storage", st, "cf.r2.admin", "cf.r2.objects")
	} else {
		probe("r2", "Account: Workers R2 Storage", st, "cf.r2.admin", "cf.r2.objects")
	}
	st, items = s.cfList(ctx, base, tok, a+"/storage/kv/namespaces", 100)
	probe("kv", "Account: Workers KV Storage (optional: only lists namespaces for the binding picker)", st)
	d.KVNamespaces = named(items, "id", "title", nil)
	// The account reads cf.read and cf.read.private cover besides the above (Forgejo #27). Each
	// is only part of its scope, so none names a scope that "will fail".
	st, _ = s.cfGet(ctx, base, tok, a+"/rulesets")
	probe("account-rulesets", "Account: Account Rulesets Read (optional: only cf.read's account rulesets)", st)
	st, _ = s.cfGet(ctx, base, tok, a+"/rules/lists")
	probe("lists", "Account: Account Filter Lists Read (optional: only cf.read's lists and their items)", st)
	st, _ = s.cfGet(ctx, base, tok, a+"/members?per_page=1")
	probe("members", "Account: Account Settings Read, members (optional: only cf.read.private's account members)", st)
	st, _ = s.cfGet(ctx, base, tok, a+"/alerting/v3/policies")
	probe("notifications", "Account: Notifications Read (optional: only cf.read.private's notification policies and webhooks)", st)
	if dropped > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("%d entries with names or IDs aqmas cannot use were left out", dropped))
	}
	return d
}

// ---- routes ----

func (s *Server) cloudflareWebRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/cloudflare", s.requireSession(func(w http.ResponseWriter, r *http.Request, sess string) {
		out, err := s.cfView(r.Context(), sess)
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, out)
	}))
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/token/check", s.cfTokenCheck)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/discover", s.cfDiscoverPasted)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/preview", s.cfPreview)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/challenge", s.cfChallenge)
	s.sealedEndpoint(m, "POST /api/ui/cloudflare/finish", s.cfFinish)
}

// cfDenyLists is what the page shows beside a configuration's deny-list settings.
func (s *Server) cfDenyLists() *api.CFDenyLists {
	out := &api.CFDenyLists{LegacyPreset: s.cfLegacyPreset(), Preset: []api.CFListEntry{}, ExactCallOnly: []api.CFListEntry{}}
	for _, e := range cfscope.Preset() {
		out.Preset = append(out.Preset, api.CFListEntry{Entry: e.Entry, Reason: e.Reason})
	}
	for _, e := range cfscope.BuiltinExactOnly() {
		out.ExactCallOnly = append(out.ExactCallOnly, api.CFListEntry{Entry: e.Entry, Reason: e.What, Kind: e.Kind})
	}
	for _, g := range cfscope.Guards {
		out.Guards = append(out.Guards, api.CFListEntry{Entry: g.Name, Reason: g.Protects})
	}
	return out
}

// cfView is GET /api/ui/cloudflare (the owner's session).
func (s *Server) cfView(ctx context.Context, sess string) (*api.CFWebView, error) {
	rt := s.cfr()
	v := &api.CFWebView{Mode: s.cfMode(), Organisation: "personal", Path: cfProxyPath, Warnings: []string{}, Scopes: []api.CFScopeInfo{}}
	q := s.store.Q()
	if !q.Scoped() || s.seal == nil || !s.sealServing() {
		v.Reason = "Cloudflare from the web needs a sealed broker (its token is kept in a sealed bucket); this broker reads [cloudflare] from its configuration file (docs/CLOUDFLARE.md §8)"
		if q.Scoped() {
			if err := s.configOwner(ctx, sess); err != nil {
				return nil, err
			}
		}
		return v, nil
	}
	if _, err := s.vaultOwner(ctx, q, sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	v.Available = true
	v.SetID = s.cfSetID()
	if t, err := q.VaultSet(ctx, v.SetID); err == nil {
		v.Path = t.Path()
		v.Organisation = t.OrgSlug
	}
	v.PinnedSHA = s.configPin()
	rv, _ := s.currentReview()
	s.pin.mu.RLock()
	v.ReviewWaiting, v.RestartRequired = rv != nil, s.pin.restartCF || s.pin.restartTTL
	s.pin.mu.RUnlock()
	if c := rt.conf; c.Enabled {
		v.Config = cfWebFrom(c)
		v.Warnings = append(v.Warnings, c.Warnings()...)
	}
	if rb := s.cfRollback(); rb != nil {
		// While held, the page shows what a confirmation would serve: the pin's own section.
		p, err := organisations.LoadPinned(ctx, s.store.DB(), s.verifyRepin)
		if err != nil {
			return nil, err
		}
		v.Rollback = &api.CFRollback{AnchorRepins: rb.AnchorSeq, AnchorSHA: rb.AnchorSHA, Repins: p.Repins, PinnedSHA: p.SHA, Reason: rb.Reason}
		v.Config = nil
		if c, err := pinnedCloudflare(p); err == nil && c != nil {
			v.Config = cfWebFrom(c)
		}
	}
	if cat, err := cfscope.NewCatalogue(&config.Cloudflare{}); err == nil {
		v.Scopes = cat.API().Scopes
		if c := cat.API().Call; c != nil {
			v.Scopes = append(v.Scopes, *c) // cf.call's limits are edited beside the scopes'
		}
	}
	v.Lists = s.cfDenyLists()
	tokRow, tokOK, err := q.CFTokenRow(ctx)
	if err != nil {
		return nil, err
	}
	v.TokenRevision = tokRow.Revision
	row, stored := s.cfStoredRow(ctx, q)
	if stored {
		v.BucketOpen = s.seal.pool.isOpen(bucketSealID(row))
		v.Token = &api.CFStoredToken{}
		if t, ok := tokRow, tokOK; ok && t.TokenID != "" {
			v.Token = &api.CFStoredToken{CFTokenFacts: api.CFTokenFacts{Kind: t.Kind, TokenID: t.TokenID, Digest: t.Digest, Status: t.Status, NotBefore: t.NotBefore, ExpiresOn: t.ExpiresOn},
				Revision: t.Revision, AccountID: t.AccountID, CheckedAt: t.CheckedAt.UnixMilli(), Known: t.TokenID != ""}
		}
	}
	return v, nil
}

// cfPacket opens the pasted token sealed to a vault attempt (purpose cf-proxy).
func (s *Server) cfPacket(p *vaultPending, attempt string) (string, error) {
	aad, err := s.vaultUploadAAD(attempt, s.cfSetID())
	if err != nil {
		return "", err
	}
	b, err := p.recipient.Open(s.vaultInfo("cf-proxy"), aad, p.enc, p.ct)
	if err != nil {
		return "", errBad("the sealed token could not be opened; start again")
	}
	defer clear(b)
	var in struct {
		Token *string `json:"token"`
	}
	if json.Unmarshal(b, &in) != nil || in.Token == nil {
		return "", errBad("invalid token packet")
	}
	tok := strings.TrimSpace(*in.Token)
	if tok == "" || len(tok) > 512 || strings.ContainsFunc(tok, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errBad("the token is one line of printable ASCII")
	}
	return tok, nil
}

// cfTokenCheck is POST /api/ui/cloudflare/token/check {attempt_id, enc, ciphertext}.
func (s *Server) cfTokenCheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Attempt    string `json:"attempt_id"`
		Enc        string `json:"enc"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := s.vaultOwner(ctx, s.store.Q(), sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	p, err := s.submit(sess, vaultChoice{Attempt: in.Attempt, Enc: in.Enc, Ciphertext: in.Ciphertext}, "cf-proxy", s.cfSetID())
	if err != nil {
		return nil, err
	}
	tok, err := s.cfPacket(p, in.Attempt)
	if err != nil {
		return nil, err
	}
	base := s.cfCheckBase()
	ctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
	defer cancel()
	facts, accts, err := s.cfVerify(ctx, base, tok)
	if err != nil {
		return nil, err
	}
	out := &api.CFTokenCheck{CFTokenFacts: facts, Accounts: accts, Dangerous: s.cfDangerousFor(ctx, base, tok), Warnings: []string{}}
	if len(accts) == 0 {
		return nil, errBad("the token reaches no account (it needs Account: Account Settings Read)")
	}
	for _, k := range out.Dangerous {
		out.Warnings = append(out.Warnings, cfDangerous[k])
	}
	if out.ExpiresOn != "" && cfTimeBefore(out.ExpiresOn, s.now().Add(10*24*time.Hour)) {
		out.Warnings = append(out.Warnings, "the token expires on "+out.ExpiresOn)
	}
	if !s.seal.vault.setCF(s.now(), sess, in.Attempt, out) {
		return nil, errConflict("upload attempt expired; start again")
	}
	return out, nil
}

// cfCheckBase is the API a pasted token is checked against: the file's on a
// file-configured broker, else the web one.
func (s *Server) cfCheckBase() string {
	rt := s.cfr()
	if c := rt.conf; c.Enabled && c.Source == "" {
		return c.APIBase
	}
	return s.cfWebBase()
}

// cfPending is a checked attempt (the token stays sealed in it).
func (s *Server) cfPending(sess, attempt string) (*vaultPending, error) {
	p := s.seal.vault.get(s.now(), sess, attempt, false)
	if p == nil || p.purpose != "cf-proxy" || p.target != s.cfSetID() || p.cf == nil {
		return nil, errConflict("the token check expired; paste the token again")
	}
	return p, nil
}

// cfPasted is the checked token of an attempt (with its check).
func (s *Server) cfPasted(sess, attempt string) (string, *vaultPending, error) {
	p, err := s.cfPending(sess, attempt)
	if err != nil {
		return "", nil, err
	}
	tok, err := s.cfPacket(p, attempt)
	return tok, p, err
}

// cfDiscoverPasted is POST /api/ui/cloudflare/discover {attempt_id, account_id}: discovery
// with the pasted token (no tap: the session learns about the account of a token it pasted).
func (s *Server) cfDiscoverPasted(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Attempt string `json:"attempt_id"`
		Account string `json:"account_id"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if _, err := s.vaultOwner(ctx, s.store.Q(), sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	tok, p, err := s.cfPasted(sess, in.Attempt)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
	defer cancel()
	if !slices.ContainsFunc(p.cf.Accounts, func(a api.CFNamed) bool { return a.ID == in.Account }) {
		return nil, errBad("the token does not reach that account")
	}
	d := s.cfDiscover(ctx, s.cfCheckBase(), tok, in.Account)
	cfCompare(d, s.cfPersonalWeb())
	return d, nil
}

// ---- changes ----

// cfPlan is one change derived from current state (at preview, challenge and finish).
type cfPlan struct {
	in        api.CFChange
	mode      string
	setID     string
	repin     bool
	old, new  *api.CFWebConfig
	newConf   *config.Cloudflare // the configuration after the change (nil: Cloudflare off)
	pinned    *organisations.Pinned
	cand      *organisations.Plan
	review    *organisations.ConfigReview
	reviewTxt string
	token     *api.CFTokenFacts // setup, token-replace: the pasted token
	account   api.CFNamed
	oldToken  store.CFToken
	recipient string
	ends      string
	row       store.BucketRow // the cf-proxy bucket (token-replace, remove, lookup)
	rollback  *pinRollback    // confirm: what it confirms
}

// cfDerive checks a change against the current state and works out what it does. finish:
// the inputs come from a signed text.
func (s *Server) cfDerive(ctx context.Context, sess string, in api.CFChange) (*cfPlan, error) {
	rt := s.cfr()
	q := s.store.Q()
	if _, err := s.vaultOwner(ctx, q, sess); err != nil {
		return nil, errForbidden("owner session required")
	}
	if !q.Scoped() {
		return nil, errNotFound()
	}
	pl := &cfPlan{in: in, mode: s.cfMode(), setID: s.cfSetID()}
	if s.cfRollback() != nil && in.Action != "confirm" && in.Action != "lookup" {
		return nil, errConflict("Cloudflare is held: its configuration in the database is older than the one the broker applied last. Confirm it first (Vault → Cloudflare), then change it")
	}
	// A confirmation is the way out of a rollback hold, also while Settings → Configuration
	// has a change waiting or a restart is due: it never waits for them.
	if in.Action != "lookup" && in.Action != "confirm" {
		if rv, _ := s.currentReview(); rv != nil {
			return nil, errConflict("a configuration change is waiting in Settings → Configuration: review it first")
		}
		s.pin.mu.RLock()
		restart := s.pin.restartCF || s.pin.restartTTL
		s.pin.mu.RUnlock()
		if restart {
			return nil, errConflict("an approved configuration change takes effect when aqmasd restarts: restart it first (Settings → Setup)")
		}
	}
	if in.Action != "lookup" && in.PinnedSHA != "" && in.PinnedSHA != s.configPin() {
		return nil, errConflict("the configuration pin moved since this page loaded it: reload and try again")
	}
	tokRow, _, err := q.CFTokenRow(ctx)
	if err != nil {
		return nil, err
	}
	pl.oldToken = tokRow
	if in.TokenRevision != tokRow.Revision {
		return nil, errConflict("the Cloudflare token changed since this page loaded it: reload and try again")
	}
	cur := rt.conf
	if cur.Enabled {
		pl.old = cfWebFrom(cur)
	}
	stored := func() error {
		row, ok := s.cfStoredRow(ctx, q)
		if !ok {
			return errConflict("no Cloudflare token is stored on this broker")
		}
		pl.row = row
		return nil
	}
	pasted := func() error {
		p, err := s.cfPending(sess, in.AttemptID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(p.cf.Accounts, func(a api.CFNamed) bool { return a.ID == in.AccountID })
		if i < 0 {
			return errBad("the token does not reach that account")
		}
		ack := slices.Clone(in.Acknowledged)
		slices.Sort(ack)
		want := slices.Clone(p.cf.Dangerous)
		slices.Sort(want)
		if ack == nil {
			ack = []string{}
		}
		if !slices.Equal(ack, want) {
			return errBad("acknowledge exactly what the check found the token can do and should not")
		}
		if want == nil {
			want = []string{}
		}
		pl.in.Acknowledged = want
		facts := p.cf.CFTokenFacts
		pl.token, pl.account, pl.recipient = &facts, p.cf.Accounts[i], encodeID(p.recipient.Public())
		if tokRow.Digest != "" && tokRow.Digest == facts.Digest {
			return errBad("that is the token the broker already holds: make a new one")
		}
		return nil
	}
	webConf := func() error {
		if in.Config == nil {
			return errBad("the configuration is missing")
		}
		n := normalCFWeb(*in.Config)
		if !cfWebEqual(n, *in.Config) {
			return errBad("send the configuration in the form the preview returned")
		}
		c, err := s.cfConfFromWeb(n)
		if err != nil {
			return err
		}
		pl.new, pl.newConf = &n, c
		return nil
	}
	switch in.Action {
	case "setup":
		if pl.mode != "off" {
			return nil, errConflict("Cloudflare is already set up on this broker")
		}
		if err := pasted(); err != nil {
			return nil, err
		}
		if err := webConf(); err != nil {
			return nil, err
		}
		if pl.new.AccountID != in.AccountID {
			return nil, errBad("the configuration's account is not the one chosen for the token")
		}
		pl.repin, pl.ends = true, cfEndsNothing
	case "configure":
		if pl.mode != "web" {
			return nil, errConflict(cfNotWeb(pl.mode))
		}
		if err := webConf(); err != nil {
			return nil, err
		}
		if pl.new.AccountID != cur.AccountID {
			return nil, errBad("the account changes only with a new token (Replace the token)")
		}
		if cfWebEqual(*pl.new, *pl.old) {
			return nil, errBad("nothing changes")
		}
		pl.repin, pl.ends = true, cfEndsAll
	case "token-replace":
		if pl.mode == "off" {
			return nil, errConflict("Cloudflare is not set up: set it up instead")
		}
		if err := stored(); err != nil {
			return nil, err
		}
		if err := pasted(); err != nil {
			return nil, err
		}
		pl.ends = cfEndsNoChange
		switch {
		case in.AccountID == cur.AccountID:
			if in.Config != nil {
				return nil, errBad("a Replace for the same account changes no configuration")
			}
			pl.newConf = cur
		case pl.mode == "file":
			return nil, errBad("this broker's account is set in its configuration file: the new token must reach " + cur.AccountID)
		default:
			if err := webConf(); err != nil {
				return nil, err
			}
			if pl.new.AccountID != in.AccountID {
				return nil, errBad("the configuration's account is not the one chosen for the token")
			}
			pl.repin, pl.ends = true, cfEndsAll
		}
	case "remove":
		if pl.mode != "web" {
			return nil, errConflict(cfNotWeb(pl.mode))
		}
		if in.Config != nil || in.AttemptID != "" {
			return nil, errBad("a removal carries no configuration and no token")
		}
		if err := stored(); err != nil {
			return nil, err
		}
		pl.repin, pl.ends = true, cfEndsAll
	case "confirm":
		rb := s.cfRollback()
		if rb == nil {
			return nil, errConflict("nothing to confirm: the configuration is the one the broker applied last")
		}
		if in.Config != nil || in.AttemptID != "" || in.PinnedSHA == "" {
			return nil, errBad("a confirmation names the pin and nothing else")
		}
		// What is confirmed is the pin now, read from the store (a Settings re-pin may have
		// moved it since start): the signed configuration is the pinned one, what will be
		// served, not the one this process loaded. The anchor is the evidence of what was
		// applied before.
		p, err := organisations.LoadPinned(ctx, s.store.DB(), s.verifyRepin)
		if err != nil {
			return nil, err
		}
		at := *rb
		at.Seq, at.SHA = p.Repins, p.SHA
		pl.rollback, pl.ends, pl.old = &at, cfEndsAll, nil
		if c, err := pinnedCloudflare(p); err != nil {
			return nil, err
		} else if c != nil {
			pl.newConf, pl.old = c, cfWebFrom(c)
		}
		return pl, nil
	case "lookup":
		if pl.mode == "off" {
			return nil, errConflict("Cloudflare is not set up")
		}
		if err := stored(); err != nil {
			return nil, err
		}
		if in.Config != nil || in.AttemptID != "" || in.AccountID != cur.AccountID {
			return nil, errBad("a Look up names the configured account only")
		}
		return pl, nil
	default:
		return nil, errBad("unknown Cloudflare action")
	}
	if !pl.repin {
		return pl, nil
	}
	p, err := organisations.LoadPinned(ctx, s.store.DB(), s.verifyRepin)
	if err != nil {
		return nil, err
	}
	if !p.Verified {
		return nil, errConflict("the pinned configuration cannot be read back: review it in Settings → Configuration first")
	}
	if p.SHA != in.PinnedSHA {
		return nil, errConflict("the configuration pin moved since this page loaded it: reload and try again")
	}
	if err := s.configOnDisk(p.SHA); err != nil {
		return nil, err
	}
	cfg := *s.cfg
	cfg.Targets = s.cfg.TargetList() // with the targets approved on the page since the start
	cfg.Cloudflare = config.Cloudflare{}
	if pl.newConf != nil {
		cfg.Cloudflare = *pl.newConf
	}
	cand, err := organisations.CurrentConfig(&cfg, s.ownerID, s.sshPin(), s.pki.CAPin())
	if err != nil {
		return nil, errBad(err.Error())
	}
	rv, err := organisations.Diff(s.ownerID, p.SHA, p.Config, p.Verified, cand.Public())
	if err != nil {
		return nil, errConflict(err.Error())
	}
	if !rv.Complete || len(rv.Targets) > 0 || rv.Held.TTL || rv.Held.AllTargets || slices.ContainsFunc(rv.Sections, func(c organisations.SectionChange) bool { return !strings.HasPrefix(c.Section, "cloudflare") }) {
		return nil, errConflict("this change would also change something other than Cloudflare: review the configuration in Settings first")
	}
	if cand.ConfigHash == p.SHA {
		return nil, errBad("nothing changes")
	}
	text, err := reviewJSON(rv)
	if err != nil {
		return nil, err
	}
	pl.pinned, pl.cand, pl.review, pl.reviewTxt = p, cand, rv, text
	return pl, nil
}

func cfNotWeb(mode string) string {
	if mode == "file" {
		return "this broker's Cloudflare configuration is set in its configuration file: edit the file and review the change in Settings → Configuration"
	}
	return "Cloudflare is not set up"
}

// cfJSON is a nested value of a signed text, as one string (sorted keys; the page's
// canonicalJSON gives the same bytes), so that the text stays one flat object.
func cfJSON(v any) string {
	s, _ := reviewJSON(asSorted(v))
	return s
}

// textFields are the signed fields of a change besides the v3 ones. Nested values are
// strings of canonical JSON: "" where there is none (old before a setup, new after a
// removal).
func (pl *cfPlan) textFields() (id string, m map[string]any) {
	m = map[string]any{}
	if rb := pl.rollback; rb != nil {
		m["pinned_sha256"], m["repins"], m["anchor_repins"], m["anchor_sha256"], m["reason"], m["ends"] = rb.SHA, rb.Seq, rb.AnchorSeq, rb.AnchorSHA, rb.Reason, pl.ends
		m["config"] = ""
		if pl.old != nil {
			m["config"] = cfJSON(*pl.old)
		}
		return rb.SHA, m
	}
	tokenRev := pl.in.TokenRevision
	if pl.token != nil {
		m["attempt_id"], m["recipient"], m["token"] = pl.in.AttemptID, pl.recipient, cfJSON(*pl.token)
		m["account"], m["acknowledged"] = cfJSON(pl.account), pl.in.Acknowledged
		tokenRev++
	}
	switch pl.in.Action {
	case "token-replace", "remove":
		m["old_token"] = cfJSON(map[string]string{"token_id": pl.oldToken.TokenID, "digest": pl.oldToken.Digest})
	}
	if pl.in.Action == "lookup" {
		m["account_id"] = pl.in.AccountID
	}
	if pl.in.Action != "configure" && pl.in.Action != "remove" {
		m["token_revision"] = tokenRev
	}
	if pl.in.Action != "lookup" {
		m["ends"] = pl.ends
	}
	if !pl.repin {
		return pl.setID, m
	}
	m["pinned_sha256"], m["config_sha256"], m["review"] = pl.pinned.SHA, pl.cand.ConfigHash, pl.reviewTxt
	m["old"], m["new"] = "", ""
	if pl.old != nil {
		m["old"] = cfJSON(*pl.old)
	}
	if pl.new != nil {
		m["new"] = cfJSON(*pl.new)
	}
	return pl.cand.ConfigHash, m
}

// cfText is the canonical of a plan with the given v3 fields.
func (s *Server) cfText(pl *cfPlan, issued, nonce string) (string, error) {
	id, fields := pl.textFields()
	m := s.reviewFields("cloudflare", pl.in.Action, id)
	if issued != "" {
		m["issued_at"], m["nonce"] = issued, nonce
	}
	for k, v := range fields {
		m[k] = v
	}
	return reviewJSON(m)
}

func (s *Server) cfCounts(ctx context.Context) api.CFEndCounts {
	var c api.CFEndCounts
	db, now := s.store.DB(), s.now().UnixMilli()
	// The personal item's: never the other Cloudflare items' (decision 261205-093808-01).
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM grants WHERE kind='cloudflare' AND revoked_at IS NULL AND not_after>? AND request_id NOT IN (`+cfItemRequests+`)`, now).Scan(&c.Grants)
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM standing WHERE kind='cloudflare' AND revoked_at IS NULL AND expires_at>? AND source_request_id NOT IN (`+cfItemRequests+`)`, now).Scan(&c.Standing)
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE kind='cloudflare' AND status='pending' AND id NOT IN (`+cfItemRequests+`)`).Scan(&c.Requests)
	c.Windows = len(s.cfWindows(s.cfSetID()))
	return c
}

// cfWindows lists the open approval windows that include the set.
func (s *Server) cfWindows(set string) []string {
	if s.seal == nil {
		return nil
	}
	p := &s.seal.windows
	p.Lock()
	defer p.Unlock()
	var out []string
	for id, w := range p.active {
		if slices.ContainsFunc(w.terms.Rules, func(r windowRule) bool { return r.Set == set }) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (s *Server) cfPreview(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.CFChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if in.Config != nil {
		n := normalCFWeb(*in.Config)
		in.Config = &n
	}
	pl, err := s.cfDerive(ctx, sess, in)
	if err != nil {
		return nil, err
	}
	out := api.CFPreview{Action: in.Action, Repin: pl.repin, PinnedSHA: s.configPin(), Old: pl.old, New: pl.new, Ends: pl.ends, Warnings: []string{}}
	if pl.repin {
		out.PinnedSHA, out.ConfigSHA, out.Review = pl.pinned.SHA, pl.cand.ConfigHash, pl.reviewTxt
		if in.Action != "setup" {
			out.Counts = s.cfCounts(ctx)
		}
		if pl.newConf != nil {
			out.Warnings = append(out.Warnings, pl.newConf.Warnings()...)
		}
	}
	return out, nil
}

func (s *Server) cfChallenge(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.CFChange
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	pl, err := s.cfDerive(ctx, sess, in)
	if err != nil {
		return nil, err
	}
	text, err := s.cfText(pl, "", "")
	if err != nil {
		return nil, err
	}
	var needs []bucketNeed
	switch {
	case pl.repin:
		if needs, err = s.configNeeds(ctx); err != nil {
			return nil, err
		}
	case in.Action == "lookup":
		if err := s.bucketsReady(); err != nil {
			return nil, err
		}
		needs = []bucketNeed{s.need(pl.row)}
	}
	return s.beginTap(ctx, sess, "cloudflare", in.Action, text, needs, nil)
}

// cfSigned is the part of a signed text a finish rebuilds the change from.
type cfSigned struct {
	Object, Action, ID, Nonce string
	IssuedAt                  string   `json:"issued_at"`
	PinnedSHA                 string   `json:"pinned_sha256"`
	TokenRevision             int      `json:"token_revision"`
	AttemptID                 string   `json:"attempt_id"`
	AccountID                 string   `json:"account_id"`
	Account                   string   `json:"account"`
	New                       string   `json:"new"`
	Acknowledged              []string `json:"acknowledged"`
}

func (s *Server) cfFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "cloudflare", in)
	if err != nil {
		return nil, err
	}
	done := false
	defer func() { settle(done) }()
	var m cfSigned
	if json.Unmarshal([]byte(c.Canonical), &m) != nil || m.Object != "cloudflare" || c.ObjectID != m.Action {
		return nil, errBad("invalid Cloudflare change")
	}
	// Rebuild the inputs from the signed text; cfDerive checks them against the state now
	// and the text is rebuilt and compared byte for byte below.
	ch := api.CFChange{Action: m.Action, PinnedSHA: m.PinnedSHA, AttemptID: m.AttemptID, AccountID: m.AccountID, Acknowledged: m.Acknowledged, TokenRevision: m.TokenRevision}
	if m.New != "" {
		var w api.CFWebConfig
		if json.Unmarshal([]byte(m.New), &w) != nil {
			return nil, errBad("invalid Cloudflare change")
		}
		ch.Config = &w
	}
	if m.Account != "" {
		var a api.CFNamed
		if json.Unmarshal([]byte(m.Account), &a) != nil {
			return nil, errBad("invalid Cloudflare change")
		}
		ch.AccountID = a.ID
		ch.TokenRevision = m.TokenRevision - 1 // the text names the revision the change makes
	}
	if m.Action == "configure" || m.Action == "remove" || m.Action == "confirm" {
		// These name no token revision: they do not depend on it.
		if t, ok, err := s.store.Q().CFTokenRow(ctx); err == nil && ok {
			ch.TokenRevision = t.Revision
		}
	}
	if m.Action != "lookup" {
		// One configuration change at a time. A Look up changes no configuration (its
		// token-revision check is its compare-and-swap) and makes many upstream calls: it
		// never holds the re-pin lock.
		s.pin.repin.Lock()
		defer s.pin.repin.Unlock()
	}
	pl, err := s.cfDerive(ctx, sess, ch)
	if err != nil {
		return nil, err
	}
	again, err := s.cfText(pl, m.IssuedAt, m.Nonce)
	if err != nil || again != c.Canonical {
		return nil, errConflict("the Cloudflare configuration or token changed since the review: reload and try again")
	}
	out, err := s.cfApply(ctx, r, sess, pl, c.Canonical, string(in.Assertion), pk, m.Nonce)
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) || isLocked(err) {
			return nil, err
		}
		s.log.Error("cloudflare change failed", "action", pl.in.Action, "error", err)
		return nil, errInternal()
	}
	done = true
	return out, nil
}

// cfApply applies a checked change.
func (s *Server) cfApply(ctx context.Context, r *http.Request, sess string, pl *cfPlan, canonical, assertion string, pk int64, nonce string) (*api.CFApplied, error) {
	now := s.now()
	out := &api.CFApplied{OK: true, Action: pl.in.Action, PinnedSHA: s.configPin()}
	switch pl.in.Action {
	case "lookup":
		return s.cfLookup(ctx, pl, pk, nonce)
	case "confirm":
		return s.cfConfirm(ctx, r, pl, pk, nonce)
	}
	var tok string
	if pl.token != nil {
		t, _, err := s.cfPasted(sess, pl.in.AttemptID)
		if err != nil {
			return nil, err
		}
		if ghDigest(t) != pl.token.Digest {
			return nil, errConflict("the token changed; check it again")
		}
		tok = t
	}
	// The record of the token, sealed to the bucket's public key: no bucket is opened.
	sealTok := func(q *store.Q, row store.BucketRow, conf *config.Cloudflare) error {
		rec, err := s.sealBucket(row).Seal(seal.RoleCFProxy, cfFieldsFor(conf, row.OrgID, row.ServiceID, row.Ref), []byte(tok))
		if err != nil {
			return err
		}
		if err := q.UpdateBucketPayload(ctx, row.ID, rec); err != nil {
			return err
		}
		return q.PutCFToken(ctx, store.CFToken{SetID: pl.setID, Revision: pl.in.TokenRevision + 1, Kind: pl.token.Kind, TokenID: pl.token.TokenID, Digest: pl.token.Digest,
			AccountID: pl.account.ID, Status: pl.token.Status, NotBefore: pl.token.NotBefore, ExpiresOn: pl.token.ExpiresOn, CheckedAt: now})
	}
	what := cfAuditWhat(pl)
	if !pl.repin {
		// token-replace for the same account: nothing signed about the configuration moves.
		err := s.store.Tx(ctx, func(q *store.Q) error {
			row, err := q.BucketByRef(ctx, seal.RoleCFProxy, pl.setID)
			if err != nil || string(row.ID) != string(pl.row.ID) {
				return errConflict("the Cloudflare token's bucket changed; reload")
			}
			if err := sealTok(q, row, pl.newConf); err != nil {
				return conflictOr(err, "the Cloudflare token changed since the review: reload and try again")
			}
			return q.Audit(ctx, now, "owner", "cf_token_replace", "set:"+pl.setID, fmt.Sprintf("%s passkey=%d nonce=%s", what, pk, nonce))
		})
		if err != nil {
			return nil, err
		}
		s.takeAttempt(sess, pl)
		s.cfAnnounce(r, pl, nil)
		s.bcast.notify()
		return out, nil
	}
	// The new runtime is built before anything is written (it cannot fail afterwards), and
	// swapped in before new Cloudflare requests may run again (swapMu): no request is checked
	// against the old catalogue but bound to the new revision.
	next, err := s.cfRuntimeFor(pl.newConf)
	if err != nil {
		s.log.Error("cloudflare: the new configuration could not be built", "error", err)
		return nil, errConflict("the new Cloudflare configuration could not be built; nothing changed")
	}
	var removed []byte
	s.cf.swapMu.Lock()
	err = s.withCA(ctx, s.store.Q(), seal.RoleSSHCA, func(p *pki.PKI) error {
		sign := func(msg []byte) ([]byte, error) {
			sig, err := p.SSHSigner.Sign(rand.Reader, msg)
			if err != nil {
				return nil, err
			}
			return ssh.Marshal(sig), nil
		}
		return s.store.Tx(ctx, func(q *store.Q) error {
			pinned, err := organisations.LoadPinned(ctx, q.Raw(), s.verifyRepin)
			if err != nil {
				return err
			}
			again, err := organisations.Diff(s.ownerID, pinned.SHA, pinned.Config, pinned.Verified, pl.cand.Public())
			if err != nil || pinned.SHA != pl.pinned.SHA {
				return errConflict("the configuration pin moved since the review: reload and try again")
			}
			if text, err := reviewJSON(again); err != nil || text != pl.reviewTxt {
				return errConflict("the configuration pin moved since the review: reload and try again")
			}
			if err := organisations.Repin(ctx, q.Raw(), again, pinned.Config, pl.cand, canonical, assertion, pk, sign, now); err != nil {
				if errors.Is(err, organisations.ErrRepinConflict) {
					return errConflict(err.Error() + ": reload and try again")
				}
				return err
			}
			switch pl.in.Action {
			case "setup":
				row, err := q.BucketByRef(ctx, seal.RoleCFProxy, pl.setID)
				if errors.Is(err, store.ErrNotFound) {
					var org string
					if err := q.Raw().QueryRowContext(ctx, `SELECT org_id FROM personal_cutover WHERE singleton=1`).Scan(&org); err != nil {
						return err
					}
					sc, err := s.writableScope(ctx, q, org)
					if err != nil {
						return err
					}
					if err := s.insertBucket(ctx, q, sc, seal.RoleCFProxy, pl.setID, nil); err != nil {
						return err
					}
					row, err = q.BucketByRef(ctx, seal.RoleCFProxy, pl.setID)
					if err != nil {
						return err
					}
				} else if err != nil {
					return err
				}
				if err := sealTok(q, row, pl.newConf); err != nil {
					return conflictOr(err, "the Cloudflare token changed since the review: reload and try again")
				}
			case "token-replace":
				row, err := q.BucketByRef(ctx, seal.RoleCFProxy, pl.setID)
				if err != nil || string(row.ID) != string(pl.row.ID) {
					return errConflict("the Cloudflare token's bucket changed; reload")
				}
				if err := sealTok(q, row, pl.newConf); err != nil {
					return conflictOr(err, "the Cloudflare token changed since the review: reload and try again")
				}
			case "remove":
				if err := q.DeleteBucket(ctx, pl.row.ID); err != nil {
					return conflictOr(err, "the Cloudflare token's bucket changed; reload")
				}
				removed = pl.row.ID
				if err := q.DeleteCFToken(ctx); err != nil {
					return err
				}
			}
			action := map[string]string{"setup": "cf_setup", "configure": "cf_configure", "token-replace": "cf_token_replace", "remove": "cf_remove"}[pl.in.Action]
			return q.Audit(ctx, now, "owner", action, "config:"+pl.cand.ConfigHash, fmt.Sprintf("%s pinned=%s config=%s passkey=%d nonce=%s", what, pl.pinned.SHA, pl.cand.ConfigHash, pk, nonce))
		})
	})
	if err != nil {
		s.cf.swapMu.Unlock()
		return nil, err
	}
	// The pin moved: what the broker serves now is the candidate.
	st := &s.pin
	st.mu.Lock()
	st.sha, st.chain = pl.cand.ConfigHash, append(st.chain, pl.cand.ConfigHash)
	st.plan, st.pinned = pl.cand, pl.cand.Public().TargetDefs()
	st.repins, st.last = st.repins+1, now.UTC()
	repins := st.repins
	st.mu.Unlock()
	s.repinned(repins, pl.cand.ConfigHash)
	s.cf.rt.Store(next)
	s.cf.swapMu.Unlock()
	s.takeAttempt(sess, pl)
	out.PinnedSHA = pl.cand.ConfigHash
	// Open windows that include Cloudflare end (owner, answer 2).
	ended := s.cfEndWindows(ctx, pl.setID, "Cloudflare configuration changed")
	if removed != nil {
		var id seal.ID
		copy(id[:], removed)
		s.seal.pool.drop(func(b seal.ID, _ bucketHold) bool { return b == id })
		if err := s.store.CheckpointWAL(ctx); err != nil {
			s.log.Warn("WAL checkpoint after removing the Cloudflare token failed")
		}
	}
	s.cfPersonalChanged(ctx, pl.old, pl.new)
	s.reconcileHolds(ctx)
	s.bcast.notify()
	s.cfAnnounce(r, pl, ended)
	return out, nil
}

// pinnedCloudflare is the pin's own [cloudflare] section (a copy; nil when it has none or it
// is disabled).
func pinnedCloudflare(p *organisations.Pinned) (*config.Cloudflare, error) {
	if p == nil || p.Config == nil || p.Config.Cloudflare == nil || !p.Config.Cloudflare.Enabled {
		return nil, nil
	}
	c, err := cloneCF(p.Config.Cloudflare)
	if err != nil {
		return nil, err
	}
	return c, c.Validate()
}

// cfItemRequests selects the requests bound to a Cloudflare item outside the personal
// organisation (SQL, for NOT IN).
const cfItemRequests = `SELECT b.request_id FROM request_bindings b JOIN cf_items c ON c.set_id=b.set_id`

// cfEndAll ends every Cloudflare grant, rule and request of the personal item (a confirmation
// after a rollback: the database may have brought back what had ended). The other items'
// are not the pin's: they stay.
func cfEndAll(ctx context.Context, q *store.Q, now time.Time, note string) error {
	not := ""
	if q.Scoped() {
		not = ` AND %s NOT IN (` + cfItemRequests + `)`
	}
	for _, x := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE requests SET status=CASE status WHEN 'approved' THEN 'revoked' ELSE 'expired' END,decision_note=? WHERE kind='cloudflare' AND status IN ('approved','pending')` + fmt.Sprintf(not, "id"), []any{note}},
		{`UPDATE grants SET revoked_at=? WHERE kind='cloudflare' AND revoked_at IS NULL` + fmt.Sprintf(not, "request_id"), []any{now.UnixMilli()}},
		{`UPDATE standing SET revoked_at=? WHERE kind='cloudflare' AND revoked_at IS NULL` + fmt.Sprintf(not, "source_request_id"), []any{now.UnixMilli()}},
	} {
		if _, err := q.Raw().ExecContext(ctx, x.sql, x.args...); err != nil {
			return err
		}
	}
	return nil
}

// cfEndWindows ends the open approval windows that include the set.
func (s *Server) cfEndWindows(ctx context.Context, set, why string) []string {
	ended := s.cfWindows(set)
	if len(ended) == 0 {
		return nil
	}
	p := &s.seal.windows
	p.Lock()
	for _, id := range ended {
		delete(p.active, id)
	}
	p.Unlock()
	for _, id := range ended {
		s.seal.pool.release("window:" + id)
		if err := s.store.Q().Audit(ctx, s.now(), "system", "window_close", "window:"+id, why); err != nil {
			s.log.Warn("could not audit a window's end")
		}
	}
	return ended
}

// cfConfirm is the owner's confirmation of the configuration found after a rollback: the
// anchor moves to it, everything of Cloudflare that was live ends, and it is served.
func (s *Server) cfConfirm(ctx context.Context, r *http.Request, pl *cfPlan, pk int64, nonce string) (*api.CFApplied, error) {
	now := s.now()
	// While Settings → Configuration holds a change of Cloudflare itself, nothing is built
	// here: the review decides what is served (and says when a restart applies it).
	rv, _ := s.currentReview()
	reviewHolds := rv != nil && rv.Held.Cloudflare
	var next *cfRuntime
	restart := false
	if !reviewHolds {
		var err error
		if next, err = s.cfRuntimeFor(pl.newConf); err != nil {
			// The confirmation is committed anyway (a refusal would be a dead end: the hold
			// would survive every restart); the start after it builds Cloudflare.
			s.log.Error("cloudflare: the confirmed configuration could not be built now; it is served after a restart", "error", err)
			next, restart = nil, true
		}
	}
	rb := pl.rollback
	s.cf.swapMu.Lock()
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := cfEndAll(ctx, q, now, "Cloudflare configuration confirmed after a rollback"); err != nil {
			return err
		}
		return q.Audit(ctx, now, "owner", "cf_confirm", "config:"+rb.SHA, fmt.Sprintf("repins=%d pinned=%s anchor=%d/%s ends=%q passkey=%d nonce=%s", rb.Seq, rb.SHA, rb.AnchorSeq, rb.AnchorSHA, pl.ends, pk, nonce))
	})
	if err != nil {
		s.cf.swapMu.Unlock()
		return nil, err
	}
	s.confirmed(rb.Seq, rb.SHA)
	if next != nil {
		s.cf.rt.Store(next)
	}
	if restart {
		s.pin.mu.Lock()
		s.pin.restartCF = true
		s.pin.mu.Unlock()
	}
	s.cf.swapMu.Unlock()
	s.cfEndWindows(ctx, pl.setID, "Cloudflare configuration confirmed after a rollback")
	s.cfPersonalChanged(ctx, nil, pl.old)
	s.reconcileHolds(ctx)
	s.bcast.notify()
	s.ownerNotice("aqmas: Cloudflare", fmt.Sprintf("aqmas: the Cloudflare configuration found after a rollback (%s) was confirmed on the approval page %s; every Cloudflare grant ended. If this was not you, remove Cloudflare in the Vault and sign out everywhere (Settings).", ref(rb.SHA), s.whereFrom(r)), "/#/vault", "")
	return &api.CFApplied{OK: true, Action: "confirm", PinnedSHA: rb.SHA, Restart: restart}, nil
}

// cfRuntimeFor builds the runtime that serves conf (nil: Cloudflare off).
func (s *Server) cfRuntimeFor(conf *config.Cloudflare) (*cfRuntime, error) {
	if conf == nil {
		return &cfRuntime{conf: &config.Cloudflare{}}, nil
	}
	return s.buildCF(conf, false)
}

// takeAttempt spends the pasted token's attempt once it is stored: the session can no longer
// use it (discovery) without a tap.
func (s *Server) takeAttempt(sess string, pl *cfPlan) {
	if pl.token != nil && pl.in.AttemptID != "" {
		if p := s.seal.vault.get(s.now(), sess, pl.in.AttemptID, true); p != nil {
			clear(p.priv)
		}
	}
}

func cfAuditWhat(pl *cfPlan) string {
	var b strings.Builder
	acct := pl.account.ID
	if acct == "" && pl.new != nil {
		acct = pl.new.AccountID
	} else if acct == "" && pl.old != nil {
		acct = pl.old.AccountID
	}
	fmt.Fprintf(&b, "%s account=%s", cfProxyPath, acct)
	if pl.token != nil {
		fmt.Fprintf(&b, " token=%s digest=%s", pl.token.TokenID, pl.token.Digest)
	}
	if pl.in.Action == "token-replace" || pl.in.Action == "remove" {
		fmt.Fprintf(&b, " old_token=%s old_digest=%s", addressWord(pl.oldToken.TokenID), addressWord(pl.oldToken.Digest))
	}
	if pl.review != nil {
		var keys []string
		for _, sc := range pl.review.Sections {
			if sc.Section != "cloudflare" {
				continue
			}
			for _, f := range sc.Fields {
				keys = append(keys, f.Key)
			}
		}
		fmt.Fprintf(&b, " changed=%s", strings.Join(keys, ","))
	}
	fmt.Fprintf(&b, " ends=%q", pl.ends)
	return b.String()
}

// cfAnnounce tells the owner on ntfy and every browser (decision item 11). No token value, no
// free text.
func (s *Server) cfAnnounce(r *http.Request, pl *cfPlan, windows []string) {
	acct := pl.account.ID
	if acct == "" && pl.old != nil {
		acct = pl.old.AccountID
	}
	var what string
	switch pl.in.Action {
	case "setup":
		what = fmt.Sprintf("Cloudflare was set up for account %s (token %s, digest %s)", acct, pl.token.TokenID, pl.token.Digest)
	case "configure":
		var keys []string
		for _, sc := range pl.review.Sections {
			if sc.Section == "cloudflare" {
				for _, f := range sc.Fields {
					keys = append(keys, f.Key)
				}
			}
		}
		what = "the Cloudflare configuration changed (" + strings.Join(keys, ", ") + "); every Cloudflare grant, rule, pending request"
		if len(windows) > 0 {
			what += " and open window"
		}
		what += " that included it ended"
	case "token-replace":
		what = fmt.Sprintf("the Cloudflare token was replaced (digest %s, was %s) for account %s", pl.token.Digest, addressWord(pl.oldToken.Digest), acct)
		if pl.repin {
			what += "; every Cloudflare grant ended"
		}
	case "remove":
		what = fmt.Sprintf("Cloudflare was removed (account %s, token digest %s); every Cloudflare grant ended", acct, addressWord(pl.oldToken.Digest))
	}
	s.ownerNotice("aqmas: Cloudflare", fmt.Sprintf("aqmas: %s, on the approval page %s. If this was not you, remove Cloudflare in the Vault, delete the token at Cloudflare and sign out everywhere (Settings).", what, s.whereFrom(r)), "/#/vault/new-cloudflare", "")
}

// cfLookup is the finish of a Look up: the tap opened the bucket for an instant.
func (s *Server) cfLookup(ctx context.Context, pl *cfPlan, pk int64, nonce string) (*api.CFApplied, error) {
	rt := s.cfr()
	now := s.now()
	s.cf.lookMu.Lock()
	if !s.cf.lastLook.IsZero() && now.Sub(s.cf.lastLook) < cfLookupEvery && !now.Before(s.cf.lastLook) {
		s.cf.lookMu.Unlock()
		return nil, &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "a Look up ran a moment ago; wait ten seconds"}
	}
	s.cf.lastLook = now
	s.cf.lookMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, cfLookDeadline)
	defer cancel()
	tok, err := s.cfParentToken(ctx)
	if err != nil {
		return nil, err
	}
	base := rt.conf.APIBase
	facts, _, verr := s.cfVerify(ctx, base, tok)
	var d *api.CFDiscovery
	if verr == nil || facts.TokenID != "" {
		d = s.cfDiscover(ctx, base, tok, pl.in.AccountID)
		cfCompare(d, s.cfPersonalWeb())
	}
	tok = ""
	if d == nil {
		return nil, verr
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.CheckedCFToken(ctx, store.CFToken{SetID: pl.setID, Revision: pl.in.TokenRevision, Kind: facts.Kind, TokenID: facts.TokenID, Digest: facts.Digest,
			AccountID: pl.in.AccountID, Status: facts.Status, NotBefore: facts.NotBefore, ExpiresOn: facts.ExpiresOn, CheckedAt: now}); err != nil {
			return conflictOr(err, "the Cloudflare token changed meanwhile: reload")
		}
		return q.Audit(ctx, now, "owner", "cf_lookup", "set:"+pl.setID, fmt.Sprintf("account=%s token=%s status=%s zones=%d tunnels=%d d1=%d passkey=%d nonce=%s", pl.in.AccountID, facts.TokenID, facts.Status, len(d.Zones), len(d.Tunnels), len(d.D1Databases), pk, nonce))
	})
	if err != nil {
		return nil, err
	}
	s.bcast.notify()
	if verr != nil {
		d.Notes = append(d.Notes, "Cloudflare: "+verr.Error())
	}
	return &api.CFApplied{OK: true, Action: "lookup", PinnedSHA: s.configPin(), Lookup: d, Token: &facts}, nil
}

// ---- expiry notices (owner, answer 3) ----

// cfExpiryNotice is the notice the stored token is due ("" when none).
func cfExpiryNotice(path string, expires string, now time.Time) string {
	if expires == "" {
		return ""
	}
	at, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		return ""
	}
	left := at.Sub(now)
	switch {
	case left <= -ghExpiryNagDays*24*time.Hour:
		return ""
	case left <= 0:
		return fmt.Sprintf("aqmas: the Cloudflare token of %s has expired, so Cloudflare refuses it: make a new one and Replace it in the Vault", path)
	case left <= 10*24*time.Hour:
		days := int(math.Ceil(left.Hours() / 24))
		unit := "days"
		if days == 1 {
			unit = "day"
		}
		return fmt.Sprintf("aqmas: the Cloudflare token of %s expires in %d %s (%s): make a new one and Replace it in the Vault", path, days, unit, at.UTC().Format("2 Jan 2006"))
	}
	return ""
}

// cfExpirySweep sends the stored token's expiry notice: hourly from ghNoticeHour on the
// broker's local clock, at most once a local day (remembered in cf_token).
func (s *Server) cfExpirySweep(ctx context.Context) {
	if !s.sealServing() || !s.store.Q().Scoped() || s.cfMode() == "off" {
		return
	}
	now := s.now()
	local := now.In(time.Local)
	if local.Hour() < ghNoticeHour {
		return
	}
	s.cf.lookMu.Lock()
	if !s.cf.lastExpiryLook.IsZero() && now.Sub(s.cf.lastExpiryLook) < time.Hour && !now.Before(s.cf.lastExpiryLook) {
		s.cf.lookMu.Unlock()
		return
	}
	s.cf.lastExpiryLook = now
	s.cf.lookMu.Unlock()
	q := s.store.Q()
	t, ok, err := q.CFTokenRow(ctx)
	if err != nil || !ok {
		return
	}
	text := cfExpiryNotice(cfProxyPath, t.ExpiresOn, now)
	day := local.Format("2006-01-02")
	if text == "" || t.NoticeDay == day {
		return
	}
	if err := q.SetCFTokenNoticeDay(ctx, day); err != nil {
		s.log.Warn("Cloudflare expiry sweep failed")
		return
	}
	s.notify.Send("aqmas: Cloudflare token", text, s.cfg.PublicBaseURL+"/#/vault")
}

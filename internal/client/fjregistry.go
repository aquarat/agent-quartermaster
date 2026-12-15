package client

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/fjaccess"
)

// Forgejo's container registry through aqmas (docs/FORGEJO.md §6): `aqmas fj registry push|pull
// IMAGE` and `aqmas fj registry -- COMMAND` start a registry on 127.0.0.1 that answers only a
// per-run password and forwards every /v2/ call to aqmasd's /fj/v2/ route with this host's
// client certificate and a grant. aqmasd adds the bot's credential; it never comes here.

// FJRegistryPrefix is the agent-API path of the registry proxy.
const FJRegistryPrefix = "/fj/v2"

// fjRegRenewBefore is how long before a grant ends the proxy asks for the next one.
const fjRegRenewBefore = 5 * time.Minute

// fjRegForward are the request headers the local registry passes on; Authorization (the
// per-run password) and everything else stay here.
var fjRegForward = []string{"Accept", "Content-Type", "Content-Range", "Range", "If-None-Match", "User-Agent"}

// ForgejoRegistryForward sends one registry call through ANY /fj/v2/{path} with mTLS. The body
// streams both ways (no overall timeout: ctx bounds it). The caller closes the response body.
func (c *APIClient) ForgejoRegistryForward(ctx context.Context, grant, method, path, query string, header http.Header, body io.Reader, length int64) (*http.Response, error) {
	if !ghPathOK(path) || !ghQueryOK(query) {
		return nil, &UsageError{Msg: "invalid registry path or query"}
	}
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	u.Opaque = FJRegistryPrefix + path
	u.RawQuery = query
	if body == nil {
		body, length = http.NoBody, 0
	}
	req, err := http.NewRequestWithContext(ctx, method, "", body)
	if err != nil {
		return nil, err
	}
	req.URL, req.Host = u, u.Host
	req.ContentLength = length
	for _, k := range fjRegForward {
		if v := header.Values(k); len(v) > 0 {
			req.Header[k] = slices.Clone(v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "aqmas/"+Version)
	}
	req.Header.Set(api.HeaderFJGrant, grant)
	resp, err := c.proxyHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &UnreachableError{Err: fmt.Errorf("%s %s%s: %w", method, FJRegistryPrefix, sanitize(path), err)}
	}
	return resp, nil
}

// FJRegistry is the local registry of one run.
type FJRegistry struct {
	e        *Env
	c        *APIClient
	b        api.FJBinding
	ask      fjaccess.Access
	why      string
	ttl      int
	password string
	addr     string
	ln       net.Listener
	srv      *http.Server
	ctx      context.Context
	cancel   context.CancelFunc
	// Dir holds the per-run docker configuration (DOCKER_CONFIG) naming the password.
	Dir string

	mu       sync.Mutex
	grant    *api.FJGrant
	since    time.Time
	renewing chan struct{}
	failed   error
	hinted   map[string]bool
}

// StartFJRegistry starts the local registry with a grant covering ask.
func (e *Env) StartFJRegistry(ctx context.Context, c *APIClient, b api.FJBinding, ask fjaccess.Access, g *api.FJGrant, why string, ttl int) (*FJRegistry, error) {
	pw := make([]byte, 32)
	if _, err := rand.Read(pw); err != nil {
		return nil, err
	}
	p := &FJRegistry{e: e, c: c, b: b, ask: ask, why: why, ttl: ttl, password: hex.EncodeToString(pw), grant: g, since: e.now(), hinted: map[string]bool{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	p.ln, p.addr = ln, ln.Addr().String()
	if err := p.writeDockerConfig(); err != nil {
		ln.Close()
		return nil, err
	}
	p.ctx, p.cancel = context.WithCancel(context.WithoutCancel(ctx))
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 60 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go p.srv.Serve(ln)
	return p, nil
}

// Addr is 127.0.0.1:port: the registry host to name images with.
func (p *FJRegistry) Addr() string { return p.addr }

// Password is the per-run password (user "aqmas").
func (p *FJRegistry) Password() string { return p.password }

// Close stops the registry and its calls and removes its files.
func (p *FJRegistry) Close() error {
	p.cancel()
	err := p.srv.Close()
	if p.Dir != "" {
		os.RemoveAll(p.Dir)
	}
	return err
}

// dockerConfigKeep are the keys of the user's docker configuration a run keeps: the context
// (which daemon) and plugin settings. Credentials (auths, credsStore, credHelpers) are left out.
var dockerConfigKeep = []string{"currentContext", "cliPluginsExtraDirs", "aliases", "features", "experimental"}

// writeDockerConfig makes the per-run DOCKER_CONFIG: the user's context and plugins, and the
// password for this registry only.
func (p *FJRegistry) writeDockerConfig() error {
	base := ""
	if p.e.Getenv != nil {
		base = p.e.Getenv("XDG_RUNTIME_DIR")
	}
	if base == "" {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, "aqmas-registry-")
	if err != nil {
		return fmt.Errorf("registry: %w", err)
	}
	p.Dir = dir
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	src := envValue(p.e.environ(), "DOCKER_CONFIG")
	if src == "" {
		if home := envValue(p.e.environ(), "HOME"); home != "" {
			src = filepath.Join(home, ".docker")
		}
	}
	cfg := map[string]json.RawMessage{}
	if src != "" {
		if b, err := os.ReadFile(filepath.Join(src, "config.json")); err == nil {
			var mine map[string]json.RawMessage
			if json.Unmarshal(b, &mine) == nil {
				for _, k := range dockerConfigKeep {
					if v, ok := mine[k]; ok {
						cfg[k] = v
					}
				}
			}
		}
		for _, sub := range []string{"contexts", "cli-plugins"} {
			if fi, err := os.Stat(filepath.Join(src, sub)); err == nil && fi.IsDir() {
				_ = os.Symlink(filepath.Join(src, sub), filepath.Join(dir, sub))
			}
		}
	}
	auth := base64.StdEncoding.EncodeToString([]byte("aqmas:" + p.password))
	auths, _ := json.Marshal(map[string]map[string]string{p.addr: {"auth": auth}})
	cfg["auths"] = auths
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), out, 0o600)
}

// ChildEnv is base with the run's registry settings: DOCKER_CONFIG and REGISTRY_AUTH_FILE
// (podman, skopeo, buildah) name the per-run password, AQMAS_REGISTRY the registry's address.
func (p *FJRegistry) ChildEnv(base []string) []string {
	var out []string
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "DOCKER_CONFIG", "REGISTRY_AUTH_FILE", "AQMAS_REGISTRY":
			continue
		}
		out = append(out, kv)
	}
	return append(out, "DOCKER_CONFIG="+p.Dir, "REGISTRY_AUTH_FILE="+filepath.Join(p.Dir, "config.json"), "AQMAS_REGISTRY="+p.addr)
}

func regError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": code, "message": "aqmas: " + msg}}})
}

// hostOK reports whether a request's Host names this registry: 127.0.0.1:PORT as images
// are named, or localhost:PORT.
func (p *FJRegistry) hostOK(host string) bool {
	_, port, _ := net.SplitHostPort(p.addr)
	return host == p.addr || strings.EqualFold(host, "localhost:"+port)
}

func (p *FJRegistry) authorized(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	return ok && subtle.ConstantTimeCompare([]byte(user+":"+pass), []byte("aqmas:"+p.password)) == 1
}

// ServeHTTP is the local registry.
func (p *FJRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "" || !p.hostOK(r.Host) {
		// A browser, or a page that rebound its own name to 127.0.0.1 (DNS rebinding): the
		// password already stops both; this is the second lock.
		regError(w, http.StatusForbidden, "DENIED", "browser requests are not accepted")
		return
	}
	path := r.URL.EscapedPath()
	if path != "/v2" && !strings.HasPrefix(path, "/v2/") {
		regError(w, http.StatusNotFound, "UNSUPPORTED", "only the registry API (/v2/) is here")
		return
	}
	if !p.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="aqmas registry"`)
		regError(w, http.StatusUnauthorized, "UNAUTHORIZED", "this registry answers only the password of its run")
		return
	}
	if path == "/v2" || path == "/v2/" {
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		regError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	stop := context.AfterFunc(r.Context(), cancel)
	defer stop()
	grant, err := p.current(ctx)
	if err != nil {
		regError(w, http.StatusForbidden, "DENIED", "no Forgejo grant for the registry: "+sanitize(err.Error()))
		return
	}
	var body io.Reader
	length := r.ContentLength
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		body = r.Body
	}
	resp, err := p.c.ForgejoRegistryForward(ctx, grant, r.Method, strings.TrimPrefix(path, "/v2"), r.URL.RawQuery, r.Header, body, length)
	if err != nil {
		var ue *UsageError
		if errors.As(err, &ue) {
			regError(w, http.StatusBadRequest, "UNSUPPORTED", sanitize(ue.Msg))
			return
		}
		p.e.logf("registry: %s %s: aqmasd unreachable: %s", r.Method, sanitize(shortPath(path)), sanitize(err.Error()))
		regError(w, http.StatusBadGateway, "UNAVAILABLE", "aqmasd unreachable")
		return
	}
	defer resp.Body.Close()
	out := io.Reader(resp.Body)
	if code := resp.Header.Get(api.HeaderFJError); code != "" {
		head, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		p.report(r.Method, path, resp.Header, head)
		if code == "no_grant" && resp.Header.Get(api.HeaderFJNeeds) == "" {
			p.dropGrant(grant) // ended or revoked: the next call asks for another
		}
		out = io.MultiReader(strings.NewReader(string(head)), resp.Body)
	}
	for k, v := range resp.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Set-Cookie", "Connection", "Keep-Alive", "Proxy-Authenticate", "Trailer", "Transfer-Encoding", "Upgrade", "Www-Authenticate":
			continue
		}
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		streamCopy(w, out)
	}
}

// report prints aqmas's refusals once: docker shows only "denied".
func (p *FJRegistry) report(method, path string, h http.Header, body []byte) {
	var m struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(body, &m)
	line := fmt.Sprintf("registry: %s %s refused by aqmasd (%s)", method, sanitize(shortPath(path)), sanitize(h.Get(api.HeaderFJError)))
	if len(m.Errors) > 0 {
		line += ": " + sanitize(m.Errors[0].Message)
	}
	if needs := h.Get(api.HeaderFJNeeds); needs != "" {
		line += "; a grant with " + sanitize(needs) + " would allow it"
	}
	p.mu.Lock()
	seen := p.hinted[line]
	p.hinted[line] = true
	p.mu.Unlock()
	if !seen {
		p.e.logf("%s", line)
	}
}

func (p *FJRegistry) dropGrant(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.grant != nil && p.grant.ID == id {
		p.grant.Until = 0
	}
}

// current returns the grant to send. Close to its end it asks for the next one in the
// background (an open grant that lasts longer, or a new one the owner approves) and keeps
// using this one meanwhile; once it has ended, calls wait for the next. A refused or
// unanswered request is not asked again in this run.
func (p *FJRegistry) current(ctx context.Context) (string, error) {
	p.mu.Lock()
	g, now := p.grant, p.e.now()
	renewAt := time.Duration(0)
	if g != nil {
		renewAt = min(fjRegRenewBefore, time.UnixMilli(g.Until).Sub(p.since)/2)
	}
	if g != nil && time.UnixMilli(g.Until).After(now.Add(renewAt)) {
		p.mu.Unlock()
		return g.ID, nil
	}
	if p.failed != nil {
		err := p.failed
		live := g != nil && g.Until > now.Add(5*time.Second).UnixMilli()
		p.mu.Unlock()
		if live {
			return g.ID, nil
		}
		return "", err
	}
	if p.renewing == nil {
		ch := make(chan struct{})
		p.renewing = ch
		after := int64(0)
		if g != nil {
			after = g.Until
		}
		go p.renew(ch, after)
	}
	ch := p.renewing
	live := g != nil && g.Until > now.Add(5*time.Second).UnixMilli()
	p.mu.Unlock()
	if live {
		return g.ID, nil
	}
	select {
	case <-ch:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.grant != nil && p.grant.Until > p.e.now().UnixMilli() {
		return p.grant.ID, nil
	}
	if p.failed != nil {
		return "", p.failed
	}
	return "", errors.New("the grant ended")
}

func (p *FJRegistry) renew(ch chan struct{}, after int64) {
	defer close(ch)
	if after > 0 {
		p.e.logf("registry: the Forgejo grant ends at %s; asking for the next one", time.UnixMilli(after).Local().Format(time.RFC3339))
	}
	g, err := p.e.fjFindGrant(p.ctx, p.c, p.b, p.ask, after)
	if err == nil && g == nil {
		g, err = p.e.fjNewGrant(p.ctx, p.c, p.b, p.ask, p.why, p.ttl)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.renewing = nil
	if err != nil {
		p.failed = err
		p.e.logf("registry: no further grant: %s; calls already under way finish, new ones are refused", sanitize(err.Error()))
		return
	}
	p.grant, p.since = g, p.e.now()
}

// ---- the commands ----

// FJRegistryOptions are the flags of `aqmas fj registry`.
type FJRegistryOptions struct {
	Owners  []string // -- COMMAND: the owners whose registry the command uses
	Command []string // -- COMMAND
	// Docker is the docker command push and pull run ("" = docker).
	Docker string
	// Run, when set, runs the command instead of exec (tests).
	Run func(argv, env []string) (int, error)
}

var regTagRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// FJImage is an image reference on the item's Forgejo.
type FJImage struct {
	Host  string // as typed, "" when none
	Name  string // owner/image...
	Owner string
	Tag   string
}

// ParseFJImage parses [HOST[:PORT]/]OWNER/IMAGE[:TAG]; hosts are the registry host names the
// item answers to (any other host is refused). A digest is not accepted: push and pull name a
// tag (aqmas fj registry -- COMMAND for anything else).
func ParseFJImage(ref string, hosts []string) (FJImage, error) {
	var img FJImage
	if strings.Contains(ref, "@") {
		return img, &UsageError{Msg: "name the image by tag (OWNER/IMAGE:TAG); for digests use aqmas fj registry -- COMMAND"}
	}
	rest := ref
	if first, after, ok := strings.Cut(ref, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !slices.Contains(hosts, strings.ToLower(first)) {
			return img, &FJRefusedError{Msg: fmt.Sprintf("%s is not this item's registry (%s)", sanitize(first), strings.Join(hosts, ", "))}
		}
		img.Host, rest = first, after
	}
	name, tag := rest, "latest"
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		name, tag = rest[:i], rest[i+1:]
	}
	if !regTagRE.MatchString(tag) {
		return img, &UsageError{Msg: "invalid tag " + sanitize(tag)}
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 || len(name) > 255 || !fjaccess.ValidOwner(parts[0]) {
		return img, &UsageError{Msg: "the image is [HOST/]OWNER/IMAGE[:TAG], lower case"}
	}
	for _, p := range parts {
		if !regComponentOK(p) {
			return img, &UsageError{Msg: "the image is [HOST/]OWNER/IMAGE[:TAG], lower case"}
		}
	}
	img.Name, img.Owner, img.Tag = name, parts[0], tag
	return img, nil
}

var regComponentRE = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

func regComponentOK(s string) bool { return regComponentRE.MatchString(s) }

// fjRegistryHosts are the host names (with a port where one is used) an image on this item's
// registry may be named with: the site's host, the registry address's, the clone hosts.
func fjRegistryHosts(b api.FJBinding) []string {
	var hosts []string
	for _, raw := range []string{b.BaseURL, b.Bounds.RegistryURL} {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			hosts = append(hosts, strings.ToLower(u.Host), strings.ToLower(u.Hostname()))
		}
	}
	hosts = append(hosts, b.CloneHosts...)
	return fjaccess.SortedSet(hosts)
}

// fjRegistryOpen resolves the item, checks what is asked against its bounds and gets a grant.
func (e *Env) fjRegistryOpen(ctx context.Context, o FJOptions, owners []string, level string) (*APIClient, api.FJBinding, fjaccess.Access, *api.FJGrant, error) {
	_, c, err := e.authedClient()
	if err != nil {
		return nil, api.FJBinding{}, fjaccess.Access{}, nil, err
	}
	b, err := e.fjBinding(ctx, c, o.Item)
	if err != nil {
		return nil, b, fjaccess.Access{}, nil, err
	}
	if o.Access != "" {
		if fjaccess.LevelRank(o.Access) < 0 {
			return nil, b, fjaccess.Access{}, nil, &UsageError{Msg: "--access is read or write"}
		}
		if fjaccess.LevelRank(o.Access) > fjaccess.LevelRank(level) {
			level = o.Access
		}
	}
	if len(o.Repos) > 0 {
		return nil, b, fjaccess.Access{}, nil, &UsageError{Msg: "aqmas fj registry takes --owner, not --repo: the registry belongs to an owner"}
	}
	caps := []string{fjaccess.CapRegistry}
	for _, cp := range o.Caps {
		if _, ok := fjaccess.Lookup(cp); !ok {
			return nil, b, fjaccess.Access{}, nil, &UsageError{Msg: fmt.Sprintf("unknown capability %q (one of %s)", cp, strings.Join(fjaccess.CapNames(), ", "))}
		}
		caps = append(caps, cp)
	}
	var reg []string
	for _, ow := range owners {
		reg = append(reg, strings.ToLower(strings.TrimSpace(ow)))
	}
	ask := fjaccess.Access{Repositories: []string{}, Level: level, Caps: fjaccess.SortedSet(caps), Registry: fjaccess.SortedSet(reg)}
	if len(ask.Registry) == 0 {
		return nil, b, ask, nil, &UsageError{Msg: "name the owner whose registry the command uses with --owner OWNER"}
	}
	if err := ask.Validate(b.Bounds.Wildcards); err != nil {
		return nil, b, ask, nil, &UsageError{Msg: err.Error()}
	}
	if err := b.Bounds.Admits(ask); err != nil {
		return nil, b, ask, nil, &FJRefusedError{Msg: err.Error() + " (" + b.Path + "'s bounds; the owner sets them in the Vault)"}
	}
	g, err := e.fjGrant(ctx, c, b, ask, o)
	if err != nil {
		return nil, b, ask, nil, err
	}
	return c, b, ask, g, nil
}

// ForgejoRegistry runs `aqmas fj registry [--owner O]... -- COMMAND`: the command runs with
// DOCKER_CONFIG, REGISTRY_AUTH_FILE and AQMAS_REGISTRY set; images are named
// $AQMAS_REGISTRY/OWNER/IMAGE[:TAG]. It returns the command's exit status.
func (e *Env) ForgejoRegistry(ctx context.Context, o FJOptions, r FJRegistryOptions) (int, error) {
	if len(r.Command) == 0 {
		return 0, &UsageError{Msg: "usage: aqmas fj registry --owner OWNER [--access read|write] --why REASON -- COMMAND..."}
	}
	c, b, ask, g, err := e.fjRegistryOpen(ctx, o, r.Owners, fjaccess.LevelRead)
	if err != nil {
		return 0, err
	}
	p, err := e.StartFJRegistry(ctx, c, b, ask, g, o.Why, o.TTL)
	if err != nil {
		return 0, err
	}
	defer p.Close()
	e.logf("registry on %s for %s (images: %s/OWNER/IMAGE:TAG)", p.Addr(), fjDescribe(ask), p.Addr())
	env := p.ChildEnv(e.environ())
	if r.Run != nil {
		return r.Run(r.Command, env)
	}
	return e.runChild(ctx, r.Command, env)
}

// ForgejoRegistryPush runs `aqmas fj registry push IMAGE`: the local image IMAGE is pushed to
// the item's registry through aqmas, as the bot.
func (e *Env) ForgejoRegistryPush(ctx context.Context, o FJOptions, r FJRegistryOptions, ref string) (int, error) {
	return e.fjRegistryMove(ctx, o, r, ref, true)
}

// ForgejoRegistryPull runs `aqmas fj registry pull IMAGE`: the image is pulled through aqmas
// and tagged IMAGE (with the registry's host when IMAGE names none).
func (e *Env) ForgejoRegistryPull(ctx context.Context, o FJOptions, r FJRegistryOptions, ref string) (int, error) {
	return e.fjRegistryMove(ctx, o, r, ref, false)
}

func (e *Env) fjRegistryMove(ctx context.Context, o FJOptions, r FJRegistryOptions, ref string, push bool) (int, error) {
	if len(r.Command) > 0 || len(r.Owners) > 0 {
		return 0, &UsageError{Msg: "aqmas fj registry push|pull IMAGE takes no --owner or -- COMMAND (the image names its owner)"}
	}
	docker := r.Docker
	if docker == "" {
		docker = "docker"
	}
	if r.Run == nil {
		if _, err := exec.LookPath(docker); err != nil {
			return 0, &UsageError{Msg: fmt.Sprintf("%s not found: push and pull run docker (use aqmas fj registry -- COMMAND for other tools)", sanitize(docker))}
		}
	}
	_, c, err := e.authedClient()
	if err != nil {
		return 0, err
	}
	b, err := e.fjBinding(ctx, c, o.Item)
	if err != nil {
		return 0, err
	}
	img, err := ParseFJImage(ref, fjRegistryHosts(b))
	if err != nil {
		return 0, err
	}
	level := fjaccess.LevelRead
	if push {
		level = fjaccess.LevelWrite
	}
	c, b, ask, g, err := e.fjRegistryOpen(ctx, o, []string{img.Owner}, level)
	if err != nil {
		return 0, err
	}
	p, err := e.StartFJRegistry(ctx, c, b, ask, g, o.Why, o.TTL)
	if err != nil {
		return 0, err
	}
	defer p.Close()
	env := p.ChildEnv(e.environ())
	run := func(argv ...string) (int, error) {
		if r.Run != nil {
			return r.Run(argv, env)
		}
		return e.runChild(ctx, argv, env)
	}
	local := p.Addr() + "/" + img.Name + ":" + img.Tag
	if push {
		// The local image as the caller named it.
		if code, err := run(docker, "tag", ref, local); err != nil || code != 0 {
			return code, err
		}
		defer run(docker, "image", "rm", local) // the alias only; the image keeps its name
		e.logf("pushing %s to %s as the bot %s through aqmas", sanitize(ref), sanitize(img.Name+":"+img.Tag), sanitize(b.Login))
		return run(docker, "push", local)
	}
	// Pulled images are named as on the registry, with the site's host when ref names none.
	host := img.Host
	if host == "" {
		if u, err := url.Parse(b.BaseURL); err == nil {
			host = strings.ToLower(u.Host)
		}
	}
	named := host + "/" + img.Name + ":" + img.Tag
	e.logf("pulling %s through aqmas", sanitize(named))
	code, err := run(docker, "pull", local)
	if err != nil || code != 0 {
		return code, err
	}
	defer run(docker, "image", "rm", local)
	if code, err := run(docker, "tag", local, named); err != nil || code != 0 {
		return code, err
	}
	fmt.Fprintln(e.Stdout, sanitize(named))
	return 0, nil
}

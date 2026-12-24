package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
)

// `aqmas gh` (docs/GITHUB.md §2.1, §3.1): run a command with GitHub access through the
// broker's proxy. The owner's token stays on the bastion; the command talks to a local
// proxy that forwards each GitHub call over this host's mutual-TLS channel under one grant.

// GHMacOSGh is the refusal of gh itself on macOS (docs/GITHUB.md §3.1).
const GHMacOSGh = "gh is not supported through aqmas on macOS yet; use git, curl or the API"

// GHOptions are the flags of `aqmas gh`.
type GHOptions struct {
	Item    string   // org/service/name; "" = the host's only GitHub item
	Repos   []string // owner/name; none = the github.com remotes of Dir
	Access  string   // read (default) or write
	Caps    []string
	Why     string
	TTL     int // seconds; 0 = the item's default
	Command []string
	// Dir is where the remotes are read ("" = the current directory).
	Dir string
	// Run replaces starting Command (the MCP tool captures its output).
	Run func(exe string, argv, env []string) (int, error)
	// Granted, when set, receives the grant the command ran under.
	Granted *GHGrantInfo
	// goos stands in for runtime.GOOS in tests.
	goos string
}

// GHGrantInfo is what the MCP tool reports about the grant.
type GHGrantInfo struct {
	Ref          string   `json:"ref"`
	Until        string   `json:"until"`
	Repositories []string `json:"repositories"`
	Level        string   `json:"level"`
	Caps         []string `json:"caps"`
}

// ParseGitHubRemote returns the lower-case owner/name of a github.com remote URL, or "".
// Accepted: https://[user@]github.com/OWNER/NAME[.git][/], git@github.com:OWNER/NAME[.git],
// ssh://git@github.com[:22]/OWNER/NAME[.git].
func ParseGitHubRemote(u string) string {
	u = strings.TrimSpace(u)
	var rest string
	switch {
	case strings.HasPrefix(u, "git@github.com:"):
		rest = strings.TrimPrefix(u, "git@github.com:")
	case strings.HasPrefix(u, "https://"), strings.HasPrefix(u, "http://"), strings.HasPrefix(u, "ssh://"):
		_, after, _ := strings.Cut(u, "://")
		hostPart, path, ok := strings.Cut(after, "/")
		if !ok {
			return ""
		}
		if _, h, ok := strings.Cut(hostPart, "@"); ok {
			hostPart = h
		}
		h := strings.ToLower(hostPart)
		port := ":443"
		if strings.HasPrefix(u, "ssh://") {
			port = ":22"
		}
		if h != "github.com" && h != "github.com"+port {
			return ""
		}
		rest = path
	default:
		return ""
	}
	rest = strings.TrimSuffix(rest, "/")
	name := ghaccess.Normalise(rest)
	if !ghaccess.ValidName(name) {
		return ""
	}
	return name
}

// parseRemotes reads `git remote -v` output: the github.com repositories, sorted, once each.
func parseRemotes(out string) []string {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if n := ParseGitHubRemote(f[1]); n != "" {
			names = append(names, n)
		}
	}
	return ghaccess.SortedSet(names)
}

// inferRepos runs `git remote -v` in dir.
func (e *Env) inferRepos(ctx context.Context, dir string) []string {
	if dir == "" {
		if e.Getwd != nil {
			dir, _ = e.Getwd()
		} else {
			dir, _ = os.Getwd()
		}
	}
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "remote", "-v")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseRemotes(string(out))
}

// ghTTL parses a duration flag for `aqmas gh` (1m to 8h).
func GHParseTTL(s string) (int, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute || d > ghaccess.MaxTTLSeconds*time.Second || d%time.Second != 0 {
		return 0, &UsageError{Msg: "--ttl is a duration from 1m to 8h, such as 1h"}
	}
	return int(d / time.Second), nil
}

// ghBinding resolves the item and checks the broker's answer.
func (e *Env) ghBinding(ctx context.Context, c *APIClient, item string) (api.GHBinding, error) {
	if item != "" && !envset.ValidPath(item) {
		return api.GHBinding{}, &UsageError{Msg: "--item is an exact organisation/service/name path"}
	}
	b, err := c.GitHubItem(ctx, item)
	if err != nil {
		if plainNotFound(err) {
			if item == "" {
				return b, fmt.Errorf("%w (no single GitHub item for this host: there is none, or several; name one with --item ORG/SERVICE/NAME. If there is none, the owner sets GitHub up on the approval page: Vault → Add item → GitHub)", err)
			}
			return b, fmt.Errorf("%w (no GitHub item %s for this host)", err, sanitize(item))
		}
		return b, err
	}
	if !envset.ValidPath(b.Path) || item != "" && b.Path != item || b.Set == "" || b.Login == "" {
		return b, errors.New("unexpected GitHub item binding")
	}
	return b, nil
}

func grantAccess(g *api.GHGrant) ghaccess.Access {
	return ghaccess.Access{Repositories: ghaccess.SortedSet(g.Repositories), Level: g.Level, Caps: ghaccess.SortedSet(g.Caps)}
}

// pickGHGrant returns a live grant of the list that covers ask, or nil.
func pickGHGrant(list []api.GHRequest, ask ghaccess.Access, now time.Time) *api.GHRequest {
	for i := range list {
		r := &list[i]
		g := r.Grant
		if r.Status != api.StatusApproved || g == nil || !safeID(g.ID) || g.Until <= now.Add(5*time.Second).UnixMilli() {
			continue
		}
		if ask.Within(grantAccess(g)) {
			return r
		}
	}
	return nil
}

func describeAccess(a ghaccess.Access) string {
	s := a.Level
	if len(a.Repositories) > 0 {
		s += " on " + strings.Join(a.Repositories, ", ")
	}
	if len(a.Caps) > 0 {
		s += " + " + strings.Join(a.Caps, ", ")
	}
	return s
}

// ghAsk builds and checks what the command asks for.
func (e *Env) ghAsk(ctx context.Context, o GHOptions, b api.GHBinding) (ghaccess.Access, error) {
	repos := make([]string, 0, len(o.Repos))
	for _, r := range o.Repos {
		repos = append(repos, ghaccess.Normalise(r))
	}
	if len(repos) == 0 {
		repos = e.inferRepos(ctx, o.Dir)
		if len(repos) > 0 {
			e.logf("repositories from this directory's git remotes: %s (name others with --repo)", strings.Join(repos, ", "))
		} else if len(o.Caps) == 0 {
			return ghaccess.Access{}, &UsageError{Msg: "no --repo given and no github.com remote in this directory: name the repositories with --repo OWNER/NAME"}
		}
	}
	level := o.Access
	if level == "" {
		level = ghaccess.LevelRead
	}
	ask := ghaccess.Access{Repositories: ghaccess.SortedSet(repos), Level: level, Caps: ghaccess.SortedSet(o.Caps)}
	if err := ask.Validate(b.Bounds.Wildcards); err != nil {
		return ask, &UsageError{Msg: err.Error()}
	}
	if err := b.Bounds.Admits(ask); err != nil {
		return ask, &GHRefusedError{Msg: err.Error() + " (" + b.Path + "'s bounds; the owner sets them in the Vault)"}
	}
	return ask, nil
}

// ghGrant returns a live grant covering ask: one this host already holds, or a new one the
// owner approves now.
func (e *Env) ghGrant(ctx context.Context, c *APIClient, b api.GHBinding, ask ghaccess.Access, o GHOptions) (*api.GHRequest, error) {
	list, err := c.GitHubGrants(ctx, b.Path)
	if err != nil && !plainNotFound(err) {
		return nil, err
	}
	if r := pickGHGrant(list, ask, e.now()); r != nil {
		e.logf("using the open GitHub grant %s (%s, until %s)", RefCode(r.ID), describeAccess(grantAccess(r.Grant)), time.UnixMilli(r.Grant.Until).Local().Format(time.RFC3339))
		return r, nil
	}
	why, err := e.checkWhy(o.Why)
	if err != nil {
		return nil, err
	}
	v, err := c.GitHubRequest(ctx, api.GHRequestIn{Binding: b, Reason: why, Repositories: ask.Repositories, Level: ask.Level, Caps: ask.Caps, TTLSeconds: o.TTL})
	if err != nil {
		return nil, err
	}
	if !safeID(v.ID) || v.Path != b.Path || v.Status != api.StatusPending && v.Status != api.StatusApproved {
		return nil, errors.New("invalid GitHub request response")
	}
	id := v.ID
	e.logf("awaiting approval for GitHub %s as %s via %s; open the approval page · Ref %s", describeAccess(ask), sanitize(b.Login), b.Path, RefCode(id))
	if v.ApproveURL != "" {
		e.logf("approve: %s", sanitize(v.ApproveURL))
	}
	if ask.HighRisk() {
		e.logf("this asks for high-risk capabilities: a red card for the owner, at most one hour")
	}
	defer func() {
		if ctx.Err() != nil {
			bg, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.GitHubCancel(bg, id)
		}
	}()
	end := time.Now().Add(min(time.Until(time.UnixMilli(v.ExpiresAt))+2*time.Minute, 24*time.Hour))
	if v.ExpiresAt == 0 {
		end = time.Now().Add(12 * time.Minute)
	}
	first := true
	for {
		if v.Status == api.StatusApproved {
			break
		}
		if !first {
			if err := sleepCtx(ctx, e.pollDelay(1000, 0)); err != nil {
				return nil, err
			}
		}
		first = false
		v, err = c.GitHubRequestStatus(ctx, id, true)
		if err != nil {
			if plainNotFound(err) {
				return nil, &DecisionError{Status: api.StatusExpired, What: "GitHub request " + RefCode(id)}
			}
			return nil, err
		}
		if v.ID != id || v.Path != b.Path {
			return nil, errors.New("GitHub request changed")
		}
		switch v.Status {
		case api.StatusPending:
			if time.Now().After(end) {
				return nil, &DecisionError{Status: api.StatusExpired, What: "GitHub request " + RefCode(id)}
			}
		case api.StatusApproved:
		default:
			return nil, &DecisionError{Status: v.Status, What: "GitHub request " + RefCode(id), OwnerNote: v.OwnerNote}
		}
	}
	g := v.Grant
	if g == nil || !safeID(g.ID) || g.Until <= e.now().UnixMilli() {
		return nil, errors.New("invalid GitHub grant")
	}
	granted := grantAccess(g)
	if !granted.Within(ask) {
		return nil, errors.New("the broker granted more than was asked for; refusing to use it")
	}
	if !ask.Within(granted) {
		e.logf("the owner narrowed the grant to %s; calls outside it will be refused", describeAccess(granted))
	}
	e.logf("GitHub grant open until %s; further `aqmas gh` calls for no more than this reuse it without asking; end it with `aqmas gh --item %s --end`", time.UnixMilli(g.Until).Local().Format(time.RFC3339), b.Path)
	return &v, nil
}

// GitHub runs `aqmas gh ... -- COMMAND` and returns the command's exit status.
func (e *Env) GitHub(ctx context.Context, o GHOptions) (int, error) {
	if len(o.Command) == 0 {
		return 0, &UsageError{Msg: "usage: aqmas gh [--item PATH] [--repo OWNER/NAME ...] [--access read|write] [--cap NAME ...] --why REASON -- COMMAND..."}
	}
	if o.Access != "" && ghaccess.LevelRank(o.Access) < 0 {
		return 0, &UsageError{Msg: "--access is read or write"}
	}
	for _, cp := range o.Caps {
		if _, ok := ghaccess.Lookup(cp); !ok {
			return 0, &UsageError{Msg: fmt.Sprintf("unknown capability %q (one of %s)", cp, strings.Join(ghaccess.CapNames(), ", "))}
		}
	}
	goos := o.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "darwin" && strings.TrimSuffix(filepath.Base(o.Command[0]), ".exe") == "gh" {
		return 0, &UsageError{Msg: GHMacOSGh}
	}
	exe, err := exec.LookPath(o.Command[0])
	if err != nil {
		return 0, err // before the owner is asked for anything
	}
	_, c, err := e.authedClient()
	if err != nil {
		return 0, err
	}
	b, err := e.ghBinding(ctx, c, o.Item)
	if err != nil {
		return 0, err
	}
	ask, err := e.ghAsk(ctx, o, b)
	if err != nil {
		return 0, err
	}
	r, err := e.ghGrant(ctx, c, b, ask, o)
	if err != nil {
		return 0, err
	}
	if o.Granted != nil {
		ga := grantAccess(r.Grant)
		*o.Granted = GHGrantInfo{Ref: RefCode(r.ID), Until: time.UnixMilli(r.Grant.Until).UTC().Format(time.RFC3339), Repositories: ga.Repositories, Level: ga.Level, Caps: ga.Caps}
	}
	p, err := e.StartGHProxy(ctx, c, r.Grant.ID)
	if err != nil {
		return 0, err
	}
	defer p.Close()
	env := GHChildEnv(e.environ(), p.URL(), p.BundleFile, p.CAFile, p.Placeholder())
	if o.Run != nil {
		return o.Run(exe, o.Command, env)
	}
	return runWithEnv(exe, o.Command, env)
}

// ghNoProxyCovers reports whether a NO_PROXY entry would send a GitHub host around the proxy.
func ghNoProxyCovers(entry string) bool {
	e := strings.ToLower(strings.TrimSpace(entry))
	if e == "*" {
		return true
	}
	if h, _, err := splitHostPortLoose(e); err == nil {
		e = h
	}
	e = strings.TrimPrefix(strings.TrimPrefix(e, "*"), ".")
	if e == "" {
		return false
	}
	for _, h := range api.GitHubHosts {
		if h == e || strings.HasSuffix(h, "."+e) {
			return true
		}
	}
	return false
}

func splitHostPortLoose(s string) (string, string, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 || strings.Contains(s[i+1:], "]") {
		return s, "", errors.New("no port")
	}
	if _, err := strconv.Atoi(s[i+1:]); err != nil {
		return s, "", err
	}
	return s[:i], s[i+1:], nil
}

// ghDropped are variables the child's environment never inherits (they are replaced).
var ghDropped = []string{"HTTPS_PROXY", "https_proxy", "GH_TOKEN", "GITHUB_TOKEN", "GH_HOST", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
	"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_TERMINAL_PROMPT", "NO_PROXY", "no_proxy", "GIT_CONFIG_COUNT"}

// GHChildEnv is the command's environment (docs/GITHUB.md §3.1): base, with the proxy, the
// CA bundle and git configuration scoped to github.com added and what they replace removed.
// placeholder is set as GH_TOKEN and GITHUB_TOKEN (never the proxy's own secret, which is in
// proxyURL only).
func GHChildEnv(base []string, proxyURL, bundle, caFile, placeholder string) []string {
	out := make([]string, 0, len(base)+24)
	noProxy := ""
	count := 0
	for _, kv := range base {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case k == "NO_PROXY" || k == "no_proxy":
			if noProxy == "" {
				noProxy = v
			}
		case k == "GIT_CONFIG_COUNT":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n < 1000 {
				count = n
			}
		}
		if slices.Contains(ghDropped, k) {
			continue
		}
		out = append(out, kv)
	}
	var keep []string
	for _, e := range strings.Split(noProxy, ",") {
		if strings.TrimSpace(e) != "" && !ghNoProxyCovers(e) {
			keep = append(keep, strings.TrimSpace(e))
		}
	}
	if len(keep) > 0 {
		np := strings.Join(keep, ",")
		out = append(out, "NO_PROXY="+np, "no_proxy="+np)
	}
	// git hands the proxy's credentials to the credential helpers ("store" after use): an
	// empty helper for the proxy's own URL keeps the bearer out of any credential store.
	proxyCred := "http://127.0.0.1"
	if u, err := url.Parse(proxyURL); err == nil && u.Host != "" {
		proxyCred = u.Scheme + "://" + u.Host
	}
	git := [][2]string{
		{"http.https://github.com/.proxy", proxyURL},
		{"http.https://github.com/.sslCAInfo", bundle},
		{"credential.https://github.com.helper", ""},
		{"credential." + proxyCred + ".helper", ""},
		{"url.https://github.com/.insteadOf", "git@github.com:"},
		{"url.https://github.com/.insteadOf", "ssh://git@github.com/"},
	}
	for i, kv := range git {
		n := count + i
		out = append(out, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", n, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n, kv[1]))
	}
	out = append(out, fmt.Sprintf("GIT_CONFIG_COUNT=%d", count+len(git)),
		"HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL,
		"SSL_CERT_FILE="+bundle, "CURL_CA_BUNDLE="+bundle, "REQUESTS_CA_BUNDLE="+bundle, "NODE_EXTRA_CA_CERTS="+caFile,
		"GIT_TERMINAL_PROMPT=0", "GH_TOKEN="+placeholder, "GITHUB_TOKEN="+placeholder, "GH_HOST=github.com")
	return out
}

// GitHubShow runs `aqmas gh --show`: the item and its bounds, no approval.
func (e *Env) GitHubShow(ctx context.Context, item string) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.ghBinding(ctx, c, item)
	if err != nil {
		return err
	}
	bd := b.Bounds
	wf := "no"
	if b.WorkflowToken {
		wf = "yes"
	}
	wild := "no"
	if bd.Wildcards {
		wild = "yes"
	}
	standing := "off"
	if bd.StandingCap > 0 {
		standing = (time.Duration(bd.StandingCap) * time.Second).String()
	}
	_, err = fmt.Fprintf(e.Stdout, "item            %s (%s)\nacts as         %s (GitHub user %d): everything done through it shows this account\nworkflow token  %s\nrepositories    %s\nlevels          %s\ncapabilities    %s\nwildcards       %s\nper request     at most %d repositories, default %s, at most %s\ndon't ask again %s\n",
		b.Path, sanitize(b.Title), sanitize(b.Login), b.UserID, wf, strings.Join(bd.Repositories, ", "), strings.Join(bd.Levels, ", "), ghCapsLine(bd.Caps), wild,
		bd.MaxRepositories, time.Duration(bd.DefaultTTL)*time.Second, time.Duration(bd.MaxTTL)*time.Second, standing)
	return err
}

func ghCapsLine(caps []string) string {
	if len(caps) == 0 {
		return "none"
	}
	out := make([]string, len(caps))
	for i, c := range caps {
		out[i] = c
		if x, ok := ghaccess.Lookup(c); ok && x.High {
			out[i] += " (high risk)"
		}
	}
	return strings.Join(out, ", ")
}

// GitHubEnd runs `aqmas gh --end`: end this host's live grants for the item.
func (e *Env) GitHubEnd(ctx context.Context, item string) error {
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	b, err := e.ghBinding(ctx, c, item)
	if err != nil {
		return err
	}
	list, err := c.GitHubGrants(ctx, b.Path)
	if err != nil {
		return err
	}
	n := 0
	for _, r := range list {
		if r.Grant == nil || !safeID(r.Grant.ID) {
			continue
		}
		err := c.GitHubEndGrant(ctx, r.Grant.ID)
		var ae *APIError
		if err != nil && !(errors.As(err, &ae) && (ae.HTTPStatus == 404 || ae.HTTPStatus == 409)) {
			return err
		}
		n++
	}
	e.logf("ended %d GitHub grant(s) for %s", n, b.Path)
	return nil
}

package vet

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// DefaultConfigPath is where `aqmasd vet` reads its configuration unless -config says otherwise.
const DefaultConfigPath = "/etc/aqmas-vet/config.toml"

// Config is the vetting service's configuration (docs/API.md, "Vetting service configuration").
// It names key files but never holds a key.
type Config struct {
	Enabled *bool  `toml:"enabled" json:"enabled"`
	Socket  string `toml:"socket" json:"socket"`
	// OperatorSocket is where the `aqmasd vet` operator commands talk to the service ("" = the
	// socket above). Under socket activation systemd creates both (aqmas-vet.socket for the
	// broker, root:aqmas 0660; aqmas-vet-operator.socket, the service's user only) and the
	// service only takes them over.
	OperatorSocket string `toml:"operator_socket" json:"operator_socket"`
	// SocketGroup is the group of a socket the service creates itself (no socket activation:
	// tests, a by-hand start). Ignored under socket activation.
	SocketGroup string `toml:"socket_group" json:"socket_group"`
	// SocketUsers and SocketUIDs are the peers (SO_PEERCRED) allowed on the socket, besides
	// the service's own uid (the operator commands). Names are resolved at start.
	SocketUsers        []string         `toml:"socket_users" json:"socket_users"`
	SocketUIDs         []int            `toml:"socket_uids" json:"socket_uids"`
	DB                 string           `toml:"db" json:"db"`
	RetentionDays      int              `toml:"retention_days" json:"retention_days"`
	EgressProxy        string           `toml:"egress_proxy" json:"egress_proxy"`
	MaxQueueAgeSeconds int              `toml:"max_queue_age_seconds" json:"max_queue_age_seconds"`
	Anthropic          *AnthropicConfig `toml:"anthropic" json:"anthropic,omitempty"`
	OpenAI             *OpenAIConfig    `toml:"openai" json:"openai,omitempty"`
	Local              *LocalConfig     `toml:"local" json:"local,omitempty"`
	Prices             map[string]Price `toml:"prices" json:"prices"`
}

// AnthropicConfig is the [anthropic] section.
type AnthropicConfig struct {
	Enabled        *bool  `toml:"enabled" json:"enabled"`
	BaseURL        string `toml:"base_url" json:"base_url"`
	Model          string `toml:"model" json:"model"`
	Effort         string `toml:"effort" json:"effort"`
	MaxTokens      int    `toml:"max_tokens" json:"max_tokens"`
	Key            string `toml:"key" json:"-"`
	TimeoutSeconds int    `toml:"timeout_seconds" json:"timeout_seconds"`
	Concurrency    int    `toml:"concurrency" json:"concurrency"`
	// AllowInsecureBaseURL permits an http:// base_url. Tests only.
	AllowInsecureBaseURL bool `toml:"allow_insecure_base_url" json:"allow_insecure_base_url"`
}

// OpenAIConfig is the [openai] section.
type OpenAIConfig struct {
	Enabled         *bool  `toml:"enabled" json:"enabled"`
	BaseURL         string `toml:"base_url" json:"base_url"`
	Model           string `toml:"model" json:"model"`
	ReasoningEffort string `toml:"reasoning_effort" json:"reasoning_effort"`
	MaxOutputTokens int    `toml:"max_output_tokens" json:"max_output_tokens"`
	Key             string `toml:"key" json:"-"`
	TimeoutSeconds  int    `toml:"timeout_seconds" json:"timeout_seconds"`
	Concurrency     int    `toml:"concurrency" json:"concurrency"`
	// Auth is how the vetter authenticates: "key" (an API key file, the default) or "chatgpt"
	// (the owner's ChatGPT plan through "Sign in with ChatGPT", see chatgpt.go).
	Auth string `toml:"auth" json:"auth"`
	// TokenFile is where `aqmasd vet chatgpt-login` stores the sign-in and the service keeps it
	// refreshed (auth = "chatgpt"). It must be writable by the service's user.
	TokenFile string `toml:"token_file" json:"token_file"`
	// AuthURL is the ChatGPT sign-in issuer. Tests only; the default is OpenAI's.
	AuthURL string `toml:"auth_url" json:"auth_url"`
	// AllowInsecureBaseURL permits an http:// base_url (and auth_url). Tests only.
	AllowInsecureBaseURL bool `toml:"allow_insecure_base_url" json:"allow_insecure_base_url"`
}

// chatgpt reports whether the OpenAI vetter uses the ChatGPT sign-in instead of an API key.
func (o *OpenAIConfig) chatgpt() bool { return o != nil && o.Auth == AuthChatGPT }

// LocalConfig is the [local] section (llama-server).
type LocalConfig struct {
	Enabled        *bool  `toml:"enabled" json:"enabled"`
	BaseURL        string `toml:"base_url" json:"base_url"`
	Model          string `toml:"model" json:"model"`
	ModelSHA256    string `toml:"model_sha256" json:"model_sha256"`
	TLSPinSHA256   string `toml:"tls_pin_sha256" json:"tls_pin_sha256"`
	Key            string `toml:"key" json:"-"`
	TimeoutSeconds int    `toml:"timeout_seconds" json:"timeout_seconds"`
	Concurrency    int    `toml:"concurrency" json:"concurrency"`
	MaxTokens      int    `toml:"max_tokens" json:"max_tokens"`
	// AllowInsecureBaseURL permits an http:// base_url. Tests only.
	AllowInsecureBaseURL bool `toml:"allow_insecure_base_url" json:"allow_insecure_base_url"`
}

// Price is one [prices."<vetter>/<model>"] table, USD per million tokens.
type Price struct {
	Version    string  `toml:"version" json:"version"`
	Input      float64 `toml:"input" json:"input"`
	Output     float64 `toml:"output" json:"output"`
	CacheRead  float64 `toml:"cache_read" json:"cache_read"`
	CacheWrite float64 `toml:"cache_write" json:"cache_write"`
}

// vetterSettings is one configured vetter, whatever its section looks like.
type vetterSettings struct {
	name        string
	enabled     bool
	baseURL     string
	model       string
	keyRef      string
	timeout     time.Duration
	concurrency int
	params      map[string]string // the adapter parameters and their configured values
	modelDigest string
	tlsPin      []byte
	tokenFile   string // auth = "chatgpt": the sign-in file
	authURL     string // auth = "chatgpt": the issuer
}

func on(b *bool) bool { return b == nil || *b }

// LoadConfig reads and checks the configuration at path. Unknown keys are refused.
func LoadConfig(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("vet config: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("vet config: unknown keys: %s", strings.Join(keys, ", "))
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("vet config: %w", err)
	}
	return &c, nil
}

func (c *Config) check() error {
	if c.Socket == "" {
		c.Socket = "/run/aqmas-vet/vet.sock"
	}
	if c.DB == "" {
		c.DB = "/var/lib/aqmas-vet/vet.db"
	}
	if !filepath.IsAbs(c.Socket) || !filepath.IsAbs(c.DB) || (c.OperatorSocket != "" && !filepath.IsAbs(c.OperatorSocket)) {
		return errors.New("socket, operator_socket and db must be absolute paths")
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = vetapi.DefaultRetentionDays
	}
	if c.RetentionDays < 1 || c.RetentionDays > vetapi.MaxRetentionDays {
		return fmt.Errorf("retention_days must be 1..%d", vetapi.MaxRetentionDays)
	}
	if c.MaxQueueAgeSeconds == 0 {
		c.MaxQueueAgeSeconds = 1800
	}
	if c.MaxQueueAgeSeconds < 1 || c.MaxQueueAgeSeconds > 86400 {
		return errors.New("max_queue_age_seconds must be 1..86400")
	}
	if c.EgressProxy != "" {
		u, err := url.Parse(c.EgressProxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("egress_proxy must be http://host:port or https://host:port")
		}
	}
	if a := c.Anthropic; a != nil {
		def(&a.BaseURL, "https://api.anthropic.com")
		mt, to := callLimits(a.Effort)
		defInt(&a.MaxTokens, mt)
		defInt(&a.TimeoutSeconds, to)
		defInt(&a.Concurrency, 2)
		if err := checkVetter("anthropic", on(a.Enabled), a.AllowInsecureBaseURL, a.BaseURL, a.Model, a.TimeoutSeconds, a.Concurrency, a.MaxTokens); err != nil {
			return err
		}
	}
	if o := c.OpenAI; o != nil {
		def(&o.BaseURL, "https://api.openai.com")
		mt, to := callLimits(o.ReasoningEffort)
		defInt(&o.MaxOutputTokens, mt)
		defInt(&o.TimeoutSeconds, to)
		defInt(&o.Concurrency, 2)
		if err := checkVetter("openai", on(o.Enabled), o.AllowInsecureBaseURL, o.BaseURL, o.Model, o.TimeoutSeconds, o.Concurrency, o.MaxOutputTokens); err != nil {
			return err
		}
		switch o.Auth {
		case "", AuthKey:
			o.Auth = AuthKey
			if o.TokenFile != "" || o.AuthURL != "" {
				return errors.New(`openai.token_file and openai.auth_url go with auth = "chatgpt"`)
			}
		case AuthChatGPT:
			if o.Key != "" {
				return errors.New(`openai.key is not used with auth = "chatgpt": remove it (and its LoadCredential= line)`)
			}
			def(&o.TokenFile, DefaultTokenFile)
			def(&o.AuthURL, chatgptIssuer)
			if !o.AllowInsecureBaseURL && strings.TrimRight(o.BaseURL, "/") != OpenAIBaseURL {
				return errors.New(`openai.base_url must be ` + OpenAIBaseURL + ` with auth = "chatgpt": the plan's token is sent nowhere else`)
			}
			if !filepath.IsAbs(o.TokenFile) {
				return errors.New("openai.token_file must be an absolute path")
			}
			u, err := url.Parse(o.AuthURL)
			if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimRight(u.Path, "/") != "" ||
				(u.Scheme != "https" && (u.Scheme != "http" || !o.AllowInsecureBaseURL)) {
				return errors.New("openai.auth_url must be an https origin")
			}
			o.AuthURL = strings.TrimRight(o.AuthURL, "/")
		default:
			return fmt.Errorf(`openai.auth must be "key" or "chatgpt", not %q`, o.Auth)
		}
	}
	if l := c.Local; l != nil {
		defInt(&l.MaxTokens, 512)
		defInt(&l.TimeoutSeconds, 60)
		defInt(&l.Concurrency, 1)
		if err := checkVetter("local", on(l.Enabled), l.AllowInsecureBaseURL, l.BaseURL, l.Model, l.TimeoutSeconds, l.Concurrency, l.MaxTokens); err != nil {
			return err
		}
		if l.TLSPinSHA256 != "" {
			if _, err := parsePin(l.TLSPinSHA256); err != nil {
				return err
			}
		}
	}
	for _, uid := range c.SocketUIDs {
		if uid < 0 {
			return errors.New("socket_uids must not be negative")
		}
	}
	for k, p := range c.Prices {
		v, m, ok := strings.Cut(k, "/")
		if !ok || m == "" || (v != vetapi.VetterAnthropic && v != vetapi.VetterOpenAI) {
			return fmt.Errorf("prices.%q: the name must be anthropic/<model> or openai/<model>", k)
		}
		if p.Input < 0 || p.Output < 0 || p.CacheRead < 0 || p.CacheWrite < 0 {
			return fmt.Errorf("prices.%q: negative price", k)
		}
	}
	return nil
}

// clientSocket is the socket the operator commands use.
func (c *Config) clientSocket() string {
	if c.OperatorSocket != "" {
		return c.OperatorSocket
	}
	return c.Socket
}

// stripURL removes userinfo, query and fragment from a URL, for logs and snapshots.
func stripURL(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return "[unparsable]"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

// redacted is the configuration as recorded in a run's config_json: no keys (Config never
// holds one; key references are omitted) and no proxy credentials.
func (c *Config) redacted() Config {
	r := *c
	r.EgressProxy = stripURL(c.EgressProxy)
	if c.Anthropic != nil {
		a := *c.Anthropic
		a.BaseURL = stripURL(a.BaseURL)
		r.Anthropic = &a
	}
	if c.OpenAI != nil {
		o := *c.OpenAI
		o.BaseURL = stripURL(o.BaseURL)
		r.OpenAI = &o
	}
	if c.Local != nil {
		l := *c.Local
		l.BaseURL = stripURL(l.BaseURL)
		r.Local = &l
	}
	return r
}

// peerUIDs resolves the uids allowed to connect to the socket: socket_users, socket_uids and
// the service's own uid.
func (c *Config) peerUIDs() (map[int]bool, error) {
	ids := map[int]bool{os.Getuid(): true}
	for _, uid := range c.SocketUIDs {
		ids[uid] = true
	}
	for _, name := range c.SocketUsers {
		u, err := user.Lookup(name)
		if err != nil {
			return nil, fmt.Errorf("socket_users: %w", err)
		}
		uid, err := strconv.Atoi(u.Uid)
		if err != nil {
			return nil, fmt.Errorf("socket_users: %s has uid %q", name, u.Uid)
		}
		ids[uid] = true
	}
	return ids, nil
}

// callLimits are a cloud vetter's default token limit and timeout for its effort, when the
// configuration sets none (an explicit max_tokens / max_output_tokens / timeout_seconds wins).
// Thinking counts against the token limit and takes time, so the model's own default effort
// (none configured; high on some models) and high and above get room: 16000 tokens and 120 s.
// Votes are shadow-only and made by the vetting service's own workers after the broker has
// handed the input over without waiting, so a slower vote never holds up a request.
func callLimits(effort string) (maxTokens, timeoutSeconds int) {
	switch effort {
	case "", "medium", "high", "xhigh", "max":
		return 16000, 120
	}
	return 4096, 30
}

func def(s *string, v string) {
	if *s == "" {
		*s = v
	}
}

func defInt(i *int, v int) {
	if *i == 0 {
		*i = v
	}
}

func checkVetter(name string, enabled, insecure bool, base, model string, timeout, conc, maxTok int) error {
	if !enabled {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%s.base_url must be an https URL without credentials or query", name)
	}
	if u.Scheme == "http" && !insecure {
		return fmt.Errorf("%s.base_url must be https (allow_insecure_base_url is for tests only)", name)
	}
	if model == "" {
		return fmt.Errorf("%s.model is required", name)
	}
	if timeout < 1 || timeout > 600 {
		return fmt.Errorf("%s.timeout_seconds must be 1..600", name)
	}
	if conc < 1 || conc > 16 {
		return fmt.Errorf("%s.concurrency must be 1..16", name)
	}
	if maxTok < 1 || maxTok > 200000 {
		return fmt.Errorf("%s: the token limit must be 1..200000", name)
	}
	return nil
}

func parsePin(s string) ([]byte, error) {
	s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "sha256:"))
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("local.tls_pin_sha256 must be 64 hex digits")
	}
	return b, nil
}

// vetters returns the vetters the configuration describes, in vetapi.Vetters order.
func (c *Config) vetters() []vetterSettings {
	var out []vetterSettings
	if a := c.Anthropic; a != nil {
		p := map[string]string{"max_tokens": fmt.Sprint(a.MaxTokens)}
		if a.Effort != "" {
			p["effort"] = a.Effort
		}
		out = append(out, vetterSettings{name: vetapi.VetterAnthropic, enabled: on(a.Enabled), baseURL: strings.TrimRight(a.BaseURL, "/"),
			model: a.Model, keyRef: a.Key, timeout: time.Duration(a.TimeoutSeconds) * time.Second, concurrency: a.Concurrency, params: p})
	}
	if o := c.OpenAI; o != nil {
		p := map[string]string{"max_output_tokens": fmt.Sprint(o.MaxOutputTokens)}
		if o.ReasoningEffort != "" {
			p["reasoning_effort"] = o.ReasoningEffort
		}
		vs := vetterSettings{name: vetapi.VetterOpenAI, enabled: on(o.Enabled), baseURL: strings.TrimRight(o.BaseURL, "/"),
			model: o.Model, keyRef: o.Key, timeout: time.Duration(o.TimeoutSeconds) * time.Second, concurrency: o.Concurrency, params: p}
		if o.chatgpt() {
			// Logged with every call (params_json), so the data says which calls ran on the plan.
			p["auth"] = AuthChatGPT
			vs.tokenFile, vs.authURL = o.TokenFile, o.AuthURL
		}
		out = append(out, vs)
	}
	if l := c.Local; l != nil {
		p := map[string]string{"max_tokens": fmt.Sprint(l.MaxTokens), "temperature": "0", "seed": "1"}
		v := vetterSettings{name: vetapi.VetterLocal, enabled: on(l.Enabled), baseURL: strings.TrimRight(l.BaseURL, "/"),
			model: l.Model, keyRef: l.Key, timeout: time.Duration(l.TimeoutSeconds) * time.Second, concurrency: l.Concurrency, params: p,
			modelDigest: l.ModelSHA256}
		if l.TLSPinSHA256 != "" {
			v.tlsPin, _ = parsePin(l.TLSPinSHA256)
		}
		out = append(out, v)
	}
	return out
}

// readKey reads a key: a bare name is a file in $CREDENTIALS_DIRECTORY, anything else must be an
// absolute path. Whitespace around the key is trimmed. The key is never logged.
func readKey(ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	var p string
	switch {
	case filepath.IsAbs(ref):
		p = ref
	case !strings.ContainsRune(ref, '/') && ref != "." && ref != "..":
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return "", fmt.Errorf("key %q: CREDENTIALS_DIRECTORY is not set", ref)
		}
		p = filepath.Join(dir, ref)
	default:
		return "", fmt.Errorf("key %q: a bare name or an absolute path", ref)
	}
	f, err := os.Open(p)
	if err != nil {
		return "", fmt.Errorf("key %q: %w", ref, errors.Unwrap(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", fmt.Errorf("key %q: unreadable", ref)
	}
	k := strings.TrimSpace(string(b))
	clear(b)
	return k, nil
}

// killSwitch is root's `enabled` switch, re-read whenever the configuration file changes. A file
// that cannot be read or parsed counts as off.
type killSwitch struct {
	path string
	log  *slog.Logger

	mu      sync.Mutex
	mod     time.Time
	size    int64
	enabled bool
	seen    bool
}

func (k *killSwitch) Enabled() bool {
	st, err := os.Stat(k.path)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		if k.enabled || !k.seen {
			k.log.Warn("vet config unreadable: vetting off", "err", err)
		}
		k.enabled, k.seen = false, true
		k.mod = time.Time{}
		return false
	}
	if k.seen && st.ModTime().Equal(k.mod) && st.Size() == k.size {
		return k.enabled
	}
	var c struct {
		Enabled *bool `toml:"enabled"`
	}
	was := k.enabled
	if _, err := toml.DecodeFile(k.path, &c); err != nil {
		k.log.Warn("vet config unparsable: vetting off", "err", err)
		k.enabled = false
	} else {
		k.enabled = on(c.Enabled)
	}
	if k.seen && was != k.enabled {
		k.log.Info("vet config switch changed", "enabled", k.enabled)
	}
	k.mod, k.size, k.seen = st.ModTime(), st.Size(), true
	return k.enabled
}

package maint

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// LLM vetting from the web UI (docs/LLM-VETTING.md §1, docs/SETUP.md): the runner installs, changes
// and removes the shadow vetting service. Its parameters are the complete desired configuration,
// in fixed key order; the API keys travel only as sealed secrets.

const (
	TaskVetting       = "vetting-setup"
	TaskVettingRemove = "vetting-remove"
	// GroupVetting places the two tasks on Settings → Shadow votes.
	GroupVetting = "vetting"
)

// VettingSpecs are the two tasks' fixed descriptions (appended to Specs).
var VettingSpecs = []Spec{
	{ID: TaskVetting, Group: GroupVetting, Title: "Set up LLM vetting",
		Summary: "Installs the shadow vetting service on this machine, or changes its settings: its own account, configuration, API keys and units, and the broker's connection to it. Keys travel sealed to the runner; the broker never sees them.",
		Steps: []string{"Check the settings, and that every enabled vetter has a key (pasted now or stored before)",
			"Create the aqmas-vet account if it is missing (in no group but its own)",
			"Sign the OpenAI vetter out of ChatGPT when it switches to an API key",
			"Write the configuration and the keys (root only) to /etc/aqmas-vet",
			"Install the service and its two sockets (made by systemd: the broker's one root:aqmas 0660), then start it and check it answers",
			"Set [vetting] socket in the broker's configuration, restart the broker and check that it reaches the service"},
		Reversible: "Yes: “Remove LLM vetting”, or run it again with other settings. The previous configuration is kept under /var/lib/aqmas-backups, and the broker's previous configuration is restored if it is unhealthy afterwards.",
		Secrets:    []string{"anthropic_key", "openai_key", "local_key"},
		Warning:    "Restarts the broker: every open bucket closes and every approval window ends."},
	{ID: TaskVettingRemove, Group: GroupVetting, Title: "Remove LLM vetting",
		Summary: "Stops and removes the vetting service: the broker's [vetting] socket, the units, the configuration and the API keys, and the ChatGPT sign-in (revoked at OpenAI). The shadow votes recorded so far are kept or deleted as you choose. Run it again to finish an interrupted removal or to delete votes kept earlier.",
		Steps: []string{"Remove [vetting] socket and restart the broker", "Sign the vetter out of ChatGPT (revoked at OpenAI) and delete the sign-in, if there is one",
			"Stop and disable the service and its sockets; remove their units", "Delete /etc/aqmas-vet (configuration and keys)",
			"Delete the shadow votes (/var/lib/aqmas-vet) and the aqmas-vet account, unless you keep them"},
		Reversible: "Set it up again; the keys have to be entered again. Deleted votes are gone.",
		Warning:    "Restarts the broker: every open bucket closes and every approval window ends."},
}

func init() { Specs = append(Specs, VettingSpecs...) }

// VetPrice is a cloud vetter's price, US dollars per million tokens, as decimal text ("" =
// none). It is optional (decision 261201-100000-02): empty, the vetting service uses its
// built-in price for the model (vetapi.BuiltinPrices) or logs the cost as unknown; entered, it
// overrides the built-in one and needs at least the input and output price.
type VetPrice struct {
	Input      string `json:"input"`
	Output     string `json:"output"`
	CacheRead  string `json:"cache_read"`
	CacheWrite string `json:"cache_write"`
}

// VetAnthropic is the Anthropic vetter: always an API key.
type VetAnthropic struct {
	Enabled bool     `json:"enabled"`
	Model   string   `json:"model"`
	Effort  string   `json:"effort"`
	Price   VetPrice `json:"price"`
}

// VetOpenAI is the OpenAI vetter: an API key ("key") or the owner's ChatGPT plan ("chatgpt").
type VetOpenAI struct {
	Enabled bool     `json:"enabled"`
	Auth    string   `json:"auth"`
	Model   string   `json:"model"`
	Effort  string   `json:"effort"` // reasoning_effort
	Price   VetPrice `json:"price"`  // empty on the plan
}

// VetLocal is the local llama-server vetter.
type VetLocal struct {
	Enabled     bool   `json:"enabled"`
	BaseURL     string `json:"base_url"`
	Model       string `json:"model"`
	TLSPin      string `json:"tls_pin_sha256"`
	ModelSHA256 string `json:"model_sha256"`
}

// VettingParams is the complete desired configuration of the vetting service. The key flags
// say which keys follow as sealed secrets; a vetter whose flag is false keeps its stored key.
type VettingParams struct {
	Anthropic     VetAnthropic `json:"anthropic"`
	OpenAI        VetOpenAI    `json:"openai"`
	Local         VetLocal     `json:"local"`
	EgressProxy   string       `json:"egress_proxy"`
	RetentionDays int          `json:"retention_days"`
	AnthropicKey  bool         `json:"anthropic_key"`
	OpenAIKey     bool         `json:"openai_key"`
	LocalKey      bool         `json:"local_key"`
}

// VettingRemoveParams: KeepData keeps /var/lib/aqmas-vet (the recorded votes) and the account.
type VettingRemoveParams struct {
	KeepData bool `json:"keep_data"`
}

func (VettingRemoveParams) validate() error { return nil }

var (
	vetModelRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)
	vetEffortRE = regexp.MustCompile(`^[a-z]{0,16}$`)
	// One spelling per number (no trailing zeros), so that the price reads back as signed.
	vetPriceRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})(\.[0-9]{0,5}[1-9])?$`)
	vetHex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	vetHostRE  = `([A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?`
	vetLocalRE = regexp.MustCompile(`^https://` + vetHostRE + `(/[A-Za-z0-9._~-]+)*$`)
	vetProxyRE = regexp.MustCompile(`^https?://` + vetHostRE + `$`)
)

// portOK: a URL that passed one of the patterns has a port in range (or none).
func portOK(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n >= 1 && n <= 65535
	}
	return true
}

func (p VetPrice) empty() bool { return p == VetPrice{} }

func (p VetPrice) check(who, model string) error {
	for _, v := range []string{p.Input, p.Output, p.CacheRead, p.CacheWrite} {
		if v != "" && !vetPriceRE.MatchString(v) {
			return errors.New(who + ": a price is a decimal number of US dollars per million tokens, like 2 or 0.25 (no trailing zeros)")
		}
	}
	if p.CacheRead == "0" || p.CacheWrite == "0" {
		return errors.New(who + ": leave a cache price empty for none")
	}
	if !p.empty() && (p.Input == "" || p.Output == "") {
		return errors.New(who + ": an entered price needs at least the input and output price (US dollars per million tokens); leave every price empty to use the built-in one")
	}
	if model == "" && !p.empty() {
		return errors.New(who + ": a price belongs to a model: enter the model too")
	}
	return nil
}

func checkModel(who, model string, enabled bool) error {
	if model == "" && !enabled {
		return nil
	}
	if !vetModelRE.MatchString(model) {
		return errors.New(who + ": the model is the provider's model ID (letters, digits and . _ : / @ + -)")
	}
	return nil
}

func (p VettingParams) validate() error {
	a, o, l := p.Anthropic, p.OpenAI, p.Local
	if !a.Enabled && !o.Enabled && !l.Enabled {
		return errors.New("enable at least one vetter (or remove LLM vetting instead)")
	}
	if err := checkModel("anthropic", a.Model, a.Enabled); err != nil {
		return err
	}
	if !vetEffortRE.MatchString(a.Effort) || !vetEffortRE.MatchString(o.Effort) {
		return errors.New("the effort is one lowercase word, or empty")
	}
	if err := a.Price.check("anthropic", a.Model); err != nil {
		return err
	}
	switch o.Auth {
	case "key":
		if err := o.Price.check("openai", o.Model); err != nil {
			return err
		}
	case "chatgpt":
		if !o.Price.empty() {
			return errors.New("openai: on the ChatGPT plan calls cost nothing in money: leave the price empty")
		}
	default:
		return errors.New(`openai: auth is "key" (an API key) or "chatgpt" (your ChatGPT plan)`)
	}
	if err := checkModel("openai", o.Model, o.Enabled); err != nil {
		return err
	}
	if err := checkModel("local", l.Model, l.Enabled); err != nil {
		return err
	}
	if l.BaseURL != "" || l.Enabled {
		if !vetLocalRE.MatchString(l.BaseURL) || !portOK(l.BaseURL) {
			return errors.New("local: the address is https://host[:port] of the llama-server")
		}
	}
	if l.TLSPin != "" && !vetHex64RE.MatchString(l.TLSPin) {
		return errors.New("local: the certificate pin is 64 lowercase hex digits (SHA-256 of the server certificate)")
	}
	if l.ModelSHA256 != "" && !vetHex64RE.MatchString(l.ModelSHA256) {
		return errors.New("local: the model digest is 64 lowercase hex digits")
	}
	if p.EgressProxy != "" && (!vetProxyRE.MatchString(p.EgressProxy) || !portOK(p.EgressProxy)) {
		return errors.New("the egress proxy is http://host:port (no credentials, no path)")
	}
	if p.RetentionDays < 1 || p.RetentionDays > 3650 {
		return errors.New("retention_days must be between 1 and 3650")
	}
	switch {
	case p.AnthropicKey && !a.Enabled:
		return errors.New("an Anthropic key for a vetter that is not enabled")
	case p.OpenAIKey && (!o.Enabled || o.Auth != "key"):
		return errors.New("an OpenAI key for a vetter that is not enabled with an API key")
	case p.LocalKey && !l.Enabled:
		return errors.New("a local key for a vetter that is not enabled")
	}
	return nil
}

// capWithoutPrice says which enabled API-key vetter has a monthly spending cap (caps: the
// broker's, USD per month by provider) but no price to count with: none entered and none
// built in for its model. A cap cannot apply to calls of unknown cost, so that combination is
// refused (decision 261201-100000-03). "" when there is none.
func capWithoutPrice(p VettingParams, caps map[string]int) string {
	check := func(vetter, who, model string, price VetPrice, on bool) string {
		if !on || caps[vetter] <= 0 || !price.empty() {
			return ""
		}
		if _, ok := vetapi.LookupBuiltinPrice(vetter, model); ok {
			return ""
		}
		return fmt.Sprintf("%s: a monthly spending cap of USD %d is set, and no price is known for the model %s (it is not in the built-in table): enter its price under “Override prices”, or remove the cap on the Shadow votes page first", who, caps[vetter], model)
	}
	if m := check(vetapi.VetterAnthropic, "Anthropic", p.Anthropic.Model, p.Anthropic.Price, p.Anthropic.Enabled); m != "" {
		return m
	}
	return check(vetapi.VetterOpenAI, "OpenAI", p.OpenAI.Model, p.OpenAI.Price, p.OpenAI.Enabled && p.OpenAI.Auth == "key")
}

// vettingSecretNames are the keys a VettingParams carries, sorted.
func vettingSecretNames(p VettingParams) []string {
	var out []string
	if p.AnthropicKey {
		out = append(out, "anthropic_key")
	}
	if p.LocalKey {
		out = append(out, "local_key")
	}
	if p.OpenAIKey {
		out = append(out, "openai_key")
	}
	return out
}

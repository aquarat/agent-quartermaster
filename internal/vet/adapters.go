package vet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// maxResponse is the most of a response body that is read and logged.
const maxResponse = 1 << 20

// vetter is one configured provider with its key and HTTP client. The adapters speak raw HTTPS
// (not the vendor SDKs) so that the exact request and response bytes are logged and replayable.
type vetter struct {
	vetterSettings
	key     string
	chatgpt *chatgptAuth // auth = "chatgpt": the plan's token instead of key
	client  *http.Client

	mu     sync.Mutex
	models map[string]modelCheck // local only: the /v1/models check per model id
}

type modelCheck struct {
	at     time.Time
	listed bool
}

// paramNames lists the adapter parameters a replay may set, per vetter.
var paramNames = map[string][]string{
	vetapi.VetterAnthropic: {"effort", "max_tokens"},
	vetapi.VetterOpenAI:    {"reasoning_effort", "max_output_tokens"},
	vetapi.VetterLocal:     {"max_tokens", "temperature", "seed"},
}

func newVetter(s vetterSettings, key, proxy string) (*vetter, error) {
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		// Never http.ProxyFromEnvironment: a stray variable must not redirect provider traffic.
		Proxy: nil,
	}
	if proxy != "" && s.name != vetapi.VetterLocal {
		u, err := url.Parse(proxy)
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	if len(s.tlsPin) > 0 {
		pin := s.tlsPin
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Chain verification is replaced by the pin: only the certificate with that digest is
			// accepted (the local server's certificate is usually self-signed).
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("no server certificate")
				}
				h := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if !bytes.Equal(h[:], pin) {
					return errors.New("server certificate does not match tls_pin_sha256")
				}
				return nil
			},
		}
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &vetter{vetterSettings: s, key: key, client: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, models: map[string]modelCheck{}}, nil
}

func (v *vetter) cloud() bool { return v.name != vetapi.VetterLocal }

// callable: a plan vetter only while it is signed in and its sign-in was not refused; every
// other registered vetter always.
func (v *vetter) callable() bool { return v.chatgpt == nil || v.chatgpt.ready() }

// mergeParams returns the call's parameters: the configured ones with a replay's overrides.
func (v *vetter) mergeParams(over map[string]string) (map[string]string, error) {
	p := make(map[string]string, len(v.params)+len(over))
	for k, val := range v.params {
		p[k] = val
	}
	for k, val := range over {
		ok := false
		for _, n := range paramNames[v.name] {
			ok = ok || n == k
		}
		if !ok {
			return nil, fmt.Errorf("%s takes the parameters %s, not %q", v.name, strings.Join(paramNames[v.name], ", "), k)
		}
		switch k {
		case "max_tokens", "max_output_tokens":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 200000 {
				return nil, fmt.Errorf("%s must be 1..200000", k)
			}
		case "temperature":
			f, err := strconv.ParseFloat(val, 64)
			if err != nil || f < 0 || f > 2 {
				return nil, errors.New("temperature must be 0..2")
			}
		case "seed":
			if _, err := strconv.ParseInt(val, 10, 64); err != nil {
				return nil, errors.New("seed must be an integer")
			}
		case "effort", "reasoning_effort":
			if val == "" || len(val) > 32 {
				return nil, fmt.Errorf("%s must be a short word", k)
			}
		}
		p[k] = val
	}
	return p, nil
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type schemaFormat struct {
	Type   string          `json:"type"`
	Schema json.RawMessage `json:"schema"`
}

type namedSchema struct {
	Type   string          `json:"type,omitempty"`
	Name   string          `json:"name"`
	Schema json.RawMessage `json:"schema"`
	Strict bool            `json:"strict"`
}

// buildBody builds the exact request body for one call.
func (v *vetter) buildBody(model string, params map[string]string, system, user string) ([]byte, error) {
	atoi := func(k string) int { n, _ := strconv.Atoi(params[k]); return n }
	switch v.name {
	case vetapi.VetterAnthropic:
		type output struct {
			Effort string       `json:"effort,omitempty"`
			Format schemaFormat `json:"format"`
		}
		return marshalBody(struct {
			Model        string    `json:"model"`
			MaxTokens    int       `json:"max_tokens"`
			System       string    `json:"system"`
			Messages     []message `json:"messages"`
			OutputConfig output    `json:"output_config"`
		}{model, atoi("max_tokens"), system, []message{{"user", user}},
			output{params["effort"], schemaFormat{"json_schema", verdictSchema}}})
	case vetapi.VetterOpenAI:
		type effort struct {
			Effort string `json:"effort"`
		}
		type text struct {
			Format namedSchema `json:"format"`
		}
		var r *effort
		if e := params["reasoning_effort"]; e != "" {
			r = &effort{e}
		}
		return marshalBody(struct {
			Model           string  `json:"model"`
			Instructions    string  `json:"instructions"`
			Input           string  `json:"input"`
			Store           bool    `json:"store"`
			MaxOutputTokens int     `json:"max_output_tokens"`
			Reasoning       *effort `json:"reasoning,omitempty"`
			Text            text    `json:"text"`
		}{model, system, user, false, atoi("max_output_tokens"), r,
			text{namedSchema{Type: "json_schema", Name: "aqmas_vet_verdict", Schema: verdictSchema, Strict: true}}})
	case vetapi.VetterLocal:
		temp, _ := strconv.ParseFloat(params["temperature"], 64)
		seed, _ := strconv.ParseInt(params["seed"], 10, 64)
		type kwargs struct {
			EnableThinking bool `json:"enable_thinking"`
		}
		type respFormat struct {
			Type       string      `json:"type"`
			JSONSchema namedSchema `json:"json_schema"`
		}
		return marshalBody(struct {
			Model              string     `json:"model"`
			Messages           []message  `json:"messages"`
			Temperature        float64    `json:"temperature"`
			Seed               int64      `json:"seed"`
			MaxTokens          int        `json:"max_tokens"`
			CachePrompt        bool       `json:"cache_prompt"`
			ChatTemplateKwargs kwargs     `json:"chat_template_kwargs"`
			ResponseFormat     respFormat `json:"response_format"`
		}{model, []message{{"system", system}, {"user", user}}, temp, seed, atoi("max_tokens"), true, kwargs{false},
			respFormat{"json_schema", namedSchema{Name: "aqmas_vet_verdict", Schema: verdictSchema, Strict: true}}})
	}
	return nil, fmt.Errorf("unknown vetter %q", v.name)
}

func (v *vetter) endpoint() string {
	switch v.name {
	case vetapi.VetterAnthropic:
		return v.baseURL + "/v1/messages"
	case vetapi.VetterOpenAI:
		return v.baseURL + "/v1/responses"
	}
	return v.baseURL + "/v1/chat/completions"
}

// credential returns the header values of the call's credential. For the ChatGPT plan that may
// mean a token refresh, so it runs before the call's own deadline starts.
func (v *vetter) credential(ctx context.Context) (http.Header, string, error) {
	hd := http.Header{}
	switch {
	case v.chatgpt != nil:
		tok, err := v.chatgpt.access(ctx)
		if err != nil {
			return nil, "", err
		}
		hd.Set("Authorization", "Bearer "+tok)
		return hd, tok, nil
	case v.name == vetapi.VetterAnthropic:
		hd.Set("x-api-key", v.key)
		hd.Set("anthropic-version", "2023-06-01")
	default:
		hd.Set("Authorization", "Bearer "+v.key)
	}
	return hd, "", nil
}

// exchange is one HTTP exchange's result.
type exchange struct {
	status     int
	body       []byte
	tlsPeer    string
	err        error
	timedOut   bool
	connected  bool // a connection was obtained: the request may have reached the provider
	retryAfter bool // the answer carried Retry-After
	signIn     bool // no credential to send (the ChatGPT sign-in is missing or failed): nothing was sent
	// bearer is the plan's access token the call carried (never logged): a 401 invalidates it
	// only while it is still the current one.
	bearer string
}

// do sends one request (no retry). The body is at most maxResponse bytes.
func (v *vetter) do(ctx context.Context, method, u string, body []byte) exchange {
	// The credential first: a ChatGPT token refresh must neither eat the call's time nor be cut
	// by its deadline half-way through a rotation.
	hd, bearer, err := v.credential(ctx)
	if err != nil {
		return exchange{err: err, signIn: true}
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return exchange{err: err}
	}
	for k, vs := range hd {
		req.Header[k] = vs
	}
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	req.Header.Set("accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return exchange{err: err, timedOut: ctx.Err() != nil || isTimeout(err), connected: connected.Load(), bearer: bearer}
	}
	defer resp.Body.Close()
	x := exchange{status: resp.StatusCode, connected: true, retryAfter: resp.Header.Get("Retry-After") != "", bearer: bearer}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		h := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		x.tlsPeer = hex.EncodeToString(h[:])
	}
	x.body, err = io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		x.err, x.timedOut = err, ctx.Err() != nil || isTimeout(err)
	}
	return x
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// retryable reports whether an attempt certainly did not reach the provider (or was refused
// before any work), so that a second attempt cannot double a call: a connection that could
// not be made (dial, proxy, TLS handshake), HTTP 429, or 503 with Retry-After. Never a
// timeout, another 5xx, or an error once a connection carried the request.
func retryable(x exchange) bool {
	switch {
	case x.timedOut, x.signIn:
		return false
	case x.err != nil:
		return !x.connected
	}
	return x.status == http.StatusTooManyRequests || (x.status == http.StatusServiceUnavailable && x.retryAfter)
}

// unanswered reports whether a request may have been processed, and billed, although no answer
// came back: a timeout or another error once a connection carried the request. These are the
// transport errors retryable never allows a second attempt for.
func unanswered(x exchange) bool {
	return x.err != nil && x.connected && !x.signIn
}

// outputLimit is the most output tokens a call with these parameters can be billed for: its
// max_tokens or max_output_tokens (thinking counts against both).
func (v *vetter) outputLimit(params map[string]string) int {
	k := "max_tokens"
	if v.name == vetapi.VetterOpenAI {
		k = "max_output_tokens"
	}
	n, _ := strconv.Atoi(params[k])
	return max(n, 0)
}

// retryable is retryable() for this vetter: on the ChatGPT plan a 429 that says the plan's limit
// is reached (or the account or request is not eligible) is final, as OpenCode treats it.
func (v *vetter) retryable(x exchange) bool {
	if v.chatgpt != nil && x.err == nil && planRefusal(x.body) {
		return false
	}
	return retryable(x)
}

// result is what a call produced, before it is a row.
type result struct {
	outcome       string
	verdict       *vetapi.Verdict
	modelReturned string
	providerID    string
	stopReason    string
	inTok, outTok int
	cacheRead     int
	cacheWrite    int
	errText       string
}

// interpret reads a 200 response body. model is the model that was requested.
func (v *vetter) interpret(model string, body []byte) result {
	switch v.name {
	case vetapi.VetterAnthropic:
		var r struct {
			ID         string `json:"id"`
			Model      string `json:"model"`
			StopReason string `json:"stop_reason"`
			Content    []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage struct {
				InputTokens   int `json:"input_tokens"`
				OutputTokens  int `json:"output_tokens"`
				CacheRead     int `json:"cache_read_input_tokens"`
				CacheCreation int `json:"cache_creation_input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return result{outcome: "schema", errText: "response is not JSON"}
		}
		res := result{modelReturned: r.Model, providerID: r.ID, stopReason: r.StopReason, inTok: r.Usage.InputTokens,
			outTok: r.Usage.OutputTokens, cacheRead: r.Usage.CacheRead, cacheWrite: r.Usage.CacheCreation}
		text, found := "", false
		for _, c := range r.Content {
			if c.Type == "text" {
				text, found = c.Text, true
				break
			}
		}
		switch {
		case !modelMatches(model, r.Model, false):
			res.outcome = "model-mismatch"
		case r.StopReason == "refusal":
			res.outcome = "refusal"
		case r.StopReason == "max_tokens":
			res.outcome = "truncated"
		case !found:
			res.outcome = "schema"
		default:
			res.verdict = verdictOrNil(text, &res)
		}
		return res
	case vetapi.VetterOpenAI:
		var r struct {
			ID                string `json:"id"`
			Model             string `json:"model"`
			Status            string `json:"status"`
			IncompleteDetails *struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
			Output []struct {
				Type    string `json:"type"`
				Content []struct {
					Type    string `json:"type"`
					Text    string `json:"text"`
					Refusal string `json:"refusal"`
				} `json:"content"`
			} `json:"output"`
			Usage struct {
				InputTokens        int `json:"input_tokens"`
				OutputTokens       int `json:"output_tokens"`
				InputTokensDetails struct {
					CachedTokens int `json:"cached_tokens"`
				} `json:"input_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return result{outcome: "schema", errText: "response is not JSON"}
		}
		res := result{modelReturned: r.Model, providerID: r.ID, stopReason: r.Status, inTok: r.Usage.InputTokens,
			outTok: r.Usage.OutputTokens, cacheRead: r.Usage.InputTokensDetails.CachedTokens}
		if r.IncompleteDetails != nil && r.IncompleteDetails.Reason != "" {
			res.stopReason += ":" + r.IncompleteDetails.Reason
		}
		text, found, refused := "", false, false
		for _, o := range r.Output {
			if o.Type != "message" {
				continue
			}
			for _, c := range o.Content {
				switch c.Type {
				case "refusal":
					refused = true
				case "output_text":
					if !found {
						text, found = c.Text, true
					}
				}
			}
		}
		switch {
		case !modelMatches(model, r.Model, false):
			res.outcome = "model-mismatch"
		case refused:
			res.outcome = "refusal"
		case r.Status == "incomplete":
			res.outcome = "truncated"
		case !found || r.Status != "completed":
			res.outcome = "schema"
		default:
			res.verdict = verdictOrNil(text, &res)
		}
		return res
	default:
		var r struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Message      struct {
					Content string `json:"content"`
					Refusal string `json:"refusal"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return result{outcome: "schema", errText: "response is not JSON"}
		}
		res := result{modelReturned: r.Model, providerID: r.ID, inTok: r.Usage.PromptTokens, outTok: r.Usage.CompletionTokens}
		if len(r.Choices) == 0 {
			res.outcome = "schema"
			return res
		}
		ch := r.Choices[0]
		res.stopReason = ch.FinishReason
		switch {
		case !modelMatches(model, r.Model, true):
			res.outcome = "model-mismatch"
		case ch.Message.Refusal != "":
			res.outcome = "refusal"
		case ch.FinishReason == "length":
			res.outcome = "truncated"
		default:
			res.verdict = verdictOrNil(ch.Message.Content, &res)
		}
		return res
	}
}

func verdictOrNil(text string, res *result) *vetapi.Verdict {
	v, ok := parseVerdict(text)
	if !ok {
		res.outcome = "schema"
		return nil
	}
	res.outcome = "ok"
	return v
}

// modelMatches reports whether the returned model is the requested one. Providers may return a
// dated variant ("<model>-2026-11-01" or "<model>-20261101"), which counts as the same model.
// llama-server may leave the field empty (the /v1/models check covers it).
func modelMatches(requested, returned string, emptyOK bool) bool {
	if returned == requested || (emptyOK && returned == "") {
		return true
	}
	rest, ok := strings.CutPrefix(returned, requested+"-")
	if !ok || rest == "" {
		return false
	}
	for _, c := range rest {
		if (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// checkModel runs the local /v1/models check when it is due (first use, then hourly). It
// returns whether the model is listed, and an error when the check could not be made.
func (v *vetter) checkModel(ctx context.Context, model string, now time.Time, every time.Duration) (bool, error) {
	v.mu.Lock()
	c, ok := v.models[model]
	v.mu.Unlock()
	if ok && now.Sub(c.at) < every {
		return c.listed, nil
	}
	x := v.do(ctx, http.MethodGet, v.baseURL+"/v1/models", nil)
	if x.err != nil {
		return false, fmt.Errorf("models check: %w", x.err)
	}
	if x.status != http.StatusOK {
		return false, fmt.Errorf("models check: HTTP %d", x.status)
	}
	var r struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name  string `json:"name"`
			Model string `json:"model"`
		} `json:"models"`
	}
	if err := json.Unmarshal(x.body, &r); err != nil {
		return false, errors.New("models check: answer is not JSON")
	}
	listed := false
	for _, d := range r.Data {
		listed = listed || d.ID == model
	}
	for _, m := range r.Models {
		listed = listed || m.Name == model || m.Model == model
	}
	v.mu.Lock()
	v.models[model] = modelCheck{at: now, listed: listed}
	v.mu.Unlock()
	return listed, nil
}

// cost computes a call's cost in micro-USD: USD per million tokens is micro-USD per token,
// rounded per bucket. Anthropic's input_tokens exclude cached tokens; OpenAI's include them.
func cost(vetterName string, p Price, r result) int64 {
	bucket := func(tokens int, price float64) int64 {
		return int64(float64(tokens)*price + 0.5)
	}
	switch vetterName {
	case vetapi.VetterAnthropic:
		return bucket(r.inTok, p.Input) + bucket(r.outTok, p.Output) + bucket(r.cacheRead, p.CacheRead) + bucket(r.cacheWrite, p.CacheWrite)
	case vetapi.VetterOpenAI:
		in := max(r.inTok-r.cacheRead, 0)
		return bucket(in, p.Input) + bucket(r.cacheRead, p.CacheRead) + bucket(r.outTok, p.Output)
	}
	return 0
}

package vetapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// ErrDisabled is returned when the vetting service refuses an input because vetting is off for
// its scope (409 {"error":"disabled"}).
var ErrDisabled = errors.New("vetting disabled for this scope")

// Client talks to the vetting service over its Unix socket. The zero Timeout means 1 s for
// inputs and labels (the broker never waits longer) and 10 s for everything else.
type Client struct {
	Socket  string
	Timeout time.Duration
	hc      *http.Client
}

// NewClient returns a client for the socket at path.
func NewClient(path string) *Client {
	c := &Client{Socket: path}
	c.hc = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}}
	return c
}

// apiError is the error body of the vetting service.
type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// APIError is an answer of the vetting service that is not a success: it was reached.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return "vetting service: " + e.Message }

func (c *Client) do(ctx context.Context, method, path string, timeout time.Duration, in, out any) error {
	if c.Timeout > 0 {
		timeout = c.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://vet"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e apiError
		_ = json.Unmarshal(raw, &e)
		if resp.StatusCode == http.StatusConflict && e.Error == "disabled" {
			return ErrDisabled
		}
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
		return &APIError{Status: resp.StatusCode, Code: e.Error, Message: e.Message}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

const (
	fast = time.Second
	slow = 10 * time.Second
)

// PostInput hands one input over (POST /v1/inputs).
func (c *Client) PostInput(ctx context.Context, in Input) error {
	return c.do(ctx, http.MethodPost, "/v1/inputs", fast, map[string]any{"input": in}, nil)
}

// PostLabel attaches an outcome (POST /v1/labels).
func (c *Client) PostLabel(ctx context.Context, l Label) error {
	return c.do(ctx, http.MethodPost, "/v1/labels", fast, l, nil)
}

// KnownSince lists the input IDs held for inputs created at or after since.
func (c *Client) KnownSince(ctx context.Context, since time.Time) ([]string, error) {
	var k Known
	err := c.do(ctx, http.MethodGet, "/v1/inputs/known?since="+url.QueryEscape(since.UTC().Format(time.RFC3339)), slow, nil, &k)
	return k.IDs, err
}

// PutSettings pushes the effective opt-in (PUT /v1/scopes).
func (c *Client) PutSettings(ctx context.Context, s Settings) error {
	return c.do(ctx, http.MethodPut, "/v1/scopes", slow, s, nil)
}

// Health reads GET /v1/health.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var h Health
	err := c.do(ctx, http.MethodGet, "/v1/health", slow, nil, &h)
	return h, err
}

// Summary reads GET /v1/summary. q carries from, to and scope (scope may be repeated).
func (c *Client) Summary(ctx context.Context, q url.Values) (Summary, error) {
	var s Summary
	err := c.do(ctx, http.MethodGet, "/v1/summary?"+q.Encode(), slow, nil, &s)
	return s, err
}

// Cases reads GET /v1/cases. q carries filter, kind, vetter, from, to, scope, limit.
func (c *Client) Cases(ctx context.Context, q url.Values) ([]CaseSummary, error) {
	var out []CaseSummary
	err := c.do(ctx, http.MethodGet, "/v1/cases?"+q.Encode(), slow, nil, &out)
	return out, err
}

// Case reads GET /v1/cases/{input_id}.
func (c *Client) Case(ctx context.Context, inputID string) (Case, error) {
	var out Case
	err := c.do(ctx, http.MethodGet, "/v1/cases/"+url.PathEscape(inputID), slow, nil, &out)
	return out, err
}

// StartRun starts a replay (POST /v1/runs).
func (c *Client) StartRun(ctx context.Context, r ReplayRequest) (string, error) {
	var out struct {
		RunID string `json:"run_id"`
	}
	err := c.do(ctx, http.MethodPost, "/v1/runs", slow, r, &out)
	return out.RunID, err
}

// Runs lists runs (GET /v1/runs).
func (c *Client) Runs(ctx context.Context) ([]Run, error) {
	var out []Run
	err := c.do(ctx, http.MethodGet, "/v1/runs", slow, nil, &out)
	return out, err
}

// Compare compares two runs (GET /v1/runs/{a}/compare?with=b).
func (c *Client) Compare(ctx context.Context, a, b string) (Compare, error) {
	var out Compare
	err := c.do(ctx, http.MethodGet, "/v1/runs/"+url.PathEscape(a)+"/compare?with="+url.QueryEscape(b), slow, nil, &out)
	return out, err
}

// Export streams GET /v1/export (NDJSON, one Record per line) to w. start, when not nil, is
// called once the service has answered 200 and before the first byte is copied (a caller that
// relays the stream sets its own response headers there).
func (c *Client) Export(ctx context.Context, q url.Values, w io.Writer, start func()) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://vet/v1/export?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vetting service: export answered %s", resp.Status)
	}
	if start != nil {
		start()
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

// chatgptWait bounds a sign-in's finish or sign-out: code exchange, ID-token keys, revocation
// and one test call. It stays under the broker's web write timeout.
const chatgptWait = 55 * time.Second

// ChatGPTStart starts a ChatGPT sign-in (POST /v1/chatgpt/start).
func (c *Client) ChatGPTStart(ctx context.Context) (ChatGPTStart, error) {
	var out ChatGPTStart
	err := c.do(ctx, http.MethodPost, "/v1/chatgpt/start", slow, struct{}{}, &out)
	return out, err
}

// ChatGPTFinish finishes a sign-in with the address the browser was sent to
// (POST /v1/chatgpt/finish).
func (c *Client) ChatGPTFinish(ctx context.Context, f ChatGPTFinish) (ChatGPTResult, error) {
	var out ChatGPTResult
	err := c.do(ctx, http.MethodPost, "/v1/chatgpt/finish", chatgptWait, f, &out)
	return out, err
}

// ChatGPTSignOut removes and revokes the sign-in (POST /v1/chatgpt/signout).
func (c *Client) ChatGPTSignOut(ctx context.Context) (ChatGPTResult, error) {
	var out ChatGPTResult
	err := c.do(ctx, http.MethodPost, "/v1/chatgpt/signout", chatgptWait, struct{}{}, &out)
	return out, err
}

// modelsWait bounds a model list: the vetting service reads a few pages from the provider.
const modelsWait = 30 * time.Second

// Models lists the models a vetter's stored credential can use (GET /v1/models?vetter=V). An
// older service answers 404 (an *APIError with Status 404).
func (c *Client) Models(ctx context.Context, vetter string) (ModelList, error) {
	var out ModelList
	err := c.do(ctx, http.MethodGet, "/v1/models?vetter="+url.QueryEscape(vetter), modelsWait, nil, &out)
	return out, err
}

// Purge deletes shadow data (POST /v1/purge).
func (c *Client) Purge(ctx context.Context, p PurgeRequest) (PurgeResult, error) {
	var out PurgeResult
	err := c.do(ctx, http.MethodPost, "/v1/purge", slow, p, &out)
	return out, err
}

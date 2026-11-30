package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The agent API of the GitHub proxy (docs/API.md "GitHub proxy"): the item's binding,
// requests and grants, and the proxy route ANY /gh/{host}/{path}.

// GHProxyPrefix is the agent-API path of the GitHub proxy.
const GHProxyPrefix = "/gh/"

// GHForwardHeaders are the request headers the local proxy passes on (docs/API.md); every
// other header, Authorization and Cookie included, is dropped.
var GHForwardHeaders = []string{"Accept", "Accept-Encoding", "Content-Type", "Content-Encoding", "Git-Protocol", "User-Agent", "X-Github-Api-Version", "If-None-Match", "If-Modified-Since", "Range"}

// GHRefusedError is a request the broker refused before any card (outside the item's
// bounds), or one this CLI refuses for the same reason: exit 3, do not retry.
type GHRefusedError struct{ Msg string }

func (e *GHRefusedError) Error() string { return "refused: " + e.Msg }

// GitHubItem resolves the GitHub item (path "" = the host's only one).
func (c *APIClient) GitHubItem(ctx context.Context, path string) (api.GHBinding, error) {
	var b api.GHBinding
	p := "/v2/github/item"
	if path != "" {
		p += "?path=" + url.QueryEscape(path)
	}
	err := c.do(ctx, http.MethodGet, p, nil, &b)
	return b, err
}

// GitHubRequest files a request.
func (c *APIClient) GitHubRequest(ctx context.Context, in api.GHRequestIn) (api.GHRequest, error) {
	var out api.GHRequest
	err := c.do(ctx, http.MethodPost, "/v2/github/requests", in, &out)
	var ae *APIError
	if errors.As(err, &ae) && ae.HTTPStatus == http.StatusForbidden && ae.Code == api.ErrForbidden {
		return out, &GHRefusedError{Msg: sanitize(ae.Message)}
	}
	return out, err
}

// GitHubRequestStatus long-polls a request (wait 0 = no long-poll).
func (c *APIClient) GitHubRequestStatus(ctx context.Context, id string, wait bool) (api.GHRequest, error) {
	var out api.GHRequest
	q := ""
	if wait {
		q = "?wait=25s"
	}
	err := c.do(ctx, http.MethodGet, "/v2/github/requests/"+url.PathEscape(id)+q, nil, &out)
	return out, err
}

// GitHubCancel withdraws a pending request.
func (c *APIClient) GitHubCancel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/v2/github/requests/"+url.PathEscape(id)+"/cancel", struct{}{}, nil)
}

// GitHubGrants lists this host's live grants for an item.
func (c *APIClient) GitHubGrants(ctx context.Context, path string) ([]api.GHRequest, error) {
	var out api.GHGrantList
	err := c.do(ctx, http.MethodGet, "/v2/github/grants?path="+url.QueryEscape(path), nil, &out)
	return out.Grants, err
}

// GitHubEndGrant ends one grant early.
func (c *APIClient) GitHubEndGrant(ctx context.Context, grant string) error {
	return c.do(ctx, http.MethodPost, "/v2/github/grants/"+url.PathEscape(grant)+"/end", struct{}{}, nil)
}

// ghPathOK accepts an escaped origin-form path: printable ASCII without space, '?' and '#'.
func ghPathOK(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > 8192 {
		return false
	}
	return !strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '?' || r == '#' })
}

func ghQueryOK(q string) bool {
	return len(q) <= 8192 && !strings.ContainsFunc(q, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '#' })
}

// GHCall is one call the local proxy forwards to aqmasd.
type GHCall struct {
	Host          string // github.com, api.github.com or uploads.github.com
	Method        string
	Path          string // escaped, as the tool sent it
	Query         string // raw, without "?"
	Header        http.Header
	Body          io.Reader // nil: no body
	ContentLength int64     // -1 unknown
	Grant         string
}

// GitHubForward sends one call through ANY /gh/{host}/{path} with mTLS. The body streams
// both ways (no overall timeout: the caller's context bounds it). The caller closes the
// response body.
func (c *APIClient) GitHubForward(ctx context.Context, gc *GHCall) (*http.Response, error) {
	if !slices.Contains(api.GitHubHosts, gc.Host) {
		return nil, &UsageError{Msg: "not a GitHub host: " + sanitize(gc.Host)}
	}
	if !ghPathOK(gc.Path) || !ghQueryOK(gc.Query) {
		return nil, &UsageError{Msg: "invalid path or query"}
	}
	u, err := url.Parse(c.base)
	if err != nil {
		return nil, err
	}
	// Opaque keeps the escaped path exactly as given (no re-encoding by net/url).
	u.Opaque = GHProxyPrefix + gc.Host + gc.Path
	u.RawQuery = gc.Query
	body := gc.Body
	if body == nil {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, gc.Method, "", body)
	if err != nil {
		return nil, err
	}
	req.URL = u
	req.Host = u.Host
	if gc.Body == nil {
		req.ContentLength = 0
	} else {
		req.ContentLength = gc.ContentLength
	}
	for _, k := range GHForwardHeaders {
		if v := gc.Header.Values(k); len(v) > 0 {
			req.Header[http.CanonicalHeaderKey(k)] = slices.Clone(v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "aqmas/"+Version)
	}
	req.Header.Set(api.HeaderGHGrant, gc.Grant)
	resp, err := c.proxyHTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &UnreachableError{Err: fmt.Errorf("%s %s%s%s: %w", gc.Method, GHProxyPrefix, gc.Host, sanitize(gc.Path), err)}
	}
	return resp, nil
}

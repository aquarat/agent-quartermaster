package workload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// Client makes a principal's calls to aqmasd's agent API. HTTP must present the host's client
// certificate (the enrolment the principal is bound to); Key is the principal's own key.
type Client struct {
	HTTP *http.Client
	Base string // https://bastion:8443
	ID   string // the principal's ID (NewID while proposing)
	Key  ed25519.PrivateKey
	Now  func() time.Time // nil: time.Now
}

// StatusError is a non-2xx answer from aqmasd.
type StatusError struct {
	Status int
	Err    api.Error
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("aqmasd answered %d %s: %s", e.Status, e.Err.Code, e.Err.Message)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Do makes one signed call. in is marshalled as the body (nil: none); out receives a 2xx
// answer.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	return c.do(ctx, method, path, in, NewNonce(), out)
}

func (c *Client) do(ctx context.Context, method, path string, in any, nonce string, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(api.HeaderWorkloadAuth, SignCall(c.Key, c.ID, method, req.URL.RequestURI(), body, c.now(), nonce))
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &StatusError{Status: resp.StatusCode}
		_ = json.Unmarshal(b, &e.Err)
		return e
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Propose asks the owner to approve this key as a principal (c.ID must be NewID).
func (c *Client) Propose(ctx context.Context, in api.WorkloadPrincipalIn) (api.WorkloadPrincipal, error) {
	var out api.WorkloadPrincipal
	if c.ID != NewID {
		return out, errors.New("a proposal is signed under the ID \"new\"")
	}
	in.PublicKey = Encode(c.Key.Public().(ed25519.PublicKey))
	err := c.Do(ctx, http.MethodPost, "/v2/workload/principals", in, &out)
	return out, err
}

// Principal reads a proposal or a principal of this host (wait: long-poll up to 25 s).
func (c *Client) Principal(ctx context.Context, id string, wait time.Duration) (api.WorkloadPrincipal, error) {
	var out api.WorkloadPrincipal
	err := c.Do(ctx, http.MethodGet, "/v2/workload/principals/"+url.PathEscape(id)+waitQuery(wait), nil, &out)
	return out, err
}

// CreateWorkload binds a fresh workload to proof, a key the launcher made for it and keeps
// outside the job.
func (c *Client) CreateWorkload(ctx context.Context, organisation, project, label string, proof ed25519.PrivateKey) (api.Workload, error) {
	var out api.Workload
	nonce := NewNonce()
	pub := Encode(proof.Public().(ed25519.PublicKey))
	in := api.WorkloadIn{Organisation: organisation, Project: project, Label: label, ProofKey: pub,
		ProofPoP: Encode(ed25519.Sign(proof, BindMessage(c.ID, pub, nonce)))}
	err := c.do(ctx, http.MethodPost, "/v2/workloads", in, nonce, &out)
	return out, err
}

// RequestGrant asks for a grant for one workload; the owner decides on a card.
func (c *Client) RequestGrant(ctx context.Context, workload string, in api.WorkloadGrantIn) (api.WorkloadGrant, error) {
	var out api.WorkloadGrant
	err := c.Do(ctx, http.MethodPost, "/v2/workloads/"+url.PathEscape(workload)+"/grants", in, &out)
	return out, err
}

// Grant reads a grant (wait: long-poll up to 25 s while it is pending).
func (c *Client) Grant(ctx context.Context, id string, wait time.Duration) (api.WorkloadGrant, error) {
	var out api.WorkloadGrant
	err := c.Do(ctx, http.MethodGet, "/v2/workload-grants/"+url.PathEscape(id)+waitQuery(wait), nil, &out)
	return out, err
}

// List reads the launcher, its workloads that have not ended and their grant requests and
// grants in force (0.24.0).
func (c *Client) List(ctx context.Context) (api.WorkloadList, error) {
	var out api.WorkloadList
	err := c.Do(ctx, http.MethodGet, "/v2/workloads", nil, &out)
	return out, err
}

// EndWorkload ends a workload and every grant it holds.
func (c *Client) EndWorkload(ctx context.Context, workload string) (api.Workload, error) {
	var out api.Workload
	err := c.Do(ctx, http.MethodPost, "/v2/workloads/"+url.PathEscape(workload)+"/end", struct{}{}, &out)
	return out, err
}

func waitQuery(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("?wait=%ds", int(d/time.Second))
}

// ---- the resource side ----

// ErrUnavailable wraps every failure to get a decision: the resource must refuse.
var ErrUnavailable = errors.New("workload check unavailable")

// Checker asks aqmasd whether one request may be served. It keeps no cache: every request
// needs its own fresh proof and its own answer, and any failure to get one is a refusal.
type Checker struct {
	Client *Client // a resource principal's client
}

// Check returns aqmasd's decision. err is non-nil (wrapping ErrUnavailable) whenever no
// well-formed decision arrived; the caller must then refuse the request.
func (k *Checker) Check(ctx context.Context, proof, resource, op string, body []byte) (api.WorkloadCheck, error) {
	var out api.WorkloadCheck
	in := api.WorkloadCheckIn{Proof: proof, Resource: resource, Operation: op, BodySHA256: BodySHA256(body)}
	if err := k.Client.Do(ctx, http.MethodPost, "/v2/workload/check", in, &out); err != nil {
		return api.WorkloadCheck{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if out.Allow == (out.Reason != "") {
		return api.WorkloadCheck{}, fmt.Errorf("%w: malformed answer", ErrUnavailable)
	}
	return out, nil
}

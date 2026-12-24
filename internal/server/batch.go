package server

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/execspec"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"net/http"
	"slices"
	"strings"
)

type ordinaryChoice struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	TTL    int    `json:"ttl_seconds"`
}

func (s *Server) ordinary(ctx context.Context, q *store.Q, sess string, pk int64, c ordinaryChoice) (canon.Action, error) {
	var empty canon.Action
	if c.Action != "approve" && c.Action != "deny" || c.Action == "deny" && c.TTL != 0 || c.Action == "approve" && c.TTL < 1 {
		return empty, errBad("expected a finite approval or denial")
	}
	a, err := s.buildActionQ(ctx, q, "request", c.ID, api.ChallengeRequest{Action: c.Action, TTLSeconds: c.TTL})
	if err != nil {
		return empty, err
	}
	if a.OrgID == "" || q.IsOrgOwner(ctx, a.OrgID, sess, pk, s.now()) != nil {
		return empty, errForbidden("scoped approver required")
	}
	r, err := q.GetRequest(ctx, c.ID)
	if err != nil {
		return empty, err
	}
	if r.Kind != api.KindSSH && r.Kind != api.KindCloudflare && r.Kind != api.KindExec || a.Kind != r.Kind {
		return empty, errConflict("this decision requires an individual passkey tap")
	}
	if !ordinaryRisk(a, r, s.highRisk(r)) {
		return empty, errConflict("this decision requires an individual passkey tap")
	}
	return a, nil
}
func ordinaryRisk(a canon.Action, r *store.Request, high bool) bool {
	if r.TTLRequested <= 0 || r.TTLRequested > a.SoftCap || a.TTLSeconds > a.SoftCap || a.TTLSeconds > a.HardCap || a.Indefinite || a.StandingIndefinite || a.BeyondSoft || a.StandingBeyondSoft || a.StandingSeconds != 0 || a.StandingHours != 0 {
		return false
	}
	switch a.Kind {
	case "ssh":
		return !high && r.LoginUser != "root" && a.LoginUser != "root"
	case "cloudflare":
		return a.Mode == "proxy" && (a.Scope == "cf.read" || a.Scope == "cf.cache.purge")
	case "exec":
		// The high tier (root, high-risk target, interpreter, privilege) is never batched or
		// confirmed under a window: each one is an individual tap. Neither is a command with
		// stdin: its bytes are shown, and their digest checked, only on an individual card
		// (as the page's checkOrdinary).
		return !high && a.LoginUser != "root" && !execspec.High(execspec.SplitFlags(a.ExecFlags)) && a.StdinBytes == 0
	}
	return false
}
func (s *Server) applyOrdinary(ctx context.Context, q *store.Q, sess string, pk int64, text, who string) error {
	sg, err := canon.Parse(text)
	if err != nil || sg.V != 2 || sg.Object != "request" {
		return errBad("invalid scoped decision")
	}
	want, err := s.ordinary(ctx, q, sess, pk, ordinaryChoice{sg.ID, sg.Action.Action, sg.TTLSeconds})
	if err != nil || want != sg.Action {
		return errConflict("request or authority changed; review again")
	}
	if err = s.applyQ(context.WithValue(ctx, sessionBindingKey{}, sess), q, sg, pk, who); err != nil {
		return err
	}
	return q.Audit(ctx, s.now(), "owner", "decision_evidence", "request:"+sg.ID, who+" canonical="+text)
}
func (s *Server) approvalRoutes(m *http.ServeMux) {
	s.sealedEndpoint(m, "POST /api/ui/seal/batch/challenge", s.batchBegin)
	s.sealedEndpoint(m, "POST /api/ui/seal/batch/finish", s.batchFinish)
	s.windowRoutes(m)
}

// batchItem is one selected decision: a request (v2 canonical item) or, since 0.15.0, an
// env release (v3 "env" review item; decision 261202-003000-01-env-groups).
type batchItem struct {
	ordinaryChoice
	env      bool
	describe bool // since 0.18.0, a description proposal accepted as proposed (v3 "vault")
}

func (s *Server) batchBegin(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Items    []ordinaryChoice `json:"items"`
		Env      []ordinaryChoice `json:"env"`
		Describe []ordinaryChoice `json:"describe"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	all := make([]batchItem, 0, len(in.Items)+len(in.Env)+len(in.Describe))
	for _, c := range in.Items {
		all = append(all, batchItem{c, false, false})
	}
	for _, c := range in.Env {
		all = append(all, batchItem{c, true, false})
	}
	for _, c := range in.Describe {
		all = append(all, batchItem{c, false, true})
	}
	if len(all) < 1 || len(all) > 10 {
		return nil, errBad("select one to ten requests")
	}
	slices.SortFunc(all, func(a, b batchItem) int { return strings.Compare(a.ID, b.ID) })
	var org, title string
	host := int64(-1)
	items := []string{}
	var needs []bucketNeed
	described := map[string]bool{}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		pk, err := q.SessionPasskeyID(ctx, sess)
		if err != nil {
			return err
		}
		for i, c := range all {
			var text, o, t string
			var n []bucketNeed
			if c.describe {
				// Opens nothing.
				var set string
				if text, o, set, err = s.describeBatchItem(ctx, q, sess, pk, c.ordinaryChoice); err != nil {
					return err
				}
				// Accepting one ends the item's others: one proposal per item in a batch.
				if described[set] {
					return errBad("two proposals for the same item: accept one of them (in the batch or on its card) and the other ends")
				}
				described[set] = true
				vo, err := q.VaultOrg(ctx, o)
				if err != nil {
					return err
				}
				t = vo.Title
			} else if c.env {
				var h int64
				if text, o, h, n, err = s.envOrdinaryItem(ctx, q, sess, pk, c.ordinaryChoice); err != nil {
					return err
				}
				// Env releases of one host only: a batch is "this host's stack", not a sweep.
				if host >= 0 && h != host {
					return errBad("env releases of one host per batch")
				}
				host = h
				vo, err := q.VaultOrg(ctx, o)
				if err != nil {
					return err
				}
				t = vo.Title
			} else {
				a, err := s.ordinary(ctx, q, sess, pk, c.ordinaryChoice)
				if err != nil {
					return err
				}
				o, t = a.OrgID, a.OrgTitle
				if n, err = s.decisionNeeds(ctx, q, a); err != nil {
					return err
				}
				if text, err = canon.Build(a, canon.NewNonce(), s.now()); err != nil {
					return err
				}
			}
			if i > 0 && (all[i-1].ID == c.ID || o != org) {
				return errBad("duplicate or mixed-organisation selection")
			}
			org, title = o, t
			needs = append(needs, n...)
			items = append(items, text)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	m := s.reviewFields("batch", "decide", ids.Secret(32))
	m["items"], err = reviewJSON(items)
	if err != nil {
		return nil, err
	}
	m["org_id"], m["org_title"], m["count"] = org, title, len(items)
	text, err := reviewJSON(m)
	if err != nil || len(text) > 32<<10 {
		return nil, errBad("batch exceeds 32 KiB; split it")
	}
	// The union of the items' buckets: at most two scopes in one tap.
	return s.beginTap(ctx, sess, "batch", "decide", text, needs, nil)
}
func (s *Server) batchFinish(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.DecideRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	c, pk, settle, err := s.takeReview(ctx, sess, "batch", in)
	if err != nil {
		return nil, err
	}
	defer func() { settle(err == nil) }()
	var b struct {
		ID, Items           string
		Count               int
		Epoch, Installation string
		Org                 string `json:"org_id"`
	}
	var items []string
	epoch := s.seal.opens.Epoch()
	if json.Unmarshal([]byte(c.Canonical), &b) != nil || b.Epoch != encodeID(epoch[:]) || b.Installation != encodeID(s.seal.installation[:]) || json.Unmarshal([]byte(b.Items), &items) != nil || len(items) != b.Count || b.Count < 1 || b.Count > 10 {
		err = errConflict("stale batch")
		return nil, err
	}
	err = s.store.Tx(ctx, func(q *store.Q) error {
		if err := s.sealOwner(ctx, q, sess, pk); err != nil {
			return err
		}
		last := ""
		who := fmt.Sprintf("batch=%s signed by %s", b.ID, s.passkeyRef(ctx, q, pk))
		host := int64(-1)
		for _, text := range items {
			if isDescribeItem(text) {
				id, org, err := s.applyDescribeBatch(ctx, q, sess, pk, text, who)
				if err != nil {
					return err
				}
				if org != b.Org || id <= last {
					return errBad("invalid batch member")
				}
				last = id
				continue
			}
			if isEnvItem(text) {
				id, org, h, err := s.applyEnvOrdinary(ctx, q, sess, pk, text, who)
				if err != nil {
					return err
				}
				if org != b.Org || id <= last || host >= 0 && h != host {
					return errBad("invalid batch member")
				}
				last, host = id, h
				continue
			}
			sg, err := canon.Parse(text)
			if err != nil || sg.OrgID != b.Org || sg.ID <= last {
				return errBad("invalid batch member")
			}
			last = sg.ID
			if err = s.applyOrdinary(ctx, q, sess, pk, text, who); err != nil {
				return err
			}
		}
		return q.Audit(ctx, s.now(), "owner", "batch_decide", "batch:"+b.ID, c.Canonical+" assertion="+string(in.Assertion))
	})
	if err != nil {
		return nil, err
	}
	s.bcast.notify()
	// What was applied, member by member, from the texts that were signed.
	for i, text := range items {
		s.notify.Send("aqmas: batch", batchMemberNotice(text, fmt.Sprintf("in batch %s (%d of %d)", ref(b.ID), i+1, b.Count)), s.cfg.PublicBaseURL+"/")
	}
	return api.OK{OK: true}, nil
}

// envOrdinaryItem is an env release decision a Batch may carry: approve with a finite
// duration no longer than the request's and the set's soft cap, no "don't ask again", or
// deny; never `aqmas get` (one secret printed) nor an indefinite request. It returns the
// signed item (the same v3 "env" text an individual card signs), the organisation, the
// host and the buckets the approval opens.
func (s *Server) envOrdinaryItem(ctx context.Context, q *store.Q, sess string, pk int64, c ordinaryChoice) (string, string, int64, []bucketNeed, error) {
	in, meta, v, host, err := s.envOrdinary(ctx, q, sess, pk, c)
	if err != nil {
		return "", "", 0, nil, err
	}
	var needs []bucketNeed
	if in.Action == "approve" {
		if needs, err = s.envApproveNeeds(ctx, q, in); err != nil {
			return "", "", 0, nil, err
		}
	}
	text, err := s.envText(in, meta, envset.Outcome{})
	return text, v.Org, host, needs, err
}

func (s *Server) envOrdinary(ctx context.Context, q *store.Q, sess string, pk int64, c ordinaryChoice) (envChoice, string, envset.Release, int64, error) {
	in := envChoice{ID: c.ID, Action: c.Action, TTL: c.TTL}
	var none envset.Release
	if c.Action != "approve" && c.Action != "deny" || c.Action == "deny" && c.TTL != 0 || c.Action == "approve" && c.TTL < 1 {
		return in, "", none, 0, errBad("expected a finite approval or denial")
	}
	meta, err := s.envReview(ctx, q, sess, pk, in)
	if err != nil {
		return in, "", none, 0, err
	}
	v, host, err := q.EnvRelease(ctx, c.ID, false)
	if err != nil {
		return in, "", none, 0, err
	}
	if v.Mode == "get" || v.TTL <= 0 || c.Action == "approve" && v.Soft > 0 && c.TTL > v.Soft {
		return in, "", none, 0, errConflict("this decision requires an individual passkey tap")
	}
	return in, meta, v, host, nil
}

// isEnvItem: a batch item that is a v3 env review (a request item is a v2 canonical).
func isEnvItem(text string) bool {
	var m struct {
		V      int    `json:"v"`
		Object string `json:"object"`
	}
	return json.Unmarshal([]byte(text), &m) == nil && m.V == 3 && m.Object == "env"
}

// applyEnvOrdinary applies one signed env item of a batch, after checking it is exactly
// what the store gives now.
func (s *Server) applyEnvOrdinary(ctx context.Context, q *store.Q, sess string, pk int64, text, who string) (string, string, int64, error) {
	var m struct {
		envChoice
		Metadata     string
		Epoch        seal.ID
		Installation seal.ID
	}
	if json.Unmarshal([]byte(text), &m) != nil || m.Epoch != s.seal.opens.Epoch() || m.Installation != s.seal.installation || m.Standing != 0 || m.Drop != nil || m.Rename != nil {
		return "", "", 0, errBad("invalid env batch member")
	}
	in, meta, v, host, err := s.envOrdinary(ctx, q, sess, pk, ordinaryChoice{m.ID, m.Action, m.TTL})
	if err != nil {
		return "", "", 0, err
	}
	if want, err := s.envText(in, meta, envset.Outcome{}); err != nil || meta != m.Metadata || !sameReview(want, text) {
		return "", "", 0, errConflict("env release changed; review again")
	}
	if in.Action == "approve" {
		err = q.DecideEnv(ctx, in.ID, "approved", ids.New(), in.TTL, s.now().Add(secs(in.TTL)).UnixMilli())
	} else {
		err = q.DecideEnv(ctx, in.ID, "denied", "", 0, 0)
	}
	if err != nil {
		return "", "", 0, errConflict("decision no longer available")
	}
	return in.ID, v.Org, host, q.Audit(ctx, s.now(), "owner", "env_"+in.Action, "env:"+in.ID, who+" canonical="+text)
}

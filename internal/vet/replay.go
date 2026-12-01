package vet

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// replayWire is vetapi.ReplayRequest as received: synthetic inputs keep their exact bytes.
type replayWire struct {
	Filter     vetapi.Filter     `json:"filter"`
	Vetter     string            `json:"vetter"`
	Model      string            `json:"model,omitempty"`
	Prompts    []string          `json:"prompts"`
	Params     map[string]string `json:"params,omitempty"`
	Repeat     int               `json:"repeat"`
	MaxCostUSD float64           `json:"max_cost_usd"`
	Note       string            `json:"note"`
	StartedBy  string            `json:"started_by"`
	Inputs     []json.RawMessage `json:"inputs,omitempty"`
}

func (s *Service) handleStartRun(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, maxRunBody)
	if !ok {
		return
	}
	var req replayWire
	if err := decodeStrict(b, &req); err != nil {
		badRequest(w, "body must be a ReplayRequest")
		return
	}
	id, err := s.startRun(r.Context(), req)
	var ce *clientError
	switch {
	case errors.As(err, &ce):
		writeErr(w, ce.status, ce.code, ce.msg)
	case errors.Is(err, errBadQuery):
		badRequest(w, err.Error())
	case err != nil:
		s.internal(w, err)
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"run_id": id})
	}
}

type clientError struct {
	status    int
	code, msg string
}

func (e *clientError) Error() string { return e.msg }

func bad(format string, a ...any) error {
	return &clientError{http.StatusBadRequest, "bad_request", fmt.Sprintf(format, a...)}
}

// startRun validates a replay, stores synthetic inputs, records the run and starts feeding its
// calls into the vetter's queue. Every call obeys the settings in force when it runs.
func (s *Service) startRun(ctx context.Context, req replayWire) (string, error) {
	v := s.vetters[req.Vetter]
	switch {
	case !slices.Contains(vetapi.Vetters, req.Vetter):
		return "", bad("unknown vetter %q", req.Vetter)
	case v == nil:
		return "", bad("vetter %s is not configured (disabled or no key)", req.Vetter)
	case !v.callable():
		return "", &clientError{http.StatusConflict, "not_signed_in", "vetter " + req.Vetter + " is not signed in to ChatGPT"}
	}
	for _, p := range req.Prompts {
		if _, _, ok := PromptText(p); !ok {
			return "", bad("unknown prompt %q", p)
		}
	}
	if req.Repeat == 0 {
		req.Repeat = 1
	}
	if req.Repeat < 1 || req.Repeat > 5 {
		return "", bad("repeat must be 1..5")
	}
	if req.MaxCostUSD < 0 {
		return "", bad("max_cost_usd must not be negative")
	}
	params, err := v.mergeParams(req.Params)
	if err != nil {
		return "", bad("%v", err)
	}
	model := req.Model
	if model == "" {
		model = v.model
	}
	if set := s.currentSettings(); set == nil || !set.Enabled || !s.kill.Enabled() {
		return "", &clientError{http.StatusConflict, "disabled", "vetting is off"}
	}
	var price pricing
	if v.cloud() {
		price = s.priceOf(v, model)
		// A cost limit cannot count calls of unknown cost: refused here rather than every call
		// skipped (decision 261201-100000-03).
		if !price.known() && (req.MaxCostUSD > 0 || s.capOf(req.Vetter) > 0) {
			return "", &clientError{http.StatusConflict, "no_price", fmt.Sprintf("no price is known for %s model %s (it is not in the built-in table and none was entered), so a cost limit or spending cap cannot apply: enter its price in the setup (Override prices)", req.Vetter, model)}
		}
	}
	prompts := req.Prompts
	if len(prompts) == 0 {
		prompts = slices.Clone(vetapi.Prompts)
	}
	planLimit := func(inputs int) error {
		if v.chatgpt == nil || inputs*len(prompts)*req.Repeat <= maxPlanReplayCalls {
			return nil
		}
		// On the plan a call costs nothing in money, so max_cost_usd cannot stop a replay; the
		// plan's usage limits are the owner's own, shared with everything else they do.
		return bad("a replay on the ChatGPT plan is limited to %d calls (this one would make up to %d): narrow the period, kinds or prompts", maxPlanReplayCalls, inputs*len(prompts)*req.Repeat)
	}
	if err := planLimit(len(req.Inputs)); err != nil {
		return "", err
	}
	kind := vetapi.RunReplay
	now := s.now()
	runID := newRunID(now)
	var ids []string
	if len(req.Inputs) > 0 {
		kind = vetapi.RunSynthetic
		parsed := make([]*parsedInput, len(req.Inputs))
		for i, raw := range req.Inputs {
			if parsed[i], err = parseInput(raw); err != nil {
				return "", bad("inputs[%d]: %v", i, err)
			}
		}
		for _, p := range parsed {
			// Synthetic inputs live in their own namespace, per run: they never replace or
			// shadow a real input, and no real label ever attaches to them. The stored bytes
			// stay exactly as given.
			p.in.InputID = syntheticPrefix + runID + ":" + p.in.InputID
			p.in.ObjectID = syntheticPrefix + runID + ":" + p.in.ObjectID
			label := p.in.SyntheticLabel
			if _, err := s.storeInput(ctx, p, &label); err != nil {
				return "", err
			}
			if !slices.Contains(ids, p.in.InputID) {
				ids = append(ids, p.in.InputID)
			}
		}
	} else {
		if ids, err = s.selectInputs(ctx, req.Filter); err != nil {
			return "", err
		}
	}
	if len(ids) == 0 {
		return "", bad("no stored input matches")
	}
	if err := planLimit(len(ids)); err != nil {
		return "", err
	}
	type promptRef struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	}
	var refs []promptRef
	for _, p := range prompts {
		_, sum, _ := PromptText(p)
		refs = append(refs, promptRef{p, sum})
	}
	snap := map[string]any{"vetter": req.Vetter, "model": model, "base_url": stripURL(v.baseURL), "params": params, "prompts": refs,
		"repeat": req.Repeat, "max_cost_usd": req.MaxCostUSD, "filter": req.Filter, "inputs": len(ids)}
	switch {
	case v.chatgpt != nil:
		snap["auth"] = AuthChatGPT // on the plan: no price applies
	case v.cloud():
		snap["price"] = price.info()
	}
	if v.modelDigest != "" {
		snap["model_sha256"] = v.modelDigest
	}
	cfg, _ := json.Marshal(snap)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO runs(id, kind, started_at, started_by, note, config_json, state) VALUES(?,?,?,?,?,?,?)`,
		runID, kind, ts(now), req.StartedBy, req.Note, string(cfg), "running"); err != nil {
		return "", err
	}
	rs := &runState{id: runID, maxCost: int64(req.MaxCostUSD*1e6 + 0.5)}
	s.mu.Lock()
	s.runs[runID] = rs
	s.mu.Unlock()
	s.log.Info("run started", "run", runID, "kind", kind, "vetter", req.Vetter, "model", model, "inputs", len(ids), "by", req.StartedBy)
	s.feeders.Add(1)
	go s.feed(rs, ids, req.Vetter, model, params, prompts, req.Repeat)
	return runID, nil
}

// maxPlanReplayCalls bounds a replay on the ChatGPT plan (inputs × prompts × repeat).
const maxPlanReplayCalls = 500

// syntheticPrefix starts the input and object IDs of synthetic inputs ("synthetic:<run>:").
const syntheticPrefix = "synthetic:"

// feed queues a run's calls: each stored input byte for byte, per prompt, repeat times. It
// uses the vetter's replay queue and waits for room there; workers serve live calls first, so
// a large replay never delays or pushes out live calls.
func (s *Service) feed(rs *runState, ids []string, vetterName, model string, params map[string]string, prompts []string, repeat int) {
	defer s.feeders.Done()
	defer func() {
		rs.fed.Store(true)
		if rs.pending.Load() == 0 {
			s.finishRun(rs)
		}
	}()
	q := s.replayQ[vetterName]
	for _, id := range ids {
		if rs.stopped.Load() {
			return
		}
		var raw, scope string
		err := s.db.QueryRow(`SELECT input_json, scope FROM inputs WHERE id = ?`, id).Scan(&raw, &scope)
		if errors.Is(err, sql.ErrNoRows) {
			continue // purged meanwhile
		}
		if err != nil {
			s.log.Error("replay: reading an input failed", "run", rs.id, "err", err)
			rs.stopped.Store(true)
			return
		}
		fields, err := inputFields([]byte(raw))
		if err != nil {
			continue
		}
		for _, p := range promptsFor(fields, scopeSetting(s.currentSettings(), scope), prompts) {
			for range repeat {
				j := &job{run: rs.id, rs: rs, inputID: id, scope: scope, input: []byte(raw), vetter: vetterName, prompt: p,
					model: model, params: params, queuedAt: s.now()}
				rs.pending.Add(1)
				select {
				case q <- j:
				case <-s.stop:
					rs.pending.Add(-1)
					rs.stopped.Store(true)
					return
				}
			}
		}
	}
}

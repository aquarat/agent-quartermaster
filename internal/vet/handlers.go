package vet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// Body limits per call.
const (
	maxInputBody    = 256 << 10
	maxLabelBody    = 16 << 10
	maxSettingsBody = 1 << 20
	maxRunBody      = 32 << 20
	maxPurgeBody    = 4 << 10
)

func (s *Service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/inputs", s.handleInput)
	mux.HandleFunc("POST /v1/labels", s.handleLabel)
	mux.HandleFunc("GET /v1/inputs/known", s.handleKnown)
	mux.HandleFunc("PUT /v1/scopes", s.handleScopes)
	mux.HandleFunc("GET /v1/health", s.handleHealth)
	mux.HandleFunc("GET /v1/summary", s.handleSummary)
	mux.HandleFunc("GET /v1/cases", s.handleCases)
	mux.HandleFunc("GET /v1/cases/{id}", s.handleCase)
	mux.HandleFunc("POST /v1/runs", s.handleStartRun)
	mux.HandleFunc("GET /v1/runs", s.handleRuns)
	mux.HandleFunc("GET /v1/runs/{id}/compare", s.handleCompare)
	mux.HandleFunc("GET /v1/export", s.handleExport)
	mux.HandleFunc("POST /v1/purge", s.handlePurge)
	mux.HandleFunc("POST /v1/chatgpt/start", s.handleChatGPTStart)
	mux.HandleFunc("POST /v1/chatgpt/finish", s.handleChatGPTFinish)
	mux.HandleFunc("POST /v1/chatgpt/signout", s.handleChatGPTSignOut)
	mux.HandleFunc("GET /v1/models", s.handleModels)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func badRequest(w http.ResponseWriter, msg string) {
	writeErr(w, http.StatusBadRequest, "bad_request", msg)
}

func (s *Service) internal(w http.ResponseWriter, err error) {
	s.log.Error("vet request failed", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal", "internal error")
}

// readBody reads a request body up to limit bytes (413 beyond).
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("body larger than %d bytes", limit))
		} else {
			badRequest(w, "unreadable body")
		}
		return nil, false
	}
	return b, true
}

// decodeStrict decodes exactly one JSON value with no unknown fields.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// parsedInput is a validated input with its exact bytes.
type parsedInput struct {
	in      vetapi.Input
	raw     []byte
	fields  map[string]json.RawMessage
	created time.Time
}

// parseInput validates one input: schema, kind, input ID, time and scope.
func parseInput(raw []byte) (*parsedInput, error) {
	p := &parsedInput{raw: raw}
	if err := json.Unmarshal(raw, &p.in); err != nil {
		return nil, fmt.Errorf("input: %v", err)
	}
	var err error
	if p.fields, err = inputFields(raw); err != nil {
		return nil, errors.New("input is not a JSON object")
	}
	switch {
	case p.in.Schema != vetapi.InputSchema:
		return nil, fmt.Errorf("unknown input schema %q", p.in.Schema)
	case !slices.Contains(vetapi.Kinds, p.in.Kind):
		return nil, fmt.Errorf("unknown kind %q", p.in.Kind)
	case p.in.ObjectID == "" || p.in.Event == "":
		return nil, errors.New("event and object_id are required")
	case p.in.InputID != vetapi.InputID(p.in.Kind, p.in.Event, p.in.ObjectID):
		return nil, errors.New("input_id is not kind:event:object_id")
	case p.in.Scope.ID == "":
		return nil, errors.New("scope.id is required")
	}
	if p.created, err = time.Parse(time.RFC3339Nano, p.in.At); err != nil {
		return nil, errors.New("at must be an RFC 3339 time")
	}
	return p, nil
}

// storeInput stores an input; it reports false when that input ID was already held.
// synthetic is nil for real inputs.
func (s *Service) storeInput(ctx context.Context, p *parsedInput, synthetic *string) (bool, error) {
	sum := sha256.Sum256(p.raw)
	res, err := s.db.ExecContext(ctx, `INSERT INTO inputs(id, schema, builder, kind, event, object_id, scope, scope_label,
		created_at, received_at, input_json, input_sha256, synthetic_label) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO NOTHING`,
		p.in.InputID, p.in.Schema, p.in.Builder, p.in.Kind, p.in.Event, p.in.ObjectID, p.in.Scope.ID, p.in.Scope.Label,
		ts(p.created), ts(s.now()), string(p.raw), hex.EncodeToString(sum[:]), synthetic)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Service) handleInput(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, maxInputBody)
	if !ok {
		return
	}
	var env struct {
		Input json.RawMessage `json:"input"`
	}
	if err := decodeStrict(b, &env); err != nil || len(env.Input) == 0 {
		badRequest(w, "body must be {\"input\": Input}")
		return
	}
	p, err := parseInput(env.Input)
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	set := s.currentSettings()
	sc := scopeSetting(set, p.in.Scope.ID)
	if set == nil || !set.Enabled || !s.kill.Enabled() || sc == nil || sc.Mode != vetapi.ModeShadow {
		writeErr(w, http.StatusConflict, "disabled", "vetting is off for this input")
		return
	}
	added, err := s.storeInput(r.Context(), p, nil)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !added {
		writeJSON(w, http.StatusOK, map[string]string{"input_id": p.in.InputID})
		return
	}
	s.enqueueLive(p.in.InputID, p.in.Scope.ID, p.raw, p.fields, *sc)
	writeJSON(w, http.StatusAccepted, map[string]string{"input_id": p.in.InputID})
}

var labelOutcomes = []string{vetapi.OutcomeApproved, vetapi.OutcomeDenied, vetapi.OutcomeExpired, vetapi.OutcomeCancelled,
	vetapi.OutcomeRevoked, vetapi.OutcomeCommitted, vetapi.OutcomeDiscarded}

func (s *Service) handleLabel(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, maxLabelBody)
	if !ok {
		return
	}
	var l vetapi.Label
	if err := decodeStrict(b, &l); err != nil {
		badRequest(w, "body must be a Label")
		return
	}
	if l.ObjectKind == "" || l.ObjectID == "" || !slices.Contains(labelOutcomes, l.Outcome) || l.DecidedAt.IsZero() {
		badRequest(w, "object_kind, object_id, a known outcome and decided_at are required")
		return
	}
	if l.Source == "" {
		l.Source = "broker"
	}
	_, err := s.db.ExecContext(r.Context(), `INSERT INTO labels(object_kind, object_id, outcome, decided_by, ttl_granted_seconds, decided_at, source)
		VALUES(?,?,?,?,?,?,?) ON CONFLICT(object_kind, object_id, outcome) DO UPDATE SET decided_by = excluded.decided_by,
		ttl_granted_seconds = excluded.ttl_granted_seconds, decided_at = excluded.decided_at, source = excluded.source`,
		l.ObjectKind, l.ObjectID, l.Outcome, l.DecidedBy, l.TTLGrantedSeconds, ts(l.DecidedAt), l.Source)
	if err != nil {
		s.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleKnown(w http.ResponseWriter, r *http.Request) {
	since, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
	if err != nil {
		badRequest(w, "since must be an RFC 3339 time")
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT id FROM inputs WHERE created_at >= ? AND synthetic_label IS NULL ORDER BY created_at`, ts(since))
	if err != nil {
		s.internal(w, err)
		return
	}
	defer rows.Close()
	out := vetapi.Known{IDs: []string{}}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			s.internal(w, err)
			return
		}
		out.IDs = append(out.IDs, id)
	}
	if err := rows.Err(); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) handleScopes(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, maxSettingsBody)
	if !ok {
		return
	}
	var set vetapi.Settings
	if err := decodeStrict(b, &set); err != nil {
		badRequest(w, "body must be Settings")
		return
	}
	seen := map[string]bool{}
	for i, sc := range set.Scopes {
		if sc.Scope == "" || seen[sc.Scope] {
			badRequest(w, "every scope needs a distinct id")
			return
		}
		seen[sc.Scope] = true
		if sc.Mode != vetapi.ModeOff && sc.Mode != vetapi.ModeShadow {
			badRequest(w, fmt.Sprintf("scope %s: mode must be off or shadow", sc.Scope))
			return
		}
		for _, v := range sc.Vetters {
			if !slices.Contains(vetapi.Vetters, v) {
				badRequest(w, fmt.Sprintf("scope %s: unknown vetter %q", sc.Scope, v))
				return
			}
		}
		if sc.RetentionDays < 0 || sc.RetentionDays > vetapi.MaxRetentionDays {
			badRequest(w, fmt.Sprintf("scope %s: retention_days must be 0..%d", sc.Scope, vetapi.MaxRetentionDays))
			return
		}
		set.Scopes[i].Vetters = slices.Clone(sc.Vetters)
	}
	for p, c := range set.Caps {
		if (p != vetapi.VetterAnthropic && p != vetapi.VetterOpenAI) || c < 0 || c > vetapi.MaxMonthUSD {
			badRequest(w, fmt.Sprintf("cap %q: a cloud provider and 0..%d USD", p, vetapi.MaxMonthUSD))
			return
		}
	}
	s.mu.Lock()
	s.settings = &set
	s.mu.Unlock()
	s.log.Info("settings pushed", "enabled", set.Enabled, "scopes", len(set.Scopes))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	h, err := s.health(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// parseTime accepts RFC 3339 or YYYY-MM-DD (midnight UTC). "" is the zero time.
func parseTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t, nil
	}
	return time.Parse(time.DateOnly, v)
}

// window turns from/to into stored-time bounds [from, to).
func window(from, to string) (string, string, error) {
	f, err := parseTime(from)
	if err != nil {
		return "", "", fmt.Errorf("from: %v", err)
	}
	t, err := parseTime(to)
	if err != nil {
		return "", "", fmt.Errorf("to: %v", err)
	}
	lo, hi := "", "9999"
	if !f.IsZero() {
		lo = ts(f)
	}
	if !t.IsZero() {
		hi = ts(t)
	}
	return lo, hi, nil
}

func (s *Service) handleSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sum, err := s.summary(r.Context(), q.Get("from"), q.Get("to"), q["scope"])
	if err != nil {
		if errors.Is(err, errBadQuery) {
			badRequest(w, err.Error())
			return
		}
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Service) handleCases(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 500 {
			badRequest(w, "limit must be 1..500")
			return
		}
		limit = n
	}
	filter := q.Get("filter")
	if filter == "" {
		filter = vetapi.FilterAll
	}
	if !slices.Contains([]string{vetapi.FilterAll, vetapi.FilterDisagree, vetapi.FilterFalseLow, vetapi.FilterTripwire, vetapi.FilterSplit}, filter) {
		badRequest(w, "unknown filter")
		return
	}
	out, err := s.cases(r.Context(), caseQuery{filter: filter, kind: q.Get("kind"), vetter: q.Get("vetter"), from: q.Get("from"),
		to: q.Get("to"), scopes: q["scope"], limit: limit})
	if err != nil {
		if errors.Is(err, errBadQuery) {
			badRequest(w, err.Error())
			return
		}
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) handleCase(w http.ResponseWriter, r *http.Request) {
	c, err := s.caseDetail(r.Context(), r.PathValue("id"))
	if errors.Is(err, errNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such input")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Service) handleRuns(w http.ResponseWriter, r *http.Request) {
	out, err := s.listRuns(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) handleCompare(w http.ResponseWriter, r *http.Request) {
	c, err := s.compare(r.Context(), r.PathValue("id"), r.URL.Query().Get("with"))
	if errors.Is(err, errNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no such run")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Service) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := vetapi.Filter{From: q.Get("from"), To: q.Get("to"), Scope: q.Get("scope")}
	if k := q.Get("kind"); k != "" {
		f.Kinds = strings.Split(k, ",")
	}
	ids, err := s.selectInputs(r.Context(), f)
	if err != nil {
		if errors.Is(err, errBadQuery) {
			badRequest(w, err.Error())
			return
		}
		s.internal(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	if err := s.export(r.Context(), ids, w); err != nil {
		s.log.Error("export failed", "err", err)
	}
}

func (s *Service) handlePurge(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, maxPurgeBody)
	if !ok {
		return
	}
	var p vetapi.PurgeRequest
	if err := decodeStrict(b, &p); err != nil {
		badRequest(w, "body must be a PurgeRequest")
		return
	}
	res, err := s.purge(r.Context(), p)
	if errors.Is(err, errBadQuery) {
		badRequest(w, err.Error())
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	s.log.Info("purged", "scope", p.Scope, "before", p.Before, "inputs", res.Inputs, "calls", res.Calls, "labels", res.Labels)
	writeJSON(w, http.StatusOK, res)
}

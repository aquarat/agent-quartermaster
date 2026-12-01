package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/canon"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// The owner's Shadow votes page (docs/API.md, "LLM vetting", Web API). Reads are proxied to
// the vetting service; changes that only reduce what is sent need no passkey, changes that
// send more (or raise a cap, or delete data) are signed actions of object "vetting".

// vetScopeView is a scope setting as the page shows it.
type vetScopeView struct {
	vetapi.ScopeSetting
	Default bool `json:"default"`
}

// vetView is GET /api/ui/vetting.
type vetView struct {
	Configured bool                `json:"configured"`
	Enabled    bool                `json:"enabled"`
	Reachable  bool                `json:"reachable"`
	Health     *vetapi.Health      `json:"health"`
	Scopes     []vetScopeView      `json:"scopes"`
	Caps       map[string]int      `json:"caps"`
	Groups     []string            `json:"groups"`
	Vetters    []string            `json:"vetters"`
	Kinds      []string            `json:"kinds"`
	Dropped    int64               `json:"dropped"`
	Error      string              `json:"error,omitempty"`
	Purged     *vetapi.PurgeResult `json:"purged,omitempty"`
	// SignIn answers a ChatGPT sign-in's finish or a sign-out (no token).
	SignIn *vetapi.ChatGPTResult `json:"sign_in,omitempty"`
	// BuiltinPrices is the vetting service's compiled-in price table (the same binary's), for
	// the setup form: the price a model is billed at when the owner enters none.
	BuiltinPrices []vetapi.BuiltinPrice `json:"builtin_prices"`
}

func (s *Server) vettingRoutes(m *http.ServeMux) {
	m.Handle("GET /api/ui/vetting", s.requireSession(s.vetViewHandler))
	for _, p := range []string{"summary", "cases", "runs"} {
		m.Handle("GET /api/ui/vetting/"+p, s.requireSession(s.vetProxy))
	}
	m.Handle("GET /api/ui/vetting/cases/{id}", s.requireSession(s.vetProxy))
	m.Handle("GET /api/ui/vetting/runs/{id}/compare", s.requireSession(s.vetProxy))
	m.Handle("GET /api/ui/vetting/export", s.requireSession(s.vetExport))
	m.Handle("POST /api/ui/vetting/runs", s.requireSession(s.vetStartRun))
	m.Handle("POST /api/ui/vetting/off", s.requireSession(s.vetOff))
	m.Handle("POST /api/ui/vetting/narrow", s.requireSession(s.vetNarrow))
	m.Handle("POST /api/ui/vetting/cap", s.requireSession(s.vetCapLower))
	m.Handle("POST /api/ui/vetting/challenge", s.requireSession(s.vetChallenge))
	m.Handle("POST /api/ui/vetting/decide", s.requireSession(s.vetDecide))
	m.Handle("POST /api/ui/vetting/chatgpt/start", s.requireSession(s.vetChatGPTStart))
	m.Handle("GET /api/ui/vetting/models", s.requireSession(s.vetModels))
}

// vetModelsView is GET /api/ui/vetting/models?provider=V: the models the vetter's stored key can
// use, as the vetting service fetched them (decision 261201-100000-04). It always answers 200
// for a known provider: when there is no list, Available is false and Reason says why, and the
// setup form keeps its text field.
type vetModelsView struct {
	Provider  string             `json:"provider"`
	Available bool               `json:"available"`
	Reason    string             `json:"reason,omitempty"`
	Models    []vetapi.ModelInfo `json:"models"`
	FetchedAt string             `json:"fetched_at,omitempty"`
	Truncated bool               `json:"truncated,omitempty"`
	Filtered  int                `json:"filtered,omitempty"`
}

var vetModelRE = regexp.MustCompile(vetapi.ModelPattern)

// vetModels asks the vetting service for a vetter's model list. Read-only and no passkey: it
// changes nothing, and the key never leaves the vetting service.
func (s *Server) vetModels(w http.ResponseWriter, r *http.Request, _ string) {
	p := r.URL.Query().Get("provider")
	if !slices.Contains(vetapi.Vetters, p) {
		s.writeErr(w, r, errBad("unknown provider"))
		return
	}
	out := vetModelsView{Provider: p, Models: []vetapi.ModelInfo{}}
	switch {
	case s.vet == nil:
		out.Reason = "LLM vetting is not installed yet: once the key is stored, the models it can use are listed here"
	case s.vet.api == nil:
		out.Reason = vetNoService
	default:
		l, err := s.vet.api.Models(r.Context(), p)
		var ae *vetapi.APIError
		switch {
		case errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed):
			// An older vetting service (no model list): not an error for the page.
			out.Reason = "the vetting service is older than this page and does not list models: type the model ID"
		case errors.As(err, &ae):
			out.Reason = clip(ae.Message, 300)
		case err != nil:
			out.Reason = "the vetting service does not answer"
		default:
			out.Available, out.FetchedAt, out.Truncated, out.Filtered = true, l.FetchedAt, l.Truncated, max(l.Filtered, 0)
			for _, m := range l.Models {
				if len(out.Models) == vetapi.MaxModels {
					out.Truncated = true
					break
				}
				// Only what the form could sign, and only effort levels it knows.
				if !vetModelRE.MatchString(m.ID) {
					continue
				}
				m.DisplayName = clip(m.DisplayName, 120)
				var eff []string
				for _, e := range m.Efforts {
					if slices.Contains(vetapi.AnthropicEfforts, e) && !slices.Contains(eff, e) {
						eff = append(eff, e)
					}
				}
				m.Efforts = eff // effort_known with no efforts: the model takes no effort parameter
				out.Models = append(out.Models, m)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// clip cuts s to n runes.
func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// vetChatGPTStart starts a ChatGPT sign-in in the vetting service: the owner gets the address
// to open; the attempt's secrets stay in the service. Finishing it is a signed action.
func (s *Server) vetChatGPTStart(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.vetConfigured(w, r) {
		return
	}
	if s.vet.api == nil {
		s.writeErr(w, r, errConflict(vetNoService))
		return
	}
	st, err := s.vet.api.ChatGPTStart(r.Context())
	if err != nil {
		s.writeErr(w, r, errConflict(err.Error()))
		return
	}
	if !chatgptAuthorizeURL(st.AuthorizeURL) || !vetAttemptRE.MatchString(st.Attempt) {
		// The owner's browser is sent to this address: only OpenAI's sign-in page will do.
		s.writeErr(w, r, errConflict("the vetting service answered with a sign-in address that is not OpenAI's"))
		return
	}
	_ = s.store.Q().Audit(r.Context(), s.now(), "owner", "vetting_chatgpt_start", "vetting:chatgpt", "attempt="+st.Attempt[:min(6, len(st.Attempt))])
	writeJSON(w, http.StatusOK, st)
}

var (
	vetAttemptRE = regexp.MustCompile(vetapi.ChatGPTAttemptPattern)
	vetSHA256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const vetNoService = "the broker has no connection to the vetting service"

// chatgptAuthorizeURL: OpenAI's authorization endpoint, https, no credentials or fragment.
func chatgptAuthorizeURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host == "auth.openai.com" && u.User == nil && u.Path == "/api/accounts/authorize" && u.Fragment == "" && u.RawQuery != ""
}

// vetCallbackHash is what a signed sign-in binds: SHA-256 of the pasted address, exactly as sent.
func vetCallbackHash(callback string) string {
	h := sha256.Sum256([]byte(callback))
	return hex.EncodeToString(h[:])
}

func (s *Server) vetConfigured(w http.ResponseWriter, r *http.Request) bool {
	if s.vet == nil {
		s.writeErr(w, r, errConflict("vetting is not installed: [vetting] socket is not set"))
		return false
	}
	return true
}

func (s *Server) buildVetView(ctx context.Context) (vetView, error) {
	v := vetView{Configured: s.vet != nil, Groups: vetapi.Groups, Vetters: vetapi.Vetters, Kinds: vetapi.Kinds, Scopes: []vetScopeView{}, Caps: map[string]int{},
		BuiltinPrices: vetapi.BuiltinPrices}
	if s.vet == nil {
		return v, nil
	}
	st, defaults, err := s.vetSettings(ctx)
	if err != nil {
		return v, err
	}
	v.Enabled, v.Caps, v.Dropped = st.Enabled, st.Caps, s.vet.dropped.Load()
	for _, sc := range st.Scopes {
		v.Scopes = append(v.Scopes, vetScopeView{sc, defaults[sc.Scope]})
	}
	if s.vet.api != nil {
		hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if h, err := s.vet.api.Health(hctx); err == nil {
			v.Reachable, v.Health = true, &h
		} else {
			v.Error = "the vetting service does not answer"
		}
	}
	return v, nil
}

func (s *Server) vetViewHandler(w http.ResponseWriter, r *http.Request, _ string) {
	v, err := s.buildVetView(r.Context())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// vetProxy forwards a read to the vetting service with the same query parameters.
func (s *Server) vetProxy(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.vetConfigured(w, r) || s.vet.api == nil {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	var out any
	var err error
	switch {
	case r.PathValue("id") != "" && r.URL.Path == "/api/ui/vetting/cases/"+r.PathValue("id"):
		out, err = s.vet.api.Case(ctx, r.PathValue("id"))
	case r.PathValue("id") != "":
		out, err = s.vet.api.Compare(ctx, r.PathValue("id"), q.Get("with"))
	case r.URL.Path == "/api/ui/vetting/summary":
		out, err = s.vet.api.Summary(ctx, q)
	case r.URL.Path == "/api/ui/vetting/cases":
		out, err = s.vet.api.Cases(ctx, q)
	default:
		out, err = s.vet.api.Runs(ctx)
	}
	if err != nil {
		s.writeErr(w, r, errConflict(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) vetExport(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.vetConfigured(w, r) || s.vet.api == nil {
		return
	}
	started := false
	err := s.vet.api.Export(r.Context(), r.URL.Query(), w, func() {
		started = true
		_ = s.store.Q().Audit(r.Context(), s.now(), "owner", "vetting_export", "vetting", r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="aqmas-shadow-votes.jsonl"`)
		w.WriteHeader(http.StatusOK)
	})
	if err != nil && !started {
		s.writeErr(w, r, errConflict(err.Error()))
	}
}

func (s *Server) vetStartRun(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.vetConfigured(w, r) || s.vet.api == nil {
		return
	}
	var in vetapi.ReplayRequest
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !slices.Contains(vetapi.Vetters, in.Vetter) || len(in.Inputs) != 0 || len(in.Note) > 500 {
		s.writeErr(w, r, errBad("invalid replay"))
		return
	}
	in.StartedBy = "owner"
	id, err := s.vet.api.StartRun(r.Context(), in)
	if err != nil {
		s.writeErr(w, r, errConflict(err.Error()))
		return
	}
	_ = s.store.Q().Audit(r.Context(), s.now(), "owner", "vetting_replay", "vetting-run:"+id, fmt.Sprintf("vetter=%s model=%s repeat=%d max_cost_usd=%g", in.Vetter, in.Model, in.Repeat, in.MaxCostUSD))
	writeJSON(w, http.StatusOK, map[string]string{"run_id": id})
}

// ---- changes ----

func (s *Server) vetRespond(w http.ResponseWriter, r *http.Request, purged *vetapi.PurgeResult, signIn ...*vetapi.ChatGPTResult) {
	s.vet.pushSoon()
	v, err := s.buildVetView(r.Context())
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	v.Purged = purged
	if len(signIn) > 0 {
		v.SignIn = signIn[0]
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) vetOff(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.vetConfigured(w, r) {
		return
	}
	ctx := r.Context()
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.SetVetState(ctx, vetStateEnabled, "false"); err != nil {
			return err
		}
		return q.Audit(ctx, s.now(), "owner", "vetting_off", "vetting", "all LLM vetting stopped")
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	// Tell the service at once, not on the next tick.
	if s.vet.client != nil {
		st, _, err := s.vetSettings(ctx)
		if err == nil {
			_ = s.vet.client.PutSettings(ctx, st)
		}
	}
	s.vetRespond(w, r, nil)
}

type vetScopeChange struct {
	Scope            string   `json:"scope"`
	Mode             string   `json:"mode"`
	Vetters          []string `json:"vetters"`
	Withheld         []string `json:"withheld"`
	RetentionDays    int      `json:"retention_days"`
	ExpectedRevision int      `json:"expected_revision"`
}

// normalScope validates and normalises a complete new setting for an existing scope.
func (s *Server) normalScope(ctx context.Context, c vetScopeChange) (vetapi.ScopeSetting, vetapi.ScopeSetting, error) {
	st, _, err := s.vetSettings(ctx)
	if err != nil {
		return vetapi.ScopeSetting{}, vetapi.ScopeSetting{}, err
	}
	old, ok := scopeOf(st, c.Scope)
	if !ok {
		return old, old, errNotFound()
	}
	if c.Mode != vetapi.ModeOff && c.Mode != vetapi.ModeShadow || c.RetentionDays < 1 || c.RetentionDays > vetapi.MaxRetentionDays {
		return old, old, errBad("invalid mode or retention")
	}
	norm := func(in, allowed []string) ([]string, bool) {
		out := []string{}
		for _, x := range in {
			if !slices.Contains(allowed, x) {
				return nil, false
			}
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
		sort.Strings(out)
		return out, true
	}
	vs, ok1 := norm(c.Vetters, vetapi.Vetters)
	ws, ok2 := norm(c.Withheld, vetapi.Groups)
	if !ok1 || !ok2 {
		return old, old, errBad("unknown vetter or field group")
	}
	return old, vetapi.ScopeSetting{Scope: old.Scope, Label: old.Label, Mode: c.Mode, Vetters: vs, Withheld: ws, RetentionDays: c.RetentionDays, Revision: old.Revision}, nil
}

// vetWidens reports whether new sends more than old (or keeps it longer).
func vetWidens(old, nw vetapi.ScopeSetting) bool {
	if old.Mode == vetapi.ModeOff && nw.Mode == vetapi.ModeShadow {
		return true
	}
	for _, v := range nw.Vetters {
		if !slices.Contains(old.Vetters, v) {
			return true
		}
	}
	for _, g := range old.Withheld {
		if !slices.Contains(nw.Withheld, g) {
			return true
		}
	}
	return nw.RetentionDays > old.RetentionDays
}

func (s *Server) storeScope(ctx context.Context, q *store.Q, old, nw vetapi.ScopeSetting, expected int, action, detail string) error {
	if old.Revision != expected {
		return errConflict("the setting changed meanwhile: reload")
	}
	if err := q.PutVetSetting(ctx, store.VetSetting{Scope: nw.Scope, Label: nw.Label, Mode: nw.Mode, Vetters: nw.Vetters, Withheld: nw.Withheld, RetentionDays: nw.RetentionDays}, expected, s.now()); err != nil {
		return errConflict("the setting changed meanwhile: reload")
	}
	return q.Audit(ctx, s.now(), "owner", action, "vetting:"+nw.Scope, fmt.Sprintf("%s mode=%s vetters=%v withheld=%v retention_days=%d", detail, nw.Mode, nw.Vetters, nw.Withheld, nw.RetentionDays))
}

func (s *Server) vetNarrow(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.vetConfigured(w, r) {
		return
	}
	var in vetScopeChange
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx := r.Context()
	old, nw, err := s.normalScope(ctx, in)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if vetWidens(old, nw) {
		s.writeErr(w, r, errConflict("this change sends more than before: it needs a passkey"))
		return
	}
	if err := s.store.Tx(ctx, func(q *store.Q) error {
		return s.storeScope(ctx, q, old, nw, in.ExpectedRevision, "vetting_narrow", "session")
	}); err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.vetRespond(w, r, nil)
}

func vetProvider(p string) bool { return p == vetapi.VetterAnthropic || p == vetapi.VetterOpenAI }

// vetCapNeedsPrice refuses a cap for a provider whose model has no known price, as the vetting
// service reports it: a cap cannot count calls of unknown cost (decision 261201-100000-03).
// Removing a cap (0) is always allowed. When the service does not answer, or is older and does
// not report prices (it never calls a cloud vetter without a configured price), nothing is
// refused here: the service itself makes no call a cap cannot count.
func (s *Server) vetCapNeedsPrice(ctx context.Context, provider string, usd int) error {
	if usd <= 0 || s.vet == nil || s.vet.api == nil {
		return nil
	}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	h, err := s.vet.api.Health(hctx)
	if err != nil {
		return nil
	}
	if p, ok := h.Prices[provider]; ok && p.Source == vetapi.PriceUnknown {
		return errConflict(fmt.Sprintf("no price is known for the %s vetter's model %s, so a spending cap cannot count its calls: enter the model's price in the setup (Override prices) first", provider, h.Models[provider]))
	}
	return nil
}

// vetCapNarrows: setting a cap where there was none, or lowering one.
func vetCapNarrows(old, nw int) bool { return nw > 0 && (old == 0 || nw < old) }

func (s *Server) vetCapLower(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.vetConfigured(w, r) {
		return
	}
	var in struct {
		Provider string `json:"provider"`
		MonthUSD int    `json:"month_usd"`
	}
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx := r.Context()
	if !vetProvider(in.Provider) || in.MonthUSD < 0 || in.MonthUSD > vetapi.MaxMonthUSD {
		s.writeErr(w, r, errBad("invalid provider or amount"))
		return
	}
	caps, err := s.store.Q().VetCaps(ctx)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if !vetCapNarrows(caps[in.Provider], in.MonthUSD) {
		s.writeErr(w, r, errConflict("raising or removing a cap needs a passkey"))
		return
	}
	if err := s.vetCapNeedsPrice(ctx, in.Provider, in.MonthUSD); err != nil {
		s.writeErr(w, r, err)
		return
	}
	if err := s.store.Tx(ctx, func(q *store.Q) error {
		if err := q.SetVetCap(ctx, in.Provider, in.MonthUSD, s.now()); err != nil {
			return err
		}
		return q.Audit(ctx, s.now(), "owner", "vetting_cap", "vetting-cap:"+in.Provider, fmt.Sprintf("session month_usd=%d (was %d)", in.MonthUSD, caps[in.Provider]))
	}); err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.vetRespond(w, r, nil)
}

// ---- signed actions ----

var vetDateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// canonicalJSON encodes v with sorted keys and no HTML escaping (maps sort; structs are
// passed as maps).
func canonicalJSON(v map[string]any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// vetSigned validates a signed vetting action and returns its canonical params.
func (s *Server) vetSigned(ctx context.Context, action, id string, raw json.RawMessage) (string, error) {
	switch action {
	case canon.ActionSet:
		if id == "global" {
			var p struct {
				Enabled bool `json:"enabled"`
			}
			if err := strictJSON(raw, &p); err != nil || !p.Enabled {
				return "", errBad(`turning vetting on takes {"enabled":true}; turning it off needs no passkey`)
			}
			return canonicalJSON(map[string]any{"enabled": true}), nil
		}
		var c vetScopeChange
		if err := strictJSON(raw, &c); err != nil {
			return "", errBad("invalid setting")
		}
		c.Scope = id
		_, nw, err := s.normalScope(ctx, c)
		if err != nil {
			return "", err
		}
		return canonicalJSON(map[string]any{"label": nw.Label, "mode": nw.Mode, "retention_days": nw.RetentionDays, "vetters": nw.Vetters, "withheld": nw.Withheld}), nil
	case canon.ActionCap:
		var p struct {
			MonthUSD int `json:"month_usd"`
		}
		if err := strictJSON(raw, &p); err != nil || !vetProvider(id) || p.MonthUSD < 0 || p.MonthUSD > vetapi.MaxMonthUSD {
			return "", errBad("invalid cap")
		}
		if err := s.vetCapNeedsPrice(ctx, id, p.MonthUSD); err != nil {
			return "", err
		}
		return canonicalJSON(map[string]any{"month_usd": p.MonthUSD}), nil
	case canon.ActionPurge:
		var p struct {
			Before string `json:"before"`
		}
		if err := strictJSON(raw, &p); err != nil || p.Before != "" && !vetDateRE.MatchString(p.Before) {
			return "", errBad("invalid purge")
		}
		label := "" // purge of everything: no scope label
		if id != "all" {
			st, _, err := s.vetSettings(ctx)
			if err != nil {
				return "", err
			}
			sc, ok := scopeOf(st, id)
			if !ok {
				return "", errNotFound()
			}
			label = sc.Label
		}
		return canonicalJSON(map[string]any{"before": p.Before, "label": label}), nil
	case canon.ActionSignIn:
		// Finishing a ChatGPT sign-in: the attempt and the SHA-256 of the address the owner
		// pasted, so that no other address can be handed to the service under this signature.
		var p struct {
			Attempt        string `json:"attempt"`
			CallbackSHA256 string `json:"callback_sha256"`
		}
		if err := strictJSON(raw, &p); err != nil || id != "chatgpt" || !vetAttemptRE.MatchString(p.Attempt) || !vetSHA256RE.MatchString(p.CallbackSHA256) {
			return "", errBad("invalid sign-in")
		}
		return canonicalJSON(map[string]any{"attempt": p.Attempt, "callback_sha256": p.CallbackSHA256}), nil
	case canon.ActionSignOut:
		var p struct{}
		if err := strictJSON(raw, &p); err != nil || id != "chatgpt" {
			return "", errBad("invalid sign-out")
		}
		return "{}", nil
	}
	return "", errBad("unknown vetting action")
}

// strictJSON decodes a params object that may carry the label the page showed (ignored: the
// server derives it) and nothing unknown.
func strictJSON(raw json.RawMessage, v any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	delete(m, "label")
	delete(m, "scope")
	delete(m, "expected_revision")
	b, _ := json.Marshal(m)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (s *Server) vetChallenge(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.vetConfigured(w, r) {
		return
	}
	var in struct {
		Action string          `json:"action"`
		ID     string          `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx := r.Context()
	params, err := s.vetSigned(ctx, in.Action, in.ID, in.Params)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	a := canon.Action{Object: canon.ObjectVetting, Action: in.Action, ID: in.ID, Params: params}
	now := s.now()
	text, err := canon.Build(a, canon.NewNonce(), now)
	if err != nil {
		s.writeErr(w, r, errBad(err.Error()))
		return
	}
	o, err := s.loadOwner(ctx)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	opts, err := s.requestOptions(o, canon.Challenge(text))
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	c := &store.Challenge{ID: ids.New(), Purpose: "action", ObjectType: canon.ObjectVetting, ObjectID: in.ID, Canonical: text,
		SessionHash: sess, CreatedAt: now, ExpiresAt: now.Add(ChallengeTTL)}
	if err := s.store.Q().InsertChallenge(ctx, c); err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ChallengeResponse{ChallengeID: c.ID, Canonical: text, PublicKey: opts})
}

func (s *Server) vetDecide(w http.ResponseWriter, r *http.Request, sess string) {
	if !s.vetConfigured(w, r) {
		return
	}
	var in struct {
		ChallengeID string          `json:"challenge_id"`
		Assertion   json.RawMessage `json:"assertion"`
		// Callback is the address the browser was sent to (sign-in only); its SHA-256 is signed.
		Callback string `json:"callback,omitempty"`
	}
	if err := decode(r, &in); err != nil {
		s.writeErr(w, r, err)
		return
	}
	ctx := r.Context()
	sg, pkID, settle, err := s.verifyAction(ctx, sess, canon.ObjectVetting, "", in.ChallengeID, in.Assertion, nil)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	settle(false)
	if in.Callback != "" && sg.Action.Action != canon.ActionSignIn {
		s.writeErr(w, r, errBad("only a sign-in carries an address"))
		return
	}
	// The params must still be what the server would build now (a scope renamed or changed
	// meanwhile needs a fresh review).
	var purged *vetapi.PurgeResult
	var signIn *vetapi.ChatGPTResult
	switch sg.Action.Action {
	case canon.ActionSignIn:
		var p struct {
			Attempt        string `json:"attempt"`
			CallbackSHA256 string `json:"callback_sha256"`
		}
		if json.Unmarshal([]byte(sg.Params), &p) != nil || !vetAttemptRE.MatchString(p.Attempt) {
			err = errBad("invalid sign-in")
			break
		}
		if s.vet.api == nil {
			err = errConflict(vetNoService)
			break
		}
		if vetCallbackHash(in.Callback) != p.CallbackSHA256 {
			err = errBad("the address is not the one you signed")
			break
		}
		var res vetapi.ChatGPTResult
		if res, err = s.vet.api.ChatGPTFinish(ctx, vetapi.ChatGPTFinish{Attempt: p.Attempt, Callback: in.Callback}); err != nil {
			err = errConflict(err.Error())
			_ = s.store.Q().Audit(ctx, s.now(), "owner", "vetting_chatgpt_sign_in", "vetting:chatgpt", fmt.Sprintf("passkey=%d failed", pkID))
			break
		}
		signIn = &res
		_ = s.store.Q().Audit(ctx, s.now(), "owner", "vetting_chatgpt_sign_in", "vetting:chatgpt", fmt.Sprintf("passkey=%d account=%q test_ok=%v revoked_previous=%v", pkID, res.Account, res.TestOK, res.Revoked))
	case canon.ActionSignOut:
		if s.vet.api == nil {
			err = errConflict(vetNoService)
			break
		}
		var res vetapi.ChatGPTResult
		if res, err = s.vet.api.ChatGPTSignOut(ctx); err != nil {
			err = errConflict(err.Error())
			break
		}
		signIn = &res
		_ = s.store.Q().Audit(ctx, s.now(), "owner", "vetting_chatgpt_sign_out", "vetting:chatgpt", fmt.Sprintf("passkey=%d revoked=%v", pkID, res.Revoked))
	case canon.ActionSet:
		if sg.ID == "global" {
			err = s.store.Tx(ctx, func(q *store.Q) error {
				if s.seal != nil {
					if err := s.sealOwner(ctx, q, sess, pkID); err != nil {
						return err
					}
				}
				if err := q.SetVetState(ctx, vetStateEnabled, "true"); err != nil {
					return err
				}
				return q.Audit(ctx, s.now(), "owner", "vetting_set", "vetting", fmt.Sprintf("passkey=%d %s", pkID, s.textOf(sg)))
			})
			break
		}
		var p struct {
			Label         string   `json:"label"`
			Mode          string   `json:"mode"`
			RetentionDays int      `json:"retention_days"`
			Vetters       []string `json:"vetters"`
			Withheld      []string `json:"withheld"`
		}
		if err = json.Unmarshal([]byte(sg.Params), &p); err != nil {
			break
		}
		var old, nw vetapi.ScopeSetting
		old, nw, err = s.normalScope(ctx, vetScopeChange{Scope: sg.ID, Mode: p.Mode, Vetters: p.Vetters, Withheld: p.Withheld, RetentionDays: p.RetentionDays})
		if err == nil && nw.Label != p.Label {
			err = errConflict("the scope changed since the challenge: review again")
		}
		if err == nil {
			err = s.store.Tx(ctx, func(q *store.Q) error {
				if s.seal != nil {
					if err := s.sealOwner(ctx, q, sess, pkID); err != nil {
						return err
					}
				}
				return s.storeScope(ctx, q, old, nw, old.Revision, "vetting_set", fmt.Sprintf("passkey=%d", pkID))
			})
		}
	case canon.ActionCap:
		var p struct {
			MonthUSD int `json:"month_usd"`
		}
		if err = json.Unmarshal([]byte(sg.Params), &p); err == nil {
			err = s.vetCapNeedsPrice(ctx, sg.ID, p.MonthUSD)
		}
		if err == nil {
			err = s.store.Tx(ctx, func(q *store.Q) error {
				if s.seal != nil {
					if err := s.sealOwner(ctx, q, sess, pkID); err != nil {
						return err
					}
				}
				if err := q.SetVetCap(ctx, sg.ID, p.MonthUSD, s.now()); err != nil {
					return err
				}
				return q.Audit(ctx, s.now(), "owner", "vetting_cap", "vetting-cap:"+sg.ID, fmt.Sprintf("passkey=%d month_usd=%d", pkID, p.MonthUSD))
			})
		}
	case canon.ActionPurge:
		var p struct {
			Before string `json:"before"`
		}
		if err = json.Unmarshal([]byte(sg.Params), &p); err == nil && s.vet.api != nil {
			req := vetapi.PurgeRequest{Before: p.Before}
			if sg.ID != "all" {
				req.Scope = sg.ID
			}
			var res vetapi.PurgeResult
			if res, err = s.vet.api.Purge(ctx, req); err == nil {
				purged = &res
				_ = s.store.Q().Audit(ctx, s.now(), "owner", "vetting_purge", "vetting:"+sg.ID, fmt.Sprintf("passkey=%d before=%q inputs=%d calls=%d labels=%d", pkID, p.Before, res.Inputs, res.Calls, res.Labels))
			}
		}
	default:
		err = errBad("unknown vetting action")
	}
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	s.vetRespond(w, r, purged, signIn)
}

func (s *Server) textOf(sg canon.Signed) string {
	t, _ := canon.Build(sg.Action, sg.Nonce, sg.IssuedAt)
	return t
}

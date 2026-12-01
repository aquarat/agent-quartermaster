package vet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// The model list (decision 261201-100000-04): which models a vetter's stored credential can use,
// fetched by the vetting service with the key it holds, through the same client (egress proxy,
// timeouts, the local server's certificate pin) its calls use. Read-only: nothing is logged in
// the calls table, the key is never in an answer or a log line.

const (
	// modelsPageSize is Anthropic's page size here (it allows up to 1000; a page of 100 models
	// with their capabilities stays well under maxResponse).
	modelsPageSize = 100
	// modelsMaxPages bounds the pages read from Anthropic.
	modelsMaxPages = 10
	// modelsCacheFor is how long a fetched list is answered again without asking the provider.
	modelsCacheFor = 10 * time.Minute
	// modelsBound bounds one whole listing.
	modelsBound = 25 * time.Second
	// maxDisplayName bounds a model's display name, in runes.
	maxDisplayName = 120
)

var modelIDRE = regexp.MustCompile(vetapi.ModelPattern)

// modelsError is a listing that could not be made, with its HTTP status for the broker.
type modelsError struct {
	status int
	code   string
	msg    string
}

func (e *modelsError) Error() string { return e.msg }

type modelsCache struct {
	mu   sync.Mutex
	at   map[string]time.Time
	list map[string]vetapi.ModelList
}

// handleModels answers GET /v1/models?vetter=V.
func (s *Service) handleModels(w http.ResponseWriter, r *http.Request) {
	list, err := s.listModels(r.Context(), r.URL.Query().Get("vetter"))
	var me *modelsError
	switch {
	case errors.As(err, &me):
		writeErr(w, me.status, me.code, me.msg)
	case err != nil:
		s.internal(w, err)
	default:
		writeJSON(w, http.StatusOK, list)
	}
}

func (s *Service) listModels(ctx context.Context, name string) (vetapi.ModelList, error) {
	if !slices.Contains(vetapi.Vetters, name) {
		return vetapi.ModelList{}, &modelsError{http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown vetter %q", name)}
	}
	v := s.vetters[name]
	switch {
	case v == nil && s.unavailable[name] != "":
		return vetapi.ModelList{}, &modelsError{http.StatusConflict, "unavailable", "the " + name + " vetter has " + s.unavailable[name]}
	case v == nil && slices.Contains(s.disabled, name):
		return vetapi.ModelList{}, &modelsError{http.StatusConflict, "unavailable", "the " + name + " vetter is switched off in the setup, so its key is not loaded"}
	case v == nil:
		return vetapi.ModelList{}, &modelsError{http.StatusConflict, "unavailable", "the " + name + " vetter is not configured"}
	case v.chatgpt != nil:
		return vetapi.ModelList{}, &modelsError{http.StatusConflict, "unavailable", "on the ChatGPT plan there is no model list: type the model ID"}
	}
	now := s.now()
	s.models.mu.Lock()
	if at, ok := s.models.at[name]; ok && now.Sub(at) < modelsCacheFor && now.Sub(at) >= 0 {
		l := s.models.list[name]
		s.models.mu.Unlock()
		return l, nil
	}
	s.models.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, modelsBound)
	defer cancel()
	var list vetapi.ModelList
	var err error
	switch name {
	case vetapi.VetterAnthropic:
		list, err = v.anthropicModels(ctx)
	default:
		list, err = v.openAIModels(ctx, name == vetapi.VetterOpenAI)
	}
	if err != nil {
		s.log.Info("model list failed", "vetter", name, "err", err)
		return vetapi.ModelList{}, err
	}
	list.Vetter, list.FetchedAt = name, now.UTC().Format(time.RFC3339)
	sortModels(list.Models)
	if len(list.Models) > vetapi.MaxModels {
		list.Models, list.Truncated = list.Models[:vetapi.MaxModels], true
	}
	s.models.mu.Lock()
	s.models.at[name], s.models.list[name] = now, list
	s.models.mu.Unlock()
	return list, nil
}

// get fetches one page of a listing: 200 and a body that is all there (not cut at maxResponse).
func (v *vetter) get(ctx context.Context, u string) ([]byte, error) {
	x := v.do(ctx, http.MethodGet, u, nil)
	switch {
	case x.timedOut:
		return nil, &modelsError{http.StatusBadGateway, "provider", v.name + " did not answer the model list in time"}
	case x.err != nil:
		return nil, &modelsError{http.StatusBadGateway, "provider", v.name + " could not be reached for the model list"}
	case x.status != http.StatusOK:
		return nil, &modelsError{http.StatusBadGateway, "provider", fmt.Sprintf("%s refused the model list: HTTP %d%s", v.name, x.status, providerErrorType(x.body))}
	case len(x.body) >= maxResponse:
		return nil, &modelsError{http.StatusBadGateway, "provider", v.name + "'s model list is larger than the vetting service reads"}
	}
	return x.body, nil
}

// providerErrorType is the error type a provider's error answer names (" (authentication_error)"),
// a short identifier only: never the message, which could echo what was sent.
func providerErrorType(body []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Error) == 0 {
		return ""
	}
	var o struct {
		Type string `json:"type"`
		Code string `json:"code"`
	}
	_ = json.Unmarshal(e.Error, &o)
	t := o.Type
	if t == "" {
		t = o.Code
	}
	if t == "" || len(t) > 48 || strings.IndexFunc(t, func(r rune) bool {
		return !(r == '_' || r == '-' || r == '.' || unicode.IsLetter(r) || unicode.IsDigit(r))
	}) >= 0 {
		return ""
	}
	return " (" + t + ")"
}

// anthropicModels reads GET /v1/models page by page (limit, after_id; data, has_more, last_id).
func (v *vetter) anthropicModels(ctx context.Context) (vetapi.ModelList, error) {
	var out vetapi.ModelList
	after := ""
	for page := 0; ; page++ {
		if page == modelsMaxPages || len(out.Models) >= vetapi.MaxModels {
			out.Truncated = true
			return out, nil
		}
		q := url.Values{"limit": {fmt.Sprint(modelsPageSize)}}
		if after != "" {
			q.Set("after_id", after)
		}
		body, err := v.get(ctx, v.baseURL+"/v1/models?"+q.Encode())
		if err != nil {
			return out, err
		}
		var p struct {
			Data    []json.RawMessage `json:"data"`
			HasMore bool              `json:"has_more"`
			LastID  string            `json:"last_id"`
		}
		if json.Unmarshal(body, &p) != nil {
			return out, &modelsError{http.StatusBadGateway, "provider", "anthropic's model list is not the expected JSON"}
		}
		for _, raw := range p.Data {
			if m, ok := anthropicModel(raw); ok {
				out.Models = append(out.Models, m)
			}
		}
		if !p.HasMore || p.LastID == "" || p.LastID == after {
			return out, nil
		}
		after = p.LastID
	}
}

// anthropicModel reads one model defensively: a field of an unexpected type is left out, not an
// error; an ID that is not a model ID drops the entry.
func anthropicModel(raw json.RawMessage) (vetapi.ModelInfo, bool) {
	var f map[string]json.RawMessage
	if json.Unmarshal(raw, &f) != nil {
		return vetapi.ModelInfo{}, false
	}
	m := vetapi.ModelInfo{ID: jsonString(f["id"])}
	if !modelIDRE.MatchString(m.ID) {
		return m, false
	}
	m.DisplayName = displayName(jsonString(f["display_name"]))
	if t, err := time.Parse(time.RFC3339Nano, jsonString(f["created_at"])); err == nil {
		m.CreatedAt = t.UTC().Format(time.RFC3339)
	}
	m.EffortKnown, m.Efforts = anthropicEfforts(f["capabilities"])
	return m, true
}

// anthropicEfforts reads capabilities.effort: {"supported": bool, "<level>": {"supported": bool}}.
// Anything missing or of another shape means nothing is known (every level is offered).
func anthropicEfforts(caps json.RawMessage) (bool, []string) {
	var c map[string]json.RawMessage
	if json.Unmarshal(caps, &c) != nil {
		return false, nil
	}
	var e map[string]json.RawMessage
	if json.Unmarshal(c["effort"], &e) != nil {
		return false, nil
	}
	sup, ok := jsonBool(e["supported"])
	if !ok {
		return false, nil
	}
	if !sup {
		return true, []string{}
	}
	var levels []string
	for _, l := range vetapi.AnthropicEfforts {
		var lv map[string]json.RawMessage
		if json.Unmarshal(e[l], &lv) != nil {
			continue
		}
		if b, ok := jsonBool(lv["supported"]); ok && b {
			levels = append(levels, l)
		}
	}
	if len(levels) == 0 {
		return false, nil // "supported" without any level said: unknown which
	}
	return true, levels
}

// openAIModels reads an OpenAI-compatible GET /v1/models: OpenAI's API ({data:[{id, created}]})
// or llama-server (also {models:[{name, model}]}). For OpenAI the models that are plainly not
// text models are left out; every model stays typeable in the form.
func (v *vetter) openAIModels(ctx context.Context, openai bool) (vetapi.ModelList, error) {
	var out vetapi.ModelList
	body, err := v.get(ctx, v.baseURL+"/v1/models")
	if err != nil {
		return out, err
	}
	var p struct {
		Data   []json.RawMessage `json:"data"`
		Models []json.RawMessage `json:"models"`
	}
	if json.Unmarshal(body, &p) != nil {
		return out, &modelsError{http.StatusBadGateway, "provider", v.name + "'s model list is not the expected JSON"}
	}
	seen := map[string]bool{}
	add := func(m vetapi.ModelInfo) {
		if !modelIDRE.MatchString(m.ID) || seen[m.ID] {
			return
		}
		if openai && !textModel(m.ID) {
			out.Filtered++
			return
		}
		seen[m.ID] = true
		out.Models = append(out.Models, m)
	}
	for _, raw := range p.Data {
		var f map[string]json.RawMessage
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		m := vetapi.ModelInfo{ID: jsonString(f["id"])}
		var created int64
		if json.Unmarshal(f["created"], &created) == nil && created > 0 && created < 1<<40 {
			m.CreatedAt = time.Unix(created, 0).UTC().Format(time.RFC3339)
		}
		add(m)
	}
	for _, raw := range p.Models {
		var f map[string]json.RawMessage
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		id := jsonString(f["model"])
		if id == "" {
			id = jsonString(f["name"])
		}
		add(vetapi.ModelInfo{ID: id})
	}
	return out, nil
}

// notText are parts of OpenAI model IDs that name embedding, speech, image, moderation and
// legacy completion models: they cannot answer the vetter's Responses call.
var notText = []string{"embedding", "tts", "whisper", "transcribe", "dall-e", "image", "moderation", "audio", "realtime", "sora", "davinci", "babbage", "speech"}

func textModel(id string) bool {
	l := strings.ToLower(id)
	for _, n := range notText {
		if strings.Contains(l, n) {
			return false
		}
	}
	return true
}

// sortModels: newest first, then by ID; models without a date last.
func sortModels(ms []vetapi.ModelInfo) {
	slices.SortStableFunc(ms, func(a, b vetapi.ModelInfo) int {
		switch {
		case a.CreatedAt != b.CreatedAt && a.CreatedAt == "":
			return 1
		case a.CreatedAt != b.CreatedAt && b.CreatedAt == "":
			return -1
		case a.CreatedAt != b.CreatedAt:
			return strings.Compare(b.CreatedAt, a.CreatedAt)
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func jsonBool(raw json.RawMessage) (bool, bool) {
	var b bool
	if json.Unmarshal(raw, &b) != nil {
		return false, false
	}
	return b, true
}

// displayName keeps a provider's display name as plain text: valid UTF-8, no control characters,
// at most maxDisplayName runes.
func displayName(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxDisplayName {
		s = string([]rune(s)[:maxDisplayName])
	}
	return s
}

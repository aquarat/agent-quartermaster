package vet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// The model list (decision 261201-100000-04): fetched by the vetting service with the key it
// holds, parsed defensively, bounded, never carrying the key.

func listErr(t *testing.T, err error) *vetapi.APIError {
	t.Helper()
	var ae *vetapi.APIError
	if !errors.As(err, &ae) {
		t.Fatalf("want an API error, got %v", err)
	}
	return ae
}

const fullEffort = `{"supported":true,"low":{"supported":true},"medium":{"supported":true},"high":{"supported":true},"xhigh":{"supported":true},"max":{"supported":true}}`

func TestModelsAnthropic(t *testing.T) {
	ctx := context.Background()
	h := start(t, setup{vetters: []string{"anthropic"}})
	f := h.fakes["anthropic"]
	f.set(func(f *fake) {
		f.listing = func(r *http.Request) (int, string) {
			if r.URL.Query().Get("after_id") == "" {
				return 200, `{"data":[
					{"type":"model","id":"claude-old-1","display_name":"Claude Old","created_at":"2025-01-01T00:00:00Z","capabilities":{"effort":{"supported":false}}},
					{"type":"model","id":"claude-new-2","display_name":"Claude New\u0007 ‮evil","created_at":"2026-11-01T00:00:00Z","capabilities":{"effort":` + fullEffort + `,"thinking":{"supported":true}}},
					{"type":"model","id":"has space","display_name":"dropped"}
				],"has_more":true,"first_id":"claude-old-1","last_id":"claude-new-2"}`
			}
			return 200, `{"data":[
				{"type":"model","id":"claude-mid-1","display_name":"Claude Mid","created_at":"2026-03-01T10:00:00+02:00","capabilities":{"effort":{"supported":true,"low":{"supported":true},"medium":{"supported":false},"high":{"supported":true},"ultra":{"supported":true}}}},
				{"type":"model","id":"claude-odd-1","created_at":12,"display_name":7,"capabilities":"x"},
				{"type":"model","id":"claude-odd-2","capabilities":{"effort":{"supported":"yes"}}},
				{"type":"model","id":"claude-odd-3","capabilities":{"effort":{"supported":true}}},
				"not an object"
			],"has_more":false,"last_id":"claude-odd-3"}`
		}
	})
	l, err := h.client.Models(ctx, "anthropic")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range l.Models {
		ids = append(ids, m.ID)
	}
	// Newest first; undated last, by ID; the malformed ID is dropped.
	if !slices.Equal(ids, []string{"claude-new-2", "claude-mid-1", "claude-old-1", "claude-odd-1", "claude-odd-2", "claude-odd-3"}) || l.Vetter != "anthropic" || l.FetchedAt == "" || l.Truncated {
		t.Fatalf("%v %+v", ids, l)
	}
	by := map[string]vetapi.ModelInfo{}
	for _, m := range l.Models {
		by[m.ID] = m
	}
	if m := by["claude-new-2"]; m.DisplayName != "Claude New evil" || !m.EffortKnown || !slices.Equal(m.Efforts, vetapi.AnthropicEfforts) || m.CreatedAt != "2026-11-01T00:00:00Z" {
		t.Errorf("new: %+v", m)
	}
	if m := by["claude-old-1"]; !m.EffortKnown || len(m.Efforts) != 0 {
		t.Errorf("no effort support: %+v", m)
	}
	if m := by["claude-mid-1"]; !m.EffortKnown || !slices.Equal(m.Efforts, []string{"low", "high"}) || m.CreatedAt != "2026-03-01T08:00:00Z" {
		t.Errorf("some levels (an unknown one ignored): %+v", m)
	}
	for _, id := range []string{"claude-odd-1", "claude-odd-2", "claude-odd-3"} {
		if m := by[id]; m.EffortKnown || m.Efforts != nil || m.DisplayName != "" || m.CreatedAt != "" {
			t.Errorf("unexpected shapes mean nothing known: %+v", m)
		}
	}
	reqs := f.listingRequests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	if q := reqs[0].URL.Query(); q.Get("limit") != "100" || q.Has("after_id") {
		t.Errorf("first page %s", reqs[0].URL.RawQuery)
	}
	if q := reqs[1].URL.Query(); q.Get("after_id") != "claude-new-2" {
		t.Errorf("second page %s", reqs[1].URL.RawQuery)
	}
	if reqs[0].Header.Get("x-api-key") != keyAnthropic || reqs[0].Header.Get("anthropic-version") != "2023-06-01" {
		t.Errorf("headers %v", reqs[0].Header)
	}
	// Answered from the cache for a while: no second trip to the provider.
	if _, err := h.client.Models(ctx, "anthropic"); err != nil || len(f.listingRequests()) != 2 {
		t.Fatalf("cache: %v, %d requests", err, len(f.listingRequests()))
	}
	// Nothing of a listing is a call row.
	var n int
	_ = h.svc.db.QueryRow(`SELECT COUNT(*) FROM calls`).Scan(&n)
	if n != 0 {
		t.Errorf("%d call rows", n)
	}
}

// listingRequests returns the model list requests the fake answered.
func (f *fake) listingRequests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.listings...)
}

func TestModelsBounds(t *testing.T) {
	ctx := context.Background()
	t.Run("pages", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}})
		f := h.fakes["anthropic"]
		n := 0
		f.set(func(f *fake) {
			f.listing = func(r *http.Request) (int, string) {
				n++
				return 200, fmt.Sprintf(`{"data":[{"id":"claude-p%d"}],"has_more":true,"last_id":"claude-p%d"}`, n, n)
			}
		})
		l, err := h.client.Models(ctx, "anthropic")
		if err != nil || !l.Truncated || len(l.Models) != modelsMaxPages || len(f.listingRequests()) != modelsMaxPages {
			t.Fatalf("%v %+v %d", err, l, len(f.listingRequests()))
		}
	})
	t.Run("a repeated cursor ends the listing", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}})
		f := h.fakes["anthropic"]
		f.set(func(f *fake) {
			f.listing = func(r *http.Request) (int, string) {
				return 200, `{"data":[{"id":"claude-a"}],"has_more":true,"last_id":"claude-a"}`
			}
		})
		if _, err := h.client.Models(ctx, "anthropic"); err != nil || len(f.listingRequests()) != 2 {
			t.Fatalf("%v, %d requests", err, len(f.listingRequests()))
		}
	})
	t.Run("size", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}})
		f := h.fakes["anthropic"]
		f.set(func(f *fake) {
			f.listing = func(r *http.Request) (int, string) {
				return 200, `{"data":[{"id":"claude-a","display_name":"` + strings.Repeat("x", maxResponse) + `"}],"has_more":false}`
			}
		})
		_, err := h.client.Models(ctx, "anthropic")
		if ae := listErr(t, err); ae.Status != http.StatusBadGateway || !strings.Contains(ae.Message, "larger") {
			t.Fatalf("%+v", ae)
		}
	})
	t.Run("too many models", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"openai"}})
		f := h.fakes["openai"]
		f.set(func(f *fake) {
			f.listing = func(r *http.Request) (int, string) {
				var d []string
				for i := range vetapi.MaxModels + 20 {
					d = append(d, fmt.Sprintf(`{"id":"gpt-m%04d","created":%d}`, i, 1700000000+i))
				}
				return 200, `{"object":"list","data":[` + strings.Join(d, ",") + `]}`
			}
		})
		l, err := h.client.Models(ctx, "openai")
		if err != nil || !l.Truncated || len(l.Models) != vetapi.MaxModels || l.Models[0].ID != fmt.Sprintf("gpt-m%04d", vetapi.MaxModels+19) {
			t.Fatalf("%v %v %d", err, l.Truncated, len(l.Models))
		}
	})
}

func TestModelsRefusedAndUnavailable(t *testing.T) {
	ctx := context.Background()
	t.Run("the provider refuses: its error type, never the key", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}})
		f := h.fakes["anthropic"]
		f.set(func(f *fake) {
			f.listing = func(r *http.Request) (int, string) {
				return 401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key ` + keyAnthropic + `"}}`
			}
		})
		_, err := h.client.Models(ctx, "anthropic")
		ae := listErr(t, err)
		if ae.Status != http.StatusBadGateway || ae.Code != "provider" || ae.Message != "anthropic refused the model list: HTTP 401 (authentication_error)" {
			t.Fatalf("%+v", ae)
		}
		if strings.Contains(ae.Error(), "TESTKEY") {
			t.Fatal("the key is in the answer")
		}
		// A failure is not cached: the next request asks again.
		f.set(func(f *fake) {
			f.listing = func(*http.Request) (int, string) { return 200, `{"data":[{"id":"claude-a"}]}` }
		})
		if l, err := h.client.Models(ctx, "anthropic"); err != nil || len(l.Models) != 1 {
			t.Fatalf("%v %+v", err, l)
		}
	})
	t.Run("no key, switched off, unknown", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic", "local"}, noKey: "anthropic"})
		ae := listErr(t, func() error { _, err := h.client.Models(ctx, "anthropic"); return err }())
		if ae.Status != http.StatusConflict || ae.Code != "unavailable" || !strings.Contains(ae.Message, "no API key") {
			t.Fatalf("no key: %+v", ae)
		}
		ae = listErr(t, func() error { _, err := h.client.Models(ctx, "openai"); return err }())
		if ae.Status != http.StatusConflict || !strings.Contains(ae.Message, "switched off") {
			t.Fatalf("switched off: %+v", ae)
		}
		ae = listErr(t, func() error { _, err := h.client.Models(ctx, "gemini"); return err }())
		if ae.Status != http.StatusBadRequest {
			t.Fatalf("unknown: %+v", ae)
		}
	})
	t.Run("the ChatGPT plan has no list", func(t *testing.T) {
		h := start(t, setup{vetters: []string{vetapi.VetterOpenAI}, chatgpt: "http://127.0.0.1:1", noPrice: vetapi.VetterOpenAI})
		ae := listErr(t, func() error { _, err := h.client.Models(ctx, "openai"); return err }())
		if ae.Status != http.StatusConflict || !strings.Contains(ae.Message, "ChatGPT plan") || len(h.fakes["openai"].listingRequests()) != 0 {
			t.Fatalf("plan: %+v", ae)
		}
	})
}

func TestModelsOpenAIAndLocal(t *testing.T) {
	ctx := context.Background()
	h := start(t, setup{vetters: []string{"openai", "local"}})
	o := h.fakes["openai"]
	o.set(func(f *fake) {
		f.listing = func(r *http.Request) (int, string) {
			return 200, `{"object":"list","data":[
				{"id":"gpt-6.2-astra","object":"model","created":1764000000,"owned_by":"openai"},
				{"id":"text-embedding-3-large","created":1705000000},
				{"id":"gpt-4o-mini-tts","created":1740000000},
				{"id":"whisper-1","created":1677000000},
				{"id":"gpt-image-2","created":1760000000},
				{"id":"omni-moderation-latest","created":1730000000},
				{"id":"gpt-5.1","created":1750000000},
				{"id":"o9-preview"},
				{"id":"gpt-5.1","created":1750000000}
			]}`
		}
	})
	l, err := h.client.Models(ctx, "openai")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range l.Models {
		ids = append(ids, m.ID)
	}
	if !slices.Equal(ids, []string{"gpt-6.2-astra", "gpt-5.1", "o9-preview"}) || l.Filtered != 5 || l.Models[0].CreatedAt != "2025-11-24T16:00:00Z" || l.Models[0].EffortKnown {
		t.Fatalf("%v filtered %d %+v", ids, l.Filtered, l.Models[0])
	}
	if got := o.listingRequests()[0].Header.Get("Authorization"); got != "Bearer "+keyOpenAI {
		t.Errorf("auth %q", got)
	}

	// The local server, through its certificate pin, with its key.
	loc := h.fakes["local"]
	loc.set(func(f *fake) {
		f.listing = func(r *http.Request) (int, string) {
			return 200, `{"object":"list","data":[{"id":"qwen-test","object":"model","created":1764000000}],"models":[{"name":"qwen-test","model":"qwen-test"},{"name":"other.gguf","model":""}]}`
		}
	})
	l, err = h.client.Models(ctx, "local")
	if err != nil || len(l.Models) != 2 || l.Models[0].ID != "qwen-test" || l.Models[1].ID != "other.gguf" {
		t.Fatalf("%v %+v", err, l)
	}
	if got := loc.listingRequests()[0].Header.Get("Authorization"); got != "Bearer "+keyLocal {
		t.Errorf("auth %q", got)
	}
	raw, _ := json.Marshal(l)
	if strings.Contains(string(raw), "TESTKEY") {
		t.Fatal("a key in the list")
	}
}

// With the wrong pin the local list is refused like a call.
func TestModelsLocalPin(t *testing.T) {
	h := start(t, setup{vetters: []string{"local"}, pin: strings.Repeat("ab", 32)})
	_, err := h.client.Models(context.Background(), "local")
	if ae := listErr(t, err); ae.Status != http.StatusBadGateway || !strings.Contains(ae.Message, "could not be reached") {
		t.Fatalf("%+v", ae)
	}
}

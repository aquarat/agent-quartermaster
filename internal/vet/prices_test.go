package vet

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
	_ "modernc.org/sqlite"
)

// Prices are optional (decision 261201-100000-02): an entered price wins, else the built-in
// table, else the call is logged with unknown cost, which is never summed as 0. A cost limit
// cannot apply to unknown cost (261201-100000-03): under a cap such calls are not made.
func TestPrices(t *testing.T) {
	ctx := context.Background()
	t.Run("unknown", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}, noPrice: "anthropic"})
		h.push(true, nil, shadowScope("org-a"))
		h.postInput(mkInput(inputSpec{object: "a", claims: true, path: vetapi.PathOwner}))
		h.waitCalls(2)
		for _, r := range h.rows("") {
			if r.outcome != "ok" || !r.costUnknown || r.cost != 0 || r.priceVersion != vetapi.PriceUnknown || r.inTok != 1000 || r.outTok != 100 {
				t.Fatalf("%+v", r)
			}
		}
		hl, err := h.client.Health(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if p := hl.Prices["anthropic"]; p.Source != vetapi.PriceUnknown || p.Input != 0 {
			t.Errorf("price %+v", p)
		}
		if s := hl.Spend["anthropic"]; s.MonthUSD != 0 || s.UnknownCostCalls != 2 {
			t.Errorf("spend %+v", s)
		}
		var spendRows int
		_ = h.svc.db.QueryRow(`SELECT COUNT(*) FROM spend`).Scan(&spendRows)
		if spendRows != 0 {
			t.Errorf("unknown cost reached the spend table")
		}
		// The summary keeps unknown apart from 0, the case and the export say it per call.
		if err := h.client.PostLabel(ctx, vetapi.Label{ObjectKind: "exec", ObjectID: "a", Outcome: vetapi.OutcomeApproved, DecidedBy: vetapi.ByOwnerTap, DecidedAt: time.Now().UTC(), Source: "broker"}); err != nil {
			t.Fatal(err)
		}
		sum, err := h.client.Summary(ctx, url.Values{})
		if err != nil {
			t.Fatal(err)
		}
		if len(sum.Rows) != 2 || sum.Rows[0].CostUnknownCalls != 1 || sum.Rows[0].CostMicroUSD != 0 {
			t.Fatalf("summary %+v", sum.Rows)
		}
		c, err := h.client.Case(ctx, "exec:created:a")
		if err != nil || len(c.Calls) != 2 || !c.Calls[0].CostUnknown {
			t.Fatalf("case %+v %v", c.Calls, err)
		}
		var buf bytes.Buffer
		if err := h.client.Export(ctx, url.Values{}, &buf, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"cost_unknown":true`) {
			t.Errorf("export: %s", buf.String())
		}
	})

	t.Run("unknown under a cap: not called", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic", "openai"}, noPrice: "anthropic"})
		h.push(true, map[string]int{"anthropic": 5, "openai": 5}, shadowScope("org-a"))
		h.postInput(mkInput(inputSpec{object: "a"}))
		h.waitCalls(2)
		r := h.rows("vetter = 'anthropic'")
		if len(r) != 1 || r[0].outcome != "skipped" || r[0].skip != "price" || len(h.fakes["anthropic"].requests()) != 0 {
			t.Fatalf("%+v", r)
		}
		// The OpenAI vetter has its entered price: the cap counts it.
		if r := h.rows("vetter = 'openai'"); r[0].outcome != "ok" || r[0].costUnknown || r[0].cost == 0 || r[0].priceVersion != "p-openai" {
			t.Fatalf("openai %+v", r)
		}
		// A replay with a cost limit is refused before anything is stored or queued.
		_, err := h.client.StartRun(ctx, vetapi.ReplayRequest{Vetter: "anthropic", Repeat: 1, MaxCostUSD: 1})
		var ae *vetapi.APIError
		if !errors.As(err, &ae) || ae.Code != "no_price" || !strings.Contains(ae.Message, "Override prices") {
			t.Fatalf("replay: %v", err)
		}
		// Without the cap (and without a cost limit) the calls go out, cost unknown.
		h.push(true, nil, shadowScope("org-a"))
		if _, err := h.client.StartRun(ctx, vetapi.ReplayRequest{Vetter: "anthropic", Repeat: 1}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("built-in", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}, noPrice: "anthropic", model: "claude-sonnet-5-5"})
		h.push(true, map[string]int{"anthropic": 5}, shadowScope("org-a"))
		h.postInput(mkInput(inputSpec{object: "a"}))
		h.waitCalls(1)
		r := h.rows("")
		// 1000 input tokens at 2 USD and 100 output tokens at 10 USD per million.
		if r[0].outcome != "ok" || r[0].costUnknown || r[0].cost != 3000 || r[0].priceVersion != "builtin:anthropic-2026-11-03" {
			t.Fatalf("%+v", r[0])
		}
		hl, _ := h.client.Health(ctx)
		if p := hl.Prices["anthropic"]; p.Source != vetapi.PriceBuiltin || p.Input != 2 || p.Output != 10 || p.CacheRead != 0.1 || p.CacheWrite != 2.5 {
			t.Errorf("price %+v", p)
		}
		if s := hl.Spend["anthropic"]; s.MonthUSD != 0.003 || s.UnknownCostCalls != 0 {
			t.Errorf("spend %+v", s)
		}
	})

	t.Run("entered wins over built-in", func(t *testing.T) {
		h := start(t, setup{vetters: []string{"anthropic"}, model: "claude-sonnet-5-5"})
		h.push(true, nil, shadowScope("org-a"))
		h.postInput(mkInput(inputSpec{object: "a"}))
		h.waitCalls(1)
		if r := h.rows(""); r[0].priceVersion != "p-anthropic" || r[0].costUnknown {
			t.Fatalf("%+v", r[0])
		}
		hl, _ := h.client.Health(ctx)
		if p := hl.Prices["anthropic"]; p.Source != vetapi.PriceConfigured || p.Version != "p-anthropic" {
			t.Errorf("price %+v", p)
		}
	})
}

func TestCostOf(t *testing.T) {
	haiku, _ := vetapi.LookupBuiltinPrice(vetapi.VetterAnthropic, "claude-haiku-5-5")
	hp := pricing{source: vetapi.PriceBuiltin, builtin: haiku, price: Price{Version: haiku.Version, Input: haiku.Input, Output: haiku.Output}}
	cases := []struct {
		name  string
		p     pricing
		r     result
		want  int64
		known bool
	}{
		{"haiku short prompt", hp, result{inTok: 10_000, outTok: 1000}, 1500, true},   // 10000*0.1 + 1000*0.5
		{"haiku at the limit", hp, result{inTok: 100_000, outTok: 0}, 10_000, true},   // 100K is still the lower tier
		{"haiku long prompt", hp, result{inTok: 100_001, outTok: 1000}, 52_501, true}, // 100001*0.5 + 1000*2.5
		// Unknown cache prices: an upper bound (read = input, write = 2 × input), never unknown.
		{"haiku cache tokens: upper bound", hp, result{inTok: 1000, outTok: 100, cacheRead: 1000, cacheWrite: 1000}, 450, true}, // 100+50+100+200
		{"haiku long prompt with cache", hp, result{inTok: 99_000, cacheRead: 2_000}, 50_500, true},                             // 99000*0.5+2000*0.5
		{"unknown", pricing{source: vetapi.PriceUnknown}, result{inTok: 10, outTok: 10}, 0, false},
		{"plan", pricing{source: vetapi.PricePlan}, result{inTok: 10, outTok: 10}, 0, true},
		{"configured", pricing{source: vetapi.PriceConfigured, price: Price{Input: 3, Output: 15}}, result{inTok: 100, outTok: 10}, 450, true},
	}
	for _, c := range cases {
		got, known := costOf(vetapi.VetterAnthropic, c.p, c.r)
		if got != c.want || known != c.known {
			t.Errorf("%s: got %d %v, want %d %v", c.name, got, known, c.want, c.known)
		}
	}
	// The table is exact: no OpenAI model, no dated variant.
	if _, ok := vetapi.LookupBuiltinPrice(vetapi.VetterAnthropic, "claude-sonnet-5-5-20261101"); ok {
		t.Error("a dated variant matched")
	}
	for _, p := range vetapi.BuiltinPrices {
		if p.Vetter != vetapi.VetterAnthropic || p.Source == "" || p.Version == "" || p.Input <= 0 || p.Output <= 0 {
			t.Errorf("table entry %+v", p)
		}
	}
}

// A vetting log made before cost_unknown existed gains the column, its rows counted as known.
func TestCostUnknownMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vet.db")
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE calls(id TEXT PRIMARY KEY, input_id TEXT NOT NULL, run_id TEXT NOT NULL, vetter TEXT NOT NULL,
		prompt TEXT NOT NULL, prompt_sha256 TEXT NOT NULL, queued_at TEXT NOT NULL, started_at TEXT NOT NULL,
		latency_ms INTEGER NOT NULL DEFAULT 0, model_requested TEXT NOT NULL, model_returned TEXT NOT NULL DEFAULT '',
		model_digest TEXT NOT NULL DEFAULT '', params_json TEXT NOT NULL, request_json TEXT NOT NULL DEFAULT '',
		response_json TEXT NOT NULL DEFAULT '', http_status INTEGER NOT NULL DEFAULT 0, provider_request_id TEXT NOT NULL DEFAULT '',
		input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0, cache_read_tokens INTEGER NOT NULL DEFAULT 0,
		cache_write_tokens INTEGER NOT NULL DEFAULT 0, cost_microusd INTEGER NOT NULL DEFAULT 0, price_version TEXT NOT NULL DEFAULT '',
		stop_reason TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL, skip_reason TEXT NOT NULL DEFAULT '', risk TEXT NOT NULL DEFAULT '',
		concerns_json TEXT NOT NULL DEFAULT '', story TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
		tls_peer_sha256 TEXT NOT NULL DEFAULT '') STRICT;
		INSERT INTO calls(id, input_id, run_id, vetter, prompt, prompt_sha256, queued_at, started_at, model_requested, params_json, outcome, cost_microusd)
		VALUES('c1','i','r','anthropic','action/1','x','t','t','m','{}','ok',42)`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var unknown, cost int
	if err := db.QueryRow(`SELECT cost_unknown, cost_microusd FROM calls WHERE id = 'c1'`).Scan(&unknown, &cost); err != nil || unknown != 0 || cost != 42 {
		t.Fatalf("%d %d %v", unknown, cost, err)
	}
	if _, err := db.Exec(`UPDATE calls SET cost_unknown = 2`); err == nil {
		t.Error("the column takes only 0 and 1")
	}
	var idx int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'calls_cost_unknown'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("partial index: %d %v", idx, err)
	}
	// Opening it again is a no-op.
	db.Close()
	if db, err = openDB(path); err != nil {
		t.Fatal(err)
	}
	// A column another process added meanwhile is not an error: migrateDB on a log that
	// already has it, after a failing ALTER, still succeeds.
	if _, err := db.Exec(`ALTER TABLE calls ADD COLUMN cost_unknown INTEGER`); err == nil {
		t.Fatal("expected duplicate column")
	}
	if err := migrateDB(db); err != nil {
		t.Fatal(err)
	}
}

// Two processes migrating one older log at once: the one whose check saw the column missing
// and whose ALTER then lost the race still succeeds; a real failure is still an error.
func TestCostUnknownMigrationRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vet.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE calls(id TEXT PRIMARY KEY, cost_unknown INTEGER NOT NULL DEFAULT 0) STRICT`); err != nil {
		t.Fatal(err)
	}
	missing := func() (bool, error) { return false, nil }
	present := func() (bool, error) { return true, nil }
	if err := addCostUnknown(db, missing, present); err != nil {
		t.Fatalf("lost race: %v", err)
	}
	if err := addCostUnknown(db, missing, missing); err == nil {
		t.Fatal("a failed ALTER with the column still missing passed")
	}
}

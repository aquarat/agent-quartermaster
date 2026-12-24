package vet

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// A call that timed out reports no usage, and the provider may have billed it. Its cost is
// the most it can have been, never 0: it is in the spend, and a cap counts it.
func TestTimedOutCallCostsAnUpperBound(t *testing.T) {
	h := start(t, setup{vetters: []string{"anthropic"}, timeout: 1})
	f := h.fakes["anthropic"]
	// A cap of 1 USD a month is 0.10 USD a day.
	h.push(true, map[string]int{"anthropic": 1}, shadowScope("org-a"))
	f.set(func(f *fake) { f.sleep = 1500 * time.Millisecond })
	slow := bytes.Replace(mkInput(inputSpec{object: "slow"}), []byte(`"bound":true`), []byte(`"bound":true,"pad":"`+strings.Repeat("x", 50<<10)+`"`), 1)
	h.postInput(slow)
	h.waitCalls(1)
	r := h.rows("")[0]
	// The entered price: 2 USD a million input tokens, 10 USD a million output tokens. One
	// token for every byte sent, and max_tokens (1024) of output.
	want := int64(len(r.request))*2 + 1024*10
	if r.outcome != "timeout" || r.costUnknown || r.cost != want || r.inTok != 0 || r.outTok != 0 || r.priceVersion != "p-anthropic" {
		t.Fatalf("timed-out call: %s, cost %d (want %d), unknown %v, tokens %d/%d, price %s", r.outcome, r.cost, want, r.costUnknown, r.inTok, r.outTok, r.priceVersion)
	}
	hl, err := h.client.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s := hl.Spend["anthropic"]; s.DayUSD != float64(want)/1e6 || s.UnknownCostCalls != 0 {
		t.Fatalf("spend %+v, want %v", s, float64(want)/1e6)
	}
	// That one call is over the day's limit: the next is not made.
	if want < 100_000 {
		t.Fatalf("the test's input is too small to reach the day's limit: %d", want)
	}
	f.set(func(f *fake) { f.sleep = 0 })
	h.postInput(mkInput(inputSpec{object: "next"}))
	h.waitCalls(2)
	if n := h.rows("input_id = ?", "exec:created:next"); len(n) != 1 || n[0].outcome != "skipped" || n[0].skip != "budget" || len(f.requests()) != 1 {
		t.Fatalf("after the timeout: %+v, %d requests", n, len(f.requests()))
	}
}

// Only an attempt that may have reached the provider without an answer is costed that way.
func TestUnanswered(t *testing.T) {
	for _, c := range []struct {
		name string
		x    exchange
		want bool
	}{
		{"timeout after the request was sent", exchange{err: context.DeadlineExceeded, timedOut: true, connected: true}, true},
		{"connection lost after the request was sent", exchange{err: io.ErrUnexpectedEOF, connected: true}, true},
		{"answer cut while reading", exchange{status: 200, err: io.ErrUnexpectedEOF, connected: true}, true},
		{"no connection", exchange{err: io.EOF}, false},
		{"timeout before a connection", exchange{err: context.DeadlineExceeded, timedOut: true}, false},
		{"no credential, nothing sent", exchange{err: io.EOF, signIn: true}, false},
		{"an error answer", exchange{status: 500, connected: true}, false},
		{"an answer", exchange{status: 200, connected: true}, false},
	} {
		if got := unanswered(c.x); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
		if c.want && retryable(c.x) {
			t.Errorf("%s: costed as possibly billed and retried as well", c.name)
		}
	}
	a := &vetter{vetterSettings: vetterSettings{name: vetapi.VetterAnthropic}}
	o := &vetter{vetterSettings: vetterSettings{name: vetapi.VetterOpenAI}}
	if a.outputLimit(map[string]string{"max_tokens": "16000"}) != 16000 || o.outputLimit(map[string]string{"max_output_tokens": "4096", "max_tokens": "1"}) != 4096 || a.outputLimit(nil) != 0 {
		t.Error("output limit")
	}
}

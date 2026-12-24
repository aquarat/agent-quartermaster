package client

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ownerWait is how the CLI waits for the owner's decision on something the broker holds for
// this host until the owner decides: an env proposal, an organisation request. Once the
// broker has accepted it the CLI never leaves it silently: every way out withdraws it, or
// says what became of it, or that it may still be decided (docs/API.md "Env proposals", CLI).
type ownerWait[T any] struct {
	e    *Env
	c    *APIClient
	what string // "proposal", "organisation request"
	ref  string
	// path is the item's GET path; POST path+"/cancel" withdraws it.
	path  string
	until time.Time // when it would have expired
	// nothing says what a withdrawal leaves ("nothing was stored").
	nothing string
	// maybe is said when the withdrawal fails and nothing more is known.
	maybe  string
	status func(T) string
	// same: the broker answered about the item this CLI sent.
	same func(T) bool
	// after says what the item became when the withdrawal found it no longer pending ("" =
	// nothing to add to maybe).
	after func(T) string
}

// giveUp ends a wait that failed: the item is withdrawn, or the error says what became of
// it, or that it may still be decided.
func (w *ownerWait[T]) giveUp(cause error) error {
	bg, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := w.c.do(bg, "POST", w.path+"/cancel", struct{}{}, nil)
	if err == nil {
		if errors.Is(cause, ErrCancelled) {
			return cause
		}
		return fmt.Errorf("%w (%s %s was withdrawn; %s)", cause, w.what, w.ref, w.nothing)
	}
	outcome := w.maybe
	var ae *APIError
	if errors.As(err, &ae) && ae.HTTPStatus == 409 {
		// No longer pending: say what it became, if the broker will tell.
		var got T
		if w.c.do(bg, "GET", w.path, nil, &got) == nil && w.same(got) {
			if s := w.after(got); s != "" {
				outcome = s
			}
		}
	}
	var ue *UnreachableError
	if errors.As(cause, &ue) || errors.Is(cause, ErrCancelled) {
		w.e.logf("%s", outcome)
		return cause
	}
	return fmt.Errorf("%w; %s", cause, outcome)
}

// wait long-polls until the item is no longer pending. An unreachable broker or a 5xx is
// retried with backoff until the item would have expired; anything else ends the wait
// through giveUp.
func (w *ownerWait[T]) wait(ctx context.Context, p T) (T, error) {
	e := w.e
	first := time.Second
	if e.PollMin > 0 {
		first = e.PollMin
	}
	backoff, told := first, false
	for w.status(p) == "pending" {
		var got T
		err := w.c.do(ctx, "GET", w.path+"?wait=25", nil, &got)
		if ctx.Err() != nil {
			return p, w.giveUp(ErrCancelled)
		}
		var ae *APIError
		if offline(err) || errors.As(err, &ae) && ae.HTTPStatus >= 500 {
			// A broker restart or a network blip: the item is still there. Keep asking
			// until it would have expired. (A server whose certificate was refused is
			// neither: that ends the wait.)
			if time.Now().After(w.until) {
				return p, w.giveUp(&UnreachableError{Err: fmt.Errorf("no answer about %s %s since it was made: %w", w.what, w.ref, err)})
			}
			if !told {
				e.logf("the broker is not answering (%s); still waiting for the decision on %s %s", Sanitize(err.Error()), w.what, w.ref)
				told = true
			}
			if sleepCtx(ctx, backoff) != nil {
				return p, w.giveUp(ErrCancelled)
			}
			backoff = min(backoff*2, 15*time.Second)
			continue
		}
		if err != nil {
			return p, w.giveUp(err)
		}
		if !w.same(got) {
			return p, w.giveUp(fmt.Errorf("the broker answered with another %s", w.what))
		}
		backoff, told = first, false
		if p = got; w.status(p) == "pending" {
			if time.Now().After(w.until.Add(2 * time.Minute)) {
				return p, w.giveUp(&DecisionError{Status: "expired", What: w.what + " " + w.ref})
			}
			// A broker that answers at once must not be polled in a tight loop.
			if sleepCtx(ctx, max(e.PollMin, 0)) != nil {
				return p, w.giveUp(ErrCancelled)
			}
		}
	}
	return p, nil
}

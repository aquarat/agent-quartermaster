package vet

// The ChatGPT sign-in from the Shadow votes page: the broker asks the running service to start a
// sign-in (it gets the authorization address; the attempt's PKCE verifier, state and nonce stay
// here), and later hands over the address the owner's browser was sent to. The service then
// exchanges the code, checks the ID token, writes the token file under its lock and makes one
// test call; the plan vetter is called from the next request on. Signing out removes and
// revokes the sign-in. Finishing and signing out are passkey-signed on the broker's side.
// Nothing here hands a token to the broker.

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

const (
	// maxAttempts bounds the open sign-in attempts; a new one pushes out the oldest.
	maxAttempts = 4
	// chatgptFinishBound keeps a finish (revocation, exchange, keys, test call) inside the
	// broker's wait for it.
	chatgptFinishBound = 50 * time.Second
	maxChatGPTBody     = 32 << 10
)

var attemptRE = regexp.MustCompile(vetapi.ChatGPTAttemptPattern)

// signIns holds the open browser sign-in attempts. An attempt is single-use: a finish takes it
// out, and puts it back only when the pasted address was not this attempt's at all.
type signIns struct {
	mu       sync.Mutex
	attempts []*chatgptAttempt
}

func (si *signIns) add(a *chatgptAttempt, now time.Time) {
	si.mu.Lock()
	defer si.mu.Unlock()
	si.pruneLocked(now)
	if len(si.attempts) >= maxAttempts {
		si.attempts = si.attempts[1:]
	}
	si.attempts = append(si.attempts, a)
}

func (si *signIns) pruneLocked(now time.Time) {
	kept := si.attempts[:0]
	for _, a := range si.attempts {
		if now.Before(a.Expires) {
			kept = append(kept, a)
		}
	}
	si.attempts = kept
}

// take removes and returns an open attempt, or nil.
func (si *signIns) take(id string, now time.Time) *chatgptAttempt {
	si.mu.Lock()
	defer si.mu.Unlock()
	si.pruneLocked(now)
	for i, a := range si.attempts {
		if a.ID == id {
			si.attempts = append(si.attempts[:i], si.attempts[i+1:]...)
			return a
		}
	}
	return nil
}

// putBack returns an attempt that was not used.
func (si *signIns) putBack(a *chatgptAttempt) {
	si.mu.Lock()
	defer si.mu.Unlock()
	si.attempts = append(si.attempts, a)
}

// planVetter is the OpenAI vetter when it runs on the ChatGPT plan.
func (s *Service) planVetter() (*vetter, bool) {
	v := s.vetters[vetapi.VetterOpenAI]
	return v, v != nil && v.chatgpt != nil
}

const notOnPlan = `the OpenAI vetter does not use the ChatGPT plan here: set it up with “ChatGPT plan” (Settings → Shadow votes), or [openai] auth = "chatgpt" with the vetter enabled`

func (s *Service) handleChatGPTStart(w http.ResponseWriter, r *http.Request) {
	if _, ok := readBody(w, r, maxChatGPTBody); !ok {
		return
	}
	if _, ok := s.planVetter(); !ok {
		writeErr(w, http.StatusConflict, "not_plan", notOnPlan)
		return
	}
	a, err := newChatGPTAttempt(s.cfg.OpenAI, unusedLoopback(), s.now())
	if err != nil {
		writeErr(w, http.StatusConflict, "token_dir", err.Error())
		return
	}
	s.signIns.add(a, s.now())
	s.log.Info("ChatGPT sign-in started from the broker", "attempt", a.ID[:6], "expires", ts(a.Expires))
	writeJSON(w, http.StatusOK, vetapi.ChatGPTStart{Attempt: a.ID, AuthorizeURL: a.AuthURL, ExpiresAt: ts(a.Expires)})
}

func (s *Service) handleChatGPTFinish(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, maxChatGPTBody)
	if !ok {
		return
	}
	var f vetapi.ChatGPTFinish
	if err := decodeStrict(b, &f); err != nil || !attemptRE.MatchString(f.Attempt) {
		badRequest(w, "body must be {attempt, callback}")
		return
	}
	v, ok := s.planVetter()
	if !ok {
		writeErr(w, http.StatusConflict, "not_plan", notOnPlan)
		return
	}
	a := s.signIns.take(f.Attempt, s.now())
	if a == nil {
		writeErr(w, http.StatusNotFound, "no_attempt", "this sign-in attempt is over (used, or older than 15 minutes, or the vetting service restarted): start the sign-in again")
		return
	}
	cb, err := parseCallback(f.Callback)
	if err == nil {
		err = a.match(cb)
	}
	if errors.Is(err, errBadCallback) {
		// Not this attempt's address: the attempt stays open for the right one.
		s.signIns.putBack(a)
		writeErr(w, http.StatusBadRequest, "bad_callback", err.Error()+": copy the whole address from the browser's address bar after allowing access")
		return
	}
	// From here the attempt is spent, whatever happens.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), chatgptFinishBound)
	defer cancel()
	res, err := a.complete(ctx, s.cfg.OpenAI, v.client, cb, s.now, v.chatgpt)
	if err != nil {
		s.log.Warn("ChatGPT sign-in from the broker failed", "err", err)
		writeErr(w, http.StatusConflict, "sign_in_failed", err.Error())
		return
	}
	s.log.Info("ChatGPT sign-in finished from the broker: the plan vetter is called from now on", "revoked_previous", res.Revoked)
	out := vetapi.ChatGPTResult{SignedIn: true, Account: res.Token.Account, Revoked: res.Revoked}
	if res.RevokeError != "" {
		out.Note = "The sign-in this one replaced could not be revoked at OpenAI (" + res.RevokeError + "): remove the older “" + chatgptAgentName + "” under ChatGPT → Settings → Connected apps."
	}
	if msg, err := chatgptTest(ctx, v); err != nil {
		out.Test = err.Error()
	} else {
		out.Test, out.TestOK = msg, true
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) handleChatGPTSignOut(w http.ResponseWriter, r *http.Request) {
	if _, ok := readBody(w, r, maxChatGPTBody); !ok {
		return
	}
	v, ok := s.planVetter()
	if !ok {
		writeErr(w, http.StatusConflict, "not_plan", notOnPlan)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), chatgptFinishBound)
	defer cancel()
	had, err := signOutChatGPT(ctx, s.cfg.OpenAI, v.client, s.now(), v.chatgpt)
	out := vetapi.ChatGPTResult{}
	switch {
	case !had && err == nil:
		out.Note, out.NoSignIn = "There was no sign-in.", true
	case !had:
		writeErr(w, http.StatusConflict, "sign_out_failed", err.Error())
		return
	case err != nil:
		out.Note = err.Error()
	default:
		out.Revoked = true
	}
	s.log.Info("ChatGPT signed out from the broker", "revoked", out.Revoked)
	writeJSON(w, http.StatusOK, out)
}

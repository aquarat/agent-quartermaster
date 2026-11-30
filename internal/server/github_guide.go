package server

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/ghaccess"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// The broker's half of the guided GitHub setup (docs/GITHUB.md §1.1-1.3): "check again" on an
// item's status panel, and the expiry notices. Neither changes anything that was signed.

// ghRecheckEvery spaces "check again" per item: each one spends the owner's GitHub rate limit.
const ghRecheckEvery = 10 * time.Second

// errGHItemChanged: the item's tokens changed between reading its records and using them (a
// Replace meanwhile); nothing was recorded.
func errGHItemChanged() error { return errConflict("the GitHub item changed meanwhile; check again") }

// ghRecheck asks GitHub again who an item's sealed tokens are (GET /user with each), without a
// tap: it needs the item's bucket open already (a live grant or rule, or a Reopen), else 423. It
// reports what GitHub says now (scopes, expiry, whether it still accepts the tokens) next to
// what was sealed, records the time of a check that succeeded, and audits the check. The
// signed records, the bounds and the revision stay as they are.
func (s *Server) ghRecheck(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in struct {
		Set string `json:"set_id"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if !catalogueID.MatchString(in.Set) {
		return nil, errBad("invalid set id")
	}
	var t store.VaultTarget
	var g store.GHItem
	if err := s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.vaultOwner(ctx, q, sess); err != nil {
			return err
		}
		var err error
		if t, err = q.VaultSet(ctx, in.Set); err != nil {
			return err
		}
		if t.Kind != api.KindGitHub {
			return errBad("not a GitHub item")
		}
		g, err = q.GitHubItem(ctx, in.Set)
		return err
	}); err != nil {
		return nil, err
	}
	now := s.now()
	spaced := func() bool {
		last, ok := s.gh.recheckAt[in.Set]
		return ok && now.Sub(last) < ghRecheckEvery && !now.Before(last)
	}
	s.gh.mu.Lock()
	early := spaced()
	s.gh.mu.Unlock()
	if early {
		return nil, &apiErr{429, "rate_limited", "checked a moment ago: try again in a few seconds"}
	}
	// A closed bucket (423) asks nothing of GitHub, so it does not count towards the spacing.
	toks, err := s.ghOpenTokens(ctx, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { toks.Main, toks.Workflow = "", "" }()
	if ghDigest(toks.Main) != g.Main.Digest || ghDigest(toks.Workflow) != g.Workflow.Digest {
		return nil, errGHItemChanged()
	}
	s.gh.mu.Lock()
	if spaced() {
		s.gh.mu.Unlock()
		return nil, &apiErr{429, "rate_limited", "checked a moment ago: try again in a few seconds"}
	}
	s.gh.recheckAt[in.Set] = now
	s.gh.mu.Unlock()
	out := ghRecheckResult(in.Set, now, g, func(tok string) ghWho { return s.ghWhoAmI(ctx, tok) }, toks)
	if err = s.store.Tx(ctx, func(q *store.Q) error {
		// Still the same live item with the same tokens: a Replace or a delete meanwhile makes
		// this answer about tokens the item no longer holds.
		if _, err := q.VaultSet(ctx, in.Set); err != nil {
			return errGHItemChanged()
		}
		cur, err := q.GitHubItem(ctx, in.Set)
		if err != nil || cur.Main.Digest != g.Main.Digest || cur.Workflow.Digest != g.Workflow.Digest {
			return errGHItemChanged()
		}
		if out.OK {
			if err := q.TouchGitHubChecked(ctx, in.Set, now); err != nil {
				return err
			}
		}
		return q.Audit(ctx, now, "owner", "vault_github_check", "set:"+in.Set, fmt.Sprintf("%s ok=%t main=%s:%s workflow=%s:%s", t.Path(), out.OK, g.Main.Digest, out.MainStatus, g.Workflow.Digest, out.WorkflowStatus))
	}); err != nil {
		return nil, err
	}
	s.bcast.notify()
	return out, nil
}

// ghRecheckResult describes what GitHub said about each sealed token now; who asks GitHub
// about one token.
func ghRecheckResult(set string, now time.Time, g store.GHItem, who func(tok string) ghWho, toks ghTokens) api.GHRecheck {
	out := api.GHRecheck{SetID: set, CheckedAt: now.UnixMilli(),
		Main:           api.GHTokenRecord{Digest: g.Main.Digest, Scopes: []string{}},
		Workflow:       api.GHTokenRecord{Digest: g.Workflow.Digest, Scopes: []string{}},
		WorkflowStatus: "none", Problems: []string{}}
	one := func(role, tok string, sealed api.GHTokenRecord, rec *api.GHTokenRecord) string {
		w := who(tok)
		if w.Outcome != ghWhoOK {
			out.Problems = append(out.Problems, w.Words("the "+role+" token"))
			return w.Outcome
		}
		if w.ID != g.UserID {
			out.Problems = append(out.Problems, fmt.Sprintf("the %s token now answers as another GitHub user (ID %d, not %d)", role, w.ID, g.UserID))
			return "other_user"
		}
		live := w.Rec
		rec.Scopes, rec.ExpiresAt = live.Scopes, live.ExpiresAt
		if rec.Scopes == nil {
			rec.Scopes = []string{}
		}
		if !slices.Equal(live.Scopes, sealed.Scopes) {
			out.Problems = append(out.Problems, fmt.Sprintf("the %s token's scopes were changed on GitHub: now %s, sealed with %s (aqmas's record and bounds still use the sealed list)", role, scopeWords(live.Scopes), scopeWords(sealed.Scopes)))
			if role == "main" && slices.Contains(live.Scopes, "workflow") && !slices.Contains(sealed.Scopes, "workflow") {
				out.Problems = append(out.Problems, "the main token now has the workflow scope: any write grant can change workflow files; remove workflow from it on GitHub")
			}
		}
		if live.ExpiresAt != sealed.ExpiresAt {
			out.Problems = append(out.Problems, fmt.Sprintf("GitHub reports another expiry for the %s token: %s (sealed: %s)", role, orNone(live.ExpiresAt), orNone(sealed.ExpiresAt)))
		}
		return ghWhoOK
	}
	out.MainStatus = one("main", toks.Main, g.Main, &out.Main)
	if toks.Workflow != "" {
		out.WorkflowStatus = one("workflow", toks.Workflow, g.Workflow, &out.Workflow)
	}
	out.OK = out.MainStatus == ghWhoOK && (out.WorkflowStatus == ghWhoOK || out.WorkflowStatus == "none")
	return out
}

func scopeWords(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func orNone(s string) string {
	if s == "" {
		return "no expiry"
	}
	return s
}

// The expiry notices' timing (decision 261130-220718-04, amended by 261130-222617-01): from
// TokenExpiryWarnDays before a token's expiry until ghExpiryNagDays after it, once a local day,
// not before ghNoticeHour on the broker's local clock.
const (
	ghExpiryNagDays = 3
	ghNoticeHour    = 9
)

// ghExpiryNotices are the notices an item's tokens are due, by token digest: one that expires
// within TokenExpiryWarnDays, or expired at most ghExpiryNagDays ago.
func ghExpiryNotices(path string, g store.GHItem, now time.Time) map[string]string {
	out := map[string]string{}
	for _, x := range []struct {
		role string
		rec  api.GHTokenRecord
	}{{"main", g.Main}, {"workflow", g.Workflow}} {
		if x.rec.Digest == "" || x.rec.ExpiresAt == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339, x.rec.ExpiresAt)
		if err != nil {
			continue
		}
		left := at.Sub(now)
		switch {
		case left <= -ghExpiryNagDays*24*time.Hour:
			// Expired days ago: the item says so; the notices stop.
		case left <= 0:
			out[x.rec.Digest] = fmt.Sprintf("aqmas: the GitHub %s token of %s has expired, so GitHub refuses it: make a new one and Replace it in the Vault", x.role, path)
		case left <= ghaccess.TokenExpiryWarnDays*24*time.Hour:
			days := int(math.Ceil(left.Hours() / 24))
			unit := "days"
			if days == 1 {
				unit = "day"
			}
			out[x.rec.Digest] = fmt.Sprintf("aqmas: the GitHub %s token of %s expires in %d %s (%s): make a new one and Replace it in the Vault", x.role, path, days, unit, at.UTC().Format("2 Jan 2006"))
		}
	}
	return out
}

// ghExpirySweep sends the expiry notices. It looks at the live items at most once an hour, and
// only from ghNoticeHour on the broker's local clock; each token's notice goes out at most once
// a local day, remembered in the store so that a restart does not repeat it.
func (s *Server) ghExpirySweep(ctx context.Context) {
	if !s.sealServing() {
		return
	}
	now := s.now()
	local := now.In(time.Local)
	if local.Hour() < ghNoticeHour {
		return
	}
	s.gh.mu.Lock()
	if !s.gh.expiryAt.IsZero() && now.Sub(s.gh.expiryAt) < time.Hour && !now.Before(s.gh.expiryAt) {
		s.gh.mu.Unlock()
		return
	}
	s.gh.expiryAt = now
	s.gh.mu.Unlock()
	q := s.store.Q()
	items, err := q.GitHubItems(ctx)
	if err != nil {
		s.log.Warn("GitHub expiry sweep failed")
		return
	}
	day := local.Format("2006-01-02")
	for set, g := range items {
		t, err := q.VaultSet(ctx, set)
		if err != nil {
			continue // in the bin, or gone
		}
		for digest, text := range ghExpiryNotices(t.Path(), g, now) {
			due, err := q.ClaimGHExpiryNotice(ctx, set, digest, day)
			if err != nil {
				s.log.Warn("GitHub expiry sweep failed")
				return
			}
			if due {
				s.notify.Send("aqmas: GitHub token", text, s.cfg.PublicBaseURL+"/#/vault/"+set)
			}
		}
	}
}

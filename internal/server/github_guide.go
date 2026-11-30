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
	s.gh.mu.Lock()
	if last, ok := s.gh.recheckAt[in.Set]; ok && now.Sub(last) < ghRecheckEvery && !now.Before(last) {
		s.gh.mu.Unlock()
		return nil, &apiErr{429, "rate_limited", "checked a moment ago: try again in a few seconds"}
	}
	s.gh.recheckAt[in.Set] = now
	s.gh.mu.Unlock()
	toks, err := s.ghOpenTokens(ctx, in.Set)
	if err != nil {
		return nil, err
	}
	defer func() { toks.Main, toks.Workflow = "", "" }()
	out := ghRecheckResult(in.Set, now, g, func(tok string) (int64, api.GHTokenRecord, int, error) {
		_, id, rec, status, err := s.ghUserCheck(ctx, tok)
		return id, rec, status, err
	}, toks)
	if err = s.store.Tx(ctx, func(q *store.Q) error {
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

// ghRecheckResult describes what GitHub said about each sealed token now. who asks GitHub
// about one token: its user ID, its record as GitHub describes it, GitHub's HTTP status (0: not
// reached) and an error when it refused.
func ghRecheckResult(set string, now time.Time, g store.GHItem, who func(tok string) (int64, api.GHTokenRecord, int, error), toks ghTokens) api.GHRecheck {
	out := api.GHRecheck{SetID: set, CheckedAt: now.UnixMilli(),
		Main:           api.GHTokenRecord{Digest: g.Main.Digest, Scopes: []string{}},
		Workflow:       api.GHTokenRecord{Digest: g.Workflow.Digest, Scopes: []string{}},
		WorkflowStatus: "none", Problems: []string{}}
	one := func(role, tok string, sealed api.GHTokenRecord, rec *api.GHTokenRecord) string {
		id, live, status, err := who(tok)
		switch {
		case err != nil && status == 0:
			out.Problems = append(out.Problems, fmt.Sprintf("GitHub could not be reached to check the %s token; try again later", role))
			return "unreachable"
		case err != nil:
			out.Problems = append(out.Problems, fmt.Sprintf("GitHub refuses the %s token (HTTP %d): it was deleted, regenerated or has expired on GitHub; make a new one and Replace", role, status))
			return "refused"
		case id != g.UserID:
			out.Problems = append(out.Problems, fmt.Sprintf("the %s token now answers as another GitHub user (ID %d, not %d)", role, id, g.UserID))
			return "other_user"
		}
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
		return "ok"
	}
	out.MainStatus = one("main", toks.Main, g.Main, &out.Main)
	if toks.Workflow != "" {
		out.WorkflowStatus = one("workflow", toks.Workflow, g.Workflow, &out.Workflow)
	}
	out.OK = out.MainStatus == "ok" && (out.WorkflowStatus == "ok" || out.WorkflowStatus == "none")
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

// ghExpiryNotices are the notices an item's tokens are due, by token digest: one that expires
// within TokenExpiryWarnDays, or has expired.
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

// ghExpirySweep sends the expiry notices: looked at once an hour, each token's notice at most
// once a UTC day (and once more after a restart).
func (s *Server) ghExpirySweep(ctx context.Context) {
	now := s.now()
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
	day := now.UTC().Format("2006-01-02")
	for set, g := range items {
		t, err := q.VaultSet(ctx, set)
		if err != nil {
			continue // in the bin, or gone
		}
		for digest, text := range ghExpiryNotices(t.Path(), g, now) {
			key := set + "|" + digest
			s.gh.mu.Lock()
			due := s.gh.expirySent[key] != day
			if due {
				s.gh.expirySent[key] = day
			}
			s.gh.mu.Unlock()
			if due {
				s.notify.Send("aqmas: GitHub token", text, s.cfg.PublicBaseURL+"/#/vault/"+set)
			}
		}
	}
}

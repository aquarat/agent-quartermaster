package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// handleCFGrantEnd is POST /v1/cf/grants/{id}/end[?item=PATH]: a host ends one of its own
// Cloudflare grants early (`aqmas cf end`), as `aqmas gh --end` and `aqmas fj end` end theirs.
// No owner tap: it only takes access away. Otherwise it is the owner's revoke: the grant and
// its request read revoked, so the proxy refuses the grant on the next call, and a token-mode
// grant's child token is deleted at Cloudflare at once (best effort: when that fails the
// sweeper retries every minute, as after the owner's revoke). Standing approvals are the
// owner's and stay as they are. With item, a grant on another item is not found.
func (s *Server) handleCFGrantEnd(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	now := s.now()
	item := strings.TrimSpace(r.URL.Query().Get("item"))
	if item != "" && !cfPathRE.MatchString(item) {
		s.writeErr(w, r, errBad("an item's path is organisation/service/name"))
		return
	}
	var g *store.Grant
	var path string
	err := s.store.Tx(ctx, func(q *store.Q) error {
		var err error
		if g, err = q.HostCFGrant(ctx, h.ID, r.PathValue("id"), now); err != nil {
			return mapNotFound(err) // another host's grant is indistinguishable from a missing one
		}
		path = s.cfItemPath(ctx, q, s.cfSetOfRequest(ctx, q, g.RequestID))
		if item != "" && item != path {
			return errNotFound()
		}
		if g.Status(now) != api.StatusApproved {
			return errConflict("grant no longer active")
		}
		if err := q.RevokeGrant(ctx, g.ID, now); err != nil {
			return errConflict("grant no longer active")
		}
		if err := q.MarkRequestRevoked(ctx, g.RequestID); err != nil {
			return err
		}
		what := "proxy access ends now"
		if g.Mode == api.CFModeToken {
			what = "child token to be deleted upstream now"
		}
		return q.Audit(ctx, now, "host:"+h.Name, "cf_grant_end", "grant:"+g.ID,
			"cloudflare "+cfDesc(g.Scope, g.ScopeParams)+" mode="+g.Mode+" item="+path+" — ended by the host: "+what)
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	out := api.CFGrantEnded{ID: g.ID, Item: path, Scope: g.Scope, ScopeParams: g.ScopeParams, Mode: g.Mode}
	if g.Mode == api.CFModeToken {
		out.Token = s.endGrantToken(ctx, g)
	}
	if s.seal != nil {
		s.reconcileHolds(ctx) // the grant's hold on the item's bucket ends with it
	}
	s.bcast.notify()
	writeJSON(w, http.StatusOK, out)
}

// endGrantToken deletes an ended token-mode grant's child token at Cloudflare, as the owner's
// revoke does (deleteGrantToken: audited cf_token_delete). A failure is logged and left to the
// sweeper, which retries every minute until Cloudflare confirms the delete.
func (s *Server) endGrantToken(ctx context.Context, g *store.Grant) string {
	fresh, err := s.store.Q().GetGrant(ctx, g.ID) // revoked now: the audit says why
	if err == nil && fresh.TokenID == "" {
		if fresh.TokenDelivered {
			// A mint is in flight (deliverToken): once it has recorded the token it finds the
			// grant revoked and deletes it, and the sweeper retries if that fails.
			return api.CFEndTokenPending
		}
		return api.CFEndTokenNone // never collected: nothing was minted
	}
	if err == nil {
		err = s.deleteGrantToken(context.WithoutCancel(ctx), fresh)
	}
	if err != nil {
		s.log.Warn("cloudflare: deleting an ended grant's token failed (the sweeper retries)", "grant", g.ID, "error", err)
		return api.CFEndTokenPending
	}
	return api.CFEndTokenDeleted
}

package server

// "Sign out everywhere" (decision 261224-202043-01): the one way to end every web session at
// once, for the owner who is told by a notice that something changed which they did not do.

import (
	"fmt"
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// logoutAll ends every approval window, whatever session opened it.
func (p *windowPool) logoutAll() {
	p.Lock()
	defer p.Unlock()
	clear(p.active)
}

// logoutAll drops what every session staged for the Vault.
func (p *vaultPool) logoutAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, v := range p.m {
		clear(v.priv)
		delete(p.m, id)
	}
}

// handleLogoutAll is POST /api/ui/logout/all: it ends every web session, the calling one
// included, and with them every approval window and what the sessions held for the Vault.
// The session alone is enough: the route only takes access away, and an owner who is signed
// out gets a session by signing in, which is a passkey tap. It is audited and announced with
// where it came from, so a use the owner did not make shows.
func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request, sess string) {
	ctx, now := r.Context(), s.now()
	var ended int64
	err := s.store.Tx(ctx, func(q *store.Q) error {
		by := "passkey:unknown"
		if pk, err := q.SessionPasskeyID(ctx, sess); err == nil {
			by = s.passkeyRef(ctx, q, pk)
		}
		var err error
		if ended, err = q.DeleteAllSessions(ctx); err != nil {
			return err
		}
		return q.Audit(ctx, now, "owner", "logout_all", by, fmt.Sprintf("sessions=%d", ended))
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	if s.seal != nil {
		s.seal.windows.logoutAll()
		s.seal.vault.logoutAll()
		s.reconcileHolds(ctx) // every window ended: their holds go
	}
	s.ownerNotice("aqmas: sessions", fmt.Sprintf("aqmas: signed out everywhere on the approval page, %s; sessions ended: %d. Sign in again with a passkey. If this was not you, someone else held a session until now: check Activity and Settings → Notifications.", s.whereFrom(r), ended), "/#/settings", "")
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions": ended})
}

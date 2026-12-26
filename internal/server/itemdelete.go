package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
	"github.com/aquarat/agent-quartermaster/internal/server/ids"
	"github.com/aquarat/agent-quartermaster/internal/server/seal"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Item deletion requests (docs/API.md "Item deletion requests", decision
// 261213-210811-01): a host asks the owner to delete a whole Vault item (`aqmas item delete`,
// `aqmas set delete`, MCP aqmas_delete_item). Asking changes nothing. The request pins the
// item's set ID and revision and the host's admission; the owner's card shows the item, what
// it acts as, its live grants and rules and the hosts that used it lately, and one passkey
// tap over that exact item (vault actions item-delete-approve and item-delete-deny) either
// moves it to the bin, exactly as the Vault's own Delete does (applyDelete: its grants,
// rules, releases and waiting requests end in the same transaction, its bucket closes, it is
// restorable for seven days and purged after), or leaves it as it is. A changed, deleted or
// recreated item, or a changed admission, ends the request (store triggers) and is refused
// at approval.

// itemDeleteMaxHour bounds the deletion requests one host makes in an hour.
const itemDeleteMaxHour = 10

// itemRecentDays is how far back the card's "used lately" looks.
const itemRecentDays = 30

func (s *Server) itemAgentRoutes(m *http.ServeMux) {
	s.signRoute(m, "POST /v2/items/deletions", s.itemDeleteRequest)
	m.Handle("GET /v2/items/deletions/{id}", s.requireHost(s.itemDeleteStatus))
	s.signRoute(m, "POST /v2/items/deletions/{id}/cancel", func(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
		v, err := q.VisibleItemDeletion(ctx, h.ID, peerIP(r), r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		if err = q.CancelItemDeletion(ctx, v.ID); err != nil {
			return nil, errConflict("request no longer pending")
		}
		if err = q.Audit(ctx, s.now(), "host:"+h.Name, "item_delete_cancelled", "request:"+v.ID, v.Binding.Path); err != nil {
			return nil, err
		}
		v.Status = api.ItemDeleteCancelled
		s.afterCommit(ctx, s.bcast.notify)
		return s.itemDeleteView(v), nil
	})
}

// itemDeleteView is a deletion request as its host sees it.
func (s *Server) itemDeleteView(v store.ItemDeletionReq) api.ItemDeletion {
	out := api.ItemDeletion{ID: v.ID, Ref: ref(v.ID), Status: v.Status, ApproveURL: s.approveURL(v.ID), CreatedAt: v.Created, ExpiresAt: v.Deadline,
		Path: v.Binding.Path, SetID: v.Binding.Set, Kind: v.Binding.Kind, Title: v.Binding.Title, Revision: v.Binding.Revision}
	if v.Status == api.ItemDeletePending && v.Deadline <= s.now().UnixMilli() {
		out.Status = api.ItemDeleteExpired
	}
	if v.Status == api.ItemDeleteDeleted {
		out.Ended, out.PurgeAt = v.Ended, v.PurgeAt
	}
	return out
}

// itemDeletable says why an item of this kind cannot be deleted on request ("" = it can).
func itemDeletable(kind string) string {
	switch kind {
	case "env-set", "secret", "signer", "ssh-key", api.KindGitHub, api.KindForgejo, api.KindLinear:
		return ""
	case store.KindCFItem:
		// Its configuration chain and anchor end with its own removal (decision
		// 261205-093808-01), and the Cloudflare proxy depends on it.
		return "a Cloudflare item is removed by the owner on its Cloudflare page (Remove…), not deleted on request"
	}
	return "an item of kind " + kind + " cannot be deleted on request"
}

// itemDeleteRequest is POST /v2/items/deletions.
func (s *Server) itemDeleteRequest(ctx context.Context, q *store.Q, r *http.Request, h *store.Host) (any, error) {
	var in api.ItemDeleteIn
	if err := signInput(ctx, &in); err != nil {
		return nil, err
	}
	now := s.now()
	if err := q.SweepItemDeletions(ctx, now); err != nil {
		return nil, err
	}
	if !envset.ValidPath(in.Path) {
		return nil, errBad("expected an exact organisation/service/name path")
	}
	if in.Only != "" && in.Only != api.ItemDeleteEnvOnly {
		return nil, errBad("only is empty or env-set")
	}
	if in.SetID != "" && !catalogueID.MatchString(in.SetID) {
		return nil, errBad("set_id is 32 lowercase hex characters")
	}
	if len(in.Reason) > MaxReasonLen || strings.TrimSpace(in.Reason) == "" || !utf8.ValidString(in.Reason) || hasControl(in.Reason, false) {
		return nil, errBad("a reason is required: one line of 1 to 500 characters saying why the item should go" + textNote(in.Reason, false))
	}
	peer := peerIP(r)
	if net.ParseIP(peer) == nil {
		return nil, errBad("missing source address")
	}
	b, err := q.ItemDeleteBinding(ctx, h.ID, in.Path, now)
	if err != nil {
		return nil, err
	}
	if in.SetID != "" && b.Set != in.SetID {
		return nil, errConflict(b.Path + " is another item now (it was deleted and made again): check it with aqmas ls and ask again")
	}
	if why := itemDeletable(b.Kind); why != "" {
		return nil, errForbidden(why)
	}
	if in.Only == api.ItemDeleteEnvOnly && b.Kind != "env-set" && b.Kind != "secret" {
		return nil, errBad(b.Path + " is a " + b.Kind + " item, not an env set: ask with aqmas item delete")
	}
	if id, err := q.PendingItemDeletion(ctx, h.ID, b.Set, now); err != nil {
		return nil, err
	} else if id != "" {
		return nil, errConflict("this host already asked to delete " + b.Path + " (Ref " + ref(id) + "); wait for the owner's decision")
	}
	if n, err := q.ItemDeletionsRecent(ctx, h.ID, now.Add(-time.Hour)); err != nil {
		return nil, err
	} else if n >= itemDeleteMaxHour {
		return nil, &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, fmt.Sprintf("at most %d deletion requests an hour from one host", itemDeleteMaxHour)}
	}
	if n, err := s.allPending(ctx, q, h.ID, now); err != nil {
		return nil, err
	} else if n >= MaxPendingPerHost {
		return nil, &apiErr{http.StatusTooManyRequests, api.ErrRateLimited, "too many pending requests"}
	}
	v := store.ItemDeletionReq{Binding: b, ID: ids.New(), HostID: h.ID, Peer: peer, Reason: in.Reason, Created: now.UnixMilli(), Deadline: now.Add(secs(s.cfg.TTL.PendingExpirySeconds)).UnixMilli(), Status: api.ItemDeletePending}
	if err = q.NewItemDeletion(ctx, v); err != nil {
		return nil, err
	}
	if err = q.Audit(ctx, now, "host:"+h.Name, "item_delete_request", "request:"+v.ID, fmt.Sprintf("%s kind=%s set=%s revision=%d from=%s", b.Path, b.Kind, b.Set, b.Revision, peer)); err != nil {
		return nil, err
	}
	s.afterCommit(ctx, func() {
		s.bcast.notify()
		s.announce(notice{Title: "aqmas: " + h.Name, Text: fmt.Sprintf("aqmas: %s asks to DELETE the %s item %s [ref %s]", h.Name, b.Kind, b.Path, ref(v.ID)), URL: s.cfg.PublicBaseURL + "/", ID: v.ID, Host: h.Name, Kind: pkItemDelete})
	})
	return s.itemDeleteView(v), nil
}

// itemDeleteStatus is GET /v2/items/deletions/{id}[?wait=SECONDS]: it returns as soon as the
// request is no longer pending. Reads only: expiry is applied in memory here and persisted
// by the write paths.
func (s *Server) itemDeleteStatus(w http.ResponseWriter, r *http.Request, h *store.Host) {
	ctx := r.Context()
	if err := s.bucketsReady(); err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	var out api.ItemDeletion
	err := s.longPoll(ctx, parseWait(r.URL.Query().Get("wait")), func() (bool, error) {
		q := s.store.Q()
		if err := requireActiveIdentity(ctx, q, h.ID); err != nil {
			return false, err
		}
		v, err := q.VisibleItemDeletion(ctx, h.ID, peerIP(r), r.PathValue("id"))
		if err != nil {
			return false, err
		}
		out = s.itemDeleteView(v)
		out.OwnerNote = ownerNoteFor(ctx, q, noteItemDelete, out.ID, out.Status)
		return out.Status != api.ItemDeletePending, nil
	})
	if err != nil {
		s.writeErr(w, r, s.hostNotFound(ctx, h, err))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- the owner's side ----

// itemDeleteOwnerList is the Vault state's pending deletion requests, each with what the card
// shows: the item as it is now (or why it is not what was asked about), what it acts as, what
// deleting it ends, who used it lately and how many items of its kind its organisation would
// still hold.
func (s *Server) itemDeleteOwnerList(ctx context.Context, q *store.Q, sets []store.VaultTarget) ([]api.ItemDeletionOwner, error) {
	now := s.now()
	if err := q.SweepItemDeletions(ctx, now); err != nil {
		return nil, err
	}
	rs, err := q.ItemDeletionsOpen(ctx, now)
	if err != nil {
		return nil, err
	}
	out := []api.ItemDeletionOwner{}
	for _, v := range rs {
		b := v.Binding
		o := api.ItemDeletionOwner{ID: v.ID, Ref: ref(v.ID), Kind: pkItemDelete, Status: v.Status, Path: b.Path, SetID: b.Set, ItemKind: b.Kind, Title: b.Title, Revision: b.Revision,
			Host: b.Host, Address: v.Peer, Enrollment: b.Enrollment, Class: b.Class, AdmissionGeneration: b.AdmissionGeneration, Reason: v.Reason, CreatedAt: v.Created, ExpiresAt: v.Deadline,
			Uses: []api.ItemUse{}, Recent: []api.ItemRecentHost{}}
		t, err := q.VaultSet(ctx, b.Set)
		switch {
		case err != nil:
			o.Stale = "the item is gone"
		case t.Path() != b.Path || t.Revision != b.Revision || t.Kind != b.Kind:
			o.Stale = "the item changed since the host asked"
		}
		if o.Stale == "" {
			o.Fingerprint = setFingerprint(t)
			switch t.Kind {
			case api.KindGitHub:
				if g, err := q.GitHubItem(ctx, t.SetID); err == nil {
					o.ActsAs = g.Login
				}
			case api.KindForgejo:
				if g, err := q.ForgejoItem(ctx, t.SetID); err == nil {
					o.ActsAs = g.Login + " at " + g.BaseURL
				}
			case api.KindLinear:
				if g, err := q.LinearItem(ctx, t.SetID); err == nil {
					o.ActsAs = g.ViewerName + " in the Linear workspace " + g.Workspace
				}
			}
			// Within its organisation: a host sees the items of the organisations that admit
			// it, so a count across organisations could promise hosts an item they cannot use.
			for _, x := range sets {
				if x.Kind == t.Kind && x.SetID != t.SetID && x.OrgID == t.OrgID {
					o.OthersOfKind++
				}
			}
		}
		if o.Uses, err = q.ItemUses(ctx, b.Set, now); err != nil {
			return nil, err
		}
		if o.Pending, err = q.ItemPendingRequests(ctx, b.Set, now); err != nil {
			return nil, err
		}
		if o.Recent, err = q.ItemRecentHosts(ctx, b.Set, b.Path, now.Add(-itemRecentDays*24*time.Hour)); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// reviewItemDelete builds the metadata the owner signs for item-delete-approve and
// item-delete-deny: the item as the request pinned it (target fields, which carry its set ID
// and revision), who asked and from where. Both are refused once the item is not exactly what
// was asked about; approval also needs the host's admission unchanged.
func (s *Server) reviewItemDelete(ctx context.Context, q *store.Q, owner func(string) error, c vaultChoice) (map[string]any, error) {
	v, err := q.ItemDeletion(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	b := v.Binding
	if err = owner(b.Org); err != nil {
		return nil, err
	}
	now := s.now()
	if v.Status != api.ItemDeletePending || v.Deadline <= now.UnixMilli() {
		return nil, errConflict("decision no longer available")
	}
	if c.TTL != 0 || c.Max != 0 || c.StandingSeconds != 0 || c.Revision != nil || len(c.Repositories) != 0 || len(c.Caps) != 0 || c.Level != "" {
		return nil, errBad("a deletion request is approved or denied as it is")
	}
	t, err := q.VaultSet(ctx, b.Set)
	if err != nil || t.Path() != b.Path || t.Revision != b.Revision || t.Kind != b.Kind || t.OrgID != b.Org || t.ServiceID != b.Service {
		return nil, errConflict("the item changed or is gone since the host asked: this request can no longer be decided")
	}
	if c.Action == "item-delete-approve" {
		if why := itemDeletable(t.Kind); why != "" {
			return nil, errBad(why)
		}
		cur, err := q.ItemDeleteBinding(ctx, v.HostID, b.Path, now)
		if err != nil || cur != b {
			return nil, errConflict("the item or the host's admission changed; the request must be made again")
		}
	}
	m := targetFields(t)
	m["request_id"], m["host"], m["enrollment"], m["address"], m["admission_generation"] = v.ID, b.Host, b.Enrollment, v.Peer, b.AdmissionGeneration
	m["path"], m["fingerprint"] = b.Path, setFingerprint(t)
	if c.Action == "item-delete-approve" {
		m["bin_seconds"] = int(store.BinTTL / time.Second)
	}
	return m, nil
}

// applyItemDelete applies item-delete-approve or item-delete-deny inside the finish
// transaction. Approval marks the request first (the set trigger then leaves it alone), then
// bins the item as the Vault's Delete does.
func (s *Server) applyItemDelete(ctx context.Context, q *store.Q, pk int64, action, id string, now time.Time) (out any, object, detail, note string, evict []seal.ID, err error) {
	v, err := q.ItemDeletion(ctx, id)
	if err != nil {
		return nil, "", "", "", nil, err
	}
	b := v.Binding
	who := fmt.Sprintf("request=%s host=%s address=%s", v.ID, b.Host, v.Peer)
	if action == "item-delete-deny" {
		if err = q.DecideItemDeletion(ctx, id, api.ItemDeleteDenied, now); err != nil {
			return nil, "", "", "", nil, errConflict("the request changed; reload")
		}
		return api.OK{OK: true}, "request:" + id, fmt.Sprintf("%s kind=%s set=%s revision=%d %s", b.Path, b.Kind, b.Set, b.Revision, who), fmt.Sprintf("Deleting %s for %s: denied; nothing changed", b.Path, b.Host), nil, nil
	}
	if err = q.DecideItemDeletion(ctx, id, api.ItemDeleteDeleted, now); err != nil {
		return nil, "", "", "", nil, errConflict("the request changed; reload")
	}
	t, ended, purge, binDetail, evict, err := s.binItem(ctx, q, pk, b.Set, now)
	if err != nil {
		return nil, "", "", "", nil, err
	}
	// The review in this transaction checked this already; an error here rolls the bin back.
	if t.SetID != b.Set || t.Revision != b.Revision || t.Path() != b.Path {
		return nil, "", "", "", nil, errConflict("the item changed since the host asked; nothing was deleted")
	}
	e := api.ItemEnded{Grants: ended.Grants, Standing: ended.Standing, Releases: ended.Releases, Pending: ended.Pending}
	if err = q.SetItemDeletionResult(ctx, id, e, purge.UnixMilli()); err != nil {
		return nil, "", "", "", nil, err
	}
	out = map[string]any{"ok": true, "path": t.Path(), "purge_at": purge.UnixMilli(), "ended": e}
	return out, "set:" + t.SetID, binDetail + " " + who, fmt.Sprintf("Deleted %s at the request of %s (restorable for 7 days)", t.Path(), b.Host), evict, nil
}

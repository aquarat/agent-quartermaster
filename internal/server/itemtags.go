package server

import (
	"context"
	"net/http"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/server/store"
)

// Project tags on Vault items (0.24.0, decision 261215-160000-01). The owner tags an item with
// the projects it belongs to; a workload launcher's ceiling may name, as projects, only tags on
// live items of its organisations. A tag grants nothing: no grant, release, listing or check
// reads it, and removing one ends nothing (a ceiling the owner approved keeps its projects).
// So adding and removing one needs the owner's session, not a tap, unlike a description, which
// agents read and approval cards show.

// vaultTag is POST /api/ui/seal/vault/tags {set_id, add | remove}: the item's tags after it.
func (s *Server) vaultTag(ctx context.Context, r *http.Request, sess string) (any, error) {
	var in api.ItemTagIn
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if (in.Add == "") == (in.Remove == "") {
		return nil, errBad("add or remove one tag")
	}
	tag := in.Add + in.Remove
	if !wlToken.MatchString(tag) {
		return nil, errBad("a project tag is 1 to 128 letters, digits and . _ : / @ + - (starting with a letter or digit)")
	}
	var out struct {
		SetID string   `json:"set_id"`
		Tags  []string `json:"tags"`
	}
	err := s.store.Tx(ctx, func(q *store.Q) error {
		if _, err := s.vaultOwner(ctx, q, sess); err != nil {
			return err
		}
		if !q.Scoped() {
			return errNotFound()
		}
		t, err := q.DescribeTarget(ctx, in.SetID)
		if err != nil {
			return errNotFound()
		}
		now := s.now()
		action := "vault_tag"
		if in.Add != "" {
			if err := q.AddItemTag(ctx, in.SetID, tag, now); err != nil {
				return conflictOr(err, "the item has this tag already, or 16 tags")
			}
		} else {
			action = "vault_untag"
			if err := q.RemoveItemTag(ctx, in.SetID, tag); err != nil {
				return conflictOr(err, "the item has no such tag")
			}
		}
		all, err := q.ItemTags(ctx)
		if err != nil {
			return err
		}
		out.SetID, out.Tags = in.SetID, all[in.SetID]
		if out.Tags == nil {
			out.Tags = []string{}
		}
		return q.Audit(ctx, now, "owner", action, "set:"+in.SetID, "path="+t.Path+" tag="+wlText(tag))
	})
	if err != nil {
		return nil, err
	}
	s.bcast.notify()
	return out, nil
}

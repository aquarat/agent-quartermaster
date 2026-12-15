package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// CFEndGrant ends one of this host's Cloudflare grants early (POST /v1/cf/grants/{id}/end).
// With item, a grant on another item answers not_found.
func (c *APIClient) CFEndGrant(ctx context.Context, id, item string) (*api.CFGrantEnded, error) {
	var out api.CFGrantEnded
	if err := c.do(ctx, http.MethodPost, "/v1/cf/grants/"+url.PathEscape(id)+"/end"+itemQuery(item), struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CFEndResult is what `aqmas cf end --json` prints.
type CFEndResult struct {
	Item     string             `json:"item,omitempty"`
	Ended    []api.CFGrantEnded `json:"ended"`
	NotEnded []CFNotEnded       `json:"not_ended"`
}

// CFNotEnded is a grant `aqmas cf end` did not end, and why: not_active (it had expired or
// was ended or revoked already) or not_found (not this host's grant, or not on the item).
type CFNotEnded struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// CFEnd runs `aqmas cf end [PATH] [--grant ID]...`: end this host's active Cloudflare grants
// on the item, or only those named. No owner tap: it only takes access away. A token-mode
// grant's child token is deleted at Cloudflare by the broker, and dropped from this user's
// cache. A named grant that is not found is an error once the others are ended.
func (e *Env) CFEnd(ctx context.Context, item string, grants []string, asJSON bool) error {
	for _, id := range grants {
		if !safeID(id) {
			return &UsageError{Msg: fmt.Sprintf("invalid grant id %q", id)}
		}
	}
	_, c, err := e.authedClient()
	if err != nil {
		return err
	}
	named := len(grants) > 0
	ids := grants
	if !named {
		gl, err := c.ActiveGrants(ctx)
		if err != nil {
			return err
		}
		items := map[string]bool{}
		for _, g := range gl.Grants {
			if g.Kind != api.KindCloudflare || !safeID(g.ID) {
				continue
			}
			if g.Status != "" && g.Status != api.StatusApproved && g.Status != "active" {
				continue
			}
			// A broker without items names none: it serves one, and checks the path itself.
			if item != "" && g.Item != "" && g.Item != item {
				continue
			}
			if g.Item != "" {
				items[g.Item] = true
			}
			ids = append(ids, g.ID)
		}
		if item == "" && len(items) > 1 {
			paths := make([]string, 0, len(items))
			for p := range items {
				paths = append(paths, sanitize(p))
			}
			sort.Strings(paths)
			return &UsageError{Msg: NameTheItem + "; this host holds grants on " + strings.Join(paths, ", ")}
		}
	}
	res := CFEndResult{Item: item, Ended: []api.CFGrantEnded{}, NotEnded: []CFNotEnded{}}
	seen := map[string]bool{}
	// An error stops the loop, but the grants ended before it are still reported.
	var stop error
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		out, err := c.CFEndGrant(ctx, id, item)
		var ae *APIError
		switch {
		case err == nil:
			res.Ended = append(res.Ended, *out)
			if res.Item == "" {
				res.Item = out.Item
			}
			e.dropCFToken(id)
		case errors.As(err, &ae) && ae.HTTPStatus == http.StatusConflict:
			res.NotEnded = append(res.NotEnded, CFNotEnded{ID: id, Reason: "not_active"})
			e.dropCFToken(id) // it no longer works either way
		case errors.As(err, &ae) && ae.Code == "not_found":
			res.NotEnded = append(res.NotEnded, CFNotEnded{ID: id, Reason: "not_found"})
		case errors.As(err, &ae) && (ae.Code == "http_404" || ae.Code == "http_405"):
			stop = fmt.Errorf("this broker is older and cannot end Cloudflare grants for a host; ask the owner to revoke them on the approval page (%w)", err)
		default:
			stop = err
		}
		if stop != nil {
			break
		}
	}
	if stop != nil && len(res.Ended) == 0 {
		return stop
	}
	if asJSON {
		enc := json.NewEncoder(e.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		for _, g := range res.Ended {
			line := fmt.Sprintf("ended    %s %s", sanitize(g.ID), describeCFGrant(g.Scope, g.ScopeParams, g.Mode))
			if g.Item != "" {
				line += " on " + sanitize(g.Item)
			}
			switch g.Token {
			case api.CFEndTokenDeleted:
				line += "; child token deleted at Cloudflare"
			case api.CFEndTokenPending:
				line += "; the child token is not deleted at Cloudflare yet: the broker retries every minute"
			case api.CFEndTokenNone:
				line += "; no child token was minted"
			}
			fmt.Fprintln(e.Stdout, line)
		}
		for _, n := range res.NotEnded {
			why := "no longer active (expired, or ended or revoked already)"
			if n.Reason == "not_found" {
				why = "not found (not this host's grant"
				if item != "" {
					why += ", or not on " + sanitize(item)
				}
				why += ")"
			}
			fmt.Fprintf(e.Stdout, "skipped  %s: %s\n", sanitize(n.ID), why)
		}
	}
	on := ""
	if res.Item != "" {
		on = " on " + sanitize(res.Item)
	}
	if stop != nil {
		e.logf("ended %d Cloudflare grant(s)%s before the error", len(res.Ended), on)
		return stop
	}
	e.logf("ended %d Cloudflare grant(s)%s", len(res.Ended), on)
	var missing []string
	for _, n := range res.NotEnded {
		if n.Reason == "not_found" {
			missing = append(missing, sanitize(n.ID))
		}
	}
	if len(missing) > 0 {
		return &APIError{HTTPStatus: http.StatusNotFound, Code: "not_found", Message: "not found: " + strings.Join(missing, ", ")}
	}
	return nil
}

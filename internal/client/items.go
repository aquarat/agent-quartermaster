package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// `aqmas item delete` and `aqmas set delete` (docs/API.md "Item deletion requests"): ask the
// owner to delete a whole Vault item. Asking changes nothing; the owner sees the item, what it
// acts as, its live grants and rules and who used it lately, and approves with a passkey or
// denies. Approved, the item goes to the Vault's bin: unusable at once, its grants and rules
// ended, restorable by the owner for seven days, then destroyed.

// ItemDeleteOptions are the arguments of `aqmas item delete` and `aqmas set delete`.
type ItemDeleteOptions struct {
	Path string
	Why  string
	// EnvOnly: `aqmas set delete`, refused for an item that is not an env set or a secret.
	EnvOnly bool
	// JSON prints the outcome as JSON on stdout.
	JSON bool
}

// itemDeletePath is the agent route of deletion requests.
const itemDeletePath = "/v2/items/deletions"

// ItemDelete sends a deletion request, prints its Ref and blocks until the owner decides:
// deleted (exit 0, stdout says what was removed), denied (3), expired (4), or ctx ends (the
// request is withdrawn, 130).
func (e *Env) ItemDelete(ctx context.Context, o ItemDeleteOptions) (api.ItemDeletion, error) {
	var none api.ItemDeletion
	cmd := "item delete"
	if o.EnvOnly {
		cmd = "set delete"
	}
	if !envset.ValidPath(o.Path) {
		return none, &UsageError{Msg: cmd + " needs one exact organisation/service/name path"}
	}
	if strings.TrimSpace(o.Why) == "" {
		return none, &UsageError{Msg: cmd + " needs --why \"...\": why the item should go (the owner sees it on the card)"}
	}
	why, err := e.checkWhy(o.Why)
	if err != nil {
		return none, err
	}
	_, c, err := e.authedClient()
	if err != nil {
		return none, err
	}
	in := api.ItemDeleteIn{Path: o.Path, Reason: why}
	if o.EnvOnly {
		in.Only = api.ItemDeleteEnvOnly
	}
	var d api.ItemDeletion
	if err = c.do(ctx, "POST", itemDeletePath, in, &d); err != nil {
		if plainNotFound(err) {
			return none, fmt.Errorf("%w (no item %s for this host: aqmas ls lists what this host can see, if the owner turned listing on)", err, sanitize(o.Path))
		}
		return none, err
	}
	// From here the broker holds a request the owner can decide: every way out either
	// withdraws it or says plainly that it may still be decided.
	id := d.ID
	if !safeID(id) {
		return none, errors.New("the broker answered without a usable request ID; if a card about deleting " + o.Path + " appears on the approval page, deny it")
	}
	refCode, setID := RefCode(id), d.SetID
	until := time.UnixMilli(d.ExpiresAt)
	if d.ExpiresAt <= 0 || time.Until(until) > 15*time.Minute {
		until = time.Now().Add(10 * time.Minute)
	}
	w := &ownerWait[api.ItemDeletion]{e: e, c: c, what: "deletion request", ref: refCode, path: itemDeletePath + "/" + id, until: until, nothing: "nothing was deleted",
		maybe:  fmt.Sprintf("deletion request %s could not be withdrawn and may still be approved by the owner until %s: check the approval page (deny the card with Ref %s), or afterwards aqmas ls", refCode, until.Local().Format("15:04"), refCode),
		status: func(x api.ItemDeletion) string { return x.Status },
		same:   func(got api.ItemDeletion) bool { return got.ID == id && got.Path == o.Path && got.SetID == setID },
		after: func(got api.ItemDeletion) string {
			if got.Status == api.ItemDeleteDeleted {
				return fmt.Sprintf("deletion request %s was APPROVED by the owner meanwhile: %s is deleted", refCode, o.Path)
			}
			if got.Status != "" && got.Status != api.ItemDeletePending {
				return fmt.Sprintf("deletion request %s is %s; nothing was deleted", refCode, sanitize(got.Status))
			}
			return ""
		}}
	if !w.same(d) || d.Status != api.ItemDeletePending || d.Ref != refCode || !plainID(d.SetID) || o.EnvOnly && d.Kind != "env-set" && d.Kind != "secret" {
		return none, w.giveUp(errors.New("the broker's request differs from what was sent"))
	}
	e.logf("asked: delete the %s item %s (%q) · Ref %s", sanitize(d.Kind), o.Path, sanitize(d.Title), refCode)
	if d.ApproveURL != "" {
		e.logf("approve: %s", sanitize(d.ApproveURL))
	}
	e.logf("nothing changes unless the owner approves; waiting for the decision on the approval page (compare the Ref with the card; Ctrl-C withdraws)")
	if d, err = w.wait(ctx, d); err != nil {
		return d, err
	}
	switch d.Status {
	case api.ItemDeleteDeleted:
		if o.JSON {
			return d, printJSON(e, d)
		}
		fmt.Fprintln(e.Stdout, ItemDeletedWords(d))
		return d, nil
	case api.ItemDeleteDenied:
		return d, &DecisionError{Status: "denied", What: "deletion request " + refCode, Note: "the owner kept " + o.Path + "; do not ask again unless the owner tells you to", OwnerNote: d.OwnerNote}
	case api.ItemDeleteExpired:
		return d, &DecisionError{Status: "expired", What: "deletion request " + refCode, Note: "nobody decided in time, or the item or this host's admission changed meanwhile; nothing was deleted"}
	case api.ItemDeleteCancelled:
		return d, &DecisionError{Status: "cancelled", What: "deletion request " + refCode}
	}
	return d, errors.New("unexpected request status")
}

// ItemDeletedWords is the one line that says what an approved deletion removed.
func ItemDeletedWords(d api.ItemDeletion) string {
	s := fmt.Sprintf("deleted %s (%s %s, revision %d)", sanitize(d.Path), sanitize(d.Kind), sanitize(d.SetID), d.Revision)
	if x := d.Ended; x != nil {
		s += fmt.Sprintf("; ended %d grant(s), %d don't-ask-again rule(s), %d uncollected release(s) and %d waiting request(s)", x.Grants, x.Standing, x.Releases, x.Pending)
	}
	if d.PurgeAt > 0 {
		s += "; the owner can restore it from the Vault's bin until " + time.UnixMilli(d.PurgeAt).UTC().Format("2006-01-02 15:04 UTC") + ", then it is destroyed"
	}
	return s
}

// plainID: a set ID as the broker names one (printable ASCII letters, digits, '-' and '_').
func plainID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// itemMCPTools is aqmas_delete_item.
func itemMCPTools() []mcpTool {
	return []mcpTool{
		{Name: "aqmas_delete_item", Description: "Ask the owner to delete a whole Vault item: an env set, a secret, a signing key, an SSH key, a GitHub or a Forgejo item (like `aqmas item delete PATH --why ...`, or `aqmas set delete PATH --why ...` for an env set). Nothing changes unless the owner approves: the owner's card shows the item, what it acts as, its live grants and \"don't ask again\" rules and the hosts that used it lately. Approval ends those grants and rules and moves the item to the Vault's bin, where the owner can restore it for seven days before it is destroyed. A Cloudflare item is refused (the owner removes it on its Cloudflare page). Ask only for an item that is a duplicate or no longer needed, never to get around a refusal. Returns the status, the Ref, the item and what ended." + blocks,
			InputSchema: schema([]string{"path", "why"}, map[string]any{
				"path":                     prop("string", "organisation/service/name of the item (aqmas_list_credentials lists paths)."),
				"env_set_only":             prop("boolean", "Refuse unless the item is an env set or a secret (like aqmas set delete)."),
				"why":                      propWhy,
				"approval_timeout_seconds": propApprove,
			}), call: mcpDeleteItem},
	}
}

func mcpDeleteItem(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Path, Why string
		EnvOnly   bool `json:"env_set_only"`
		Approval  int  `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	var d api.ItemDeletion
	err := approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) (err error) {
		d, err = e.ItemDelete(actx, ItemDeleteOptions{Path: a.Path, Why: a.Why, EnvOnly: a.EnvOnly})
		return err
	})
	if err != nil {
		return "", err
	}
	out := map[string]any{"status": d.Status, "ref": d.Ref, "path": d.Path, "kind": d.Kind, "set_id": d.SetID, "revision": d.Revision, "result": ItemDeletedWords(d)}
	if d.Ended != nil {
		out["ended"] = d.Ended
	}
	if d.PurgeAt > 0 {
		out["restorable_until"] = time.UnixMilli(d.PurgeAt).UTC().Format(time.RFC3339)
	}
	return resultJSON(out)
}

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// The Forgejo MCP tools (docs/FORGEJO.md §4).

func fjMCPTools() []mcpTool {
	return []mcpTool{
		{Name: "aqmas_forgejo_issue", Description: "File an issue on the owner's Forgejo with its exact text (like `aqmas fj issue create --repo OWNER/NAME --title ... --body-file ... --why ...`). The owner sees the title, body and labels on a card and approves them with a passkey; nothing else is granted. The bastion files the issue as the Forgejo item's bot account and appends a line naming this host and the request's Ref. Returns the issue's number and URL. Labels must exist in the repository." + blocks,
			InputSchema: schema([]string{"repository", "title", "body", "why"}, map[string]any{
				"repository":               prop("string", "owner/name of the repository on Forgejo."),
				"title":                    prop("string", "The issue's title: one line, at most 255 characters."),
				"body":                     prop("string", "The issue's body (Markdown), at most 64 KiB. Write it as the final text: the owner approves it word for word."),
				"labels":                   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Label names (at most 10) that exist in the repository."},
				"item":                     prop("string", "organisation/service/name of the Forgejo item (default: the host's only one)."),
				"why":                      propWhy,
				"approval_timeout_seconds": propApprove,
			}), call: mcpForgejoIssue},
		{Name: "aqmas_forgejo_api", Description: "Make one call to the owner's Forgejo API through aqmas (like `aqmas fj api -X METHOD PATH`), acting as the Forgejo item's bot account: read issues, pull requests, Actions runs and job logs, comment, open pull requests, and anything else the API offers. PATH is below /api/v1, for example /repos/OWNER/NAME/issues?state=open or /repos/OWNER/NAME/actions/runs. The token stays on the bastion; each call is checked against one approved grant (repositories, read or write, capabilities). GET asks for read, anything else for write; the repository comes from the path unless repositories are given. An open grant that covers the call is reused without asking. A refused call names the flags (repositories, access, caps) a grant would need. Returns the HTTP status and the body (truncated to 64 KiB)." + blocks,
			InputSchema: schema([]string{"path", "why"}, map[string]any{
				"path":                     prop("string", "The API path below /api/v1, with any query, e.g. /repos/aquarat/x/issues/12/comments."),
				"method":                   prop("string", "GET (default), POST, PUT, PATCH or DELETE."),
				"body":                     map[string]any{"description": "The JSON body of a write (an object or array)."},
				"repositories":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "owner/name of each repository the grant should cover (default: the one in the path)."},
				"access":                   prop("string", "read or write (default: what the method needs)."),
				"caps":                     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Capabilities beyond the level: account, forks (normal); approve, actions, workflows, secrets, admin, delete, create, org, packages, user (high risk: a red card, at most one hour). Ask only for what the task needs."},
				"item":                     prop("string", "organisation/service/name of the Forgejo item (default: the host's only one)."),
				"ttl_seconds":              prop("integer", "How long the grant lasts (60 to 28800; default: the item's). Ask for what the task needs."),
				"why":                      propWhy,
				"approval_timeout_seconds": propApprove,
			}), call: mcpForgejoAPI},
	}
}

func mcpForgejoIssue(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Repository, Title, Body, Item, Why string
		Labels                             []string
		Approval                           int `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Why) == "" || a.Repository == "" || a.Title == "" {
		return "", &UsageError{Msg: "repository, title, body and why are required"}
	}
	var filed api.FJIssue
	err := approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) error {
		return e.ForgejoIssueCreate(actx, FJOptions{Item: a.Item, Repos: []string{a.Repository}, Why: a.Why}, FJIssueOptions{Title: a.Title, Body: a.Body, Labels: a.Labels, Filed: &filed})
	})
	if err != nil {
		return "", err
	}
	return resultJSON(map[string]any{"number": filed.Number, "url": filed.URL, "repository": filed.Repository, "ref": filed.Ref})
}

func mcpForgejoAPI(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Path, Method, Item, Why, Access string
		Body                            json.RawMessage
		Repositories, Caps              []string
		TTL                             int `json:"ttl_seconds"`
		Approval                        int `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Why) == "" || a.Path == "" {
		return "", &UsageError{Msg: "path and why are required"}
	}
	if a.TTL != 0 && (a.TTL < 60 || a.TTL > 28800) {
		return "", &UsageError{Msg: "ttl_seconds is 60 to 28800"}
	}
	o := FJAPIOptions{Method: a.Method, Path: a.Path}
	if len(a.Body) > 0 && string(a.Body) != "null" {
		o.Input = a.Body
	}
	var code int
	err := approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) error {
		var err error
		code, err = e.ForgejoAPI(actx, FJOptions{Item: a.Item, Repos: a.Repositories, Access: a.Access, Caps: a.Caps, Why: a.Why, TTL: a.TTL}, o)
		return err
	})
	if err != nil {
		return "", err
	}
	out := e.Stdout.(*bytes.Buffer).String()
	truncated := false
	if len(out) > 64<<10 {
		out, truncated = out[:64<<10], true
	}
	res := map[string]any{"ok": code == 0, "body": strings.ToValidUTF8(out, "�"), "truncated": truncated}
	if notes := strings.TrimSpace(e.Stderr.(*progressWriter).String()); notes != "" {
		res["note"] = notes
	}
	return resultJSON(res)
}

package client

import (
	"context"
	"encoding/json"
	"strings"
)

// The Linear MCP tool (docs/LINEAR.md §4).

func linMCPTools() []mcpTool {
	return []mcpTool{
		{Name: "aqmas_with_linear", Description: "Run a command on this host with Linear access through aqmas (like `aqmas linear --access read|comment|write --why ... -- linear ...`), normally the linear CLI (schpet/linear-cli) or curl. The owner's Linear API key stays on the bastion: the command gets LINEAR_GRAPHQL_ENDPOINT (a local endpoint) and a placeholder LINEAR_API_KEY, and every GraphQL call is checked by aqmas against one approved grant (a level and capabilities) before the key is added. Everything it does acts as the owner's own Linear account, in the teams the owner's key reaches (aqmas list_credentials shows them). Levels: read; comment (adds comments and reactions; a mention notifies its user); write (adds creating and editing issues, relations, links, subscribers and project status updates). Without item, the host's only Linear item. A grant that is still open and covers the ask is reused without asking. Calls outside the grant are refused and the refusal, with the flags that would allow it, appears in the result's note. A host has an hourly cap on Linear calls across all its grants (set by the owner): past it calls fail with rate_limited, the note says when calls are accepted again, and a new grant does not reset it; do not retry in a loop. File downloads from uploads.linear.app are not proxied. The command is started directly, without a shell; for shell syntax pass [\"sh\",\"-c\",\"...\"]. Returns the exit code, the captured stdout and stderr (each truncated to 64 KiB) and the grant." + blocks,
			InputSchema: schema([]string{"why", "command"}, map[string]any{
				"why":                      propWhy,
				"command":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": "The command and its arguments, for example [\"linear\",\"issue\",\"list\"]."},
				"item":                     prop("string", "organisation/service/name of the Linear item (default: the host's only one)."),
				"access":                   prop("string", "read (default), comment or write."),
				"caps":                     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Capabilities beyond the level: account, files, projects, cycles, move (normal); delete, labels, team-admin, initiatives (high risk: a red card, at most one hour). Ask only for what the task needs."},
				"cwd":                      prop("string", "Working directory for the command (default: the MCP server's)."),
				"ttl_seconds":              prop("integer", "How long the grant lasts (60 to 28800; default: the item's, usually 3600). Ask for what the task needs."),
				"timeout_seconds":          propTimeout,
				"approval_timeout_seconds": propApprove,
			}), call: mcpWithLinear},
	}
}

func mcpWithLinear(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Item, Why, Access, Cwd string
		Caps                   []string
		Command                []string
		TTL                    int `json:"ttl_seconds"`
		Timeout                int `json:"timeout_seconds"`
		Approval               int `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	if len(a.Command) == 0 || strings.TrimSpace(a.Why) == "" {
		return "", &UsageError{Msg: "why and command are required"}
	}
	if a.TTL != 0 && (a.TTL < 60 || a.TTL > 28800) {
		return "", &UsageError{Msg: "ttl_seconds is 60 to 28800"}
	}
	var res struct {
		runResult
		Grant *LinGrantInfo `json:"grant,omitempty"`
	}
	info := &LinGrantInfo{}
	err := approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) error {
		_, err := e.Linear(actx, LinOptions{Item: a.Item, Access: a.Access, Caps: a.Caps, Why: a.Why, TTL: a.TTL, Command: a.Command, Granted: info,
			// The command runs under the call's own context, not the approval deadline.
			Run: func(exe string, argv, env []string) (code int, err error) {
				res.runResult, err = runCaptured(ctx, seconds(a.Timeout, 300, 3600), exe, argv, env, a.Cwd)
				return res.ExitCode, err
			}})
		return err
	})
	if err != nil {
		return "", err
	}
	if info.Ref != "" {
		res.Grant = info
	}
	if notes := strings.TrimSpace(e.Stderr.(*progressWriter).String()); notes != "" {
		res.Note = notes
	}
	return resultJSON(res)
}

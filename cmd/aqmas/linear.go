package main

import (
	"context"

	"github.com/aquarat/agent-quartermaster/internal/client"
)

// runLinear is `aqmas linear` (docs/LINEAR.md §4): `aqmas linear [flags] -- COMMAND`, or
// `aqmas linear show|end [--item PATH]`.
func runLinear(ctx context.Context, env *client.Env, rest []string) int {
	if len(rest) > 0 && (rest[0] == "show" || rest[0] == "end") {
		f, err := parseFlags(rest[1:], map[string]bool{"item": true})
		if err != nil || len(f.pos) > 0 || f.cmd != nil {
			return fail(&client.UsageError{Msg: "aqmas linear " + rest[0] + " takes only --item"})
		}
		if rest[0] == "show" {
			return fail(env.LinearShow(ctx, f.str["item"]))
		}
		return fail(env.LinearEnd(ctx, f.str["item"]))
	}
	f, err := parseFlags(rest, map[string]bool{"item": true, "access": true, "cap": true, "why": true, "ttl": true})
	if err != nil {
		return fail(err)
	}
	if len(f.pos) > 0 || f.cmd == nil {
		return fail(&client.UsageError{Msg: "usage: aqmas linear [--item PATH] [--access read|comment|write] [--cap NAME ...] [--ttl D] --why REASON -- COMMAND..., or aqmas linear show|end [--item PATH]"})
	}
	o := client.LinOptions{Item: f.str["item"], Access: f.str["access"], Caps: f.multi["cap"], Why: f.str["why"], Command: f.cmd}
	if s := f.str["ttl"]; s != "" {
		if o.TTL, err = client.GHParseTTL(s); err != nil {
			return fail(err)
		}
	}
	code, err := env.Linear(ctx, o)
	if err != nil {
		return fail(err)
	}
	return code
}

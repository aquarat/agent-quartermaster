package main

import (
	"context"
	"io"
	"os"
	"strconv"

	"github.com/aquarat/agent-quartermaster/internal/client"
)

// runFJ is `aqmas fj` (docs/FORGEJO.md §4).
func runFJ(ctx context.Context, env *client.Env, rest []string) int {
	usage := &client.UsageError{Msg: "usage: aqmas fj issue|pr|run|api|registry|show|end ... (aqmas help)"}
	if len(rest) == 0 {
		return fail(usage)
	}
	sub, args := rest[0], rest[1:]
	spec := map[string]bool{"item": true, "repo": true, "access": true, "cap": true, "why": true, "ttl": true, "json": false}
	add := func(more map[string]bool) map[string]bool {
		out := map[string]bool{}
		for k, v := range spec {
			out[k] = v
		}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	opts := func(f *flags) (client.FJOptions, error) {
		o := client.FJOptions{Item: f.str["item"], Repos: f.multi["repo"], Access: f.str["access"], Caps: f.multi["cap"], Why: f.str["why"], JSON: f.bool["json"]}
		if s := f.str["ttl"]; s != "" {
			ttl, err := client.GHParseTTL(s)
			if err != nil {
				return o, err
			}
			o.TTL = ttl
		}
		return o, nil
	}
	number := func(f *flags, what string) (int64, error) {
		if len(f.pos) != 1 {
			return 0, &client.UsageError{Msg: "name the " + what + " (a number)"}
		}
		n, err := strconv.ParseInt(f.pos[0], 10, 64)
		if err != nil || n <= 0 {
			return 0, &client.UsageError{Msg: "the " + what + " is a positive number"}
		}
		return n, nil
	}
	body := func(f *flags) (string, error) {
		b, bf := f.str["body"], f.str["body-file"]
		_, hasB := f.str["body"]
		_, hasF := f.str["body-file"]
		switch {
		case hasB && hasF:
			return "", &client.UsageError{Msg: "--body or --body-file, not both"}
		case hasF:
			data, err := readInput(bf)
			return string(data), err
		}
		return b, nil
	}
	switch sub {
	case "show", "end":
		f, err := parseFlags(args, map[string]bool{"item": true})
		if err != nil || len(f.pos) > 0 || f.cmd != nil {
			return fail(&client.UsageError{Msg: "aqmas fj " + sub + " takes only --item"})
		}
		if sub == "show" {
			return fail(env.ForgejoShow(ctx, f.str["item"]))
		}
		return fail(env.ForgejoEnd(ctx, f.str["item"]))
	case "registry":
		f, err := parseFlags(args, add(map[string]bool{"owner": true, "docker": true}))
		if err != nil {
			return fail(err)
		}
		o, err := opts(f)
		if err != nil {
			return fail(err)
		}
		r := client.FJRegistryOptions{Owners: f.multi["owner"], Command: f.cmd, Docker: f.str["docker"]}
		usageReg := &client.UsageError{Msg: "usage: aqmas fj registry push|pull [HOST/]OWNER/IMAGE[:TAG] --why REASON, or aqmas fj registry --owner OWNER [--access read|write] --why REASON -- COMMAND..."}
		switch {
		case len(f.pos) == 2 && (f.pos[0] == "push" || f.pos[0] == "pull"):
			var code int
			if f.pos[0] == "push" {
				code, err = env.ForgejoRegistryPush(ctx, o, r, f.pos[1])
			} else {
				code, err = env.ForgejoRegistryPull(ctx, o, r, f.pos[1])
			}
			if err != nil {
				return fail(err)
			}
			return code
		case len(f.pos) == 0 && f.cmd != nil:
			code, err := env.ForgejoRegistry(ctx, o, r)
			if err != nil {
				return fail(err)
			}
			return code
		}
		return fail(usageReg)
	case "api":
		f, err := parseFlags(args, add(map[string]bool{"X": true, "method": true, "H": true, "header": true, "f": true, "field": true, "input": true}))
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 1 || f.cmd != nil {
			return fail(&client.UsageError{Msg: "usage: aqmas fj api [-X METHOD] [-H 'Name: value'] [-f key=value] [--input FILE|-] PATH"})
		}
		o, err := opts(f)
		if err != nil {
			return fail(err)
		}
		a := client.FJAPIOptions{Method: first(f.str["X"], f.str["method"]), Path: f.pos[0], Headers: append(f.multi["H"], f.multi["header"]...), Fields: append(f.multi["f"], f.multi["field"]...)}
		if in, given := f.str["input"]; given {
			if a.Input, err = readInput(in); err != nil {
				return fail(err)
			}
		}
		code, err := env.ForgejoAPI(ctx, o, a)
		if err != nil {
			return fail(err)
		}
		return code
	case "issue", "pr", "run":
		if len(args) == 0 {
			return fail(usage)
		}
		verb, args := args[0], args[1:]
		f, err := parseFlags(args, add(map[string]bool{"title": true, "body": true, "body-file": true, "label": true, "state": true, "limit": true, "comments": false, "head": true, "base": true}))
		if err != nil {
			return fail(err)
		}
		if f.cmd != nil {
			return fail(&client.UsageError{Msg: "aqmas fj takes no -- COMMAND"})
		}
		o, err := opts(f)
		if err != nil {
			return fail(err)
		}
		limit := 0
		if s := f.str["limit"]; s != "" {
			if limit, err = strconv.Atoi(s); err != nil {
				return fail(&client.UsageError{Msg: "--limit is a number"})
			}
		}
		list := client.FJListOptions{State: f.str["state"], Labels: f.multi["label"], Limit: limit}
		switch sub + " " + verb {
		case "issue create":
			if len(f.pos) > 0 {
				return fail(&client.UsageError{Msg: "aqmas fj issue create takes --title and --body or --body-file"})
			}
			b, err := body(f)
			if err != nil {
				return fail(err)
			}
			return fail(env.ForgejoIssueCreate(ctx, o, client.FJIssueOptions{Title: f.str["title"], Body: b, Labels: f.multi["label"]}))
		case "issue list":
			return fail(env.ForgejoIssueList(ctx, o, list))
		case "issue view":
			n, err := number(f, "issue")
			if err != nil {
				return fail(err)
			}
			return fail(env.ForgejoIssueView(ctx, o, n, f.bool["comments"]))
		case "issue comment":
			n, err := number(f, "issue")
			if err != nil {
				return fail(err)
			}
			b, err := body(f)
			if err != nil {
				return fail(err)
			}
			return fail(env.ForgejoIssueComment(ctx, o, n, b))
		case "issue close", "issue reopen":
			n, err := number(f, "issue")
			if err != nil {
				return fail(err)
			}
			state := "closed"
			if verb == "reopen" {
				state = "open"
			}
			return fail(env.ForgejoIssueState(ctx, o, n, state))
		case "pr list":
			return fail(env.ForgejoPRList(ctx, o, list))
		case "pr view":
			n, err := number(f, "pull request")
			if err != nil {
				return fail(err)
			}
			return fail(env.ForgejoPRView(ctx, o, n))
		case "pr create":
			b, err := body(f)
			if err != nil {
				return fail(err)
			}
			return fail(env.ForgejoPRCreate(ctx, o, f.str["head"], f.str["base"], f.str["title"], b))
		case "run list":
			return fail(env.ForgejoRunList(ctx, o, limit))
		case "run view", "run log":
			n, err := number(f, "run or job ID")
			if err != nil {
				return fail(err)
			}
			if verb == "view" {
				return fail(env.ForgejoRunView(ctx, o, n))
			}
			return fail(env.ForgejoRunLog(ctx, o, n))
		}
	}
	return fail(usage)
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// readInput reads a file, or standard input for "-" (at most 8 MiB).
func readInput(name string) ([]byte, error) {
	var r io.Reader
	if name == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 8<<20+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 8<<20 {
		return nil, &client.UsageError{Msg: "the input is larger than 8 MiB"}
	}
	return b, nil
}

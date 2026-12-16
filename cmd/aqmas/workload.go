package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/client"
)

// runWorkload is `aqmas workload ...` (docs/WORKLOADS.md, decision 261215-160000-01).
func runWorkload(ctx context.Context, env *client.Env, rest []string) int {
	bad := func(msg string) int { return fail(&client.UsageError{Msg: msg}) }
	if len(rest) == 0 {
		return bad("workload needs propose, create, grant, end, status or prove")
	}
	op, args := rest[0], rest[1:]
	printOut := func(asJSON bool, v any, line string) int {
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return fail(enc.Encode(v))
		}
		fmt.Println(line)
		return 0
	}
	switch op {
	case "propose":
		f, err := parseFlags(args, map[string]bool{"org": true, "project": true, "audience": true, "resource": true, "operation": true, "max-ttl": true, "max-uses": true, "why": true, "json": false})
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 2 || f.cmd != nil {
			return bad("usage: aqmas workload propose launcher|resource NAME ... --why \"...\"")
		}
		o := client.WorkloadProposeOptions{Role: f.pos[0], Name: f.pos[1], Why: f.str["why"]}
		switch o.Role {
		case api.WorkloadLauncher:
			ttl := time.Hour
			if s := f.str["max-ttl"]; s != "" {
				if ttl, err = time.ParseDuration(s); err != nil || ttl%time.Second != 0 {
					return bad("--max-ttl is a duration such as 30m or 8h (at most 24h)")
				}
			}
			uses := 100
			if s := f.str["max-uses"]; s != "" {
				if uses, err = strconv.Atoi(s); err != nil {
					return bad("--max-uses is a whole number")
				}
			}
			o.Ceiling = &api.WorkloadCeiling{Organisations: client.SplitList(f.multi["org"]), Projects: client.SplitList(f.multi["project"]), Audiences: client.SplitList(f.multi["audience"]),
				Resources: client.SplitList(f.multi["resource"]), Operations: client.SplitList(f.multi["operation"]), MaxTTLSeconds: int(ttl / time.Second), MaxUses: uses}
		case api.WorkloadResource:
			for _, k := range []string{"org", "project", "resource", "operation", "max-ttl", "max-uses"} {
				if _, ok := f.str[k]; ok {
					return bad("a resource has an --audience and no ceiling (--" + k + " goes with a launcher)")
				}
			}
			if len(f.multi["audience"]) != 1 {
				return bad("a resource has one --audience")
			}
			o.Audience = f.str["audience"]
		default:
			return bad("propose launcher NAME ... or propose resource NAME --audience NAME")
		}
		p, path, err := env.WorkloadPropose(ctx, o)
		if err != nil {
			return fail(err)
		}
		return printOut(f.bool["json"], map[string]any{"id": p.ID, "ref": p.Ref, "role": p.Role, "name": p.Name, "status": p.Status, "key_fingerprint": p.KeyFingerprint, "key_file": path},
			fmt.Sprintf("%s %s %s (id %s, key %s)", p.Role, p.Name, p.Status, p.ID, p.KeyFingerprint))
	case "create":
		f, err := parseFlags(args, map[string]bool{"org": true, "project": true, "label": true, "launcher": true, "json": false})
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 0 || f.cmd != nil {
			return bad("usage: aqmas workload create --org ORG --project P [--label TEXT] [--launcher NAME]")
		}
		w, path, err := env.WorkloadCreate(ctx, client.WorkloadCreateOptions{Launcher: f.str["launcher"], Organisation: f.str["org"], Project: f.str["project"], Label: f.str["label"]})
		if err != nil {
			return fail(err)
		}
		return printOut(f.bool["json"], map[string]any{"workload": w, "proof_key_file": path}, w.ID)
	case "grant":
		f, err := parseFlags(args, map[string]bool{"audience": true, "resource": true, "operation": true, "ttl": true, "uses": true, "why": true, "json": false})
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 1 || f.cmd != nil {
			return bad("usage: aqmas workload grant WORKLOAD --audience A --resource R --operation OP [--ttl 15m] [--uses 1] --why \"...\"")
		}
		ttl := 15 * time.Minute
		if s := f.str["ttl"]; s != "" {
			if ttl, err = time.ParseDuration(s); err != nil {
				return bad("--ttl is a duration such as 15m or 2h")
			}
		}
		uses := 1
		if s := f.str["uses"]; s != "" {
			if uses, err = strconv.Atoi(s); err != nil {
				return bad("--uses is a whole number")
			}
		}
		g, err := env.WorkloadGrant(ctx, client.WorkloadGrantOptions{Workload: f.pos[0], Audience: f.str["audience"], Resource: f.str["resource"], Operation: f.str["operation"], TTL: ttl, Uses: uses, Why: f.str["why"]})
		if err != nil {
			return fail(err)
		}
		return printOut(f.bool["json"], g, g.ID)
	case "end":
		f, err := parseFlags(args, map[string]bool{"json": false})
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 1 || f.cmd != nil {
			return bad("usage: aqmas workload end WORKLOAD")
		}
		w, err := env.WorkloadEnd(ctx, f.pos[0])
		if err != nil {
			return fail(err)
		}
		return printOut(f.bool["json"], w, w.ID+" "+w.Status)
	case "status", "ls":
		f, err := parseFlags(args, map[string]bool{"json": false})
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 0 || f.cmd != nil {
			return bad("usage: aqmas workload status [--json]")
		}
		return fail(env.WorkloadStatusPrint(ctx, f.bool["json"]))
	case "prove":
		f, err := parseFlags(args, map[string]bool{"grant": true, "audience": true, "resource": true, "operation": true, "body-file": true, "body-sha256": true})
		if err != nil {
			return fail(err)
		}
		if len(f.pos) != 1 || f.cmd != nil {
			return bad("usage: aqmas workload prove WORKLOAD --grant G --audience A --resource R --operation OP (--body-file FILE|- | --body-sha256 HEX)")
		}
		o := client.WorkloadProveOptions{Workload: f.pos[0], Grant: f.str["grant"], Audience: f.str["audience"], Resource: f.str["resource"], Operation: f.str["operation"], BodySHA256: f.str["body-sha256"]}
		file, hasFile := f.str["body-file"]
		if hasFile == (o.BodySHA256 != "") {
			return bad("prove needs exactly one of --body-file FILE (- for stdin) and --body-sha256 HEX")
		}
		if hasFile {
			var r io.Reader = os.Stdin
			if file != "-" {
				fh, err := os.Open(file)
				if err != nil {
					return fail(err)
				}
				defer fh.Close()
				r = fh
			}
			o.Body = r
		}
		proof, err := env.WorkloadProve(o)
		if err != nil {
			return fail(err)
		}
		fmt.Println(proof)
		return 0
	}
	return bad(fmt.Sprintf("workload needs propose, create, grant, end, status or prove, not %q", op))
}

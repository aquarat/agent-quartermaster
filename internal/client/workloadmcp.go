package client

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// MCP tools for workload grants (0.24.0, decision 261215-160000-01): what a launcher run by an
// agent needs. They go through the same code as `aqmas workload`. No tool returns a private key
// or a proof key (only fingerprints and the paths of the files that hold them), and no tool
// makes a proof: the launcher's helper code makes those, outside the job.

const wlBlocks = " Blocks until the owner approves with a passkey, denies, or approval_timeout_seconds passes. Stopping the wait does not withdraw the request: it stays on the owner's page until it lapses. Do not call it again in a loop: each call is another notification on the owner's phone."

func workloadMCPTools() []mcpTool {
	list := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return []mcpTool{
		{Name: "aqmas_workload_propose", Description: "Propose a workload principal for this host (like `aqmas workload propose launcher|resource NAME ...`): a launcher, the trusted service here that starts jobs and asks for a grant per job's workload within its ceiling, or a resource service that checks proofs for its audience. A new Ed25519 key is made and kept in a file under the aqmas configuration directory (mode 600); it is never returned. The owner approves the principal and its ceiling on a card; a launcher's projects must be project tags on Vault items of its organisations. Returns the principal's ID, status, key fingerprint and key file path." + wlBlocks,
			InputSchema: schema([]string{"role", "name", "why"}, map[string]any{
				"role":                     map[string]any{"type": "string", "enum": []string{api.WorkloadLauncher, api.WorkloadResource}, "description": "launcher or resource"},
				"name":                     prop("string", "The principal's name: lowercase letters, digits and hyphens."),
				"organisations":            list("Launcher: the organisations its workloads may belong to (this host must be admitted to each when a workload is made)."),
				"projects":                 list("Launcher: the projects its workloads may belong to (project tags on Vault items)."),
				"audiences":                list("Launcher: the resource services (by audience) its grants may name."),
				"resources":                list("Launcher: the resources its grants may name (for a model gateway: models)."),
				"operations":               list("Launcher: the operations its grants may name."),
				"max_ttl_seconds":          prop("integer", "Launcher: the longest grant it may ask for, 60 to 86400 (default 3600)."),
				"max_uses":                 prop("integer", "Launcher: the most uses a grant may have, 1 to 100000 (default 100)."),
				"audience":                 prop("string", "Resource: its own name, which grants and proofs name."),
				"why":                      propWhy,
				"approval_timeout_seconds": propApprove,
			}), call: mcpWorkloadPropose},
		{Name: "aqmas_workload_create", Description: "Start a fresh workload for one job (like `aqmas workload create --org ORG --project P --label TEXT`): a new proof key is made and kept in a file here (mode 600; the job must never get it), and bound to a new workload of this host's launcher. A new run is always a new workload with no grants. The label is shown to the owner, marked unverified, and confers nothing. Needs no approval. Returns the workload (ID, organisation, project, proof key fingerprint) and the proof key file path.",
			InputSchema: schema([]string{"organisation", "project"}, map[string]any{
				"organisation": prop("string", "An organisation of the launcher's ceiling."),
				"project":      prop("string", "A project of the launcher's ceiling."),
				"label":        prop("string", "Display only: the job or session it is for (at most 128 bytes)."),
				"launcher":     prop("string", "The launcher's name, when this host has several."),
			}), call: mcpWorkloadCreate},
		{Name: "aqmas_workload_grant", Description: "Ask for a grant for one workload (like `aqmas workload grant WORKLOAD --audience A --resource R --operation OP --why ...`): exactly one audience, resource and operation, a lifetime and a number of uses, all within the launcher's ceiling. The owner approves it on a card, unless the owner made that part of the launcher's ceiling automatic, when it is approved at once (and still audited and shown to the owner). Returns the grant: ID, status, uses, expiry (not_after) and automatic when no person approved it. The launcher's helper then attaches a proof made with the workload's proof key to each request (internal/workload, or `aqmas workload prove`)." + wlBlocks,
			InputSchema: schema([]string{"workload", "audience", "resource", "operation", "why"}, map[string]any{
				"workload":                 prop("string", "The workload's ID (from aqmas_workload_create)."),
				"audience":                 prop("string", "The resource service the grant is for."),
				"resource":                 prop("string", "The resource (for a model gateway: the model)."),
				"operation":                prop("string", "The operation."),
				"ttl_seconds":              prop("integer", "How long the grant lasts from approval, 60 to 86400 and at most the ceiling's (default 900)."),
				"uses":                     prop("integer", "How many requests it allows, at most the ceiling's (default 1)."),
				"why":                      propWhy,
				"approval_timeout_seconds": propApprove,
			}), call: mcpWorkloadGrant},
		{Name: "aqmas_workload_end", Description: "End a workload when its job ends (like `aqmas workload end WORKLOAD`): every grant of it ends at the resource's next check, and its proof key file is removed. Needs no approval. Returns the workload.",
			InputSchema: schema([]string{"workload"}, map[string]any{
				"workload": prop("string", "The workload's ID."),
			}), call: mcpWorkloadEnd},
		{Name: "aqmas_workload_status", Description: "The workload principals proposed from this host (like `aqmas workload status --json`): each one's status, ceiling or audience, automatic approval while it is on, and for an active launcher its running workloads and their grant requests and grants. Key files appear by path only. Needs no approval.",
			InputSchema: schema(nil, map[string]any{}), call: mcpWorkloadStatus},
	}
}

func mcpWorkloadPropose(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Role, Name, Why, Audience                                 string
		Organisations, Projects, Audiences, Resources, Operations []string
		MaxTTL                                                    int `json:"max_ttl_seconds"`
		MaxUses                                                   int `json:"max_uses"`
		Approval                                                  int `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	o := WorkloadProposeOptions{Role: a.Role, Name: a.Name, Why: a.Why}
	if a.Role == api.WorkloadLauncher {
		if a.Audience != "" {
			return "", &UsageError{Msg: "a launcher has a ceiling (audiences), not an audience"}
		}
		if a.MaxTTL == 0 {
			a.MaxTTL = 3600
		}
		if a.MaxUses == 0 {
			a.MaxUses = 100
		}
		o.Ceiling = &api.WorkloadCeiling{Organisations: splitList(a.Organisations), Projects: splitList(a.Projects), Audiences: splitList(a.Audiences), Resources: splitList(a.Resources),
			Operations: splitList(a.Operations), MaxTTLSeconds: a.MaxTTL, MaxUses: a.MaxUses}
	} else {
		if len(a.Organisations)+len(a.Projects)+len(a.Audiences)+len(a.Resources)+len(a.Operations) > 0 || a.MaxTTL != 0 || a.MaxUses != 0 {
			return "", &UsageError{Msg: "a resource has an audience and no ceiling"}
		}
		o.Audience = a.Audience
	}
	var p api.WorkloadPrincipal
	var path string
	err := approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) (err error) {
		p, path, err = e.WorkloadPropose(actx, o)
		return err
	})
	if err != nil {
		return "", err
	}
	return resultJSON(map[string]any{"id": p.ID, "ref": p.Ref, "role": p.Role, "name": p.Name, "status": p.Status, "key_fingerprint": p.KeyFingerprint, "key_file": path,
		"notes": strings.TrimSpace(e.Stderr.(*progressWriter).String())})
}

func mcpWorkloadCreate(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct{ Organisation, Project, Label, Launcher string }
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	w, path, err := e.WorkloadCreate(ctx, WorkloadCreateOptions{Launcher: a.Launcher, Organisation: a.Organisation, Project: a.Project, Label: a.Label})
	if err != nil {
		return "", err
	}
	return resultJSON(map[string]any{"workload": w, "proof_key_file": path})
}

func mcpWorkloadGrant(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct {
		Workload, Audience, Resource, Operation, Why string
		TTL                                          int `json:"ttl_seconds"`
		Uses                                         int
		Approval                                     int `json:"approval_timeout_seconds"`
	}
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	if a.TTL == 0 {
		a.TTL = 900
	}
	if a.Uses == 0 {
		a.Uses = 1
	}
	var g api.WorkloadGrant
	err := approval(ctx, seconds(a.Approval, 600, 3600), func(actx context.Context) (err error) {
		g, err = e.WorkloadGrant(actx, WorkloadGrantOptions{Workload: a.Workload, Audience: a.Audience, Resource: a.Resource, Operation: a.Operation, TTL: time.Duration(a.TTL) * time.Second, Uses: a.Uses, Why: a.Why})
		return err
	})
	if err != nil {
		return "", err
	}
	return resultJSON(map[string]any{"grant": g, "notes": strings.TrimSpace(e.Stderr.(*progressWriter).String())})
}

func mcpWorkloadEnd(ctx context.Context, e *Env, raw json.RawMessage) (string, error) {
	var a struct{ Workload string }
	if err := mcpArgs(raw, &a); err != nil {
		return "", err
	}
	w, err := e.WorkloadEnd(ctx, a.Workload)
	if err != nil {
		return "", err
	}
	return resultJSON(map[string]any{"workload": w})
}

func mcpWorkloadStatus(ctx context.Context, e *Env, _ json.RawMessage) (string, error) {
	st, err := e.WorkloadState(ctx)
	if err != nil {
		return "", err
	}
	return resultJSON(st)
}

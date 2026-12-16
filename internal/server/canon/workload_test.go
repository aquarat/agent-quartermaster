package canon

import (
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

const wlID = "01JAAAAAAAAAAAAAAAAAAAAAAA"

func TestWorkloadCanonical(t *testing.T) {
	g := api.WorkloadGrantRecord{Audience: "gw", Enrollment: "E", Grant: wlID, Host: "h", Launcher: "l", LauncherID: "L", LauncherKey: "SHA256:k", MaxUses: 3, Operation: "chat",
		OrgID: strings.Repeat("a", 32), Organisation: "client-a", Project: "p", ProofKey: "SHA256:p", Resource: "model:small", TTLSeconds: 600, Workload: "W"}
	params, err := WorkloadParams(g)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"audience":"gw","enrollment":"E","grant":"` + wlID + `","host":"h","launcher":"l","launcher_id":"L","launcher_key":"SHA256:k","max_uses":3,"operation":"chat","org_id":"` + strings.Repeat("a", 32) + `","organisation":"client-a","project":"p","proof_key":"SHA256:p","resource":"model:small","ttl_seconds":600,"workload":"W"}`; params != want {
		t.Fatalf("params\n got %s\nwant %s", params, want)
	}
	text, err := Build(Action{Object: ObjectWorkload, Action: WorkloadGrantApprove, ID: wlID, Params: params}, NewNonce(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sg, err := Parse(text)
	if err != nil || sg.Params != params || sg.V != 1 {
		t.Fatalf("parse: %v %+v", err, sg)
	}
	p := api.WorkloadPrincipalRecord{Address: "192.0.2.1", Ceiling: &api.WorkloadCeiling{Audiences: []string{"gw"}, MaxTTLSeconds: 60, MaxUses: 1, Operations: []string{"o"}, Organisations: []string{"o"}, Projects: []string{"p"}, Resources: []string{"r"}},
		Enrollment: "E", Host: "h", Key: "SHA256:k", Name: "harness", Principal: wlID, Role: api.WorkloadLauncher}
	pp, _ := WorkloadParams(p)
	if _, err := Build(Action{Object: ObjectWorkload, Action: WorkloadPrincipalDeny, ID: wlID, Params: pp}, NewNonce(), time.Now()); err != nil {
		t.Fatal(err)
	}
	r := p
	r.Role, r.Ceiling, r.Audience = api.WorkloadResource, nil, "gw"
	rp, _ := WorkloadParams(r)
	if !strings.Contains(rp, `"ceiling":null`) {
		t.Fatalf("resource params %s", rp)
	}
	for name, a := range map[string]Action{
		"another id":             {Action: WorkloadGrantApprove, ID: "01JBBBBBBBBBBBBBBBBBBBBBBB", Params: params},
		"a grant as principal":   {Action: WorkloadPrincipalApprove, ID: wlID, Params: params},
		"a principal as grant":   {Action: WorkloadGrantApprove, ID: wlID, Params: pp},
		"unknown action":         {Action: ActionRevoke, ID: wlID, Params: params},
		"extra key":              {Action: WorkloadGrantApprove, ID: wlID, Params: strings.Replace(params, `{"audience"`, `{"reason":"x","audience"`, 1)},
		"reordered":              {Action: WorkloadGrantApprove, ID: wlID, Params: strings.Replace(params, `"audience":"gw","enrollment":"E"`, `"enrollment":"E","audience":"gw"`, 1)},
		"whitespace":             {Action: WorkloadGrantApprove, ID: wlID, Params: strings.Replace(params, `,"host"`, `, "host"`, 1)},
		"no uses":                {Action: WorkloadGrantApprove, ID: wlID, Params: strings.Replace(params, `"max_uses":3`, `"max_uses":0`, 1)},
		"a resource ceiling":     {Action: WorkloadPrincipalApprove, ID: wlID, Params: strings.Replace(pp, `"role":"launcher"`, `"role":"resource"`, 1)},
		"a launcher, no ceiling": {Action: WorkloadPrincipalApprove, ID: wlID, Params: strings.Replace(rp, `"role":"resource"`, `"role":"launcher"`, 1)},
		"not a ULID":             {Action: WorkloadGrantApprove, ID: "x", Params: params},
	} {
		a.Object = ObjectWorkload
		if _, err := Build(a, NewNonce(), time.Now()); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

// automatic-on (decision 261215-160000-01): the launcher and the subset, in one encoding.
func TestWorkloadAutomaticCanonical(t *testing.T) {
	r := api.WorkloadAutomaticRecord{Automatic: api.WorkloadAutomatic{Audiences: []string{"gw"}, DurationSeconds: 3600, MaxGrantsPerHour: 10, MaxTTLSeconds: 600, MaxUses: 5,
		Operations: []string{"chat"}, Organisations: []string{"client-a"}, Projects: []string{"p"}, Resources: []string{"model:small"}}, Enrollment: "E", Host: "h", Key: "SHA256:k", Name: "harness", Principal: wlID}
	params, err := WorkloadParams(r)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"automatic":{"audiences":["gw"],"duration_seconds":3600,"max_grants_per_hour":10,"max_ttl_seconds":600,"max_uses":5,"operations":["chat"],"organisations":["client-a"],"projects":["p"],"resources":["model:small"]},"enrollment":"E","host":"h","key":"SHA256:k","name":"harness","principal":"` + wlID + `"}`
	if params != want {
		t.Fatalf("params\n got %s\nwant %s", params, want)
	}
	if _, err := Build(Action{Object: ObjectWorkload, Action: WorkloadAutomaticOn, ID: wlID, Params: params}, NewNonce(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]Action{
		"another launcher":   {Action: WorkloadAutomaticOn, ID: "01JBBBBBBBBBBBBBBBBBBBBBBB", Params: params},
		"as a grant":         {Action: WorkloadGrantApprove, ID: wlID, Params: params},
		"no cap":             {Action: WorkloadAutomaticOn, ID: wlID, Params: strings.Replace(params, `"max_grants_per_hour":10`, `"max_grants_per_hour":0`, 1)},
		"no duration":        {Action: WorkloadAutomaticOn, ID: wlID, Params: strings.Replace(params, `"duration_seconds":3600`, `"duration_seconds":0`, 1)},
		"an empty list":      {Action: WorkloadAutomaticOn, ID: wlID, Params: strings.Replace(params, `"operations":["chat"]`, `"operations":[]`, 1)},
		"a missing list":     {Action: WorkloadAutomaticOn, ID: wlID, Params: strings.Replace(params, `"projects":["p"],`, ``, 1)},
		"an extra key":       {Action: WorkloadAutomaticOn, ID: wlID, Params: strings.Replace(params, `{"automatic":{`, `{"automatic":{"all":true,`, 1)},
		"reordered":          {Action: WorkloadAutomaticOn, ID: wlID, Params: strings.Replace(params, `"enrollment":"E","host":"h"`, `"host":"h","enrollment":"E"`, 1)},
		"a principal record": {Action: WorkloadAutomaticOn, ID: wlID, Params: `{"address":"","audience":"gw","ceiling":null,"enrollment":"E","host":"h","key":"k","name":"n","principal":"` + wlID + `","role":"resource"}`},
	} {
		a.Object = ObjectWorkload
		if _, err := Build(a, NewNonce(), time.Now()); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

package client

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// set check: blocked names would import (the owner drops or renames them on the card) and
// are listed with the reason; a line whose name is not a name is a problem, by number
// only; a refused line whose value is quoted does not stop the check (Forgejo #3).
func TestSetCheckBlockedNames(t *testing.T) {
	_, e := proposalEnv(t)
	ctx := context.Background()
	file := writeEnvFile(t, "APP_TOKEN=a\nRAILS_ENV=development\nexport bad_name='x\nHIDDEN_SECRET_KEY=sentinel'\nNODE_OPTIONS=\"--require sentinel\"\nGOOGLE_API_KEY=g\n")
	err := e.SetCheck(ctx, file, "")
	out, errOut := e.stdout.String(), e.stderr.String()
	if ExitCode(err) != ExitError || out != "APP_TOKEN\nRAILS_ENV\nNODE_OPTIONS\nGOOGLE_API_KEY\n" {
		t.Fatalf("check: %v %q\n%s", err, out, errOut)
	}
	for _, want := range []string{"line 3: remove the word export", "1 name(s) are blocked", "NODE_OPTIONS (an interpreter or runtime reads it as its configuration)", "4 key(s), 1 blocked"} {
		if !strings.Contains(errOut+err.Error(), want) {
			t.Errorf("lacks %q:\n%s\n%v", want, errOut, err)
		}
	}
	for _, never := range []string{"nothing after line", "HIDDEN", "sentinel", "bad_name"} {
		if strings.Contains(out+errOut+err.Error(), never) {
			t.Errorf("says %q:\n%s", never, errOut)
		}
	}
	// Only blocked names: the file imports (exit 0), and says what the owner must do.
	e.stdout.Reset()
	e.stderr.Reset()
	if err := e.SetCheck(ctx, writeEnvFile(t, "APP_TOKEN=a\nPIP_INDEX_URL=https://pypi.example.com/simple\n"), propSet); err != nil || !strings.Contains(e.stderr.String(), "PIP_INDEX_URL (a package manager reads it") || !strings.Contains(e.stdout.String(), "add PIP_INDEX_URL") {
		t.Fatalf("%v\n%s\n%s", err, e.stdout, e.stderr)
	}
}

// A proposal with a blocked name is sent (the card shows it blocked); the CLI says so, and
// after the commit says what the owner dropped and renamed. A broker before 0.13.0 refuses
// the names it does not know, and the error says why.
func TestSetProposeBlockedAndReview(t *testing.T) {
	f, e := proposalEnv(t)
	ctx := context.Background()
	f.prop.review = envset.Review{Drop: []string{"PORT"}, Rename: []envset.Rename{{From: "NODE_OPTIONS", To: "APP_NODE_SETTINGS"}}}
	file := writeEnvFile(t, "APP_TOKEN=a\nNODE_OPTIONS=x\nPORT=3000\n")
	p, err := e.SetPropose(ctx, SetOptions{Op: "import", Path: propSet, From: file, Why: "store the dev stack"})
	if err != nil || !slices.Equal(p.Dropped, []string{"PORT"}) {
		t.Fatalf("propose: %v %+v\n%s", err, p, e.stderr)
	}
	for _, want := range []string{"1 name(s) are blocked", "NODE_OPTIONS (an interpreter or runtime", "the owner changed the names before committing: dropped (not stored): PORT; renamed (use the new names): NODE_OPTIONS -> APP_NODE_SETTINGS"} {
		if !strings.Contains(e.stderr.String(), want) {
			t.Errorf("lacks %q:\n%s", want, e.stderr)
		}
	}
	// The MCP tool returns the same, and the changes as committed.
	s := startMCP(t, e.Env)
	s.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}})
	text, isErr := s.tool("aqmas_store_env", map[string]any{"path": propSet, "file": file, "why": "again"})
	var res struct {
		Changes map[string][]string
		Dropped []string
		Renamed []envset.Rename
	}
	if isErr || json.Unmarshal([]byte(text), &res) != nil || !slices.Equal(res.Dropped, []string{"PORT"}) || len(res.Renamed) != 1 || !slices.Equal(res.Changes["add"], []string{"APP_NODE_SETTINGS"}) || !slices.Equal(res.Changes["remove"], []string{"OLD_URL"}) {
		t.Fatalf("MCP: %s", text)
	}
	f.mu.Lock()
	f.prop.older, f.prop.review = true, envset.Review{}
	f.mu.Unlock()
	_, err = e.SetPropose(ctx, SetOptions{Op: "import", Path: propSet, From: writeEnvFile(t, "APP_TOKEN=b\nRAILS_ENV=x\n"), Why: "x"})
	if err == nil || !strings.Contains(err.Error(), "before 0.13.0") || !strings.Contains(err.Error(), "RAILS_ENV") || strings.Contains(err.Error(), "APP_TOKEN") {
		t.Fatalf("older broker: %v", err)
	}
	if p, err = e.SetPropose(ctx, SetOptions{Op: "import", Path: propSet, From: writeEnvFile(t, "APP_TOKEN=c\n"), Why: "x"}); err != nil || p.Status != "committed" {
		t.Fatalf("older broker, old names: %v %+v", err, p)
	}
}

// A blocked name stored in a set is withheld: not put into the command's environment,
// even when the broker sends it (an older broker would), and reported; --env takes any
// name aqmas delivers under.
func TestRunWithholdsBlockedNames(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.sets["acme/app/dev"] = []envset.Entry{{Name: "APP_TOKEN", Value: "t"}, {Name: "PIP_INDEX_URL", Value: "https://sentinel@pypi.example.com"}, {Name: "RAILS_ENV", Value: "development"}}
	f.iface.sets["acme/app/only-blocked"] = []envset.Entry{{Name: "LD_PRELOAD", Value: "/tmp/x.so"}}
	f.iface.sets["acme/app/key"] = []envset.Entry{{Name: "ACME_API_KEY", Value: "k"}}
	ctx := context.Background()
	var got []string
	run := func(exe string, argv, env []string) error { got = env; return nil }
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/dev", Mode: "process", Why: "x", Command: []string{"true"}, Run: run}); err != nil {
		t.Fatalf("run: %v\n%s", err, e.stderr)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "APP_TOKEN=t") || !strings.Contains(joined, "RAILS_ENV=development") || strings.Contains(joined, "PIP_INDEX_URL") || strings.Contains(joined, "sentinel") {
		t.Fatalf("environment: %q", got)
	}
	if !strings.Contains(e.stderr.String(), "withheld, not delivered: PIP_INDEX_URL (blocked: a package manager reads it") {
		t.Fatalf("not reported:\n%s", e.stderr)
	}
	before := len(f.iface.modes)
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/only-blocked", Mode: "process", Why: "x", Command: []string{"true"}, Run: run}); err == nil || !strings.Contains(err.Error(), "every name of acme/app/only-blocked is blocked") || len(f.iface.modes) != before {
		t.Fatalf("all blocked: %v", err)
	}
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/key", Mode: "process", Why: "x", EnvName: "RAILS_MASTER_KEY_X", Command: []string{"true"}, Run: run}); err != nil || !slices.Contains(got, "RAILS_MASTER_KEY_X=k") {
		t.Fatalf("--env: %v %q", err, got)
	}
	var ue *UsageError
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/key", Mode: "process", Why: "x", EnvName: "NODE_OPTIONS", Command: []string{"true"}, Run: run}); !errorsAs(err, &ue) {
		t.Fatalf("--env into a blocked name: %v", err)
	}
}

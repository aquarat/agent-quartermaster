package client

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// set check reports each name as allowed by default, already allowed for the set, needing
// the owner's approval, or never allowed (a problem, by line number only), and goes on
// after a refused name whose value is quoted (Forgejo #3).
func TestSetCheckNameClasses(t *testing.T) {
	f, e := proposalEnv(t)
	ctx := context.Background()
	file := writeEnvFile(t, "APP_TOKEN=a\nRAILS_ENV=development\nPORT=3000\nLD_PRELOAD='x\nHIDDEN_SECRET_KEY=sentinel'\nGOOGLE_API_KEY=g\nNODE_OPTIONS=\"--require sentinel\"\n")
	err := e.SetCheck(ctx, file, "")
	out, errOut := e.stdout.String(), e.stderr.String()
	if ExitCode(err) != ExitError || out != "APP_TOKEN\nRAILS_ENV\nPORT\nGOOGLE_API_KEY\n" {
		t.Fatalf("check: %v %q\n%s", err, out, errOut)
	}
	for _, want := range []string{"line 4: aqmas never stores or delivers this name", "line 7: aqmas never stores", "outside aqmas's default names", "RAILS_ENV, PORT", "2 allowed by default, 2 need the owner's approval"} {
		if !strings.Contains(errOut+err.Error(), want) {
			t.Errorf("lacks %q:\n%s\n%v", want, errOut, err)
		}
	}
	for _, never := range []string{"nothing after line", "LD_PRELOAD", "NODE_OPTIONS", "HIDDEN", "sentinel"} {
		if strings.Contains(out+errOut+err.Error(), never) {
			t.Errorf("says %q:\n%s", never, errOut)
		}
	}

	// Against a set that already holds one of them.
	f.iface.sets["acme/billing/web-env"] = []envset.Entry{{Name: "APP_TOKEN", Value: "a"}, {Name: "RAILS_ENV", Value: "test"}}
	good := writeEnvFile(t, "APP_TOKEN=a\nRAILS_ENV=development\nPORT=3000\n")
	e.stdout.Reset()
	e.stderr.Reset()
	if err := e.SetCheck(ctx, good, "acme/billing/web-env"); err != nil {
		t.Fatal(err)
	}
	errOut = e.stderr.String()
	for _, want := range []string{"already allowed for acme/billing/web-env: RAILS_ENV", "1 name(s) outside aqmas's default names need the owner's approval", ": PORT", "1 allowed by default, 1 already allowed for the set, 1 need the owner's approval"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("lacks %q:\n%s", want, errOut)
		}
	}
	if e.stdout.String() != "APP_TOKEN\nRAILS_ENV\nPORT\nreplace APP_TOKEN\nadd PORT\nreplace RAILS_ENV\n" {
		t.Fatalf("stdout %q", e.stdout)
	}
}

// A proposal with names outside the defaults says so, and checks that the broker lists
// exactly those; a broker before 0.13.0 refuses them, and the error says why.
func TestSetProposeOutsideDefaults(t *testing.T) {
	f, e := proposalEnv(t)
	ctx := context.Background()
	file := writeEnvFile(t, "APP_TOKEN=a\nRAILS_ENV=development\nSEKRETS=x\n")
	p, err := e.SetPropose(ctx, SetOptions{Op: "import", Path: propSet, From: file, Why: "store the dev stack"})
	if err != nil || !slices.Equal(p.OutsideDefaults, []string{"RAILS_ENV", "SEKRETS"}) {
		t.Fatalf("propose: %v %+v\n%s", err, p, e.stderr)
	}
	if !strings.Contains(e.stderr.String(), "2 name(s) outside aqmas's default names, listed on the owner's card; committing allows them for "+propSet+": RAILS_ENV, SEKRETS") {
		t.Fatalf("stderr:\n%s", e.stderr)
	}
	// A broker before 0.13.0 refuses a name outside the 0.12 rule as an invalid edit: the
	// error says why and names only those names.
	f.mu.Lock()
	f.prop.older = true
	f.mu.Unlock()
	e.stderr.Reset()
	_, err = e.SetPropose(ctx, SetOptions{Op: "import", Path: propSet, From: writeEnvFile(t, "APP_TOKEN=b\nPORT=1\n"), Why: "x"})
	if err == nil || !strings.Contains(err.Error(), "before 0.13.0") || !strings.Contains(err.Error(), "PORT") || strings.Contains(err.Error(), "APP_TOKEN") {
		t.Fatalf("older broker: %v", err)
	}
	// With default names only it works as before: its answer has no outside_defaults.
	if p, err = e.SetPropose(ctx, SetOptions{Op: "import", Path: propSet, From: writeEnvFile(t, "APP_TOKEN=c\n"), Why: "x"}); err != nil || p.Status != "committed" || p.OutsideDefaults != nil {
		t.Fatalf("older broker, default names: %v %+v", err, p)
	}
}

// --env chooses a variable name on this host without the owner: a default name, or the
// secret's own; never a name outside the defaults that the owner did not allow.
func TestRunEnvNameOutsideDefaults(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.sets["acme/app/sekrets"] = []envset.Entry{{Name: "SEKRETS", Value: "v"}}
	f.iface.sets["acme/app/key"] = []envset.Entry{{Name: "ACME_API_KEY", Value: "v"}}
	ctx := context.Background()
	var got []string
	run := func(exe string, argv, env []string) error { got = env; return nil }
	// A set whose name is outside the defaults is delivered under it.
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/sekrets", Mode: "process", Why: "x", Command: []string{"true"}, Run: run}); err != nil || !slices.Contains(got, "SEKRETS=v") {
		t.Fatalf("run: %v %q", err, got)
	}
	var ue *UsageError
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/key", Mode: "process", Why: "x", EnvName: "RAILS_ENV", Command: []string{"true"}, Run: run}); !errorsAs(err, &ue) || !strings.Contains(err.Error(), "outside aqmas's default names") {
		t.Fatalf("--env outside the defaults: %v", err)
	}
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/sekrets", Mode: "process", Why: "x", EnvName: "SEKRETS", Command: []string{"true"}, Run: run}); err != nil {
		t.Fatalf("--env with the secret's own name: %v", err)
	}
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/sekrets", Mode: "process", Why: "x", EnvName: "OTHER_TOKEN", Command: []string{"true"}, Run: run}); err != nil || !slices.Contains(got, "OTHER_TOKEN=v") {
		t.Fatalf("--env with a default name: %v %q", err, got)
	}
}

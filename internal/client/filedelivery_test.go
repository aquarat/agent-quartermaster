package client

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/envset"
)

// A file checkout that cannot be written is refused before anything is asked, with the
// names and what works instead; --quote goes to the broker; a broker that does not say
// (before 0.15.0) is asked as before.
func TestCheckoutFileRefusedBeforeAsking(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.files = map[string]*envset.FileDelivery{}
	f.iface.sets["acme/app/pem"] = []envset.Entry{{Name: "APP_ID", Value: "1"}, {Name: "APP_PEM", Value: "a\nsentinel"}}
	f.iface.files["acme/app/pem"] = &envset.FileDelivery{Quote: []string{}, Process: []string{"APP_PEM"}, Unknown: []string{}}
	f.iface.sets["acme/app/spaced"] = []envset.Entry{{Name: "APP_NAME", Value: "my app"}}
	f.iface.files["acme/app/spaced"] = &envset.FileDelivery{Quote: []string{"APP_NAME"}, Process: []string{}, Unknown: []string{}}
	f.iface.sets["acme/app/blocked"] = []envset.Entry{{Name: "APP_ID", Value: "1"}, {Name: "LD_PRELOAD", Value: "/tmp/x y.so"}}
	f.iface.files["acme/app/blocked"] = &envset.FileDelivery{Quote: []string{}, Process: []string{"LD_PRELOAD"}, Unknown: []string{}}
	ctx := context.Background()
	ask := func(path string, quote bool) error {
		return e.EnvDeliver(ctx, EnvOptions{Path: path, Mode: "file", Why: "start the dev server", File: "sub/.env", Quote: quote})
	}
	var fr *envset.FileRefusal
	for _, quote := range []bool{false, true} {
		if err := ask("acme/app/pem", quote); !errors.As(err, &fr) || !fr.Process || !strings.Contains(err.Error(), "cannot deliver APP_PEM") || !strings.Contains(err.Error(), "aqmas run") || len(f.iface.modes) != 0 {
			t.Fatalf("process-only, quote=%t: %v (%d requests)", quote, err, len(f.iface.modes))
		}
	}
	if err := ask("acme/app/spaced", false); !errors.As(err, &fr) || fr.Process || !strings.Contains(err.Error(), "add --quote") || !strings.Contains(err.Error(), "docker run --env-file does not") || len(f.iface.modes) != 0 {
		t.Fatalf("needs --quote: %v", err)
	}
	// Past the refusal, the file name is checked (still before anything is asked): a path
	// is not a name in the current directory.
	err := ask("acme/app/spaced", true)
	var ue *UsageError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "cd to the directory first") || len(f.iface.modes) != 0 {
		t.Fatalf("a path for --file: %v", err)
	}
	// A blocked name is withheld, so its value never stops a checkout.
	if err := ask("acme/app/blocked", false); errors.As(err, &fr) {
		t.Fatalf("a withheld name refused the checkout: %v", err)
	}
	// --quote is for checkout only.
	if err := e.EnvDeliver(ctx, EnvOptions{Path: "acme/app/spaced", Mode: "process", Why: "x", Quote: true, Command: []string{"true"}}); !errors.As(err, &ue) {
		t.Fatalf("--quote with run: %v", err)
	}
	if strings.Contains(e.stderr.String(), "sentinel") {
		t.Fatal("a value was printed")
	}
}

// The request says file_quote only for a file checkout with --quote.
func TestCheckoutSendsQuote(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.sets["acme/app/spaced"] = []envset.Entry{{Name: "APP_NAME", Value: "my app"}}
	f.iface.decision = "denied"
	ctx := context.Background()
	b, _, err := e.envSet(ctx, mustClient(t, e), "acme/app/spaced")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mode  string
		quote bool
	}{{"file", true}, {"file", false}, {"process", true}} {
		_, _ = e.envRelease(ctx, mustClient(t, e), b, c.mode, "start the dev server", 0, c.quote)
	}
	if len(f.iface.quoted) != 3 || !f.iface.quoted[0] || f.iface.quoted[1] || f.iface.quoted[2] {
		t.Fatalf("file_quote sent: %v", f.iface.quoted)
	}
}

func mustClient(t *testing.T, e *testEnv) *APIClient {
	t.Helper()
	_, c, err := e.authedClient()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// set check says which values a checkout file writes only with --quote, and which not at
// all, by name and with a few words about why; never the value.
func TestSetCheckSaysWhatAFileCanCarry(t *testing.T) {
	_, e := proposalEnv(t)
	file := writeEnvFile(t, "APP_ID=42\nAPP_NAME='sentinel app'\nAPP_PEM='-----BEGIN-----\nsentinel\n-----END-----'\nAPP_PW='sentinel$'\n")
	if err := e.SetCheck(context.Background(), file, ""); err != nil {
		t.Fatal(err)
	}
	out := e.stderr.String()
	for _, want := range []string{
		"2 value(s) need process delivery: aqmas checkout --file cannot write them (aqmas run can, or aqmas checkout-shell for Bash): APP_PEM (a line break); APP_PW (a $)",
		"1 value(s) are written to a checkout file only single-quoted, with aqmas checkout --file --quote",
		": APP_NAME", "4 key(s), 0 blocked, 0 setting(s), 2 for process delivery only",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out+e.stdout.String(), "sentinel") {
		t.Fatal("a value was printed")
	}
}

// aqmas ls says what checkout --file cannot do, and --json carries file_delivery.
func TestLsSaysWhatAFileCanCarry(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.catalogue = &api.HostCatalogue{Discovery: true, Credentials: []api.HostCredential{
		{Path: "acme/app/dev", Kind: "env-set", Names: []string{"APP_ID", "APP_NAME", "APP_OLD", "APP_PEM"}, Use: "aqmas run", FileDelivery: &envset.FileDelivery{Quote: []string{"APP_NAME"}, Process: []string{"APP_PEM"}, Unknown: []string{"APP_OLD"}}},
		{Path: "acme/app/plain", Kind: "env-set", Names: []string{"APP_ID"}, Use: "aqmas run", FileDelivery: &envset.FileDelivery{Quote: []string{}, Process: []string{}, Unknown: []string{}}},
	}, Targets: []api.HostTarget{}}
	ctx := context.Background()
	if err := e.Ls(ctx, false); err != nil {
		t.Fatal(err)
	}
	want := "acme/app/dev: checkout --file cannot deliver APP_PEM (aqmas run can); checkout --file needs --quote for APP_NAME; not known whether a checkout file can hold APP_OLD (stored before the broker recorded it)\n"
	if !strings.Contains(e.stdout.String(), want) || strings.Contains(e.stdout.String(), "acme/app/plain:") {
		t.Fatalf("ls:\n%s", e.stdout)
	}
	e.stdout.Reset()
	if err := e.Ls(ctx, true); err != nil || !strings.Contains(e.stdout.String(), `"file_delivery": {`) || !strings.Contains(e.stdout.String(), `"process": [`) {
		t.Fatalf("ls --json:\n%s", e.stdout)
	}
}

// What the broker says about checkout files names keys of the set only: anything else (not a
// key of the set, not a name at all) is neither printed nor acted on.
func TestFileDeliveryNamesAreTheSets(t *testing.T) {
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	f.iface.files = map[string]*envset.FileDelivery{}
	f.iface.sets["acme/app/dev"] = []envset.Entry{{Name: "APP_NAME", Value: "my app"}}
	f.iface.files["acme/app/dev"] = &envset.FileDelivery{Quote: []string{"APP_NAME"}, Process: []string{"OTHER_KEY", "X\x1b[31m"}, Unknown: []string{"\x1b]0;t\x07"}}
	err := e.EnvDeliver(context.Background(), EnvOptions{Path: "acme/app/dev", Mode: "file", Why: "x", File: "sub/.env"})
	var fr *envset.FileRefusal
	if !errors.As(err, &fr) || fr.Process || !strings.Contains(err.Error(), "APP_NAME") || strings.Contains(err.Error(), "OTHER_KEY") || strings.Contains(err.Error()+e.stderr.String(), "\x1b") {
		t.Fatalf("refusal: %v\n%q", err, e.stderr)
	}
	// This CLI has --quote: the hint to upgrade first is the broker's, for older CLIs.
	if strings.Contains(err.Error(), "0.15.0 or later") {
		t.Fatalf("the CLI's own refusal tells it to upgrade: %v", err)
	}
	if w := fileWords(f.iface.files["acme/app/dev"], []string{"APP_NAME", "X\x1b[31m"}); w != "checkout --file needs --quote for APP_NAME" {
		t.Fatalf("ls words %q", w)
	}
}

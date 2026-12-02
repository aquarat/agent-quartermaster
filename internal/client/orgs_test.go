package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// fakeOrgs is the broker's side of organisation requests: the host's admissions and the
// requests, answered with the configured decision.
type fakeOrgs struct {
	absent    bool          // a bastion before organisation requests: its router's plain 404
	others    []api.HostOrg // shown while the owner lets hosts see organisation names (nil: hidden)
	decision  string        // approved (default), denied, expired, superseded, pending
	admitted  []api.HostOrg
	posts     []api.OrgRequestBody
	requests  map[string]*api.OrgRequest
	polls     int
	cancelled []string
	conflict  string // answer POST with 409 and this message
	existing  bool   // a proposal is answered by admitting the host to an organisation that existed
}

func (f *fakeServer) setupOrgs(mux *http.ServeMux) {
	f.orgs.requests = map[string]*api.OrgRequest{}
	plain := func(w http.ResponseWriter) bool {
		if f.orgs.absent {
			http.Error(w, "404 page not found", http.StatusNotFound)
		}
		return f.orgs.absent
	}
	mux.HandleFunc("GET /v2/orgs", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if plain(w) {
			return
		}
		writeJSON(w, 200, api.HostOrgs{Orgs: append(append([]api.HostOrg{}, f.orgs.admitted...), f.orgs.others...), OthersHidden: f.orgs.others == nil})
	})
	mux.HandleFunc("POST /v2/org-requests", func(w http.ResponseWriter, r *http.Request) {
		host, ok := f.host(w, r)
		if !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if plain(w) {
			return
		}
		var in api.OrgRequestBody
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			apiErr(w, 400, "bad_request", "invalid JSON body")
			return
		}
		f.orgs.posts = append(f.orgs.posts, in)
		if f.orgs.conflict != "" {
			apiErr(w, 409, "conflict", f.orgs.conflict)
			return
		}
		id := fmt.Sprintf("01ORGREQ%018d", len(f.orgs.posts))
		now := time.Now()
		title := in.Title
		if in.Create && title == "" {
			title = in.Slug
		}
		q := &api.OrgRequest{ID: id, Ref: RefCode(id), Host: host, Address: "127.0.0.1", Slug: in.Slug, Title: title, Reason: in.Reason, Create: in.Create,
			Status: "pending", Created: now.UnixMilli(), Expires: now.Add(10 * time.Minute).UnixMilli()}
		f.orgs.requests[id] = q
		writeJSON(w, 200, q)
	})
	mux.HandleFunc("GET /v2/org-requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(w, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		q := f.orgs.requests[r.PathValue("id")]
		if q == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		f.orgs.polls++
		if q.Status == "pending" {
			switch f.orgs.decision {
			case "pending":
			case "", "approved":
				// A proposal is answered by a new organisation, a join by an existing one.
				q.Status, q.Org, q.OrgCreated = "approved", strings.Repeat("a", 32), q.Create && !f.orgs.existing
			default:
				q.Status = f.orgs.decision
			}
		}
		writeJSON(w, 200, q)
	})
	mux.HandleFunc("POST /v2/org-requests/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		q := f.orgs.requests[r.PathValue("id")]
		if q == nil {
			apiErr(w, 404, api.ErrNotFound, "not found")
			return
		}
		if q.Status != "pending" {
			apiErr(w, 409, "conflict", "request no longer pending")
			return
		}
		q.Status = "cancelled"
		f.orgs.cancelled = append(f.orgs.cancelled, q.ID)
		writeJSON(w, 200, q)
	})
}

func orgEnv(t *testing.T) (*fakeServer, *testEnv) {
	t.Helper()
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.stderr.Reset()
	return f, e
}

func TestOrgLs(t *testing.T) {
	f, e := orgEnv(t)
	on, off := true, false
	f.orgs.admitted = []api.HostOrg{{Slug: "acme", Title: "Acme Corp", Admitted: true, Discovery: &on, DenyGet: &off}, {Slug: "club", Title: "Club", Admitted: true, Discovery: &off, DenyGet: &on}}
	if err := e.OrgLs(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	out := e.stdout.String()
	for _, want := range []string{"ORGANISATION", "acme", "Acme Corp", "on (aqmas ls)", "club", "off (use aqmas run)", "are not listed", "a name missing here may still exist", "aqmas org request ORG"} {
		if !strings.Contains(out, want) {
			t.Errorf("org ls lacks %q:\n%s", want, out)
		}
	}
	e.stdout.Reset()
	if err := e.OrgLs(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Orgs         []api.HostOrg `json:"organisations"`
		OthersHidden bool          `json:"others_hidden"`
		Note         string
	}
	if err := json.Unmarshal(e.stdout.Bytes(), &j); err != nil || len(j.Orgs) != 2 || !j.OthersHidden || j.Note == "" {
		t.Fatalf("json: %v %s", err, e.stdout)
	}
	if strings.Contains(out, "Other organisations") {
		t.Errorf("others shown while hidden:\n%s", out)
	}
	// The owner lets hosts see organisation names: the others follow, by name only.
	f.orgs.others = []api.HostOrg{{Slug: "client-b", Title: "Client B"}}
	e.stdout.Reset()
	if err := e.OrgLs(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	out = e.stdout.String()
	for _, want := range []string{"Other organisations (not admitted; ask with aqmas org request", "client-b", "Client B", "Every organisation is listed"} {
		if !strings.Contains(out, want) {
			t.Errorf("org ls with names shown lacks %q:\n%s", want, out)
		}
	}
	e.stdout.Reset()
	if err := e.OrgLs(context.Background(), true); err != nil || !strings.Contains(e.stdout.String(), `"others_hidden": false`) || !strings.Contains(e.stdout.String(), `"admitted": false`) {
		t.Fatalf("json with names shown: %v %s", err, e.stdout)
	}
	f.orgs.others = nil
	// Admitted nowhere: said so, still with the note.
	f.orgs.admitted = nil
	e.stdout.Reset()
	if err := e.OrgLs(context.Background(), false); err != nil || !strings.Contains(e.stdout.String(), "not admitted to any organisation") {
		t.Fatalf("%v %s", err, e.stdout)
	}
	// A bastion that predates the routes.
	f.orgs.absent = true
	err := e.OrgLs(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "older than 0.14.0") {
		t.Fatalf("older bastion: %v", err)
	}
}

func TestOrgAskOutcomes(t *testing.T) {
	for decision, want := range map[string]int{"approved": ExitOK, "denied": ExitDenied, "expired": ExitExpired, "superseded": ExitExpired} {
		f, e := orgEnv(t)
		f.orgs.decision = decision
		r, err := e.OrgAsk(context.Background(), OrgOptions{Org: "acme", Create: true, Title: "Acme Corp", Why: "the acme dev stack"})
		if got := ExitCode(err); got != want || r.Status != decision {
			t.Errorf("%s: exit %d (%v), status %s", decision, got, err, r.Status)
		}
		out := e.stderr.String()
		if !strings.Contains(out, "organisation request Ref "+RefCode(r.ID)) || !strings.Contains(out, "Ctrl-C withdraws") {
			t.Errorf("%s: stderr %s", decision, out)
		}
		if decision == "approved" && (!strings.Contains(out, "aqmas org ls") || !strings.Contains(out, "no encryption key")) {
			t.Errorf("approved: stderr %s", out)
		}
		if len(f.orgs.posts) != 1 || f.orgs.posts[0] != (api.OrgRequestBody{Slug: "acme", Create: true, Title: "Acme Corp", Reason: "the acme dev stack"}) {
			t.Errorf("%s: posts %+v", decision, f.orgs.posts)
		}
	}
	// A join: no title, and nothing about keys.
	f, e := orgEnv(t)
	if _, err := e.OrgAsk(context.Background(), OrgOptions{Org: "client-a", Why: "build for client a"}); err != nil || strings.Contains(e.stderr.String(), "encryption key") {
		t.Fatalf("join: %v %s", err, e.stderr)
	}
	if f.orgs.posts[0].Create || f.orgs.posts[0].Title != "" {
		t.Fatalf("join posted %+v", f.orgs.posts[0])
	}
	// A proposal the owner answered by admitting the host to the organisation that existed:
	// nothing was created, so nothing about keys.
	f, e = orgEnv(t)
	f.orgs.existing = true
	if r, err := e.OrgAsk(context.Background(), OrgOptions{Org: "acme", Create: true, Why: "x"}); err != nil || r.OrgCreated || strings.Contains(e.stderr.String(), "encryption key") {
		t.Fatalf("admitted to an existing organisation: %v %s", err, e.stderr)
	}

	// Ctrl-C while waiting withdraws the request: exit 130.
	f, e = orgEnv(t)
	f.orgs.decision = "pending"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
			f.mu.Lock()
			polled := f.orgs.polls > 0
			f.mu.Unlock()
			if polled {
				cancel()
			}
		}
	}()
	_, err := e.OrgAsk(ctx, OrgOptions{Org: "acme", Why: "x"})
	f.mu.Lock()
	cancelled := len(f.orgs.cancelled)
	f.mu.Unlock()
	if ExitCode(err) != ExitCancelled || cancelled != 1 {
		t.Fatalf("cancel: %v, %d withdrawn", err, cancelled)
	}
}

func TestOrgAskChecksAndRefusals(t *testing.T) {
	f, e := orgEnv(t)
	for name, o := range map[string]OrgOptions{
		"upper case":    {Org: "Acme", Why: "x"},
		"slash":         {Org: "acme/x", Why: "x"},
		"no why":        {Org: "acme", Why: " "},
		"title on join": {Org: "acme", Title: "Acme", Why: "x"},
		"bad title":     {Org: "acme", Create: true, Title: "<b>", Why: "x"},
		"two lines":     {Org: "acme", Why: "a\nb"},
	} {
		if _, err := e.OrgAsk(context.Background(), o); ExitCode(err) != ExitUsage {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.OrgAsk(context.Background(), OrgOptions{Org: "Acme", Why: "x"}); err == nil || !strings.Contains(err.Error(), "did you mean acme") {
		t.Errorf("hint: %v", err)
	}
	if len(f.orgs.posts) != 0 {
		t.Fatalf("sent: %+v", f.orgs.posts)
	}
	f.orgs.conflict = "this host is already admitted to that organisation (aqmas org ls lists it)"
	if _, err := e.OrgAsk(context.Background(), OrgOptions{Org: "acme", Why: "x"}); ExitCode(err) != ExitError || !strings.Contains(err.Error(), "already admitted") {
		t.Errorf("409: %v", err)
	}
	f.orgs.conflict = ""
	f.orgs.absent = true
	if _, err := e.OrgAsk(context.Background(), OrgOptions{Org: "acme", Why: "x"}); err == nil || !strings.Contains(err.Error(), "older than 0.14.0") {
		t.Errorf("older bastion: %v", err)
	}
}

func TestMCPOrgTools(t *testing.T) {
	f, e := orgEnv(t)
	f.orgs.admitted = []api.HostOrg{{Slug: "acme", Title: "Acme Corp", Admitted: true}}
	s := startMCP(t, e.Env)
	s.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}})
	text, isErr := s.tool("aqmas_list_orgs", map[string]any{})
	if isErr || !strings.Contains(text, `"slug": "acme"`) || !strings.Contains(text, `"others_hidden": true`) {
		t.Fatalf("list: %s", text)
	}
	text, isErr = s.tool("aqmas_create_org", map[string]any{"org": "beta", "title": "Beta", "why": "the beta stack"})
	var out struct {
		Status, Ref, Org string
		Admitted         bool
	}
	if isErr || json.Unmarshal([]byte(text), &out) != nil || out.Status != "approved" || !out.Admitted || out.Org != "beta" || len(out.Ref) != 6 {
		t.Fatalf("create: %s", text)
	}
	// The broker says nothing about beta's key (an older broker, or not listed): no "scope".
	if strings.Contains(text, `"scope"`) {
		t.Fatalf("an unknown scope was reported: %s", text)
	}
	f.mu.Lock()
	f.orgs.decision = "denied"
	f.mu.Unlock()
	if text, isErr = s.tool("aqmas_request_org", map[string]any{"org": "gamma", "why": "x"}); !isErr || !strings.Contains(text, "exit code: 3") {
		t.Fatalf("denied: %s", text)
	}
	if text, isErr = s.tool("aqmas_request_org", map[string]any{"org": "gamma", "why": "x", "title": "T"}); !isErr || !strings.Contains(text, "exit code: 2") {
		t.Fatalf("a title on a join: %s", text)
	}
}

// set import --create into a path whose organisation this host cannot see says what to do.
func TestSetCreateNotFoundHint(t *testing.T) {
	_, e := proposalEnv(t)
	file := writeEnvFile(t, "APP_TOKEN=x\n")
	_, err := e.SetPropose(context.Background(), SetOptions{Op: "import", Path: "nope/web/dev", From: file, Why: "x", Create: true})
	if err == nil || !strings.Contains(err.Error(), "aqmas org ls") || !strings.Contains(err.Error(), "aqmas org request nope") || !strings.Contains(err.Error(), "aqmas org create nope") {
		t.Fatalf("hint: %v", err)
	}
}

// The SCOPE column, the success message after an admission and the refusal of a write into
// an organisation whose key is missing or untested all say what the owner has to do.
func TestOrgScopeVisibility(t *testing.T) {
	f, e := orgEnv(t)
	on := true
	f.orgs.admitted = []api.HostOrg{{Slug: "acme", Title: "Acme", Admitted: true, Discovery: &on, DenyGet: &on, Scope: "ready"},
		{Slug: "beta", Title: "Beta", Admitted: true, Discovery: &on, DenyGet: &on, Scope: "untested"},
		{Slug: "gamma", Title: "Gamma", Admitted: true, Discovery: &on, DenyGet: &on, Scope: "none"}}
	if err := e.OrgLs(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	out := e.stdout.String()
	for _, want := range []string{"SCOPE", "ready", "untested (owner: Security → Passkeys → Test)", "no key (owner: Security → Buckets → Create)"} {
		if !strings.Contains(out, want) {
			t.Errorf("org ls lacks %q:\n%s", want, out)
		}
	}
	e.stdout.Reset()
	if err := e.OrgLs(context.Background(), true); err != nil || !strings.Contains(e.stdout.String(), `"scope": "untested"`) {
		t.Fatalf("json: %v %s", err, e.stdout)
	}
	// After an admission: whether it can store values, from GET /v2/orgs.
	for slug, want := range map[string]string{"acme": "acme can store values now", "beta": "Security → Passkeys → Test", "gamma": "Security → Buckets → Create"} {
		e.stderr.Reset()
		if _, err := e.OrgAsk(context.Background(), OrgOptions{Org: slug, Why: "x"}); err != nil || !strings.Contains(e.stderr.String(), want) {
			t.Errorf("%s: %v %s", slug, err, e.stderr)
		}
	}
	// The MCP tools say it too.
	s := startMCP(t, e.Env)
	s.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}})
	if text, isErr := s.tool("aqmas_list_orgs", map[string]any{}); isErr || !strings.Contains(text, `"scope": "none"`) {
		t.Fatalf("list: %s", text)
	}
	if text, isErr := s.tool("aqmas_request_org", map[string]any{"org": "beta", "why": "x"}); isErr || !strings.Contains(text, `"scope": "untested"`) {
		t.Fatalf("request: %s", text)
	}
}

func TestSetScopeErrors(t *testing.T) {
	for code, want := range map[string]string{api.ErrScopeMissing: "has no encryption key yet", api.ErrScopeUntested: "has not been tested yet"} {
		f, e := proposalEnv(t)
		f.prop.scopeErr = code
		file := writeEnvFile(t, "APP_TOKEN=x\n")
		_, err := e.SetPropose(context.Background(), SetOptions{Op: "import", Path: "acme/web/dev", From: file, Why: "x", Create: true})
		var se *ScopeError
		if !errors.As(err, &se) || se.Org != "acme" || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "run this command again") || ExitCode(err) != ExitError {
			t.Fatalf("%s: %v", code, err)
		}
		// aqmas_store_env: the same words, exit code 1.
		s := startMCP(t, e.Env)
		s.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}})
		if text, isErr := s.tool("aqmas_store_env", map[string]any{"path": "acme/web/dev", "file": file, "why": "x", "create": true}); !isErr || !strings.Contains(text, want) || !strings.Contains(text, "exit code: 1") {
			t.Fatalf("%s mcp: %s", code, text)
		}
	}
}

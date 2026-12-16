package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
	"github.com/aquarat/agent-quartermaster/internal/workload"
)

// fakeWL is the broker's side of workload grants for `aqmas workload` and its MCP tools: it
// checks every principal's signature, nonce and proof-key binding as aqmasd does
// (internal/workload), and decides as configured.
type fakeWL struct {
	principals map[string]*fakeWLPrincipal
	workloads  map[string]*api.Workload
	proofKeys  map[string]string // workload ID -> proof key
	grants     map[string]*api.WorkloadGrant
	nonces     map[string]bool
	decide     string // a principal's or a grant's fate: approved (default), denied, auto (grants approved at once)
	pending    int    // pending answers before the decision
	n          int
	wire       bytes.Buffer // every request body received
}

type fakeWLPrincipal struct {
	p   api.WorkloadPrincipal
	key ed25519.PublicKey
}

func (f *fakeServer) setupWorkloads(mux *http.ServeMux) {
	w := &f.wl
	w.principals, w.workloads, w.proofKeys, w.grants, w.nonces = map[string]*fakeWLPrincipal{}, map[string]*api.Workload{}, map[string]string{}, map[string]*api.WorkloadGrant{}, map[string]bool{}
	id := func(kind string) string { w.n++; return fmt.Sprintf("01W%s%022d", kind, w.n) }
	// auth checks the host certificate and the principal's signature; it returns the principal
	// (nil for a proposal, then pub is the proposed key) and the body.
	auth := func(rw http.ResponseWriter, r *http.Request, proposing bool) (*fakeWLPrincipal, workload.CallAuth, []byte, bool) {
		var a workload.CallAuth
		if _, ok := f.host(rw, r); !ok {
			return nil, a, nil, false
		}
		body, _ := io.ReadAll(r.Body)
		w.wire.Write(body)
		a, err := workload.ParseCallAuth(r.Header.Get(api.HeaderWorkloadAuth))
		if err != nil || !workload.Fresh(a.TS, time.Now()) || w.nonces[a.ID+a.Nonce] {
			apiErr(rw, 401, "unauthenticated", "workload principal authentication failed")
			return nil, a, nil, false
		}
		var pub ed25519.PublicKey
		var p *fakeWLPrincipal
		if proposing {
			var in api.WorkloadPrincipalIn
			_ = json.Unmarshal(body, &in)
			pub, _ = workload.PublicKey(in.PublicKey)
		} else if p = w.principals[a.ID]; p != nil && p.p.Status == api.WorkloadActive {
			pub = p.key
		}
		if (a.ID == workload.NewID) != proposing || pub == nil || !workload.Verify(pub, workload.CallMessage(a.ID, r.Method, r.URL.RequestURI(), a.TS, a.Nonce, workload.BodySHA256(body)), a.Sig) {
			apiErr(rw, 401, "unauthenticated", "workload principal authentication failed")
			return nil, a, nil, false
		}
		w.nonces[a.ID+a.Nonce] = true
		return p, a, body, true
	}
	decided := func(status *string, approved string) {
		if *status != api.StatusPending {
			return
		}
		if w.pending > 0 {
			w.pending--
			return
		}
		if w.decide == "denied" {
			*status = api.StatusDenied
		} else {
			*status = approved
		}
	}
	mux.HandleFunc("POST /v2/workload/principals", func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, _, body, ok := auth(rw, r, true)
		if !ok {
			return
		}
		var in api.WorkloadPrincipalIn
		_ = json.Unmarshal(body, &in)
		pub, _ := workload.PublicKey(in.PublicKey)
		p := &fakeWLPrincipal{key: pub, p: api.WorkloadPrincipal{ID: id("K"), Role: in.Role, Name: in.Name, Host: "agenthost", KeyFingerprint: workload.Fingerprint(pub), Ceiling: in.Ceiling,
			Audience: in.Audience, Reason: in.Reason, Status: api.StatusPending}}
		p.p.Ref = RefCode(p.p.ID)
		w.principals[p.p.ID] = p
		writeJSON(rw, 200, p.p)
	})
	mux.HandleFunc("GET /v2/workload/principals/{id}", func(rw http.ResponseWriter, r *http.Request) {
		if _, ok := f.host(rw, r); !ok {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		p := w.principals[r.PathValue("id")]
		if p == nil {
			apiErr(rw, 404, "not_found", "not found")
			return
		}
		decided(&p.p.Status, api.WorkloadActive)
		writeJSON(rw, 200, p.p)
	})
	mux.HandleFunc("POST /v2/workloads", func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, a, body, ok := auth(rw, r, false)
		if !ok {
			return
		}
		var in api.WorkloadIn
		_ = json.Unmarshal(body, &in)
		pub, err := workload.PublicKey(in.ProofKey)
		pop, _ := workload.ParseSignature(in.ProofPoP)
		if err != nil || !workload.Verify(pub, workload.BindMessage(p.p.ID, in.ProofKey, a.Nonce), pop) {
			apiErr(rw, 400, "bad_request", "proof_pop is not the proof key's signature over this call")
			return
		}
		x := &api.Workload{ID: id("W"), Launcher: p.p.Name, LauncherID: p.p.ID, Host: "agenthost", Organisation: in.Organisation, Project: in.Project, Label: in.Label,
			ProofKeyFingerprint: workload.Fingerprint(pub), Status: api.WorkloadActive}
		w.workloads[x.ID], w.proofKeys[x.ID] = x, in.ProofKey
		writeJSON(rw, 200, x)
	})
	mux.HandleFunc("GET /v2/workloads", func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, _, _, ok := auth(rw, r, false)
		if !ok {
			return
		}
		out := api.WorkloadList{Principal: p.p, Workloads: []api.Workload{}, Grants: []api.WorkloadGrant{}}
		for _, x := range w.workloads {
			if x.LauncherID == p.p.ID && x.Status == api.WorkloadActive {
				out.Workloads = append(out.Workloads, *x)
			}
		}
		for _, g := range w.grants {
			if g.LauncherID == p.p.ID {
				out.Grants = append(out.Grants, *g)
			}
		}
		writeJSON(rw, 200, out)
	})
	mux.HandleFunc("POST /v2/workloads/{id}/grants", func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, _, body, ok := auth(rw, r, false)
		if !ok {
			return
		}
		x := w.workloads[r.PathValue("id")]
		if x == nil || x.LauncherID != p.p.ID {
			apiErr(rw, 404, "not_found", "not found")
			return
		}
		var in api.WorkloadGrantIn
		_ = json.Unmarshal(body, &in)
		g := &api.WorkloadGrant{ID: id("G"), Workload: x.ID, Launcher: p.p.Name, LauncherID: p.p.ID, Audience: in.Audience, Resource: in.Resource, Operation: in.Operation,
			TTLSeconds: in.TTLSeconds, MaxUses: in.MaxUses, Reason: in.Reason, Status: api.StatusPending}
		g.Ref = RefCode(g.ID)
		if w.decide == "auto" {
			g.Status, g.Automatic, g.NotAfter = api.StatusApproved, "01WAAUTOMATIC0000000000000", time.Now().Add(time.Duration(in.TTLSeconds)*time.Second).UnixMilli()
		}
		w.grants[g.ID] = g
		writeJSON(rw, 200, g)
	})
	mux.HandleFunc("GET /v2/workload-grants/{id}", func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, _, _, ok := auth(rw, r, false)
		if !ok {
			return
		}
		g := w.grants[r.PathValue("id")]
		if g == nil || g.LauncherID != p.p.ID {
			apiErr(rw, 404, "not_found", "not found")
			return
		}
		decided(&g.Status, api.StatusApproved)
		if g.Status == api.StatusApproved && g.NotAfter == 0 {
			g.NotAfter = time.Now().Add(time.Duration(g.TTLSeconds) * time.Second).UnixMilli()
		}
		writeJSON(rw, 200, g)
	})
	mux.HandleFunc("POST /v2/workloads/{id}/end", func(rw http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, _, _, ok := auth(rw, r, false)
		if !ok {
			return
		}
		x := w.workloads[r.PathValue("id")]
		if x == nil || x.LauncherID != p.p.ID {
			apiErr(rw, 404, "not_found", "not found")
			return
		}
		x.Status, x.Ended = api.WorkloadEnded, time.Now().UnixMilli()
		for _, g := range w.grants {
			if g.Workload == x.ID && (g.Status == api.StatusApproved || g.Status == api.StatusPending) {
				g.Status = api.StatusRevoked
			}
		}
		writeJSON(rw, 200, x)
	})
}

func wlEnv(t *testing.T) (*fakeServer, *testEnv) {
	t.Helper()
	f := newFakeServer(t)
	e := newTestEnv(t)
	enroll(t, f, e)
	e.stdout.Reset()
	e.stderr.Reset()
	return f, e
}

// keyMaterial is every private seed in the workload key files: none may appear anywhere else.
func keyMaterial(t *testing.T, e *testEnv) []string {
	t.Helper()
	var out []string
	entries, _ := os.ReadDir(e.WorkloadDir())
	for _, x := range entries {
		var m map[string]any
		b, err := os.ReadFile(filepath.Join(e.WorkloadDir(), x.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"private_key", "proof_key"} {
			if s, _ := m[k].(string); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func TestWorkloadCLI(t *testing.T) {
	f, e := wlEnv(t)
	ctx := context.Background()
	f.wl.pending = 1
	ceiling := &api.WorkloadCeiling{Organisations: []string{"client-a"}, Projects: []string{"proj"}, Audiences: []string{"gw"}, Resources: []string{"model:small"}, Operations: []string{"chat"}, MaxTTLSeconds: 3600, MaxUses: 10}
	p, path, err := e.WorkloadPropose(ctx, WorkloadProposeOptions{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Why: "Simple Harness starts jobs here"})
	if err != nil || p.Status != api.WorkloadActive {
		t.Fatalf("propose: %+v %v\n%s", p, err, e.stderr)
	}
	if got := mode(t, path); got != 0o600 || mode(t, e.WorkloadDir()) != 0o700 {
		t.Fatalf("key file mode %04o", got)
	}
	if !strings.Contains(e.stderr.String(), "Ref "+RefCode(p.ID)) || !strings.Contains(e.stderr.String(), "approved") {
		t.Fatalf("stderr: %s", e.stderr)
	}
	// The same name again is refused here, before the broker is asked.
	if _, _, err := e.WorkloadPropose(ctx, WorkloadProposeOptions{Role: api.WorkloadLauncher, Name: "harness", Ceiling: ceiling, Why: "x"}); ExitCode(err) != ExitUsage {
		t.Fatalf("again: %v", err)
	}

	w, wpath, err := e.WorkloadCreate(ctx, WorkloadCreateOptions{Organisation: "client-a", Project: "proj", Label: "session 1"})
	if err != nil || mode(t, wpath) != 0o600 {
		t.Fatalf("create: %+v %v", w, err)
	}
	f.wl.pending = 2
	g, err := e.WorkloadGrant(ctx, WorkloadGrantOptions{Workload: w.ID, Audience: "gw", Resource: "model:small", Operation: "chat", TTL: 15 * time.Minute, Uses: 3, Why: "summarise tickets"})
	if err != nil || g.Status != api.StatusApproved || g.TTLSeconds != 900 || g.MaxUses != 3 {
		t.Fatalf("grant: %+v %v", g, err)
	}

	// The proof the CLI makes verifies with the workload's bound key, for that body only.
	body := []byte(`{"model":"model:small","prompt":"hi"}`)
	proof, err := e.WorkloadProve(WorkloadProveOptions{Workload: w.ID, Grant: g.ID, Audience: "gw", Resource: "model:small", Operation: "chat", Body: bytes.NewReader(body)})
	if err != nil {
		t.Fatal(err)
	}
	c, payload, sig, err := workload.ParseProof(proof)
	pub, _ := workload.PublicKey(f.wl.proofKeys[w.ID])
	if err != nil || !workload.Verify(pub, workload.ProofMessage(payload), sig) || c.Grant != g.ID || c.BodySHA != workload.BodySHA256(body) || c.Op != "chat" {
		t.Fatalf("proof: %+v %v", c, err)
	}
	if _, err := e.WorkloadProve(WorkloadProveOptions{Workload: w.ID, Grant: g.ID, Audience: "gw", Resource: "model:small", Operation: "chat", BodySHA256: "XYZ"}); err == nil {
		t.Fatal("a bad body hash made a proof")
	}
	// A body past what prove reads is refused, not signed cut short.
	big := io.LimitReader(zeros{}, wlMaxProveBody+1)
	if _, err := e.WorkloadProve(WorkloadProveOptions{Workload: w.ID, Grant: g.ID, Audience: "gw", Resource: "model:small", Operation: "chat", Body: big}); err == nil {
		t.Fatal("a proof over a cut-off body")
	}
	if p, err := e.WorkloadProve(WorkloadProveOptions{Workload: w.ID, Grant: g.ID, Audience: "gw", Resource: "model:small", Operation: "chat", Body: io.LimitReader(zeros{}, wlMaxProveBody)}); err != nil {
		t.Fatal(err)
	} else if c, _, _, _ := workload.ParseProof(p); c.BodySHA != workload.BodySHA256(make([]byte, wlMaxProveBody)) {
		t.Fatal("the largest body is not hashed whole")
	}

	e.stdout.Reset()
	if err := e.WorkloadStatusPrint(ctx, true); err != nil {
		t.Fatal(err)
	}
	var st WorkloadStatus
	if err := json.Unmarshal(e.stdout.Bytes(), &st); err != nil || len(st.Principals) != 1 || st.Principals[0].Status != api.WorkloadActive || len(st.Principals[0].Workloads) != 1 || len(st.Principals[0].Grants) != 1 {
		t.Fatalf("status: %s %v", e.stdout, err)
	}
	seeds := keyMaterial(t, e)
	if len(seeds) != 2 {
		t.Fatalf("%d seeds", len(seeds))
	}
	for _, s := range seeds {
		for where, text := range map[string]string{"stdout": e.stdout.String(), "stderr": e.stderr.String(), "wire": f.wl.wire.String()} {
			if strings.Contains(text, s) {
				t.Fatalf("a private key in %s", where)
			}
		}
	}

	if _, err := e.WorkloadEnd(ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wpath); !os.IsNotExist(err) {
		t.Fatalf("the proof key file is still there: %v", err)
	}
	if f.wl.grants[g.ID].Status != api.StatusRevoked {
		t.Fatal("the grant did not end with the workload")
	}

	// Denied: exit 3, with the owner's decision.
	f.wl.decide = "denied"
	w2, _, err := e.WorkloadCreate(ctx, WorkloadCreateOptions{Organisation: "client-a", Project: "proj"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.WorkloadGrant(ctx, WorkloadGrantOptions{Workload: w2.ID, Audience: "gw", Resource: "model:small", Operation: "chat", TTL: time.Minute, Uses: 1, Why: "x"}); ExitCode(err) != ExitDenied {
		t.Fatalf("denied: %v", err)
	}
	// Automatic: approved at once, no wait.
	f.wl.decide = "auto"
	e.stderr.Reset()
	g, err = e.WorkloadGrant(ctx, WorkloadGrantOptions{Workload: w2.ID, Audience: "gw", Resource: "model:small", Operation: "chat", TTL: time.Minute, Uses: 1, Why: "x"})
	if err != nil || g.Automatic == "" || !strings.Contains(e.stderr.String(), "approved automatically") {
		t.Fatalf("automatic: %+v %v %s", g, err, e.stderr)
	}
	// A launcher revoked since (with its host, say): the broker ended its workloads and refuses
	// its signature; end still clears the proof key file, as status says it does.
	_, w2path, err := e.wlWorkload(w2.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.wl.principals[w2.LauncherID].p.Status = api.StatusRevoked
	f.wl.workloads[w2.ID].Status = api.WorkloadEnded
	f.mu.Unlock()
	if got, err := e.WorkloadEnd(ctx, w2.ID); err != nil || got.Status != api.WorkloadEnded {
		t.Fatalf("end after the launcher's revocation: %+v %v", got, err)
	}
	if _, err := os.Stat(w2path); !os.IsNotExist(err) {
		t.Fatalf("the proof key file is still there: %v", err)
	}
	f.mu.Lock()
	f.wl.principals[w2.LauncherID].p.Status = api.WorkloadActive
	f.mu.Unlock()
	w2, _, err = e.WorkloadCreate(ctx, WorkloadCreateOptions{Organisation: "client-a", Project: "proj"})
	if err != nil {
		t.Fatal(err)
	}
	// An end the broker refuses while the launcher is active keeps the file.
	_, w2path, _ = e.wlWorkload(w2.ID)
	f.mu.Lock()
	delete(f.wl.workloads, w2.ID)
	f.mu.Unlock()
	if _, err := e.WorkloadEnd(ctx, w2.ID); err == nil {
		t.Fatal("an end the broker refused succeeded")
	}
	if _, err := os.Stat(w2path); err != nil {
		t.Fatalf("the proof key file went: %v", err)
	}
	// Checked here first.
	for name, o := range map[string]WorkloadGrantOptions{
		"no why":        {Workload: w2.ID, Audience: "gw", Resource: "r", Operation: "o", TTL: time.Minute, Uses: 1},
		"a day and one": {Workload: w2.ID, Audience: "gw", Resource: "r", Operation: "o", TTL: 24*time.Hour + time.Second, Uses: 1, Why: "x"},
		"no uses":       {Workload: w2.ID, Audience: "gw", Resource: "r", Operation: "o", TTL: time.Minute, Why: "x"},
		"not from here": {Workload: "01WWNOTHERE000000000000000", Audience: "gw", Resource: "r", Operation: "o", TTL: time.Minute, Uses: 1, Why: "x"},
	} {
		if _, err := e.WorkloadGrant(ctx, o); ExitCode(err) != ExitUsage {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key file others can read is refused.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.WorkloadCreate(ctx, WorkloadCreateOptions{Organisation: "client-a", Project: "proj"}); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("readable key file: %v", err)
	}
}

// The MCP tools never return a private key or a proof key, and say where the keys are.
func TestWorkloadMCP(t *testing.T) {
	f, e := wlEnv(t)
	s := startMCP(t, e.Env)
	s.request("initialize", map[string]any{"protocolVersion": mcpVersions[0], "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
	text, isErr := s.tool("aqmas_workload_propose", map[string]any{"role": "launcher", "name": "harness", "organisations": []string{"client-a"}, "projects": []string{"proj"},
		"audiences": []string{"gw"}, "resources": []string{"model:small"}, "operations": []string{"chat"}, "why": "Simple Harness"})
	if isErr || !strings.Contains(text, `"status": "active"`) || !strings.Contains(text, "key_file") {
		t.Fatalf("propose: %s", text)
	}
	text, isErr = s.tool("aqmas_workload_create", map[string]any{"organisation": "client-a", "project": "proj", "label": "job"})
	var c struct {
		Workload api.Workload `json:"workload"`
	}
	if isErr || json.Unmarshal([]byte(text), &c) != nil || c.Workload.ID == "" {
		t.Fatalf("create: %s", text)
	}
	outputs := []string{text}
	text, isErr = s.tool("aqmas_workload_grant", map[string]any{"workload": c.Workload.ID, "audience": "gw", "resource": "model:small", "operation": "chat", "why": "a job"})
	if isErr || !strings.Contains(text, `"status": "approved"`) {
		t.Fatalf("grant: %s", text)
	}
	outputs = append(outputs, text)
	text, isErr = s.tool("aqmas_workload_status", map[string]any{})
	if isErr || !strings.Contains(text, c.Workload.ID) {
		t.Fatalf("status: %s", text)
	}
	outputs = append(outputs, text)
	seeds := keyMaterial(t, e)
	text, isErr = s.tool("aqmas_workload_end", map[string]any{"workload": c.Workload.ID})
	if isErr || !strings.Contains(text, `"status": "ended"`) {
		t.Fatalf("end: %s", text)
	}
	outputs = append(outputs, text)
	if len(seeds) != 2 {
		t.Fatalf("%d seeds", len(seeds))
	}
	for _, sd := range seeds {
		for _, o := range append(outputs, f.wl.wire.String()) {
			if strings.Contains(o, sd) {
				t.Fatal("a private key in an MCP result or on the wire")
			}
		}
	}
	if text, isErr := s.tool("aqmas_workload_grant", map[string]any{"workload": c.Workload.ID, "audience": "gw", "resource": "r", "operation": "o", "why": "x", "proof_key": "x"}); !isErr || !strings.Contains(text, "exit code: 2") {
		t.Fatalf("unknown argument: %s", text)
	}
}

// zeros reads as endless zero bytes.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
